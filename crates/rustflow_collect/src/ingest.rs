//! The ingest threads. Each reads the datagrams of one input, and hands what
//! it decodes to the encoder and to detection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{io, thread};

use anyhow::{Context, Result};
use jiff::Timestamp;
use log::{error, info, warn};
use rustflow_core::common_flow::ExtraFields;
use rustflow_core::information_element::Registry;
use rustflow_core::reader::{
    NetflowProcessor, PcapSource, Processor, ReadError, Recv, SflowProcessor, Source, UdpSource,
};
use rustflow_detect::{DetectionGone, Probe};
use serde::Serialize;

use crate::args::{FlowType, Input, InputOptions};
use crate::metrics::{ExporterMetrics, Metrics};
use crate::sink::OutputFormat;
use crate::sink::pipeline::{CHUNK_FLUSH_TIMEOUT, EncoderGone, Producer};

/// Ends every input on its next read, so the pipeline can drain:
/// requested on Ctrl-C or SIGTERM, or when a thread the collector needs is
/// gone.
#[derive(Clone, Default)]
pub struct Shutdown(pub Arc<AtomicBool>);

impl Shutdown {
    fn request(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn requested(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Requests shutdown if its thread panics, so that the process ends with an
/// error rather than run on without one of its inputs.
struct StopOnPanic(Shutdown);

impl Drop for StopOnPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.request();
        }
    }
}

/// One input's datagrams.
pub struct Feed {
    flow_type: FlowType,
    options: InputOptions,
    source: Box<dyn Source + Send>,
    /// A capture file cannot be read past an error; a socket can.
    ends_on_error: bool,
}

impl Feed {
    pub fn open(input: &Input, recv_buffer: usize) -> Result<Self> {
        match *input {
            Input::Pcap {
                flow_type,
                ref path,
                options,
            } => {
                let source = PcapSource::open(path)
                    .with_context(|| format!("Failed to open pcap file {}", path.display()))?;
                Ok(Self {
                    flow_type,
                    options,
                    source: Box::new(source),
                    ends_on_error: true,
                })
            }
            Input::Listen {
                flow_type,
                addr,
                options,
            } => {
                let source = UdpSource::bind(addr)
                    .and_then(|source| source.with_read_timeout(Some(CHUNK_FLUSH_TIMEOUT)))
                    .and_then(|source| source.with_recv_buffer_size(recv_buffer))
                    .with_context(|| format!("Failed to bind to {addr}"))?;
                let granted = source.recv_buffer_size().unwrap_or(0);
                if granted < recv_buffer {
                    warn!(
                        "Receive buffer limited to {granted} bytes by the system; raise its limit (net.core.rmem_max on Linux) to get {recv_buffer}"
                    );
                }
                info!(
                    "Listening for {} data on {} (receive buffer {} bytes)",
                    flow_type.name(),
                    source.socket().local_addr()?,
                    granted
                );
                Ok(Self {
                    flow_type,
                    options,
                    source: Box::new(source),
                    ends_on_error: false,
                })
            }
        }
    }
}

/// What every ingest thread decodes with.
#[derive(Clone)]
pub struct Decoding {
    pub format: OutputFormat,
    pub registry: Registry,
    pub template_timeout: Duration,
    pub extra_fields: ExtraFields,
}

/// A thread the ingest threads feed is gone.
struct Downstream;

impl From<EncoderGone> for Downstream {
    fn from(_: EncoderGone) -> Self {
        Self
    }
}

impl From<DetectionGone> for Downstream {
    fn from(_: DetectionGone) -> Self {
        Self
    }
}

/// One ingest thread: its input, and where what it decodes goes.
pub struct Ingest {
    pub feed: Feed,
    pub decoding: Decoding,
    pub metrics: Arc<Metrics>,
    pub output: Producer,
    pub probe: Option<Probe>,
    pub shutdown: Shutdown,
}

impl Ingest {
    pub fn spawn(self, index: usize) -> io::Result<thread::JoinHandle<()>> {
        thread::Builder::new()
            .name(format!("ingest-{index}"))
            .spawn(move || self.run())
    }

    fn run(mut self) {
        let _stop = StopOnPanic(self.shutdown.clone());
        let per_port = self.feed.options.per_port;
        let result = match self.feed.flow_type {
            FlowType::Netflow => {
                let mut processor = NetflowProcessor::new(self.decoding.registry.clone())
                    .with_template_ttl(self.decoding.template_timeout)
                    .with_extra_fields(self.decoding.extra_fields.clone())
                    .with_per_port(per_port);
                self.collect(&mut processor)
            }
            FlowType::Sflow => self.collect(&mut SflowProcessor::default().with_per_port(per_port)),
        };
        // Without the encoder nothing more is written, and without detection
        // no alert is raised; stop the other sources too.
        if let Err(Downstream) = result {
            self.shutdown.request();
        }
    }

    fn collect<P: Processor>(&mut self, processor: &mut P) -> Result<(), Downstream>
    where
        P::Packet: Serialize,
    {
        let mut exporters =
            ExporterMetrics::new(Arc::clone(&self.metrics), self.feed.flow_type.name());
        let mut failing = false;

        while !self.shutdown.requested() {
            let received = self.feed.source.recv();
            if failing && received.is_ok() {
                info!("Receiving recovered");
                failing = false;
            }
            let datagram = match received {
                Ok(Recv::Datagram(datagram)) => Some(datagram),
                Ok(Recv::Timeout) => None,
                Ok(Recv::End) => break,
                Err(e) => {
                    if !failing {
                        error!("Failed to receive: {e}");
                        failing = true;
                    }
                    if self.feed.ends_on_error {
                        break;
                    }
                    // Unlike a timeout, an error returns at once; without a
                    // pause, one that lasts would keep a core busy.
                    thread::sleep(CHUNK_FLUSH_TIMEOUT);
                    None
                }
            };
            let Some(datagram) = datagram else {
                if let Some(probe) = &mut self.probe {
                    probe.idle(Timestamp::now())?;
                }
                self.output.flush()?;
                continue;
            };
            let from = canonical(datagram.from);
            let src = from.ip();
            let payload = datagram.payload;
            let received_ns = i64::try_from(datagram.received.as_nanosecond()).unwrap_or(i64::MAX);
            exporters.heard_from(src, received_ns);

            let processed = match self.decoding.format {
                // The probe sees no raw packets: `--detect` is refused
                // without `--format common`.
                OutputFormat::Raw => match processor.parse(from, payload, datagram.now) {
                    Ok(packet) => {
                        let sequence = processor.sequence(from, &packet, datagram.now);
                        let summary = P::summary(&packet).with_sequence(sequence);
                        self.output.push_raw(&packet, summary.flows)?;
                        Ok(summary)
                    }
                    Err(error) => Err(error),
                },
                OutputFormat::Common => {
                    let mut observed = Ok(());
                    let processed = self.output.push(|flows| {
                        let start = flows.len();
                        let processed = processor.process(
                            from,
                            payload,
                            datagram.received,
                            datagram.now,
                            flows,
                        );
                        if let Some(probe) = &mut self.probe {
                            observed = probe.observe(datagram.received, &flows[start..]);
                        }
                        processed
                    })?;
                    observed?;
                    processed
                }
            };

            match processed {
                Ok(summary) => exporters.record_packet(src, payload.len(), &summary),
                Err(ReadError::Parse { flow_type, .. }) => {
                    exporters.record_parse_error(src, flow_type.name(), payload.len());
                }
                Err(_) => exporters.record_unknown_version(src, payload.len()),
            }
        }
        let skipped = self.feed.source.skipped();
        if skipped > 0 {
            warn!(
                "Skipped {skipped} packets of the capture: their link type or pcapng block type is not supported"
            );
        }
        Ok(())
    }
}

/// An IPv4 exporter heard on a dual-stack socket comes as an IPv4-mapped
/// IPv6 address; it is the same exporter as when heard over IPv4.
fn canonical(from: SocketAddr) -> SocketAddr {
    SocketAddr::new(from.ip().to_canonical(), from.port())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use rustflow_core::reader::Datagram;

    use super::*;
    use crate::enrich::EnrichmentEngine;
    use crate::schema::Schema;
    use crate::sink::pipeline::Pipeline;
    use crate::sink::{Destination, RotatingSink, Serialization};

    /// A source that calls a function with the number of the receive.
    struct Fake<F>(usize, F);

    impl<F: FnMut(usize) -> io::Result<Recv<'static>>> Source for Fake<F> {
        fn recv(&mut self) -> io::Result<Recv<'_>> {
            self.0 += 1;
            (self.1)(self.0)
        }
    }

    /// Ingests a socket that receives what `recv` returns; whether ingest
    /// panicked.
    fn ingest(
        metrics: &Arc<Metrics>,
        shutdown: &Shutdown,
        recv: impl FnMut(usize) -> io::Result<Recv<'static>> + Send + 'static,
    ) -> bool {
        let sink = RotatingSink::open(
            Serialization::Discard,
            Destination::Null,
            Schema::new(&[]).unwrap(),
            metrics.output.clone(),
        )
        .unwrap();
        let enrichment = EnrichmentEngine::new(metrics.enrichment.clone());
        let output = Pipeline::spawn(sink, vec![], enrichment, metrics.output.clone()).unwrap();
        let ingest = Ingest {
            feed: Feed {
                flow_type: FlowType::Netflow,
                options: InputOptions::default(),
                source: Box::new(Fake(0, recv)),
                ends_on_error: false,
            },
            decoding: Decoding {
                format: OutputFormat::Common,
                registry: Registry::iana(),
                template_timeout: Duration::from_secs(60),
                extra_fields: ExtraFields::default(),
            },
            metrics: Arc::clone(metrics),
            output: output.producer(),
            probe: None,
            shutdown: shutdown.clone(),
        };
        let panicked = ingest.spawn(0).unwrap().join().is_err();
        output.drain().unwrap();
        panicked
    }

    #[test]
    fn a_panic_in_one_input_stops_them_all() {
        let shutdown = Shutdown::default();
        assert!(ingest(&Arc::default(), &shutdown, |_| panic!("a bug")));
        assert!(shutdown.requested());
    }

    #[test]
    fn an_input_that_ends_leaves_the_others_running() {
        let shutdown = Shutdown::default();
        assert!(!ingest(&Arc::default(), &shutdown, |_| Ok(Recv::End)));
        assert!(!shutdown.requested());
    }

    #[test]
    fn a_failing_socket_is_retried_with_pauses_and_holds_no_flows_back() {
        // A NetFlow v5 packet of one flow.
        const PACKET: [u8; 72] = {
            let mut packet = [0; 72];
            packet[1] = 5;
            packet[3] = 1;
            packet
        };
        let metrics = Arc::new(Metrics::new());
        let flows = metrics.output.flows.clone();
        let started = Instant::now();
        let panicked = ingest(
            &metrics,
            &Shutdown::default(),
            move |receive| match receive {
                1 => Ok(Recv::Datagram(Datagram {
                    payload: &PACKET,
                    from: SocketAddr::from((Ipv4Addr::LOCALHOST, 2055)),
                    received: Timestamp::now(),
                    now: Instant::now(),
                })),
                2 | 3 => Err(io::Error::other("broken socket")),
                _ => {
                    while flows.get() == 0 {
                        assert!(started.elapsed() < Duration::from_secs(5), "held back");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Ok(Recv::End)
                }
            },
        );
        assert!(!panicked);
        assert!(started.elapsed() >= 2 * CHUNK_FLUSH_TIMEOUT);
    }
}
