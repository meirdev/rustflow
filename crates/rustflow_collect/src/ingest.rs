//! The ingest threads. Each reads the datagrams of one input, and hands what
//! it decodes to the encoder and to detection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{io, thread};

use anyhow::{Context, Result};
use jiff::Timestamp;
use log::{error, info, warn};
use rustflow_core::common_flow::ExtraFields;
use rustflow_core::information_element::Registry;
use rustflow_core::reader::{
    Datagram, NetflowProcessor, PcapSource, Processor, ReadError, Recv, SflowProcessor, Source,
    Summary, UdpSource,
};
use rustflow_detect::{DetectionGone, Probe};
use serde::Serialize;

use crate::args::{Input, InputSource, ProtocolFamily};
use crate::metrics::{ExporterMetrics, Metrics};
use crate::pipeline::{CHUNK_FLUSH_TIMEOUT, EncoderGone, FlowProducer, PacketProducer};

/// Ends every input on its next read, so the pipeline can drain:
/// requested on Ctrl-C or SIGTERM, or when a thread the collector needs is
/// gone.
#[derive(Clone, Default)]
pub struct Shutdown(pub Arc<AtomicBool>);

impl Shutdown {
    fn request(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn requested(&self) -> bool {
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

/// Logs why datagrams could not be decoded: once a minute at most, so that a
/// flood of them does not fill the log.
#[derive(Default)]
struct Undecoded {
    logged: Option<Instant>,
    unlogged: u64,
}

impl Undecoded {
    const LOG_INTERVAL: Duration = Duration::from_secs(60);

    fn log(&mut self, input: &str, from: SocketAddr, error: &ReadError) {
        if self
            .logged
            .is_some_and(|logged| logged.elapsed() < Self::LOG_INTERVAL)
        {
            self.unlogged += 1;
            return;
        }
        self.log_rest(input);
        warn!("Failed to decode a datagram from {from} ({input}): {error}");
        self.logged = Some(Instant::now());
    }

    fn log_rest(&mut self, input: &str) {
        if self.unlogged > 0 {
            warn!(
                "Failed to decode {} more datagrams ({input})",
                self.unlogged
            );
            self.unlogged = 0;
        }
    }
}

/// One input's datagrams.
pub struct Feed {
    /// The capture file or the socket's address, for the log.
    name: String,
    family: ProtocolFamily,
    per_port: bool,
    source: Box<dyn Source + Send>,
    /// A capture file cannot be read past an error; a socket can.
    ends_on_error: bool,
    /// Whether the last receive failed.
    failing: bool,
    undecoded: Undecoded,
}

impl Feed {
    pub fn open(input: &Input, recv_buffer: usize) -> Result<Self> {
        let (name, source, ends_on_error): (_, Box<dyn Source + Send>, _) = match &input.source {
            InputSource::Pcap(path) => {
                let source = PcapSource::open(path)
                    .with_context(|| format!("Failed to open pcap file {}", path.display()))?;
                (path.display().to_string(), Box::new(source), true)
            }
            InputSource::Listen(addr) => {
                let source = UdpSource::bind(addr)
                    .with_context(|| format!("Failed to bind to {addr}"))?
                    .with_read_timeout(Some(CHUNK_FLUSH_TIMEOUT))
                    .and_then(|source| source.with_recv_buffer_size(recv_buffer))
                    .with_context(|| format!("Failed to set up the socket on {addr}"))?;
                let name = source.socket().local_addr()?.to_string();
                let reported = source.recv_buffer_size()?;
                // Linux reports twice what it grants: the other half is for
                // its own bookkeeping (socket(7)).
                let granted = if cfg!(target_os = "linux") {
                    reported / 2
                } else {
                    reported
                };
                if granted < recv_buffer {
                    warn!(
                        "Receive buffer limited to {granted} bytes by the system; raise its limit (net.core.rmem_max on Linux) to get {recv_buffer}"
                    );
                }
                info!(
                    "Listening for {} data on {name} (receive buffer {granted} bytes)",
                    input.family.name(),
                );
                (name, Box::new(source), false)
            }
        };
        Ok(Self {
            name,
            family: input.family,
            per_port: input.per_port,
            source,
            ends_on_error,
            failing: false,
            undecoded: Undecoded::default(),
        })
    }

    /// What the next receive turns up. An error is of an input that cannot
    /// be read further; a socket's is logged instead, and reads as a
    /// timeout.
    fn recv(&mut self) -> io::Result<Recv<'_>> {
        let received = self.source.recv();
        if self.failing && received.is_ok() {
            info!("Receiving on {} recovered", self.name);
            self.failing = false;
        }
        match received {
            Ok(Recv::Datagram(datagram)) => Ok(Recv::Datagram(Datagram {
                from: canonical(datagram.from),
                ..datagram
            })),
            Ok(other) => Ok(other),
            Err(e) if self.ends_on_error => Err(e),
            Err(e) => {
                if !self.failing {
                    error!("Failed to receive on {}: {e}", self.name);
                    self.failing = true;
                }
                // Unlike a timeout, an error returns at once; without a
                // pause, one that lasts would keep a core busy.
                thread::sleep(CHUNK_FLUSH_TIMEOUT);
                Ok(Recv::Timeout)
            }
        }
    }

    fn log_undecoded(&mut self, from: SocketAddr, error: &ReadError) {
        self.undecoded.log(&self.name, from, error);
    }
}

/// What every ingest thread decodes with.
#[derive(Clone)]
pub struct Decoding {
    pub registry: Registry,
    pub template_timeout: Duration,
    pub extra_fields: ExtraFields,
}

/// Why ingest stopped before the end of its input.
enum Stopped {
    /// A thread the ingest threads feed is gone.
    Downstream,
    /// The rest of the input cannot be read.
    Unreadable(io::Error),
}

impl From<EncoderGone> for Stopped {
    fn from(_: EncoderGone) -> Self {
        Self::Downstream
    }
}

impl From<DetectionGone> for Stopped {
    fn from(_: DetectionGone) -> Self {
        Self::Downstream
    }
}

/// What an ingest thread feeds: one of the two pipelines, as `--format`
/// chooses.
pub enum Downstream {
    /// `--format raw`: the packets as they were sent. Each is serialized
    /// here to a JSON line, which the encoder thread only writes.
    Packets(PacketProducer),
    /// `--format common`: the flows of the packets, for the encoder thread
    /// to enrich and encode, and for detection to watch.
    Flows {
        output: FlowProducer,
        probe: Option<Probe>,
    },
}

impl Downstream {
    /// Hands on what a datagram holds; the inner error is of a datagram
    /// that could not be decoded.
    fn datagram<P: Processor>(
        &mut self,
        processor: &mut P,
        datagram: &Datagram<'_>,
    ) -> Result<Result<Summary, ReadError>, Stopped>
    where
        P::Packet: Serialize,
    {
        match self {
            Self::Packets(output) => match processor.parse(datagram) {
                Ok((packet, summary)) => {
                    output.push(&packet, summary.flows)?;
                    Ok(Ok(summary))
                }
                Err(error) => {
                    output.flush_if_due()?;
                    Ok(Err(error))
                }
            },
            Self::Flows { output, probe } => {
                let mut observed = Ok(());
                let processed = output.push(|flows| {
                    let start = flows.len();
                    let processed = processor.process(datagram, flows);
                    if let Some(probe) = probe {
                        observed = probe.observe(datagram.received, &flows[start..]);
                    }
                    processed
                })?;
                observed?;
                Ok(processed)
            }
        }
    }

    /// No datagram came for a while.
    fn idle(&mut self) -> Result<(), Stopped> {
        match self {
            Self::Packets(output) => output.flush()?,
            Self::Flows { output, probe } => {
                if let Some(probe) = probe {
                    probe.idle(Timestamp::now())?;
                }
                output.flush()?;
            }
        }
        Ok(())
    }
}

/// One ingest thread: its input, and where what it decodes goes.
pub struct Ingest {
    pub feed: Feed,
    pub decoding: Decoding,
    pub metrics: Arc<Metrics>,
    pub downstream: Downstream,
    pub shutdown: Shutdown,
}

impl Ingest {
    /// The thread returns the error, already logged, that kept it from
    /// reading its input to the end.
    pub fn spawn(self, index: usize) -> io::Result<thread::JoinHandle<io::Result<()>>> {
        thread::Builder::new()
            .name(format!("ingest-{index}"))
            .spawn(move || self.run())
    }

    fn run(mut self) -> io::Result<()> {
        let _stop = StopOnPanic(self.shutdown.clone());
        let per_port = self.feed.per_port;
        let result = match self.feed.family {
            ProtocolFamily::Netflow => {
                let mut processor = NetflowProcessor::new(self.decoding.registry.clone())
                    .with_template_ttl(self.decoding.template_timeout)
                    .with_extra_fields(self.decoding.extra_fields.clone())
                    .with_per_port(per_port);
                self.collect(&mut processor)
            }
            ProtocolFamily::Sflow => {
                self.collect(&mut SflowProcessor::default().with_per_port(per_port))
            }
        };

        let name = &self.feed.name;
        self.feed.undecoded.log_rest(name);
        let skipped = self.feed.source.skipped();
        if skipped > 0 {
            warn!(
                "Skipped {skipped} packets of {name}: their link type or pcapng block type is not supported"
            );
        }
        match result {
            Ok(()) => Ok(()),
            // Without the encoder nothing more is written, and without
            // detection no alert is raised; stop the other sources too.
            Err(Stopped::Downstream) => {
                self.shutdown.request();
                Ok(())
            }
            Err(Stopped::Unreadable(e)) => {
                error!("Failed to read the rest of {name}: {e}");
                Err(e)
            }
        }
    }

    fn collect<P: Processor>(&mut self, processor: &mut P) -> Result<(), Stopped>
    where
        P::Packet: Serialize,
    {
        let mut exporters =
            ExporterMetrics::new(Arc::clone(&self.metrics), self.feed.family.name());

        while !self.shutdown.requested() {
            let datagram = match self.feed.recv().map_err(Stopped::Unreadable)? {
                Recv::Datagram(datagram) => datagram,
                Recv::Timeout => {
                    self.downstream.idle()?;
                    continue;
                }
                Recv::End => break,
            };
            let processed = self.downstream.datagram(processor, &datagram)?;

            let from = datagram.from;
            exporters.record(
                from.ip(),
                datagram.payload.len(),
                datagram.received,
                &processed,
            );
            if let Err(error) = processed {
                self.feed.log_undecoded(from, &error);
            }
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

    use rustflow_core::reader::Datagram;

    use super::*;
    use crate::encoder::Serialization;
    use crate::enrich::EnrichmentEngine;
    use crate::pipeline::Pipeline;
    use crate::schema::Schema;
    use crate::sink::{Output, Sink};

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
        let schema = Schema::new(&[], &[]).unwrap();
        let sink = Sink::open(
            Output::Stdout,
            Serialization::Discard,
            schema.clone(),
            &metrics.output,
        )
        .unwrap();
        let enrichment = EnrichmentEngine::new(metrics.enrichment.clone());
        let output =
            Pipeline::spawn(sink, schema, enrichment, metrics.output.flows.clone()).unwrap();
        let ingest = Ingest {
            feed: Feed {
                name: "fake".into(),
                family: ProtocolFamily::Netflow,
                per_port: false,
                source: Box::new(Fake(0, recv)),
                ends_on_error: false,
                failing: false,
                undecoded: Undecoded::default(),
            },
            decoding: Decoding {
                registry: Registry::iana(),
                template_timeout: Duration::from_secs(60),
                extra_fields: ExtraFields::default(),
            },
            metrics: Arc::clone(metrics),
            downstream: Downstream::Flows {
                output: output.flows(),
                probe: None,
            },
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
        let metrics = Arc::<Metrics>::default();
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
