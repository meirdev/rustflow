//! The ingest threads. Each reads the datagrams of one input, and hands what
//! it decodes to the encoder and to detection.

use std::net::SocketAddr;
use std::sync::Arc;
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
use rustflow_detect::Probe;
use serde::Serialize;

use crate::args::{Input, InputSource, OutputFormat, ProtocolFamily};
use crate::metrics::{ExporterMetrics, Metrics};
use crate::pipeline::{CHUNK_TIMEOUT, Producer};
use crate::shutdown::{Shutdown, StopOnPanic};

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
    input: Input,
    /// The capture file or the socket's address, for the log.
    name: String,
    source: Box<dyn Source + Send>,
    /// Whether the last receive failed.
    failing: bool,
    undecoded: Undecoded,
}

impl Feed {
    pub fn open(input: Input, recv_buffer: usize) -> Result<Self> {
        let (name, source): (_, Box<dyn Source + Send>) = match &input.source {
            InputSource::Pcap(path) => {
                let source = PcapSource::open(path)
                    .with_context(|| format!("Failed to open pcap file {}", path.display()))?;
                (path.display().to_string(), Box::new(source))
            }
            InputSource::Listen(addr) => {
                let source = UdpSource::bind(addr)
                    .with_context(|| format!("Failed to bind to {addr}"))?
                    .with_read_timeout(Some(CHUNK_TIMEOUT))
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
                (name, Box::new(source))
            }
        };
        Ok(Self {
            input,
            name,
            source,
            failing: false,
            undecoded: Undecoded::default(),
        })
    }

    /// What the next receive turns up. An error is of a capture file, which
    /// cannot be read past it; a socket's is logged instead, and reads as a
    /// timeout.
    fn recv(&mut self) -> io::Result<Recv<'_>> {
        let received = self.source.recv();
        if self.failing && received.is_ok() {
            info!("Receiving on {} recovered", self.name);
            self.failing = false;
        }
        match received {
            Err(e) if matches!(self.input.source, InputSource::Listen(_)) => {
                if !self.failing {
                    error!("Failed to receive on {}: {e}", self.name);
                    self.failing = true;
                }
                // Unlike a timeout, an error returns at once; without a
                // pause, one that lasts would keep a core busy.
                thread::sleep(CHUNK_TIMEOUT);
                Ok(Recv::Timeout)
            }
            received => received,
        }
    }

    fn log_undecoded(&mut self, from: SocketAddr, error: &ReadError) {
        self.undecoded.log(&self.name, from, error);
    }

    /// Logs what was passed over, now that nothing more is read.
    fn log_rest(&mut self) {
        self.undecoded.log_rest(&self.name);
        let skipped = self.source.skipped();
        if skipped > 0 {
            warn!(
                "Skipped {skipped} packets of {}: their link type or pcapng block type is not supported",
                self.name
            );
        }
    }
}

/// How every ingest thread decodes.
#[derive(Clone)]
pub struct Decoding {
    pub format: OutputFormat,
    /// Nothing is written, so there is no use in serializing packets.
    pub discard: bool,
    pub registry: Registry,
    pub template_timeout: Duration,
    pub extra_fields: ExtraFields,
}

/// One ingest thread, and where what it decodes goes.
pub struct Ingest {
    pub decoding: Decoding,
    pub output: Producer,
    pub probe: Option<Probe>,
    pub metrics: Arc<Metrics>,
    pub shutdown: Shutdown,
}

impl Ingest {
    /// The thread returns the error, already logged, that kept it from
    /// reading `feed` to the end.
    pub fn spawn(
        mut self,
        index: usize,
        mut feed: Feed,
    ) -> io::Result<thread::JoinHandle<io::Result<()>>> {
        thread::Builder::new()
            .name(format!("ingest-{index}"))
            .spawn(move || {
                let _stop = StopOnPanic(self.shutdown.clone());
                let read = self.run(&mut feed);
                self.output.send();
                feed.log_rest();
                if let Err(e) = &read {
                    error!("Failed to read the rest of {}: {e}", feed.name);
                }
                read
            })
    }

    fn run(&mut self, feed: &mut Feed) -> io::Result<()> {
        let per_port = feed.input.per_port;
        match feed.input.family {
            ProtocolFamily::Netflow => {
                let mut processor = NetflowProcessor::new(self.decoding.registry.clone())
                    .with_template_ttl(self.decoding.template_timeout)
                    .with_extra_fields(self.decoding.extra_fields.clone())
                    .with_per_port(per_port);
                self.read(feed, &mut processor)
            }
            ProtocolFamily::Sflow => {
                let mut processor = SflowProcessor::default().with_per_port(per_port);
                self.read(feed, &mut processor)
            }
        }
    }

    fn read<P: Processor>(&mut self, feed: &mut Feed, processor: &mut P) -> io::Result<()>
    where
        P::Packet: Serialize,
    {
        let family = feed.input.family.name();
        let mut exporters = ExporterMetrics::new(Arc::clone(&self.metrics), family);
        while !self.shutdown.requested() {
            match feed.recv()? {
                Recv::Datagram(datagram) => {
                    let decoded = self.decode(processor, &datagram);
                    self.output.send_if_due();
                    exporters.record(&datagram, &decoded);
                    if let Err(error) = decoded {
                        let from = datagram.from;
                        feed.log_undecoded(from, &error);
                    }
                }
                Recv::Timeout => {
                    self.output.send();
                    if let Some(probe) = &mut self.probe
                        && probe.idle(Timestamp::now()).is_err()
                    {
                        self.shutdown.request();
                    }
                }
                Recv::End => break,
            }
        }
        Ok(())
    }

    /// Adds what a datagram holds to the output's chunk, and shows its flows
    /// to detection.
    fn decode<P: Processor>(
        &mut self,
        processor: &mut P,
        datagram: &Datagram<'_>,
    ) -> Result<Summary, ReadError>
    where
        P::Packet: Serialize,
    {
        let chunk = &mut self.output.chunk;
        let decoded = match self.decoding.format {
            OutputFormat::Raw => processor.parse(datagram).map(|(packet, summary)| {
                if !self.decoding.discard {
                    serde_json::to_writer(&mut chunk.lines, &packet)
                        .expect("packet types serialize");
                    chunk.lines.push(b'\n');
                }
                summary
            }),
            OutputFormat::Common => {
                let start = chunk.flows.len();
                let decoded = processor.process(datagram, &mut chunk.flows);
                if let Some(probe) = &mut self.probe
                    && probe
                        .observe(datagram.received, &chunk.flows[start..])
                        .is_err()
                {
                    self.shutdown.request();
                }
                decoded
            }
        };
        if let Ok(summary) = &decoded {
            chunk.flow_count += summary.flows;
        }
        decoded
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rustflow_core::reader::Datagram;

    use super::*;
    use crate::encoder::Serialization;
    use crate::enrich::Enrichment;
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
            schema,
            &metrics.output,
        )
        .unwrap();
        let enrichment = Enrichment::load(&[], &[], &metrics.enrichment, &shutdown.0).unwrap();
        let output = Pipeline::spawn(sink, enrichment, metrics.output.flows.clone()).unwrap();
        let feed = Feed {
            input: "netflow://:0".parse().unwrap(),
            name: "fake".into(),
            source: Box::new(Fake(0, recv)),
            failing: false,
            undecoded: Undecoded::default(),
        };
        let ingest = Ingest {
            decoding: Decoding {
                format: OutputFormat::Common,
                discard: true,
                registry: Registry::iana(),
                template_timeout: Duration::from_secs(60),
                extra_fields: ExtraFields::default(),
            },
            output: output.producer(shutdown.clone()),
            probe: None,
            metrics: Arc::clone(metrics),
            shutdown: shutdown.clone(),
        };
        let panicked = ingest.spawn(0, feed).unwrap().join().is_err();
        output.finish().unwrap();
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
        assert!(started.elapsed() >= 2 * CHUNK_TIMEOUT);
    }
}
