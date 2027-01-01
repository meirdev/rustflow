//! The ingest threads. Each decodes the datagrams of one input, and hands on
//! what they hold: to the encoder thread, and to detection.

use std::sync::Arc;
use std::time::Duration;
use std::{io, thread};

use jiff::Timestamp;
use log::error;
use rustflow_core::common_flow::ExtraFields;
use rustflow_core::information_element::Registry;
use rustflow_core::reader::{
    Datagram, NetflowProcessor, Processor, ReadError, Recv, SflowProcessor, Summary,
};
use rustflow_detect::Probe;
use serde::Serialize;

use crate::args::OutputFormat;
use crate::input::{Feed, ProtocolFamily};
use crate::metrics::{ExporterMetrics, Metrics};
use crate::pipeline::Producer;
use crate::shutdown::{Shutdown, StopOnPanic};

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
    /// A probe fails when detection is gone: no alert would be raised from
    /// then on, so the inputs are ended.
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
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Instant;

    use rustflow_core::reader::Source;

    use super::*;
    use crate::encoder::Serialization;
    use crate::enrich::Enrichment;
    use crate::fields::Schema;
    use crate::pipeline::{CHUNK_TIMEOUT, Pipeline};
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
        let input = "netflow://:0".parse().unwrap();
        let feed = Feed::new(input, "fake".into(), Box::new(Fake(0, recv)));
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
