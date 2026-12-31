mod detect;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::{io, thread};

pub use detect::DetectMetrics;
use log::info;
use prometheus_client::encoding::{EncodeLabelSet, text};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::{Metric, Registry};
use rustc_hash::FxHashMap;
use rustflow_core::reader::{Datagram, ReadError, Sequence, Summary};
use tiny_http::{Response, Server};

use crate::enrich::TableMetrics;
use crate::sink::OutputMetrics;

const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct SourceLabel {
    source_ip: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TypeSourceLabel {
    r#type: &'static str,
    source_ip: String,
}

/// A metric that starts at zero, registered as `name`. The encoder appends
/// `_total` to the name of a counter.
pub fn register<M: Metric + Clone + Default>(registry: &mut Registry, name: &str, help: &str) -> M {
    let metric = M::default();
    registry.register(name, help, metric.clone());
    metric
}

/// What the ingest threads count per exporter. The `type` label is the
/// protocol family for the datagrams and the time of the last one, and the
/// protocol version for the rest.
struct InputMetrics {
    packets_received: Family<TypeSourceLabel, Counter>,
    bytes_received: Family<SourceLabel, Counter>,
    flows_processed: Family<TypeSourceLabel, Counter>,
    parse_errors: Family<TypeSourceLabel, Counter>,
    undecoded_sets: Family<TypeSourceLabel, Counter>,
    undecoded_samples: Family<TypeSourceLabel, Counter>,
    /// In what the version's sequence numbers count: flows for NetFlow v5,
    /// data records for IPFIX, datagrams for NetFlow v9 and sFlow.
    sequence_missing: Family<TypeSourceLabel, Counter>,
    /// In the same unit.
    sequence_recovered: Family<TypeSourceLabel, Counter>,
    sequence_restarts: Family<TypeSourceLabel, Counter>,
    unknown_version: Family<SourceLabel, Counter>,
    exporter_last_seen: Family<TypeSourceLabel, Gauge>,
}

impl InputMetrics {
    fn new(registry: &mut Registry) -> Self {
        Self {
            packets_received: register(registry, "packets_received", "Total UDP packets received"),
            bytes_received: register(registry, "bytes_received", "Total bytes received"),
            flows_processed: register(
                registry,
                "flows_processed",
                "Total flows successfully parsed",
            ),
            parse_errors: register(registry, "parse_errors", "Total parse errors"),
            undecoded_sets: register(
                registry,
                "undecoded_sets",
                "Total data sets dropped because their template is not known or does not match them",
            ),
            undecoded_samples: register(
                registry,
                "undecoded_samples",
                "Total sFlow samples dropped because their data does not follow their format",
            ),
            sequence_missing: register(
                registry,
                "sequence_missing",
                "Total flows, records or datagrams that sequence numbers skipped over",
            ),
            sequence_recovered: register(
                registry,
                "sequence_recovered",
                "Total flows, records or datagrams missing at first and received late",
            ),
            sequence_restarts: register(
                registry,
                "sequence_restarts",
                "Total times an exporter's sequence numbers started over",
            ),
            unknown_version: register(
                registry,
                "unknown_version",
                "Unknown protocol versions encountered",
            ),
            exporter_last_seen: register(
                registry,
                "exporter_last_seen_timestamp_seconds",
                "Unix time of the last datagram from the exporter",
            ),
        }
    }
}

pub struct Metrics {
    registry: Registry,
    input: InputMetrics,
    pub enrichment: TableMetrics,
    pub output: OutputMetrics,
    pub detect: DetectMetrics,
}

impl Default for Metrics {
    fn default() -> Self {
        let mut registry = Registry::default();
        Self {
            input: InputMetrics::new(&mut registry),
            enrichment: TableMetrics::new(&mut registry),
            output: OutputMetrics::new(&mut registry),
            detect: DetectMetrics::new(&mut registry),
            registry,
        }
    }
}

impl Metrics {
    fn encode(&self) -> String {
        let mut buffer = String::new();
        text::encode(&mut buffer, &self.registry).expect("writing to a String cannot fail");
        buffer
    }
}

struct SourceCounters {
    packets_received: Counter,
    bytes_received: Counter,
    unknown_version: Counter,
    last_seen: Gauge,
}

struct VersionCounters {
    flows_processed: Counter,
    parse_errors: Counter,
    undecoded_sets: Counter,
    undecoded_samples: Counter,
    sequence_missing: Counter,
    sequence_recovered: Counter,
    sequence_restarts: Counter,
}

/// An ingest thread's counters of each exporter, kept so that a datagram
/// builds no labels.
pub struct ExporterMetrics {
    metrics: Arc<Metrics>,
    family: &'static str,
    sources: FxHashMap<IpAddr, SourceCounters>,
    versions: FxHashMap<(IpAddr, &'static str), VersionCounters>,
}

impl ExporterMetrics {
    pub fn new(metrics: Arc<Metrics>, family: &'static str) -> Self {
        Self {
            metrics,
            family,
            sources: FxHashMap::default(),
            versions: FxHashMap::default(),
        }
    }

    /// Counts a datagram after what came of it, so that whoever sees the
    /// datagram counted finds its flows and errors counted too.
    pub fn record(&mut self, datagram: &Datagram<'_>, decoded: &Result<Summary, ReadError>) {
        let src = datagram.from.ip();
        match decoded {
            Ok(summary) => self.version(src, summary.flow_type.name()).record(summary),
            Err(ReadError::Parse { flow_type, .. }) => {
                self.version(src, flow_type.name()).parse_errors.inc();
            }
            Err(_) => {
                self.source(src).unknown_version.inc();
            }
        }
        let source = self.source(src);
        source.bytes_received.inc_by(datagram.payload.len() as u64);
        source.last_seen.set(datagram.received.as_second());
        source.packets_received.inc();
    }

    fn source(&mut self, src: IpAddr) -> &SourceCounters {
        let (input, family) = (&self.metrics.input, self.family);
        self.sources.entry(src).or_insert_with(|| {
            let by_source = SourceLabel {
                source_ip: src.to_string(),
            };
            let by_family = TypeSourceLabel {
                r#type: family,
                source_ip: src.to_string(),
            };
            SourceCounters {
                packets_received: input.packets_received.get_or_create_owned(&by_family),
                bytes_received: input.bytes_received.get_or_create_owned(&by_source),
                unknown_version: input.unknown_version.get_or_create_owned(&by_source),
                last_seen: input.exporter_last_seen.get_or_create_owned(&by_family),
            }
        })
    }

    fn version(&mut self, src: IpAddr, version: &'static str) -> &VersionCounters {
        let input = &self.metrics.input;
        self.versions.entry((src, version)).or_insert_with(|| {
            let by_version = TypeSourceLabel {
                r#type: version,
                source_ip: src.to_string(),
            };
            VersionCounters {
                flows_processed: input.flows_processed.get_or_create_owned(&by_version),
                parse_errors: input.parse_errors.get_or_create_owned(&by_version),
                undecoded_sets: input.undecoded_sets.get_or_create_owned(&by_version),
                undecoded_samples: input.undecoded_samples.get_or_create_owned(&by_version),
                sequence_missing: input.sequence_missing.get_or_create_owned(&by_version),
                sequence_recovered: input.sequence_recovered.get_or_create_owned(&by_version),
                sequence_restarts: input.sequence_restarts.get_or_create_owned(&by_version),
            }
        })
    }
}

impl VersionCounters {
    fn record(&self, summary: &Summary) {
        self.flows_processed.inc_by(summary.flows as u64);
        self.undecoded_sets.inc_by(summary.undecoded_sets as u64);
        self.undecoded_samples
            .inc_by(summary.undecoded_samples as u64);
        match summary.sequence {
            Sequence::Gap { missing } => {
                self.sequence_missing.inc_by(missing.into());
            }
            Sequence::Late { recovered } => {
                self.sequence_recovered.inc_by(recovered.into());
            }
            Sequence::Restarted => {
                self.sequence_restarts.inc();
            }
            _ => {}
        }
    }
}

/// Serves `/metrics` until the process exits. Binds right away, so a taken
/// port fails at startup.
pub fn start_metrics_server(metrics: Arc<Metrics>, host: IpAddr, port: u16) -> io::Result<()> {
    let addr = SocketAddr::new(host, port);
    let server = Server::http(addr).map_err(io::Error::other)?;

    let addr = server.server_addr().to_ip().unwrap_or(addr);
    info!("Metrics server listening on http://{addr}/metrics");

    thread::Builder::new()
        .name("metrics".into())
        .spawn(move || {
            for request in server.incoming_requests() {
                let path = request.url().split('?').next();
                let response = if path == Some("/metrics") {
                    let body = metrics.encode();
                    Response::from_string(body).with_header(
                        tiny_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            CONTENT_TYPE.as_bytes(),
                        )
                        .unwrap(),
                    )
                } else {
                    Response::from_string("Not Found").with_status_code(404)
                };

                let _ = request.respond(response);
            }
        })?;
    Ok(())
}
