use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::{fmt, io, thread};

use log::info;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeLabelSet, EncodeMetric, text};
use prometheus_client::metrics::MetricType;
use prometheus_client::metrics::counter::{ConstCounter, Counter};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::{ConstGauge, Gauge};
use prometheus_client::registry::Registry;
use rustc_hash::FxHashMap;
use rustflow_core::reader::{Sequence, Summary};
use rustflow_detect::Stats;
use tiny_http::{Response, Server};

use crate::enrich::TableMetrics;
use crate::sink::OutputMetrics;

const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct SourceLabel {
    pub source_ip: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TypeSourceLabel {
    pub r#type: &'static str,
    pub source_ip: String,
}

/// What the ingest threads count per exporter.
#[derive(Clone, Default)]
pub struct InputMetrics {
    /// Datagrams received, by protocol family and source.
    pub packets_received: Family<TypeSourceLabel, Counter>,
    /// Bytes received, by source.
    pub bytes_received: Family<SourceLabel, Counter>,
    /// Flows successfully parsed, by protocol version and source.
    pub flows_processed: Family<TypeSourceLabel, Counter>,
    /// Parse errors, by protocol version and source.
    pub parse_errors: Family<TypeSourceLabel, Counter>,
    /// Data sets dropped because their template is not known or does not
    /// match them, by protocol version and source.
    pub undecoded_sets: Family<TypeSourceLabel, Counter>,
    /// sFlow samples of a standard format whose data does not follow it, by
    /// protocol version and source.
    pub undecoded_samples: Family<TypeSourceLabel, Counter>,
    /// What sequence numbers skipped over, by protocol version and source,
    /// in what the version's numbers count: flows for NetFlow v5, data
    /// records for IPFIX, datagrams for NetFlow v9 and sFlow.
    pub sequence_missing: Family<TypeSourceLabel, Counter>,
    /// What late datagrams brought of the missing, in the same unit.
    pub sequence_recovered: Family<TypeSourceLabel, Counter>,
    /// Times the sequence numbers started over, by protocol version and
    /// source.
    pub sequence_restarts: Family<TypeSourceLabel, Counter>,
    /// Datagrams of an unknown protocol version, by source.
    pub unknown_version: Family<SourceLabel, Counter>,
    /// Unix time of the last datagram, by protocol family and source.
    pub exporter_last_seen: Family<TypeSourceLabel, Gauge>,
}

impl InputMetrics {
    pub fn register(&self, registry: &mut Registry) {
        registry.register(
            "packets_received",
            "Total UDP packets received",
            self.packets_received.clone(),
        );
        registry.register(
            "bytes_received",
            "Total bytes received",
            self.bytes_received.clone(),
        );
        registry.register(
            "flows_processed",
            "Total flows successfully parsed",
            self.flows_processed.clone(),
        );
        registry.register(
            "parse_errors",
            "Total parse errors",
            self.parse_errors.clone(),
        );
        registry.register(
            "undecoded_sets",
            "Total data sets dropped because their template is not known or does not match them",
            self.undecoded_sets.clone(),
        );
        registry.register(
            "undecoded_samples",
            "Total sFlow samples dropped because their data does not follow their format",
            self.undecoded_samples.clone(),
        );
        registry.register(
            "sequence_missing",
            "Total flows, records or datagrams that sequence numbers skipped over",
            self.sequence_missing.clone(),
        );
        registry.register(
            "sequence_recovered",
            "Total flows, records or datagrams missing at first and received late",
            self.sequence_recovered.clone(),
        );
        registry.register(
            "sequence_restarts",
            "Total times an exporter's sequence numbers started over",
            self.sequence_restarts.clone(),
        );
        registry.register(
            "unknown_version",
            "Unknown protocol versions encountered",
            self.unknown_version.clone(),
        );
        registry.register(
            "exporter_last_seen_timestamp_seconds",
            "Unix time of the last datagram from the exporter",
            self.exporter_last_seen.clone(),
        );
    }
}

/// What `--detect` is doing, read from detection on every scrape. Only
/// rules with traffic or an alert have series of their own, so their
/// number follows the traffic rather than the size of the rules file.
#[derive(Clone, Debug, Default)]
pub struct DetectMetrics {
    stats: Arc<OnceLock<Stats>>,
    /// Rules files that failed to load on a reload.
    pub reload_failures: Counter,
}

impl DetectMetrics {
    pub fn register(&self, registry: &mut Registry) {
        registry.register_collector(Box::new(self.clone()));
    }

    /// Detection has started; there are no metrics of it before.
    pub fn attach(&self, stats: Stats) {
        let _ = self.stats.set(stats);
    }
}

impl Collector for DetectMetrics {
    fn encode(&self, mut encoder: DescriptorEncoder) -> fmt::Result {
        let Some(stats) = self.stats.get() else {
            return Ok(());
        };
        let snapshot = stats.snapshot();

        let mut gauge = |name, help, value: i64| {
            let metric = encoder.encode_descriptor(name, help, None, MetricType::Gauge)?;
            ConstGauge::new(value).encode(metric)
        };
        gauge(
            "detect_rules",
            "Detection rules loaded",
            snapshot.rules as i64,
        )?;
        if let Some(clock) = snapshot.clock {
            gauge(
                "detect_clock_timestamp_seconds",
                "Unix time up to which detection has judged the traffic",
                clock,
            )?;
        }

        let mut counter = |name, help, value: u64| {
            let metric = encoder.encode_descriptor(name, help, None, MetricType::Counter)?;
            ConstCounter::new(value).encode(metric)
        };
        counter(
            "detect_rules_reloads",
            "Total times the detection rules were reloaded",
            snapshot.reloads,
        )?;
        counter(
            "detect_rules_reload_failures",
            "Total reloads that failed and left the rules as they were",
            self.reload_failures.get(),
        )?;
        counter(
            "detect_clock_set_back",
            "Total times the receive clock went back and rates were counted over",
            snapshot.set_back,
        )?;
        counter(
            "detect_matches",
            "Total flow records counted for a rule, once per rule matched",
            snapshot.matches,
        )?;
        counter(
            "detect_matches_late",
            "Total matches left out, received before their rule's window",
            snapshot.late,
        )?;
        counter(
            "detect_matches_assumed_rate",
            "Total matches of records without a sampling rate, scaled by the rules file's",
            snapshot.assumed,
        )?;
        counter(
            "detect_matches_unscaled",
            "Total matches of records without a sampling rate, counted as unsampled",
            snapshot.unscaled,
        )?;

        counter(
            "detect_alerts_dropped",
            "Total alerts dropped because the alert command was not keeping up",
            snapshot.alerts_dropped,
        )?;
        counter(
            "detect_alerts_failed",
            "Total alerts the alert command failed to deliver",
            snapshot.alerts_failed,
        )?;

        let rates = [
            (
                "detect_bits_per_second",
                "Bits per second matching the rule, over its window",
            ),
            (
                "detect_packets_per_second",
                "Packets per second matching the rule, over its window",
            ),
            (
                "detect_flow_records_per_second",
                "Flow records per second matching the rule, over its window",
            ),
        ];
        // Each rule's name, and the labels its rule gives it.
        let rules = snapshot.active.iter().map(|active| {
            let rule = &active.rule;
            let given = rule.labels.iter();
            let labels: Vec<(&str, &str)> = std::iter::once(("rule", rule.name.as_str()))
                .chain(given.map(|(name, value)| (name.as_str(), value.as_str())))
                .collect();
            (active, labels)
        });
        let rules: Vec<_> = rules.collect();

        for (index, (name, help)) in rates.into_iter().enumerate() {
            let mut family = encoder.encode_descriptor(name, help, None, MetricType::Gauge)?;
            for (active, labels) in &rules {
                let rates = [active.rates.bps, active.rates.pps, active.rates.fps];
                ConstGauge::new(rates[index]).encode(family.encode_family(labels)?)?;
            }
        }

        let mut ratio = encoder.encode_descriptor(
            "detect_threshold_ratio",
            "The rule's rate over its threshold: 1 or more is at or over it",
            None,
            MetricType::Gauge,
        )?;
        for (active, labels) in &rules {
            let (rates, threshold) = (active.rates, &active.rule.threshold);
            let thresholds = [
                ("bps", rates.bps, threshold.bps),
                ("pps", rates.pps, threshold.pps),
                ("fps", rates.fps, threshold.fps),
            ];
            for (rate, value, limit) in thresholds {
                let Some(limit) = limit else {
                    continue;
                };
                let mut labels = labels.clone();
                labels.push(("rate", rate));
                ConstGauge::new(value as f64 / limit as f64)
                    .encode(ratio.encode_family(&labels)?)?;
            }
        }

        let mut alert = encoder.encode_descriptor(
            "detect_alert_active",
            "1 while the rule's alert is raised, 0 otherwise",
            None,
            MetricType::Gauge,
        )?;
        for (active, labels) in &rules {
            ConstGauge::new(i64::from(active.alert)).encode(alert.encode_family(labels)?)?;
        }

        let mut raised = encoder.encode_descriptor(
            "detect_alerts_raised",
            "Total alerts the rule has raised",
            None,
            MetricType::Counter,
        )?;
        for (active, labels) in &rules {
            ConstCounter::new(active.raised).encode(raised.encode_family(labels)?)?;
        }
        Ok(())
    }
}

pub struct Metrics {
    pub registry: Registry,
    /// Datagrams and flows received, and parse failures, labeled by exporter
    pub input: InputMetrics,
    /// Load statistics of the enrichment tables, labeled by source
    pub enrichment: TableMetrics,
    /// Flows, bytes and files written by the output sink, and its failures
    pub output: OutputMetrics,
    /// Rules, rates and alerts of `--detect`
    pub detect: DetectMetrics,
}

impl Metrics {
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let input = InputMetrics::default();
        input.register(&mut registry);

        let enrichment = TableMetrics::default();
        enrichment.register(&mut registry);

        let output = OutputMetrics::default();
        output.register(&mut registry);

        let detect = DetectMetrics::default();
        detect.register(&mut registry);

        Metrics {
            registry,
            input,
            enrichment,
            output,
            detect,
        }
    }

    pub fn encode(&self) -> String {
        let mut buffer = String::new();
        text::encode(&mut buffer, &self.registry).unwrap();
        buffer
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

struct ExporterCounters {
    packets_received: Counter,
    bytes_received: Counter,
    flows_processed: Counter,
    parse_errors: Counter,
    undecoded_sets: Counter,
    undecoded_samples: Counter,
    sequence_missing: Counter,
    sequence_recovered: Counter,
    sequence_restarts: Counter,
}

pub struct ExporterMetrics {
    metrics: Arc<Metrics>,
    family: &'static str,
    counters: FxHashMap<(IpAddr, &'static str), ExporterCounters>,
    last_seen: FxHashMap<IpAddr, Gauge>,
}

impl ExporterMetrics {
    pub fn new(metrics: Arc<Metrics>, family: &'static str) -> Self {
        Self {
            metrics,
            family,
            counters: FxHashMap::default(),
            last_seen: FxHashMap::default(),
        }
    }

    /// Any datagram counts, whether it parses or not.
    pub fn heard_from(&mut self, src: IpAddr, time_received_ns: i64) {
        let (input, family) = (&self.metrics.input, self.family);
        let gauge = self.last_seen.entry(src).or_insert_with(|| {
            input
                .exporter_last_seen
                .get_or_create_owned(&TypeSourceLabel {
                    r#type: family,
                    source_ip: src.to_string(),
                })
        });
        gauge.set(time_received_ns.div_euclid(1_000_000_000));
    }

    fn get_or_create(&mut self, src: IpAddr, version: &'static str) -> &ExporterCounters {
        let (input, family) = (&self.metrics.input, self.family);
        self.counters.entry((src, version)).or_insert_with(|| {
            let source_ip = src.to_string();
            let by_source = SourceLabel {
                source_ip: source_ip.clone(),
            };
            let by_family = TypeSourceLabel {
                r#type: family,
                source_ip: source_ip.clone(),
            };
            let by_version = TypeSourceLabel {
                r#type: version,
                source_ip,
            };
            ExporterCounters {
                packets_received: input.packets_received.get_or_create_owned(&by_family),
                bytes_received: input.bytes_received.get_or_create_owned(&by_source),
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

    pub fn record_packet(&mut self, src: IpAddr, bytes: usize, summary: &Summary) {
        let counters = self.get_or_create(src, summary.flow_type.name());
        counters.packets_received.inc();
        counters.bytes_received.inc_by(bytes as u64);
        counters.flows_processed.inc_by(summary.flows as u64);
        counters
            .undecoded_sets
            .inc_by(summary.undecoded_sets as u64);
        counters
            .undecoded_samples
            .inc_by(summary.undecoded_samples as u64);
        match summary.sequence {
            Sequence::Gap { missing } => {
                counters.sequence_missing.inc_by(missing.into());
            }
            Sequence::Late { recovered } => {
                counters.sequence_recovered.inc_by(recovered.into());
            }
            Sequence::Restarted => {
                counters.sequence_restarts.inc();
            }
            _ => {}
        }
    }

    pub fn record_parse_error(&mut self, src: IpAddr, version: &'static str, bytes: usize) {
        let counters = self.get_or_create(src, version);
        counters.packets_received.inc();
        counters.bytes_received.inc_by(bytes as u64);
        counters.parse_errors.inc();
    }

    pub fn record_unknown_version(&mut self, src: IpAddr, bytes: usize) {
        let source_ip = src.to_string();
        let input = &self.metrics.input;
        input
            .packets_received
            .get_or_create(&TypeSourceLabel {
                r#type: self.family,
                source_ip: source_ip.clone(),
            })
            .inc();
        input
            .bytes_received
            .get_or_create(&SourceLabel {
                source_ip: source_ip.clone(),
            })
            .inc_by(bytes as u64);
        input
            .unknown_version
            .get_or_create(&SourceLabel { source_ip })
            .inc();
    }
}

/// Binds right away, so a taken port fails at startup.
pub fn start_metrics_server(
    metrics: Arc<Metrics>,
    host: IpAddr,
    port: u16,
) -> io::Result<thread::JoinHandle<()>> {
    let addr = SocketAddr::new(host, port);
    let server = Server::http(addr).map_err(io::Error::other)?;
    info!("Metrics server listening on http://{}/metrics", addr);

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
        })
}
