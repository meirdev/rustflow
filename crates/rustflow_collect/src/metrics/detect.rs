use std::fmt;
use std::sync::{Arc, OnceLock};

use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::MetricType;
use prometheus_client::metrics::counter::{ConstCounter, Counter};
use prometheus_client::metrics::gauge::ConstGauge;
use prometheus_client::registry::Registry;
use rustflow_detect::{Rates, Stats};

/// What `--detect` is doing, read from detection on every scrape. Only
/// rules with traffic or an alert have series of their own, so their
/// number follows the traffic rather than the size of the rules file.
#[derive(Clone, Debug, Default)]
pub struct DetectMetrics {
    stats: Arc<OnceLock<Stats>>,
    pub reload_failures: Counter,
}

impl DetectMetrics {
    pub fn new(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register_collector(Box::new(metrics.clone()));
        metrics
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

        // Each rule's name, and the labels its rule gives it.
        let rules: Vec<_> = snapshot
            .active
            .iter()
            .map(|active| {
                let rule = &active.rule;
                let mut labels = vec![("rule", rule.name.as_str())];
                labels.extend(rule.labels.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                (active, labels)
            })
            .collect();

        type Rate = fn(&Rates) -> u64;
        let rates: [(_, _, Rate); 3] = [
            (
                "detect_bits_per_second",
                "Bits per second matching the rule, over its window",
                |rates| rates.bps,
            ),
            (
                "detect_packets_per_second",
                "Packets per second matching the rule, over its window",
                |rates| rates.pps,
            ),
            (
                "detect_flow_records_per_second",
                "Flow records per second matching the rule, over its window",
                |rates| rates.fps,
            ),
        ];
        for (name, help, rate) in rates {
            let mut family = encoder.encode_descriptor(name, help, None, MetricType::Gauge)?;
            for (active, labels) in &rules {
                ConstGauge::new(rate(&active.rates)).encode(family.encode_family(labels)?)?;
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
