//! Alerts when the traffic matching a rule crosses its threshold.
//!
//! Each flow record is matched against the rules in the ingest threads
//! ([`Probe`]); the rules' traffic is counted per second, and alerts raised
//! and cleared, in a thread of its own ([`Detection`]).

mod config;
mod detector;
mod event;
mod matcher;
mod notify;
mod probe;
mod rule;
mod sampling;
mod signature;
mod stats;
mod track;
mod values;

use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use detector::{Capturing, Detector, Hit};
pub use event::Rates;
use log::info;
use notify::Notify;
pub use notify::{AlertCommand, is_runnable};
pub use probe::Probe;
use rule::Matching;
pub use rule::{Rule, Rules, SignatureSettings, Threshold, Timing};
use signature::Sample;
pub use stats::{RuleSnapshot, Snapshot, Stats};

/// Batches waiting for the detection thread before probes block.
const QUEUE_BATCHES: usize = 64;

/// Seconds an input's clock may be behind the latest before the others
/// stop waiting for it, and may go back before it counts as set back.
const MAX_LAG: i64 = 2;

/// The detection thread is gone, having panicked: no alert can be raised
/// or cleared any more. [`Detection::finish`] reports it.
#[derive(Debug)]
pub struct DetectionGone;

/// A probe's hits, the version of the rules they were matched against,
/// and the probe's clock once they are counted.
struct Batch {
    probe: usize,
    /// A Unix second: no hit from before it is still to come.
    now: i64,
    version: u64,
    hits: Vec<Hit>,
    /// The flows of the hits of rules that are captured.
    samples: Vec<Sample>,
    /// Of `hits`, those of records without a sampling rate that the rules
    /// file gave one.
    assumed: u64,
    /// And those it gave none, counted as they are.
    unscaled: u64,
}

enum Message {
    Batch(Batch),
    /// A probe is gone.
    Left(usize),
    Reload(Rules),
}

/// What the probes match by, published by the detection thread once it
/// counts by the same rules.
struct Published {
    /// The version in `current`, for probes to check without locking.
    version: AtomicU64,
    current: Mutex<(u64, Arc<Matching>, Arc<Capturing>)>,
}

impl Published {
    fn new(matching: Matching, capturing: Arc<Capturing>) -> Self {
        Self {
            version: AtomicU64::new(0),
            current: Mutex::new((0, Arc::new(matching), capturing)),
        }
    }

    fn current(&self) -> (u64, Arc<Matching>, Arc<Capturing>) {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn publish(&self, version: u64, matching: Matching, capturing: Arc<Capturing>) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) =
            (version, Arc::new(matching), capturing);
        self.version.store(version, Ordering::Release);
    }
}

/// The detection thread, counting what the probes match.
pub struct Detection {
    published: Arc<Published>,
    /// Probes made so far, which number them.
    probes: AtomicUsize,
    stats: Stats,
    tx: SyncSender<Message>,
    thread: JoinHandle<()>,
}

impl Detection {
    pub fn spawn(rules: Rules, command: Option<&AlertCommand>) -> Result<Self> {
        Self::start(rules, Notify::new(command)?)
    }

    fn start(rules: Rules, notify: Notify) -> Result<Self> {
        let detector = Detector::new(rules.rules);
        let stats = Stats {
            detector: detector.counters(),
            target: notify.counters(),
        };
        let published = Arc::new(Published::new(rules.matching, detector.capturing()));
        let (tx, rx) = mpsc::sync_channel(QUEUE_BATCHES);
        let thread_published = Arc::clone(&published);
        let thread = thread::Builder::new()
            .name("detect".into())
            .spawn(move || run(detector, notify, &thread_published, rx))
            .context("Failed to start the detection thread")?;
        Ok(Self {
            published,
            probes: AtomicUsize::new(0),
            stats,
            tx,
            thread,
        })
    }

    /// What detection is doing, to export as metrics.
    pub fn stats(&self) -> Stats {
        self.stats.clone()
    }

    /// A probe for one ingest thread.
    pub fn probe(&self) -> Probe {
        let id = self.probes.fetch_add(1, Ordering::Relaxed);
        Probe::new(id, Arc::clone(&self.published), self.tx.clone())
    }

    /// A handle to replace the rules while detection runs.
    pub fn reloader(&self) -> Reloader {
        Reloader(self.tx.clone())
    }

    /// Waits for the detection thread to count what every probe sent and
    /// deliver its alerts; drop the probes and reloaders first.
    pub fn finish(self) -> io::Result<()> {
        drop(self.tx);
        self.thread
            .join()
            .map_err(|_| io::Error::other("the detection thread panicked"))
    }
}

/// Replaces the rules of a running [`Detection`]. A rule that keeps its
/// name keeps its traffic and its alert; the alert of a rule that is gone
/// is cleared.
#[derive(Clone)]
pub struct Reloader(SyncSender<Message>);

impl Reloader {
    pub fn reload(&self, rules: Rules) {
        // Gone only if the detection thread panicked, which the probes
        // report.
        let _ = self.0.send(Message::Reload(rules));
    }
}

fn run(mut detector: Detector, notify: Notify, published: &Published, rx: Receiver<Message>) {
    let mut events = Vec::new();
    for message in rx {
        match message {
            Message::Batch(batch) => {
                // A second ends only after the hits that arrived in it.
                for hit in batch.hits {
                    detector.add(batch.version, hit);
                }
                for sample in batch.samples {
                    detector.sample(batch.version, sample);
                }
                detector.count_unrated(batch.assumed, batch.unscaled);
                detector.tick(batch.probe, batch.now, &mut events);
            }
            Message::Left(probe) => detector.leave(probe, &mut events),
            Message::Reload(rules) => {
                let version = detector.reload(rules.rules, &mut events);
                published.publish(version, rules.matching, detector.capturing());
            }
        }
        for event in events.drain(..) {
            info!("{event}");
            notify.send(&event);
        }
    }
    notify.finish();
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use rustflow_core::common_flow::{CommonFlow, FlowType};
    use serde_json::Value;

    use super::*;

    const T0: i64 = 1_800_000_000;

    const RULES: &str = "
defaults: { window: 1s, raise: 1s, clear: 3s }
rules:
  - name: dns
    labels: { customer: acme }
    match: { dst_addr: 192.0.2.53 }
    threshold: { pps: 1000 }
  - name: web
    match: { dst_addr: 192.0.2.80 }
    threshold: { pps: 1000 }
  - name: idle
    match: { dst_addr: 192.0.2.99 }
    threshold: { pps: 1000 }
";

    fn flow(dst: &str, packets: u64) -> CommonFlow {
        let mut flow = CommonFlow::new(FlowType::Ipfix, 0, [198, 51, 100, 1].into(), 0);
        flow.dst_addr = Some(dst.parse().unwrap());
        flow.packets = Some(packets);
        flow
    }

    /// A time `millis` after T0.
    fn at(millis: i64) -> Timestamp {
        Timestamp::from_millisecond(T0 * 1000 + millis).unwrap()
    }

    fn second(second: i64) -> String {
        at(second * 1000).to_string()
    }

    /// The alerts of what `feed` gives the probes of a detection, as
    /// (event, rule, time detected, pps).
    fn alerts(feed: impl FnOnce(&Detection)) -> Vec<(String, String, String, u64)> {
        let (tx, rx) = mpsc::channel();
        let notify = Notify::to(move |alert| tx.send(alert.to_string()).unwrap());
        let detection = Detection::start(Rules::parse(RULES).unwrap(), notify).unwrap();
        feed(&detection);
        detection.finish().unwrap();
        rx.iter()
            .map(|alert| {
                let alert: Value = serde_json::from_str(&alert).unwrap();
                let text = |field: &str| alert[field].as_str().unwrap().to_string();
                let rates = alert.get("rates").unwrap_or(&alert["peak"]);
                (
                    text("event"),
                    text("rule"),
                    text("detected"),
                    rates["pps"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    fn raised(rule: &str, detected: i64, pps: u64) -> (String, String, String, u64) {
        ("raised".into(), rule.into(), second(detected), pps)
    }

    fn cleared(rule: &str, detected: i64, pps: u64) -> (String, String, String, u64) {
        ("cleared".into(), rule.into(), second(detected), pps)
    }

    #[test]
    fn a_second_is_judged_with_all_that_arrived_in_it() {
        let events = alerts(|detection| {
            let mut probe = detection.probe();
            for tenth in 0..30 {
                probe
                    .observe(at(tenth * 100), &[flow("192.0.2.53", 100)])
                    .unwrap();
            }
        });
        assert_eq!(events, [raised("dns", 0, 1000)]);
    }

    #[test]
    fn an_alert_tells_what_its_flows_have_in_common() {
        let rules = "
defaults: { window: 1s, raise: 2s, signature: true }
rules:
  - name: dns
    match: { dst_addr: 192.0.2.53 }
    threshold: { pps: 1000 }
";
        let (tx, rx) = mpsc::channel();
        let notify = Notify::to(move |alert| tx.send(alert.to_string()).unwrap());
        let detection = Detection::start(Rules::parse(rules).unwrap(), notify).unwrap();
        let mut probe = detection.probe();
        let flood = |probe: &mut Probe, second: i64| {
            for source in 0..10 {
                let mut flow = flow("192.0.2.53", 100);
                flow.src_addr = Some([198, 51, 100, source].into());
                flow.proto = Some(17);
                flow.dst_port = Some(53);
                flow.bytes = Some(6000);
                let received = at(second * 1000 + i64::from(source) * 100);
                probe.observe(received, &[flow]).unwrap();
            }
        };

        flood(&mut probe, 0);
        probe.idle(at(1000)).unwrap();
        // The probes are asked for the flows once the detection thread has
        // seen a second over the threshold, which is a moment after it ends.
        let (.., capturing) = detection.published.current();
        for _ in 0..1000 {
            if capturing.has(0) {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        flood(&mut probe, 1);
        probe.idle(at(2000)).unwrap();
        drop(probe);
        detection.finish().unwrap();

        let alerts: Vec<Value> = (rx.iter())
            .map(|alert| serde_json::from_str(&alert).unwrap())
            .collect();
        let [raised] = &alerts[..] else {
            panic!("{alerts:?}");
        };
        assert_eq!(raised["event"], "raised");
        assert_eq!(raised["detected"], second(1));
        assert_eq!(
            raised["signature"],
            serde_json::json!({
                "by": "packets",
                "records": 10,
                "dominant": true,
                "top": [{
                    "share": 1.0,
                    "match": { "dst_addr": "192.0.2.53", "dst_port": 53, "proto": 17 },
                    "packet_length": { "min": 60, "max": 60 },
                    "samplers": [{ "sampler_address": "198.51.100.1", "share": 1.0 }],
                }],
            })
        );
    }

    #[test]
    fn a_second_waits_for_every_input() {
        let events = alerts(|detection| {
            let mut a = detection.probe();
            let mut b = detection.probe();
            for tenth in 0..30 {
                // `a` enters each second before `b` hands over the last.
                a.observe(at(tenth * 100), &[flow("192.0.2.53", 50)])
                    .unwrap();
                b.observe(at(tenth * 100 + 50), &[flow("192.0.2.53", 50)])
                    .unwrap();
            }
        });
        assert_eq!(events, [raised("dns", 0, 1000)]);
    }

    #[test]
    fn an_input_far_behind_is_not_waited_for() {
        let events = alerts(|detection| {
            let mut stalled = detection.probe();
            stalled.observe(at(0), &[]).unwrap();
            let mut probe = detection.probe();
            for tenth in 0..60 {
                probe
                    .observe(at(tenth * 100), &[flow("192.0.2.53", 100)])
                    .unwrap();
            }
        });
        assert_eq!(events, [raised("dns", 0, 1000)]);
    }

    #[test]
    fn datagrams_without_flows_move_the_clock() {
        let events = alerts(|detection| {
            let mut probe = detection.probe();
            for tenth in 0..20 {
                probe
                    .observe(at(tenth * 100), &[flow("192.0.2.53", 100)])
                    .unwrap();
            }
            for tenth in 20..100 {
                probe.observe(at(tenth * 100), &[]).unwrap();
            }
        });
        assert_eq!(events, [raised("dns", 0, 1000), cleared("dns", 4, 1000)]);
    }

    #[test]
    fn detection_follows_a_clock_set_back() {
        let hour = 3600;
        let events = alerts(|detection| {
            let mut probe = detection.probe();
            for tenth in 0..20 {
                probe
                    .observe(at(tenth * 100), &[flow("192.0.2.53", 100)])
                    .unwrap();
            }
            for tenth in 0..100 {
                let now = at(tenth * 100 - hour * 1000);
                probe.observe(now, &[flow("192.0.2.80", 100)]).unwrap();
            }
        });
        assert_eq!(
            events,
            [
                raised("dns", 0, 1000),
                raised("web", -hour, 1000),
                cleared("dns", 3 - hour, 1000),
            ]
        );
    }

    #[test]
    fn stats_show_the_rules_with_traffic() {
        let detection = Detection::start(Rules::parse(RULES).unwrap(), Notify::to(|_| {})).unwrap();
        let stats = detection.stats();
        let mut probe = detection.probe();
        for tenth in 0..30 {
            let flows = [flow("192.0.2.53", 100), flow("192.0.2.80", 10)];
            probe.observe(at(tenth * 100), &flows).unwrap();
        }
        drop(probe);
        detection.finish().unwrap();

        let snapshot = stats.snapshot();
        assert_eq!((snapshot.rules, snapshot.reloads), (3, 0));
        assert_eq!((snapshot.matches, snapshot.late), (60, 0));
        assert_eq!(snapshot.clock, Some(T0 + 2));
        assert_eq!((snapshot.alerts_dropped, snapshot.alerts_failed), (0, 0));
        // `idle` has no traffic, and is left out.
        let [dns, web] = &snapshot.active[..] else {
            panic!("{:?}", snapshot.active);
        };
        assert_eq!((dns.rule.name.as_str(), dns.rates.pps), ("dns", 1000));
        assert!(dns.alert);
        assert_eq!(dns.raised, 1);
        // Under its threshold: rates, and no alert.
        assert_eq!((web.rule.name.as_str(), web.rates.pps), ("web", 100));
        assert!(!web.alert);
        assert_eq!(web.raised, 0);
    }

    #[test]
    fn records_without_a_rate_take_the_one_of_the_rules_file() {
        let rules = "
defaults: { window: 1s, sampling: 10 }
exporters:
  - address: 198.51.100.2
    sampling: 100
rules:
  - name: dns
    match: { dst_addr: 192.0.2.53 }
    threshold: { pps: 1g }
";
        let from = |exporter: [u8; 4], rate| {
            let mut flow = CommonFlow::new(FlowType::Ipfix, 0, exporter.into(), 0);
            flow.dst_addr = Some([192, 0, 2, 53].into());
            flow.packets = Some(1);
            flow.sampling_rate = rate;
            flow
        };
        let flows = [
            from([198, 51, 100, 1], None),
            from([198, 51, 100, 2], None),
            from([198, 51, 100, 3], Some(1000)),
        ];
        let pps = |rules: &str| {
            let detection = Detection::start(Rules::parse(rules).unwrap(), Notify::to(|_| {}));
            let detection = detection.unwrap();
            let stats = detection.stats();
            let mut probe = detection.probe();
            for second in 0..3 {
                probe.observe(at(second * 1000), &flows).unwrap();
            }
            drop(probe);
            detection.finish().unwrap();
            let snapshot = stats.snapshot();
            let counted = (snapshot.matches, snapshot.assumed, snapshot.unscaled);
            (snapshot.active[0].rates.pps, counted)
        };
        assert_eq!(pps(rules), (10 + 100 + 1000, (9, 6, 0)));
        // With no rate to go by, a record counts as it is.
        let bare = rules
            .replace(", sampling: 10", "")
            .replace("    sampling: 100", "    sampling: 1");
        assert_eq!(pps(&bare), (1 + 1 + 1000, (9, 3, 3)));
    }
}
