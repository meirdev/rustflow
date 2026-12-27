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
mod sampling;
mod stats;
mod track;

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use detector::{Detector, Hit};
pub use event::{AlertInfo, Event, Rates};
use jiff::Timestamp;
use log::info;
use matcher::Matcher;
pub use notify::AlertCommand;
use notify::Notify;
use rustflow_core::common_flow::CommonFlow;
use sampling::{Sampling, Unrated};
use serde::Serialize;
pub use stats::{RuleSnapshot, Snapshot, Stats};

/// Hits a probe collects before it hands them over, unless their second
/// ends first.
const BATCH_HITS: usize = 4096;

/// Batches waiting for the detection thread before probes block.
const QUEUE_BATCHES: usize = 64;

/// Seconds an input's clock may be behind the latest before the others
/// stop waiting for it, and may go back before it counts as set back.
const MAX_LAG: i64 = 2;

/// Rates at or over which a rule's alert is raised; any one is enough.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Threshold {
    /// Bits per second.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pps: Option<u64>,
    /// Flow records per second.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps: Option<u64>,
}

/// In seconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Timing {
    /// The span rates are averaged over.
    pub window: u32,
    /// Windows in a row over the threshold before an alert is raised.
    pub raise: u32,
    /// Seconds under the threshold before an alert is cleared.
    pub clear: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub name: String,
    /// Names and values the rule's alerts and metrics carry.
    pub labels: BTreeMap<String, String>,
    /// The rule's `match`, as the rules file gives it, for its alerts.
    pub r#match: serde_json::Map<String, serde_json::Value>,
    pub threshold: Threshold,
    pub timing: Timing,
}

/// The rules of a rules file.
pub struct Rules {
    rules: Vec<Rule>,
    matching: Matching,
}

/// The part of the rules the probes work by.
struct Matching {
    matcher: Matcher,
    sampling: Sampling,
}

impl Rules {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let parsed = config::parse(text)?;
        Ok(Self {
            rules: parsed.rules,
            matching: Matching {
                matcher: Matcher::new(parsed.conditions),
                sampling: parsed.sampling,
            },
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Rules with neither a destination nor a source prefix, which every
    /// flow is tested against.
    pub fn unindexed(&self) -> usize {
        self.matching.matcher.unindexed()
    }

    /// Calls `each` with the index of every rule `flow` matches.
    pub fn for_each_match(&self, flow: &CommonFlow, mut each: impl FnMut(usize)) {
        let matcher = &self.matching.matcher;
        matcher.for_each_match(flow, |rule| each(rule as usize));
    }
}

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
    current: Mutex<(u64, Arc<Matching>)>,
    probes: AtomicUsize,
}

impl Published {
    fn current(&self) -> (u64, Arc<Matching>) {
        let (version, matching) = &*self.current.lock().unwrap_or_else(|e| e.into_inner());
        (*version, Arc::clone(matching))
    }

    fn publish(&self, version: u64, matching: Matching) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = (version, Arc::new(matching));
        self.version.store(version, Ordering::Release);
    }
}

/// The detection thread, counting what the probes match.
pub struct Detection {
    published: Arc<Published>,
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
        let published = Arc::new(Published {
            version: AtomicU64::new(0),
            current: Mutex::new((0, Arc::new(rules.matching))),
            probes: AtomicUsize::new(0),
        });
        let (tx, rx) = mpsc::sync_channel(QUEUE_BATCHES);
        let thread_published = Arc::clone(&published);
        let thread = thread::Builder::new()
            .name("detect".into())
            .spawn(move || run(detector, notify, &thread_published, rx))
            .context("Failed to start the detection thread")?;
        Ok(Self {
            published,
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
        let (version, matching) = self.published.current();
        Probe {
            id: self.published.probes.fetch_add(1, Ordering::Relaxed),
            published: Arc::clone(&self.published),
            version,
            matching,
            tx: self.tx.clone(),
            hits: Vec::new(),
            assumed: 0,
            unscaled: 0,
            unrated: Unrated::default(),
            now: i64::MIN,
        }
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
                detector.count_unrated(batch.assumed, batch.unscaled);
                detector.tick(batch.probe, batch.now, &mut events);
            }
            Message::Left(probe) => detector.leave(probe, &mut events),
            Message::Reload(rules) => {
                let version = detector.reload(rules.rules, &mut events);
                published.publish(version, rules.matching);
            }
        }
        for event in events.drain(..) {
            info!("{event}");
            notify.send(&event);
        }
    }
    notify.finish();
}

/// Matches flows against the rules in an ingest thread and sends what they
/// hit to the detection thread.
pub struct Probe {
    id: usize,
    published: Arc<Published>,
    /// The version of `matching`.
    version: u64,
    matching: Arc<Matching>,
    tx: SyncSender<Message>,
    /// The hits of the second `now`, not handed over yet.
    hits: Vec<Hit>,
    assumed: u64,
    unscaled: u64,
    unrated: Unrated,
    /// The probe's clock, a Unix second: when its latest datagram arrived.
    now: i64,
}

impl Probe {
    /// Counts the flows of a datagram received at `received`. A datagram
    /// without flows still moves the clock, so alerts can clear.
    pub fn observe(
        &mut self,
        received: Timestamp,
        flows: &[CommonFlow],
    ) -> Result<(), DetectionGone> {
        if self.published.version.load(Ordering::Acquire) != self.version {
            // Hits go out with the version they were matched by.
            self.send(self.now)?;
            (self.version, self.matching) = self.published.current();
            self.unrated.reload(&self.matching.sampling);
        }
        self.tick(received)?;
        let second = self.now;
        let Matching { matcher, sampling } = &*self.matching;
        for flow in flows {
            let (hits, unrated) = (&mut self.hits, &mut self.unrated);
            let (assumed, unscaled) = (&mut self.assumed, &mut self.unscaled);
            let mut traffic = None;
            matcher.for_each_match(flow, |rule| {
                let (bytes, packets, rate) = *traffic.get_or_insert_with(|| {
                    traffic_of(flow, || {
                        unrated.rate(sampling, flow.sampler_address, second)
                    })
                });
                match rate {
                    Rate::Reported => {}
                    Rate::Assumed => *assumed += 1,
                    Rate::Missing => *unscaled += 1,
                }
                hits.push(Hit {
                    rule,
                    second,
                    bytes,
                    packets,
                });
            });
        }
        if self.hits.len() >= BATCH_HITS {
            self.send(self.now)?;
        }
        Ok(())
    }

    /// Moves the clock on while no datagrams arrive.
    pub fn idle(&mut self, now: Timestamp) -> Result<(), DetectionGone> {
        self.tick(now)
    }

    fn tick(&mut self, now: Timestamp) -> Result<(), DetectionGone> {
        let now = now.as_second();
        // A clock a little behind holds still; further back, it was set
        // back, and detection follows it.
        if now > self.now || now.saturating_add(MAX_LAG) < self.now {
            self.send(now)?;
        }
        Ok(())
    }

    /// Hands over the hits so far, and moves the clock to `now`.
    fn send(&mut self, now: i64) -> Result<(), DetectionGone> {
        if self.hits.is_empty() && now == self.now {
            return Ok(());
        }
        self.now = now;
        let batch = Batch {
            probe: self.id,
            now,
            version: self.version,
            hits: std::mem::take(&mut self.hits),
            assumed: std::mem::take(&mut self.assumed),
            unscaled: std::mem::take(&mut self.unscaled),
        };
        self.tx
            .send(Message::Batch(batch))
            .map_err(|_| DetectionGone)
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.send(self.now);
        let _ = self.tx.send(Message::Left(self.id));
    }
}

/// Where the sampling rate a record is scaled by comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Rate {
    /// The record carries it.
    Reported,
    /// The rules file gives it for the record's exporter.
    Assumed,
    /// Nowhere: the record counts as it is.
    Missing,
}

/// A flow's bytes and packets, scaled by its sampling rate, or by the one
/// the rules file has `given` when it carries none.
fn traffic_of(flow: &CommonFlow, given: impl FnOnce() -> Option<u32>) -> (u64, u64, Rate) {
    let (scale, rate) = match flow.sampling_rate.filter(|&rate| rate > 0) {
        Some(scale) => (scale, Rate::Reported),
        None => match given() {
            Some(scale) => (scale, Rate::Assumed),
            None => (1, Rate::Missing),
        },
    };
    let scale = u64::from(scale);
    (
        flow.bytes.unwrap_or(0).saturating_mul(scale),
        flow.packets.unwrap_or(0).saturating_mul(scale),
        rate,
    )
}

#[cfg(test)]
mod tests {
    use rustflow_core::common_flow::FlowType;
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
    fn a_probe_reports_detection_gone() {
        let detection = Detection::start(Rules::parse(RULES).unwrap(), Notify::to(|_| {})).unwrap();
        let mut probe = detection.probe();
        let (tx, rx) = mpsc::sync_channel(1);
        drop(rx);
        probe.tx = tx;
        assert!(probe.observe(at(0), &[]).is_err());
        assert!(probe.idle(at(1000)).is_err());
    }

    #[test]
    fn traffic_is_scaled_by_sampling() {
        let mut flow = flow("192.0.2.53", 10);
        flow.bytes = Some(1000);
        flow.sampling_rate = Some(100);
        assert_eq!(
            traffic_of(&flow, || Some(5)),
            (100_000, 1000, Rate::Reported)
        );

        // A rate of 0 is no rate.
        flow.sampling_rate = Some(0);
        assert_eq!(traffic_of(&flow, || Some(5)), (5000, 50, Rate::Assumed));
        assert_eq!(traffic_of(&flow, || None), (1000, 10, Rate::Missing));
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
