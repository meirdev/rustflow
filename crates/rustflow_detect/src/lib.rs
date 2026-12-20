//! Alerts when the traffic matching a rule crosses its threshold.
//!
//! Each flow record is matched against the rules in the ingest threads
//! ([`Probe`]); the rules' traffic is counted per second, and alerts raised
//! and cleared, in a thread of its own ([`Detection`]).

mod config;
mod detector;
mod matcher;
mod notify;

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use detector::{Detector, Hit};
pub use detector::{Event, Rates};
use jiff::Timestamp;
use matcher::Matcher;
pub use notify::AlertTarget;
use notify::Notify;
use rustflow_core::common_flow::CommonFlow;

/// Hits a probe collects before it hands them over, unless a new second
/// starts first.
const BATCH_HITS: usize = 4096;

/// Batches waiting for the detection thread before probes block.
const QUEUE_BATCHES: usize = 64;

/// Rates at or over which a rule's alert is raised; any one is enough.
#[derive(Clone, Debug, PartialEq)]
pub struct Threshold {
    /// Bits per second.
    pub bps: Option<f64>,
    pub pps: Option<f64>,
    /// Flow records per second.
    pub fps: Option<f64>,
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
    pub threshold: Threshold,
    pub timing: Timing,
}

/// The rules of a rules file.
pub struct Rules {
    rules: Vec<Rule>,
    matcher: Matcher,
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
            matcher: Matcher::new(parsed.conditions),
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Rules with neither a destination nor a source prefix, which every
    /// flow is tested against.
    pub fn unindexed(&self) -> usize {
        self.matcher.unindexed()
    }

    /// Calls `each` with the index of every rule `flow` matches.
    pub fn for_each_match(&self, flow: &CommonFlow, mut each: impl FnMut(usize)) {
        self.matcher
            .for_each_match(flow, |rule| each(rule as usize));
    }
}

/// A batch of hits, the time of the data they came with, and the version
/// of the rules they were matched against.
struct Batch {
    now: i64,
    version: u64,
    hits: Vec<Hit>,
}

enum Message {
    Batch(Batch),
    Reload(Rules),
}

fn second(nanos: i64) -> i64 {
    nanos.div_euclid(1_000_000_000)
}

/// The matcher the probes use, published by the detection thread once it
/// counts by the same rules.
struct Published {
    /// The version in `current`, for probes to check without locking.
    version: AtomicU64,
    current: Mutex<(u64, Arc<Matcher>)>,
}

impl Published {
    fn current(&self) -> (u64, Arc<Matcher>) {
        let (version, matcher) = &*self.current.lock().unwrap_or_else(|e| e.into_inner());
        (*version, Arc::clone(matcher))
    }

    fn publish(&self, version: u64, matcher: Matcher) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = (version, Arc::new(matcher));
        self.version.store(version, Ordering::Release);
    }
}

/// The detection thread, counting what the probes match.
pub struct Detection {
    published: Arc<Published>,
    tx: SyncSender<Message>,
    thread: JoinHandle<()>,
}

impl Detection {
    pub fn spawn(rules: Rules, targets: &[AlertTarget]) -> Result<Self> {
        let notify = Notify::new(targets)?;
        let detector = Detector::new(rules.rules);
        let published = Arc::new(Published {
            version: AtomicU64::new(0),
            current: Mutex::new((0, Arc::new(rules.matcher))),
        });
        let (tx, rx) = mpsc::sync_channel(QUEUE_BATCHES);
        let thread_published = Arc::clone(&published);
        let thread = thread::Builder::new()
            .name("detect".into())
            .spawn(move || run(detector, notify, &thread_published, rx))
            .context("Failed to start the detection thread")?;
        Ok(Self {
            published,
            tx,
            thread,
        })
    }

    /// A probe for one ingest thread.
    pub fn probe(&self) -> Probe {
        let (version, matcher) = self.published.current();
        Probe {
            published: Arc::clone(&self.published),
            version,
            matcher,
            tx: self.tx.clone(),
            hits: Vec::new(),
            now: i64::MIN,
            sent: i64::MIN,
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
        // Gone only if the detection thread panicked, which `finish`
        // reports.
        let _ = self.0.send(Message::Reload(rules));
    }
}

fn run(mut detector: Detector, notify: Notify, published: &Published, rx: Receiver<Message>) {
    let mut events = Vec::new();
    for message in rx {
        match message {
            Message::Batch(batch) => {
                detector.advance(second(batch.now), &mut events);
                for hit in batch.hits {
                    detector.add(batch.version, hit);
                }
            }
            Message::Reload(rules) => {
                let version = detector.reload(rules.rules, &mut events);
                published.publish(version, rules.matcher);
            }
        }
        for event in events.drain(..) {
            notify.send(&event);
        }
    }
    notify.finish();
}

/// Matches flows against the rules in an ingest thread and sends what they
/// hit to the detection thread.
pub struct Probe {
    published: Arc<Published>,
    /// The version of `matcher`.
    version: u64,
    matcher: Arc<Matcher>,
    tx: SyncSender<Message>,
    hits: Vec<Hit>,
    /// The latest receive time seen, in nanoseconds: the detection clock.
    now: i64,
    /// The second of the last batch sent.
    sent: i64,
}

impl Probe {
    pub fn observe(&mut self, flows: &[CommonFlow]) {
        if self.published.version.load(Ordering::Acquire) != self.version {
            // Hits go out with the version they were matched by.
            self.send();
            (self.version, self.matcher) = self.published.current();
        }
        for flow in flows {
            self.now = self.now.max(flow.time_received_ns);
            let hits = &mut self.hits;
            let mut traffic = None;
            self.matcher.for_each_match(flow, |rule| {
                let traffic = *traffic.get_or_insert_with(|| traffic_of(flow));
                hits.push(Hit { rule, ..traffic });
            });
        }
        if self.hits.len() >= BATCH_HITS || second(self.now) > self.sent {
            self.send();
        }
    }

    /// Moves the clock on while no flows arrive, so alerts can clear.
    pub fn idle(&mut self, now: Timestamp) {
        let now = i64::try_from(now.as_nanosecond()).unwrap_or(i64::MAX);
        self.now = self.now.max(now);
        if second(self.now) > self.sent {
            self.send();
        }
    }

    fn send(&mut self) {
        if self.now == i64::MIN {
            return;
        }
        self.sent = second(self.now);
        let hits = std::mem::take(&mut self.hits);
        // Gone only if the detection thread panicked, which `finish`
        // reports.
        let _ = self.tx.send(Message::Batch(Batch {
            now: self.now,
            version: self.version,
            hits,
        }));
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.send();
    }
}

/// A flow's traffic, for any rule. It counts when it arrived: the flow's
/// own times depend on the exporter's clock, and its start may be the
/// flow's first packet long before the traffic its counters hold.
fn traffic_of(flow: &CommonFlow) -> Hit {
    let scale = u64::from(flow.sampling_rate.filter(|&rate| rate > 0).unwrap_or(1));
    Hit {
        rule: 0,
        second: second(flow.time_received_ns),
        bytes: flow.bytes.unwrap_or(0).saturating_mul(scale),
        packets: flow.packets.unwrap_or(0).saturating_mul(scale),
    }
}

#[cfg(test)]
mod tests {
    use rustflow_core::common_flow::FlowType;

    use super::*;

    #[test]
    fn traffic_counts_when_it_arrives_scaled_by_sampling() {
        let second = 1_000_000_000;
        let mut flow = CommonFlow::new(FlowType::Ipfix, 100 * second, [192, 0, 2, 1].into(), 0);
        flow.bytes = Some(1000);
        flow.packets = Some(10);
        flow.sampling_rate = Some(100);
        flow.time_flow_start_ns = Some(20 * second);
        flow.time_flow_end_ns = Some(130 * second);
        let hit = traffic_of(&flow);
        assert_eq!(hit.second, 100);
        assert_eq!((hit.bytes, hit.packets), (100_000, 1000));

        flow.sampling_rate = Some(0);
        assert_eq!(traffic_of(&flow).packets, 10);
    }
}
