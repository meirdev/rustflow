use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{AddAssign, SubAssign};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use log::{Level, debug, info, log_enabled, warn};
use serde::Serialize;

use crate::config::MAX_SECONDS;
use crate::{Rule, Threshold};

/// Seconds an input's clock may be behind the latest before the others
/// stop waiting for it, and may go back before it counts as set back.
pub(crate) const MAX_LAG: i64 = 2;

/// The most a second counts of each of bytes, packets and records, so that
/// no sum of a rule's seconds overflows whatever the exporters report.
const SECOND_MAX: u64 = u64::MAX / (MAX_SECONDS as u64 + MAX_LAG as u64);

/// One flow record's traffic for a rule.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hit {
    pub rule: u32,
    /// When the record arrived, in Unix seconds.
    pub second: i64,
    /// Scaled by the sampling rate.
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Bucket {
    bytes: u64,
    packets: u64,
    records: u64,
}

impl Bucket {
    /// As much of `more` as a second that holds `self` still counts.
    fn room_for(self, more: Self) -> Self {
        Self {
            bytes: more.bytes.min(SECOND_MAX - self.bytes),
            packets: more.packets.min(SECOND_MAX - self.packets),
            records: more.records.min(SECOND_MAX - self.records),
        }
    }
}

impl AddAssign for Bucket {
    fn add_assign(&mut self, other: Self) {
        self.bytes += other.bytes;
        self.packets += other.packets;
        self.records += other.records;
    }
}

impl SubAssign for Bucket {
    fn sub_assign(&mut self, other: Self) {
        self.bytes -= other.bytes;
        self.packets -= other.packets;
        self.records -= other.records;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Rates {
    pub bps: u64,
    pub pps: u64,
    pub fps: u64,
}

impl Rates {
    fn over(window: Bucket, seconds: u32) -> Self {
        let per_second = |n: u64| n / u64::from(seconds);
        Self {
            bps: per_second(window.bytes.saturating_mul(8)),
            pps: per_second(window.packets),
            fps: per_second(window.records),
        }
    }

    fn max(self, other: Self) -> Self {
        Self {
            bps: self.bps.max(other.bps),
            pps: self.pps.max(other.pps),
            fps: self.fps.max(other.fps),
        }
    }
}

fn reached(limit: Option<u64>, rate: u64) -> bool {
    limit.is_some_and(|limit| rate >= limit)
}

impl Threshold {
    fn exceeded(&self, rates: Rates) -> BTreeSet<&'static str> {
        [
            ("bps", reached(self.bps, rates.bps)),
            ("pps", reached(self.pps, rates.pps)),
            ("fps", reached(self.fps, rates.fps)),
        ]
        .into_iter()
        .filter_map(|(name, reached)| reached.then_some(name))
        .collect()
    }

    fn crossed(&self, rates: Rates) -> bool {
        reached(self.bps, rates.bps) || reached(self.pps, rates.pps) || reached(self.fps, rates.fps)
    }
}

/// What a rule's alert tells its receivers. Times are when flows arrived,
/// as in `time_received_ns`.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// The rule's rate has been at or over its threshold for `raise`
    /// seconds.
    Raised {
        id: String,
        rule: String,
        /// The rule's labels.
        labels: BTreeMap<String, String>,
        /// The rule's `match`, as the rules file gives it.
        r#match: serde_json::Map<String, serde_json::Value>,
        threshold: Threshold,
        /// Start of the first window over the threshold.
        start: Timestamp,
        /// The second the alert was raised at.
        detected: Timestamp,
        /// The highest rates of those `raise` seconds.
        rates: Rates,
        exceeded: BTreeSet<&'static str>,
    },
    /// A raised alert has reached a threshold it had not reached before.
    Updated {
        id: String,
        rule: String,
        labels: BTreeMap<String, String>,
        r#match: serde_json::Map<String, serde_json::Value>,
        threshold: Threshold,
        start: Timestamp,
        detected: Timestamp,
        /// The rates of the window that reached it.
        rates: Rates,
        /// Every threshold reached since the alert started.
        exceeded: BTreeSet<&'static str>,
    },
    /// The rate has stayed under the threshold for `clear` seconds.
    Cleared {
        id: String,
        rule: String,
        labels: BTreeMap<String, String>,
        r#match: serde_json::Map<String, serde_json::Value>,
        threshold: Threshold,
        start: Timestamp,
        /// End of the last window over the threshold.
        end: Timestamp,
        detected: Timestamp,
        peak: Rates,
        /// Every threshold reached while the alert was raised.
        exceeded: BTreeSet<&'static str>,
    },
}

#[derive(Debug)]
struct Alert {
    id: String,
    start: i64,
    last_over: i64,
    peak: Rates,
    /// Every threshold reached so far. Not to be told from `peak`: a
    /// reload may have changed the rule's threshold since.
    exceeded: BTreeSet<&'static str>,
}

#[derive(Debug)]
enum State {
    /// `run` seconds in a row over the threshold so far, at `peak` at
    /// most.
    Idle {
        run: u32,
        peak: Rates,
    },
    Active(Alert),
}

/// What the detector tells about itself, for [`crate::Stats`] to read from
/// other threads.
#[derive(Debug)]
pub(crate) struct Counters {
    /// Rule matches handed to the detector.
    pub matches: AtomicU64,
    /// Those not counted, older than their rule's window.
    pub late: AtomicU64,
    /// Those of records without a sampling rate, scaled by the one the
    /// rules file gives.
    pub assumed: AtomicU64,
    /// And those it gives none, counted as they are.
    pub unscaled: AtomicU64,
    /// The detector's clock, a Unix second; `i64::MIN` before it starts.
    pub clock: AtomicI64,
    pub set_back: AtomicU64,
    pub reloads: AtomicU64,
    /// The rules, and the state of those with traffic or an alert, as of
    /// the last second that ended.
    pub rules: Mutex<(Arc<[Rule]>, Vec<RuleState>)>,
}

#[derive(Debug)]
pub(crate) struct RuleState {
    /// The rule's index.
    pub rule: usize,
    /// The rates last judged.
    pub rates: Rates,
    pub alert: bool,
    /// Alerts raised so far.
    pub raised: u64,
}

/// A rule's traffic over its last `window` seconds, and its alert.
struct Track {
    /// What arrived in each second of the window, and of the `MAX_LAG`
    /// seconds after `current`, where the inputs ahead of it are.
    buckets: Box<[Bucket]>,
    /// The sum of the window that ends with `current`.
    window: Bucket,
    /// The second to end next: every input has passed the ones before.
    current: i64,
    /// The rates of the last window judged.
    judged: Rates,
    state: State,
}

impl Track {
    fn new(window: u32, now: i64) -> Self {
        let seconds = window as usize + MAX_LAG as usize;
        Self {
            buckets: vec![Bucket::default(); seconds].into_boxed_slice(),
            window: Bucket::default(),
            current: now,
            judged: Rates::default(),
            state: State::Idle {
                run: 0,
                peak: Rates::default(),
            },
        }
    }

    /// The window's length, in seconds.
    fn span(&self) -> i64 {
        self.buckets.len() as i64 - MAX_LAG
    }

    fn index(&self, second: i64) -> usize {
        second.rem_euclid(self.buckets.len() as i64) as usize
    }

    fn bucket(&mut self, second: i64) -> &mut Bucket {
        &mut self.buckets[self.index(second)]
    }

    /// Counts a record in the second it arrived; false when that second
    /// has left the window.
    fn add(&mut self, second: i64, traffic: Bucket) -> bool {
        let second = second.min(self.current + MAX_LAG);
        if second <= self.current - self.span() {
            return false;
        }
        let traffic = self.bucket(second).room_for(traffic);
        *self.bucket(second) += traffic;
        if second <= self.current {
            self.window += traffic;
        }
        true
    }

    /// The same track with a window of `window` seconds, keeping the
    /// seconds both windows hold.
    fn resized(mut self: Box<Self>, window: u32) -> Box<Self> {
        if self.span() == i64::from(window) {
            return self;
        }
        let mut resized = Box::new(Self::new(window, self.current));
        let kept = self.span().min(i64::from(window));
        for second in self.current - kept + 1..=self.current + MAX_LAG {
            let traffic = *self.bucket(second);
            resized.add(second, traffic);
        }
        resized.judged = self.judged;
        resized.state = self.state;
        resized
    }

    fn is_quiet(&self) -> bool {
        let waiting = |ahead| self.buckets[self.index(self.current + ahead)] != Bucket::default();
        self.window == Bucket::default()
            && matches!(self.state, State::Idle { run: 0, .. })
            && !(1..=MAX_LAG).any(waiting)
    }

    /// Starts counting over at `now`, after the clock was set back. An
    /// alert stays up, to clear by the new clock.
    fn restart(&mut self, now: i64) {
        self.buckets.fill(Bucket::default());
        self.window = Bucket::default();
        self.current = now;
        self.judged = Rates::default();
        match &mut self.state {
            State::Idle { run, peak } => {
                *run = 0;
                *peak = Rates::default();
            }
            State::Active(alert) => {
                alert.start = alert.start.min(now);
                alert.last_over = now;
            }
        }
    }

    /// Ends the current second: judges the window that ends with it, then
    /// slides the window on by a second.
    fn close(&mut self, rule: &Rule, events: &mut Vec<Event>) {
        let second = self.current;
        let rates = Rates::over(self.window, rule.timing.window);
        self.judged = rates;
        let over = rule.threshold.crossed(rates);
        match &mut self.state {
            State::Idle { run, peak } if over => {
                *run += 1;
                *peak = peak.max(rates);
                if *run >= rule.timing.raise {
                    let first_over = second - i64::from(*run) + 1;
                    let start = first_over - i64::from(rule.timing.window) + 1;
                    let id = format!("{}@{}", rule.name, timestamp(start));
                    let exceeded = rule.threshold.exceeded(*peak);
                    events.push(Event::Raised {
                        id: id.clone(),
                        rule: rule.name.clone(),
                        labels: rule.labels.clone(),
                        r#match: rule.r#match.clone(),
                        threshold: rule.threshold,
                        start: timestamp(start),
                        detected: timestamp(second),
                        rates: *peak,
                        exceeded: exceeded.clone(),
                    });
                    self.state = State::Active(Alert {
                        id,
                        start,
                        last_over: second,
                        peak: *peak,
                        exceeded,
                    });
                }
            }
            State::Idle { run, peak } => {
                *run = 0;
                *peak = Rates::default();
            }
            State::Active(alert) if over => {
                alert.last_over = second;
                alert.peak = alert.peak.max(rates);
                let before = alert.exceeded.len();
                alert.exceeded.extend(rule.threshold.exceeded(rates));
                if alert.exceeded.len() > before {
                    events.push(Event::Updated {
                        id: alert.id.clone(),
                        rule: rule.name.clone(),
                        labels: rule.labels.clone(),
                        r#match: rule.r#match.clone(),
                        threshold: rule.threshold,
                        start: timestamp(alert.start),
                        detected: timestamp(second),
                        rates,
                        exceeded: alert.exceeded.clone(),
                    });
                }
            }
            State::Active(alert) => {
                if second - alert.last_over >= i64::from(rule.timing.clear) {
                    events.push(Event::Cleared {
                        id: alert.id.clone(),
                        rule: rule.name.clone(),
                        labels: rule.labels.clone(),
                        r#match: rule.r#match.clone(),
                        threshold: rule.threshold,
                        start: timestamp(alert.start),
                        end: timestamp(alert.last_over),
                        detected: timestamp(second),
                        peak: alert.peak,
                        exceeded: alert.exceeded.clone(),
                    });
                    self.state = State::Idle {
                        run: 0,
                        peak: Rates::default(),
                    };
                }
            }
        }

        self.current += 1;
        let expired = std::mem::take(self.bucket(self.current - self.span()));
        self.window -= expired;
        let arrived = *self.bucket(self.current);
        self.window += arrived;
    }
}

fn timestamp(second: i64) -> Timestamp {
    Timestamp::from_second(second).unwrap_or_default()
}

/// Counts each rule's traffic and raises and clears its alerts, by the
/// time flows arrive rather than the wall clock.
pub(crate) struct Detector {
    rules: Arc<[Rule]>,
    /// Only rules with traffic in their window, or an alert, have one.
    tracks: Vec<Option<Box<Track>>>,
    /// The alerts each rule has raised.
    raised: Vec<u64>,
    /// The version of `rules`, one more on every reload.
    version: u64,
    /// The rule each rule of the version before is now, if any: probes
    /// still send hits matched by it until they see the new one.
    previous: Vec<Option<u32>>,
    /// Each probe's clock, in Unix seconds, while it has one.
    clocks: Vec<Option<i64>>,
    /// The second to end next.
    now: i64,
    warned_late: bool,
    matches: u64,
    counters: Arc<Counters>,
}

impl Detector {
    pub fn new(rules: Vec<Rule>) -> Self {
        let tracks = rules.iter().map(|_| None).collect();
        let raised = vec![0; rules.len()];
        let rules: Arc<[Rule]> = rules.into();
        let counters = Arc::new(Counters {
            matches: AtomicU64::new(0),
            late: AtomicU64::new(0),
            assumed: AtomicU64::new(0),
            unscaled: AtomicU64::new(0),
            clock: AtomicI64::new(i64::MIN),
            set_back: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            rules: Mutex::new((Arc::clone(&rules), Vec::new())),
        });
        Self {
            rules,
            tracks,
            raised,
            version: 0,
            previous: Vec::new(),
            clocks: Vec::new(),
            now: i64::MIN,
            warned_late: false,
            matches: 0,
            counters,
        }
    }

    pub fn counters(&self) -> Arc<Counters> {
        Arc::clone(&self.counters)
    }

    /// Lets other threads see the rules as they stand.
    fn publish(&self) {
        let states = (self.tracks.iter().zip(&self.raised).enumerate())
            .filter(|(_, (track, raised))| track.is_some() || **raised > 0)
            .map(|(rule, (track, &raised))| RuleState {
                rule,
                rates: track.as_ref().map_or_else(Rates::default, |t| t.judged),
                alert: matches!(
                    track.as_deref(),
                    Some(Track {
                        state: State::Active(_),
                        ..
                    })
                ),
                raised,
            })
            .collect();
        let mut rules = self
            .counters
            .rules
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *rules = (Arc::clone(&self.rules), states);
        self.counters.clock.store(self.now, Ordering::Relaxed);
    }

    /// Replaces the rules, and returns their version. A rule that keeps
    /// its name keeps its traffic and its alert; the alert of a rule that
    /// is gone is cleared.
    pub fn reload(&mut self, rules: Vec<Rule>, events: &mut Vec<Event>) -> u64 {
        let first = events.len();
        let index: HashMap<&str, u32> = (0..)
            .zip(&rules)
            .map(|(i, rule)| (rule.name.as_str(), i))
            .collect();
        let previous: Vec<Option<u32>> = self
            .rules
            .iter()
            .map(|rule| index.get(rule.name.as_str()).copied())
            .collect();
        let mut tracks: Vec<Option<Box<Track>>> = rules.iter().map(|_| None).collect();
        let mut raised = vec![0; rules.len()];
        for (new, count) in previous.iter().zip(&self.raised) {
            if let Some(new) = new {
                raised[*new as usize] = *count;
            }
        }
        for ((old, track), new) in self.rules.iter().zip(self.tracks.drain(..)).zip(&previous) {
            let Some(track) = track else {
                continue;
            };
            match new {
                Some(new) => {
                    let window = rules[*new as usize].timing.window;
                    tracks[*new as usize] = Some(track.resized(window));
                }
                None => {
                    if let State::Active(alert) = track.state {
                        events.push(Event::Cleared {
                            id: alert.id,
                            rule: old.name.clone(),
                            labels: old.labels.clone(),
                            r#match: old.r#match.clone(),
                            threshold: old.threshold,
                            start: timestamp(alert.start),
                            end: timestamp(alert.last_over),
                            detected: timestamp(track.current),
                            peak: alert.peak,
                            exceeded: alert.exceeded,
                        });
                    }
                }
            }
        }
        let kept = previous.iter().flatten().count();
        info!(
            "Rules reloaded: {} kept, {} added, {} removed",
            kept,
            rules.len() - kept,
            self.rules.len() - kept
        );
        self.rules = rules.into();
        self.tracks = tracks;
        self.raised = raised;
        self.previous = previous;
        self.version += 1;
        self.counters.reloads.fetch_add(1, Ordering::Relaxed);
        self.publish();
        log_events(&events[first..]);
        self.version
    }

    /// Sets `probe`'s clock, a Unix second it has handed over every hit
    /// from before, and ends the seconds every probe has passed.
    pub fn tick(&mut self, probe: usize, now: i64, events: &mut Vec<Event>) {
        if self.clocks.len() <= probe {
            self.clocks.resize(probe + 1, None);
        }
        self.clocks[probe] = Some(now);
        self.counters.matches.store(self.matches, Ordering::Relaxed);
        self.settle(events);
    }

    /// Stops waiting for `probe`, which is gone.
    pub fn leave(&mut self, probe: usize, events: &mut Vec<Event>) {
        if let Some(clock) = self.clocks.get_mut(probe) {
            *clock = None;
        }
        self.settle(events);
    }

    fn settle(&mut self, events: &mut Vec<Event>) {
        let clocks = self.clocks.iter().flatten();
        if let (Some(&earliest), Some(&latest)) = (clocks.clone().min(), clocks.max()) {
            // A probe further behind is stalled, or replays a capture.
            self.advance(earliest.max(latest - MAX_LAG), events);
        }
    }

    /// Moves the clock on to `now`, a Unix second, ending every second
    /// before it.
    pub fn advance(&mut self, now: i64, events: &mut Vec<Event>) {
        if self.now == i64::MIN {
            self.now = now;
        }
        if now < self.now - MAX_LAG {
            warn!(
                "The clock flows are received by went back {} seconds; rates are counted over from there",
                self.now - now
            );
            for slot in &mut self.tracks {
                if let Some(track) = slot {
                    track.restart(now);
                    if track.is_quiet() {
                        *slot = None;
                    }
                }
            }
            self.now = now;
            self.counters.set_back.fetch_add(1, Ordering::Relaxed);
            self.publish();
            return;
        }
        if now <= self.now {
            return;
        }
        let first = events.len();
        let tracked = self
            .rules
            .iter()
            .zip(&mut self.tracks)
            .zip(&mut self.raised);
        for ((rule, slot), raised) in tracked {
            let Some(track) = slot else {
                continue;
            };
            let before = events.len();
            while track.current < now {
                // Nothing more can happen until traffic arrives. A track
                // goes a step after its window empties, so that the
                // rates just judged are still there to publish.
                if track.is_quiet() {
                    *slot = None;
                    break;
                }
                track.close(rule, events);
            }
            let alerts = events[before..].iter();
            *raised += alerts
                .filter(|event| matches!(event, Event::Raised { .. }))
                .count() as u64;
        }
        self.now = now;
        self.publish();
        log_events(&events[first..]);
    }

    /// Counts the matches a probe made of records without a sampling rate.
    pub fn count_unrated(&self, assumed: u64, unscaled: u64) {
        self.counters.assumed.fetch_add(assumed, Ordering::Relaxed);
        self.counters
            .unscaled
            .fetch_add(unscaled, Ordering::Relaxed);
    }

    /// Counts `hit`, matched by the rules of `version`.
    pub fn add(&mut self, version: u64, hit: Hit) {
        self.matches += 1;
        let rule = if version == self.version {
            Some(hit.rule)
        } else if version + 1 == self.version {
            self.previous[hit.rule as usize]
        } else {
            // Matched by rules two reloads old: only a probe that sent
            // nothing through both can hold such hits.
            None
        };
        let Some(rule) = rule else {
            return;
        };
        let hit = Hit { rule, ..hit };
        let now = self.now;
        let rule = &self.rules[hit.rule as usize];
        let track = self.tracks[hit.rule as usize]
            .get_or_insert_with(|| Box::new(Track::new(rule.timing.window, now)));
        let traffic = Bucket {
            bytes: hit.bytes,
            packets: hit.packets,
            records: 1,
        };
        let counted = track.add(hit.second, traffic);
        if counted && log_enabled!(Level::Debug) {
            let rates = Rates::over(track.window, rule.timing.window);
            debug!(
                "Rule {}: flow record of {} bytes, {} packets; over the last {}s: {} bps, {} pps, {} fps",
                rule.name,
                hit.bytes,
                hit.packets,
                rule.timing.window,
                rates.bps,
                rates.pps,
                rates.fps
            );
        }
        if !counted {
            self.counters.late.fetch_add(1, Ordering::Relaxed);
        }
        if !counted && !self.warned_late {
            self.warned_late = true;
            warn!(
                "Flow records for rule {} arrive with receive times older than its window, and are not counted; inputs are out of step",
                rule.name
            );
        }
    }
}

fn names(exceeded: &BTreeSet<&str>) -> String {
    Vec::from_iter(exceeded.iter().copied()).join(", ")
}

fn log_events(events: &[Event]) {
    for event in events {
        match event {
            Event::Raised {
                id,
                rates,
                exceeded,
                ..
            } => info!(
                "Alert {id} raised: {} bps, {} pps, {} fps; over {}",
                rates.bps,
                rates.pps,
                rates.fps,
                names(exceeded)
            ),
            Event::Updated {
                id,
                rates,
                exceeded,
                ..
            } => info!(
                "Alert {id} now over {}: {} bps, {} pps, {} fps",
                names(exceeded),
                rates.bps,
                rates.pps,
                rates.fps
            ),
            Event::Cleared { id, end, peak, .. } => info!(
                "Alert {id} cleared, ended {end}: peak {} bps, {} pps, {} fps",
                peak.bps, peak.pps, peak.fps
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Timing;

    const T0: i64 = 1_800_000_000;

    fn rule(pps: u64, window: u32) -> Rule {
        Rule {
            name: "r".into(),
            labels: BTreeMap::new(),
            r#match: serde_json::Map::new(),
            threshold: Threshold {
                bps: None,
                pps: Some(pps),
                fps: None,
            },
            timing: Timing {
                window,
                raise: 3,
                clear: 60,
            },
        }
    }

    #[test]
    fn a_whole_threshold_is_reached_exactly_when_the_rate_is() {
        let threshold = Threshold {
            bps: None,
            pps: Some(1),
            fps: None,
        };
        let window = |packets| Bucket {
            bytes: 0,
            packets,
            records: 1,
        };
        // 0.9 and 1 packet a second over 10 seconds.
        assert!(!threshold.crossed(Rates::over(window(9), 10)));
        assert!(threshold.crossed(Rates::over(window(10), 10)));
    }

    /// Delivers `arrivals(second)` packets in one record each second, and
    /// returns the events with the second they came out in.
    fn run(
        detector: &mut Detector,
        seconds: std::ops::Range<i64>,
        arrivals: impl Fn(i64) -> u64,
    ) -> Vec<(i64, Event)> {
        let mut out = Vec::new();
        for second in seconds {
            let mut events = Vec::new();
            detector.advance(T0 + second, &mut events);
            out.extend(events.into_iter().map(|event| (second, event)));
            let packets = arrivals(second);
            if packets > 0 {
                detector.add(
                    0,
                    Hit {
                        rule: 0,
                        second: T0 + second,
                        bytes: packets * 100,
                        packets,
                    },
                );
            }
        }
        out
    }

    fn raised(event: &Event) -> Option<(Timestamp, Timestamp, Rates)> {
        match event {
            Event::Raised {
                start,
                detected,
                rates,
                ..
            } => Some((*start, *detected, *rates)),
            Event::Updated { .. } | Event::Cleared { .. } => None,
        }
    }

    #[test]
    fn raises_after_raise_seconds_and_clears_after_clear_seconds() {
        // 10k pps arrive from second 100 to 399 over 10 pps; a 10 s window
        // reaches 5k pps once it holds 5 seconds of them.
        let mut detector = Detector::new(vec![rule(5000, 10)]);
        let flood = 100..400;
        let events = run(&mut detector, 0..600, |s| {
            if flood.contains(&s) { 10_000 } else { 10 }
        });
        assert_eq!(events.len(), 2, "{events:?}");

        let (start, detected, rates) = raised(&events[0].1).unwrap();
        assert_eq!(start, timestamp(T0 + 95));
        assert_eq!(detected, timestamp(T0 + 106));
        assert_eq!(rates.pps, 7003);
        assert_eq!(events[0].0, 107);

        let (at, Event::Cleared { end, peak, .. }) = &events[1] else {
            panic!("{events:?}");
        };
        assert_eq!(*end, timestamp(T0 + 404));
        assert_eq!(peak.pps, 10_000);
        assert_eq!(*at, 404 + 60 + 1);
    }

    #[test]
    fn a_report_of_a_long_flow_is_averaged_over_the_window() {
        // A record of 60 s at 500 pps every 60 s: 30k packets in one
        // second, 500 pps over a 60 s window.
        let mut detector = Detector::new(vec![rule(1000, 60)]);
        let events = run(
            &mut detector,
            0..600,
            |s| if s % 60 == 59 { 30_000 } else { 0 },
        );
        assert!(events.is_empty(), "{events:?}");

        let mut detector = Detector::new(vec![rule(1000, 10)]);
        let events = run(
            &mut detector,
            0..600,
            |s| if s % 60 == 59 { 30_000 } else { 0 },
        );
        assert!(
            !events.is_empty(),
            "a window shorter than the reports spikes"
        );
    }

    #[test]
    fn raises_only_after_raise_seconds_over() {
        let mut detector = Detector::new(vec![rule(1000, 1)]);
        let events = run(&mut detector, 0..100, |s| {
            if (50..52).contains(&s) { 5_000 } else { 0 }
        });
        assert!(events.is_empty(), "{events:?}");
        let events = run(&mut detector, 100..200, |s| {
            if (150..153).contains(&s) { 5_000 } else { 0 }
        });
        let (start, detected, _) = raised(&events[0].1).unwrap();
        assert_eq!(
            (start, detected),
            (timestamp(T0 + 150), timestamp(T0 + 152))
        );
    }

    #[test]
    fn raises_again_after_clearing() {
        let mut detector = Detector::new(vec![rule(1000, 10)]);
        let events = run(&mut detector, 0..600, |s| {
            if (50..100).contains(&s) || (300..350).contains(&s) {
                20_000
            } else {
                0
            }
        });
        let kinds: Vec<_> = events
            .iter()
            .map(|(_, event)| raised(event).is_some())
            .collect();
        assert_eq!(kinds, [true, false, true, false], "{events:?}");
    }

    #[test]
    fn clears_across_a_gap_in_the_data() {
        let mut detector = Detector::new(vec![rule(1000, 10)]);
        let mut events = run(&mut detector, 0..20, |_| 20_000)
            .into_iter()
            .map(|(_, event)| event)
            .collect();
        detector.advance(T0 + 10_000, &mut events);
        let Some(Event::Cleared { end, detected, .. }) = events.last() else {
            panic!("{events:?}");
        };
        // The last window holding the traffic ends 9 s after it.
        assert_eq!(*end, timestamp(T0 + 28));
        assert_eq!(*detected, timestamp(T0 + 88));
        assert!(detector.tracks[0].is_none());
    }

    #[test]
    fn reload_keeps_rules_by_name_and_clears_the_alerts_of_removed_ones() {
        let named = |name: &str, window| Rule {
            name: name.into(),
            ..rule(1000, window)
        };
        let mut detector = Detector::new(vec![named("a", 10), named("b", 10)]);
        let mut events = Vec::new();
        for second in 0..20 {
            detector.advance(T0 + second, &mut events);
            for rule in 0..2 {
                detector.add(
                    0,
                    Hit {
                        rule,
                        second: T0 + second,
                        bytes: 0,
                        packets: 20_000,
                    },
                );
            }
        }
        assert_eq!(
            events
                .iter()
                .filter(|event| raised(event).is_some())
                .count(),
            2
        );
        events.clear();

        // b goes, c comes, and a moves to second place with a longer window.
        let version = detector.reload(vec![named("c", 10), named("a", 20)], &mut events);
        assert_eq!(version, 1);
        assert!(
            matches!(&events[..], [Event::Cleared { rule, .. }] if rule == "b"),
            "{events:?}"
        );

        // Hits matched before the reload count for a, under its new place,
        // and for nothing when their rule is gone.
        for rule in 0..2 {
            detector.add(
                0,
                Hit {
                    rule,
                    second: T0 + 19,
                    bytes: 0,
                    packets: 20_000,
                },
            );
        }
        assert!(detector.tracks[0].is_none());
        let a = detector.tracks[1].as_ref().unwrap();
        assert!(matches!(a.state, State::Active(_)));
        assert_eq!(a.span(), 20);
        // The 10 seconds a's window held, and the hit after the reload.
        assert_eq!(a.window.packets, 11 * 20_000);
    }

    #[test]
    fn a_threshold_reached_later_updates_the_alert_once() {
        let mut both = rule(1000, 1);
        both.threshold.bps = Some(10_000);
        both.timing.clear = 2;
        let mut detector = Detector::new(vec![both]);
        let mut events = Vec::new();
        // Packets of 1 byte until second 5, of 2 bytes until second 10,
        // and of 1 byte again after: over in bps only in between.
        for second in 0..20 {
            detector.advance(T0 + second, &mut events);
            if second < 15 {
                detector.add(
                    0,
                    Hit {
                        rule: 0,
                        second: T0 + second,
                        bytes: if (5..10).contains(&second) {
                            2000
                        } else {
                            1000
                        },
                        packets: 1000,
                    },
                );
            }
        }
        let [
            Event::Raised {
                id,
                exceeded: raised,
                ..
            },
            Event::Updated {
                id: updated,
                detected,
                rates,
                exceeded,
                ..
            },
            Event::Cleared {
                exceeded: cleared, ..
            },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(names(raised), "pps");
        assert_eq!(updated, id);
        assert_eq!(*detected, timestamp(T0 + 5));
        assert_eq!((rates.bps, rates.pps), (16_000, 1000));
        assert_eq!(names(exceeded), "bps, pps");
        assert_eq!(names(cleared), "bps, pps");
    }

    /// The events of an alert on 5k pps over a limit of 1k, whose rule
    /// gets `threshold` by a reload while the traffic goes on.
    fn reload_while_raised(threshold: Threshold) -> Vec<Event> {
        let mut detector = Detector::new(vec![rule(1000, 1)]);
        let mut events = Vec::new();
        for second in 0..100 {
            detector.advance(T0 + second, &mut events);
            if second == 10 {
                let reloaded = Rule {
                    threshold,
                    ..rule(1000, 1)
                };
                detector.reload(vec![reloaded], &mut events);
            }
            detector.add(
                u64::from(second >= 10),
                Hit {
                    rule: 0,
                    second: T0 + second,
                    bytes: 500_000,
                    packets: 5000,
                },
            );
        }
        events
    }

    #[test]
    fn a_threshold_added_by_a_reload_updates_the_alert() {
        let threshold = Threshold {
            bps: Some(1_000_000),
            pps: Some(1000),
            fps: None,
        };
        let events = reload_while_raised(threshold);
        let [
            Event::Raised { .. },
            Event::Updated {
                threshold: updated,
                exceeded,
                ..
            },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(updated, &threshold);
        assert_eq!(names(exceeded), "bps, pps");
    }

    #[test]
    fn a_threshold_a_reload_raised_over_the_peak_is_still_told_as_reached() {
        let events = reload_while_raised(Threshold {
            bps: None,
            pps: Some(100_000),
            fps: None,
        });
        let [Event::Raised { .. }, Event::Cleared { exceeded, .. }] = &events[..] else {
            panic!("{events:?}");
        };
        assert_eq!(names(exceeded), "pps");
    }

    #[test]
    fn counters_no_exporter_could_mean_do_not_overflow() {
        let mut detector = Detector::new(vec![rule(1000, 10)]);
        let mut events = Vec::new();
        for second in 0..30 {
            detector.advance(T0 + second, &mut events);
            for _ in 0..2 {
                detector.add(
                    0,
                    Hit {
                        rule: 0,
                        second: T0 + second,
                        bytes: u64::MAX,
                        packets: u64::MAX,
                    },
                );
            }
        }
        // Raised with 3 full seconds in the window of 10.
        let (_, _, rates) = raised(&events[0]).unwrap();
        assert_eq!(rates.pps, 3 * SECOND_MAX / 10);
        assert_eq!(rates.bps, 3 * SECOND_MAX * 8 / 10);
    }

    #[test]
    fn records_from_before_the_window_are_not_counted() {
        let mut detector = Detector::new(vec![rule(1000, 10)]);
        let mut events = Vec::new();
        detector.advance(T0, &mut events);
        detector.add(
            0,
            Hit {
                rule: 0,
                second: T0 - 20,
                bytes: 0,
                packets: 1_000_000,
            },
        );
        assert!(detector.warned_late);
    }
}
