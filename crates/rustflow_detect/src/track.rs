use std::collections::BTreeSet;
use std::ops::{AddAssign, SubAssign};

use jiff::Timestamp;

use crate::event::{AlertInfo, Event, Rates};
use crate::signature::{Capture, Key, Measure, Record, Signature};
use crate::values::MAX_SECONDS;
use crate::{MAX_LAG, Rule, Threshold};

/// The most a second counts of each of bytes, packets and records, so that
/// no sum of a rule's seconds overflows whatever the exporters report.
pub(crate) const SECOND_MAX: u64 = u64::MAX / (MAX_SECONDS as u64 + MAX_LAG as u64);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Bucket {
    pub bytes: u64,
    pub packets: u64,
    pub records: u64,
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

    /// Rounded down, which loses no alert: a rate reaches a whole threshold
    /// exactly when its whole part does.
    fn rates_over(self, seconds: u64) -> Rates {
        Rates {
            bps: self.bytes.saturating_mul(8) / seconds,
            pps: self.packets / seconds,
            fps: self.records / seconds,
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

impl Threshold {
    fn exceeded(&self, rates: Rates) -> BTreeSet<&'static str> {
        [
            ("bps", self.bps, rates.bps),
            ("pps", self.pps, rates.pps),
            ("fps", self.fps, rates.fps),
        ]
        .into_iter()
        .filter(|(_, limit, rate)| limit.is_some_and(|limit| *rate >= limit))
        .map(|(name, ..)| name)
        .collect()
    }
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
    /// What the patterns of the signature last told match.
    told: Vec<Key>,
    /// The seconds over the threshold in a row whose flows are captured.
    captured: u32,
}

impl Alert {
    /// The signature of the window just judged, once its flows are all
    /// captured and unless its patterns are those last told. Only a window
    /// over the threshold is asked for one, so that the traffic a pattern
    /// is of is the traffic the alert is about.
    fn refreshed(&mut self, rule: &Rule, capture: &mut Option<Capture>) -> Option<Signature> {
        let settings = rule.signature?;
        let Some(window) = capture else {
            *capture = Some(Capture::default());
            self.captured = 0;
            return None;
        };
        self.captured += 1;
        if self.captured < rule.timing.window {
            return None;
        }
        self.captured = 0;
        let signature = std::mem::take(window).signature(settings, Measure::of(&self.exceeded))?;
        let matches = signature.matches();
        if matches == self.told {
            return None;
        }
        self.told = matches;
        Some(signature)
    }

    fn info(&self, rule: &Rule) -> AlertInfo {
        AlertInfo {
            id: self.id.clone(),
            rule: rule.name.clone(),
            labels: rule.labels.clone(),
            r#match: rule.r#match.clone(),
            threshold: rule.threshold,
            start: timestamp(self.start),
        }
    }

    fn cleared(&self, rule: &Rule, second: i64) -> Event {
        Event::Cleared {
            alert: self.info(rule),
            end: timestamp(self.last_over),
            detected: timestamp(second),
            peak: self.peak,
            exceeded: self.exceeded.clone(),
        }
    }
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

impl State {
    const QUIET: Self = Self::Idle {
        run: 0,
        peak: Rates {
            bps: 0,
            pps: 0,
            fps: 0,
        },
    };
}

/// A rule's traffic over its last `window` seconds, and its alert.
pub(crate) struct Track {
    /// What arrived in each second of the window, and of the `MAX_LAG`
    /// seconds after `current`, where the inputs ahead of it are. A ring:
    /// each second is at its remainder by the length, so the furthest
    /// second ahead takes the place of the one that just left the window.
    buckets: Box<[Bucket]>,
    /// The sum of the window that ends with `current`.
    window: Bucket,
    /// The second to end next: every input has passed the ones before.
    current: i64,
    /// The rates of the last window judged.
    judged: Rates,
    state: State,
    /// The flows of a rule that asks for a signature, while it is over
    /// its threshold: until its alert is raised, and then a window at a
    /// time.
    capture: Option<Capture>,
}

impl Track {
    pub fn new(window: u32, now: i64) -> Self {
        let seconds = window as usize + MAX_LAG as usize;
        Self {
            buckets: vec![Bucket::default(); seconds].into_boxed_slice(),
            window: Bucket::default(),
            current: now,
            judged: Rates::default(),
            state: State::QUIET,
            capture: None,
        }
    }

    pub fn current(&self) -> i64 {
        self.current
    }

    pub fn judged(&self) -> Rates {
        self.judged
    }

    pub fn is_alerting(&self) -> bool {
        matches!(self.state, State::Active(_))
    }

    pub fn is_capturing(&self) -> bool {
        self.capture.is_some()
    }

    /// Keeps a flow record for the signature, while there is one to tell.
    pub fn sample(&mut self, record: Record) {
        if let Some(capture) = &mut self.capture {
            capture.add(record);
        }
    }

    /// The rates of the window that ends with `current`.
    pub fn rates(&self) -> Rates {
        self.window.rates_over(self.span() as u64)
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
    pub fn add(&mut self, second: i64, traffic: Bucket) -> bool {
        // No input should be further ahead than this. If one were, its
        // second would wrap around the ring to one still in the window.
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
    pub fn resized(mut self: Box<Self>, window: u32) -> Box<Self> {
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
        resized.capture = self.capture;
        resized
    }

    pub fn is_quiet(&self) -> bool {
        let waiting = |ahead| self.buckets[self.index(self.current + ahead)] != Bucket::default();
        self.window == Bucket::default()
            && matches!(self.state, State::Idle { run: 0, .. })
            && !(1..=MAX_LAG).any(waiting)
    }

    /// Starts counting over at `now`, after the clock was set back. An
    /// alert stays up, to clear by the new clock.
    pub fn restart(&mut self, now: i64) {
        self.buckets.fill(Bucket::default());
        self.window = Bucket::default();
        self.current = now;
        self.judged = Rates::default();
        self.capture = None;
        match &mut self.state {
            State::Idle { .. } => self.state = State::QUIET,
            State::Active(alert) => {
                alert.start = alert.start.min(now);
                alert.last_over = now;
            }
        }
    }

    /// Ends the alert, if there is one, of a `rule` that is gone.
    pub fn abandon(&self, rule: &Rule) -> Option<Event> {
        match &self.state {
            State::Idle { .. } => None,
            State::Active(alert) => Some(alert.cleared(rule, self.current)),
        }
    }

    /// Ends the current second: judges the window that ends with it, then
    /// slides the window on by a second.
    pub fn close(&mut self, rule: &Rule) -> Option<Event> {
        let event = self.judge(rule);
        self.slide();
        event
    }

    fn judge(&mut self, rule: &Rule) -> Option<Event> {
        let second = self.current;
        let rates = self.rates();
        self.judged = rates;
        let exceeded = rule.threshold.exceeded(rates);
        if rule.signature.is_none() {
            self.capture = None;
        }
        match &mut self.state {
            State::Idle { .. } if exceeded.is_empty() => {
                self.state = State::QUIET;
                self.capture = None;
                None
            }
            State::Idle { run, peak } => {
                *run += 1;
                *peak = peak.max(rates);
                if *run < rule.timing.raise {
                    if rule.signature.is_some() && self.capture.is_none() {
                        self.capture = Some(Capture::default());
                    }
                    return None;
                }
                let first_over = second - i64::from(*run) + 1;
                let start = first_over - i64::from(rule.timing.window) + 1;
                let mut alert = Alert {
                    id: format!("{}@{}", rule.name, timestamp(start)),
                    start,
                    last_over: second,
                    peak: *peak,
                    exceeded: rule.threshold.exceeded(*peak),
                    told: Vec::new(),
                    captured: 0,
                };
                let signature =
                    (rule.signature.zip(self.capture.as_mut())).and_then(|(settings, capture)| {
                        let by = Measure::of(&alert.exceeded);
                        std::mem::take(capture).signature(settings, by)
                    });
                alert.told = signature.as_ref().map_or_else(Vec::new, Signature::matches);
                let event = Event::Raised {
                    alert: alert.info(rule),
                    detected: timestamp(second),
                    rates: alert.peak,
                    exceeded: alert.exceeded.clone(),
                    signature,
                };
                self.state = State::Active(alert);
                Some(event)
            }
            State::Active(alert) if exceeded.is_empty() => {
                self.capture = None;
                if second - alert.last_over < i64::from(rule.timing.clear) {
                    return None;
                }
                let event = alert.cleared(rule, second);
                self.state = State::QUIET;
                Some(event)
            }
            State::Active(alert) => {
                alert.last_over = second;
                alert.peak = alert.peak.max(rates);
                let before = alert.exceeded.len();
                alert.exceeded.extend(exceeded);
                let signature = alert.refreshed(rule, &mut self.capture);
                (alert.exceeded.len() > before || signature.is_some()).then(|| Event::Updated {
                    alert: alert.info(rule),
                    detected: timestamp(second),
                    rates,
                    exceeded: alert.exceeded.clone(),
                    signature,
                })
            }
        }
    }

    fn slide(&mut self) {
        self.current += 1;
        // Emptied, as it is now the bucket of the furthest second ahead.
        let expired = std::mem::take(self.bucket(self.current - self.span()));
        self.window -= expired;
        let arrived = *self.bucket(self.current);
        self.window += arrived;
    }
}

fn timestamp(second: i64) -> Timestamp {
    Timestamp::from_second(second).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(threshold.exceeded(window(9).rates_over(10)).is_empty());
        assert!(!threshold.exceeded(window(10).rates_over(10)).is_empty());
    }
}
