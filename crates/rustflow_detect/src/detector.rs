use std::ops::{AddAssign, SubAssign};

use jiff::Timestamp;
use log::{Level, debug, info, log_enabled, warn};
use serde::Serialize;

use crate::{Rule, Threshold};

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

fn reached(limit: Option<f64>, rate: u64) -> bool {
    limit.is_some_and(|limit| rate as f64 >= limit)
}

impl Threshold {
    fn exceeded(&self, rates: Rates) -> Vec<&'static str> {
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
        /// Start of the first window over the threshold.
        start: Timestamp,
        /// The second the alert was raised at.
        detected: Timestamp,
        /// The highest rates of those `raise` seconds.
        rates: Rates,
        exceeded: Vec<&'static str>,
    },
    /// The rate has stayed under the threshold for `clear` seconds.
    Cleared {
        id: String,
        rule: String,
        start: Timestamp,
        /// End of the last window over the threshold.
        end: Timestamp,
        detected: Timestamp,
        peak: Rates,
    },
}

#[derive(Debug)]
struct Alert {
    id: String,
    start: i64,
    last_over: i64,
    peak: Rates,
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

/// A rule's traffic over its last `window` seconds, and its alert.
struct Track {
    /// What arrived in each second of the window.
    buckets: Box<[Bucket]>,
    /// The sum of `buckets`.
    window: Bucket,
    /// The second arrivals are counted in now.
    current: i64,
    state: State,
}

impl Track {
    fn new(window: u32, now: i64) -> Self {
        Self {
            buckets: vec![Bucket::default(); window as usize].into_boxed_slice(),
            window: Bucket::default(),
            current: now,
            state: State::Idle {
                run: 0,
                peak: Rates::default(),
            },
        }
    }

    fn bucket(&mut self, second: i64) -> &mut Bucket {
        let len = self.buckets.len() as i64;
        &mut self.buckets[second.rem_euclid(len) as usize]
    }

    /// Counts a record in the second it arrived; false when that second
    /// has left the window.
    fn add(&mut self, second: i64, traffic: Bucket) -> bool {
        let second = second.min(self.current);
        if second <= self.current - self.buckets.len() as i64 {
            return false;
        }
        *self.bucket(second) += traffic;
        self.window += traffic;
        true
    }

    fn is_quiet(&self) -> bool {
        self.window == Bucket::default() && matches!(self.state, State::Idle { run: 0, .. })
    }

    /// Ends the current second: judges the window that ends with it, then
    /// slides the window on by a second.
    fn close(&mut self, rule: &Rule, events: &mut Vec<Event>) {
        let second = self.current;
        let rates = Rates::over(self.window, rule.timing.window);
        let over = rule.threshold.crossed(rates);
        match &mut self.state {
            State::Idle { run, peak } if over => {
                *run += 1;
                *peak = peak.max(rates);
                if *run >= rule.timing.raise {
                    let first_over = second - i64::from(*run) + 1;
                    let start = first_over - i64::from(rule.timing.window) + 1;
                    let id = format!("{}@{}", rule.name, timestamp(start));
                    events.push(Event::Raised {
                        id: id.clone(),
                        rule: rule.name.clone(),
                        start: timestamp(start),
                        detected: timestamp(second),
                        rates: *peak,
                        exceeded: rule.threshold.exceeded(*peak),
                    });
                    self.state = State::Active(Alert {
                        id,
                        start,
                        last_over: second,
                        peak: *peak,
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
            }
            State::Active(alert) => {
                if second - alert.last_over >= i64::from(rule.timing.clear) {
                    events.push(Event::Cleared {
                        id: alert.id.clone(),
                        rule: rule.name.clone(),
                        start: timestamp(alert.start),
                        end: timestamp(alert.last_over),
                        detected: timestamp(second),
                        peak: alert.peak,
                    });
                    self.state = State::Idle {
                        run: 0,
                        peak: Rates::default(),
                    };
                }
            }
        }

        self.current += 1;
        let expired = std::mem::take(self.bucket(self.current));
        self.window -= expired;
    }
}

fn timestamp(second: i64) -> Timestamp {
    Timestamp::from_second(second).unwrap_or_default()
}

/// Counts each rule's traffic and raises and clears its alerts, by the
/// time flows arrive rather than the wall clock.
pub(crate) struct Detector {
    rules: Vec<Rule>,
    /// Only rules with traffic in their window, or an alert, have one.
    tracks: Vec<Option<Box<Track>>>,
    now: i64,
    warned_late: bool,
}

impl Detector {
    pub fn new(rules: Vec<Rule>) -> Self {
        let tracks = rules.iter().map(|_| None).collect();
        Self {
            rules,
            tracks,
            now: i64::MIN,
            warned_late: false,
        }
    }

    /// Moves the clock on to `now`, a Unix second, ending every second
    /// before it.
    pub fn advance(&mut self, now: i64, events: &mut Vec<Event>) {
        if self.now == i64::MIN {
            self.now = now;
        }
        if now <= self.now {
            return;
        }
        let first = events.len();
        for (rule, slot) in self.rules.iter().zip(&mut self.tracks) {
            let Some(track) = slot else {
                continue;
            };
            while track.current < now {
                track.close(rule, events);
                // Nothing more can happen until traffic arrives.
                if track.is_quiet() {
                    *slot = None;
                    break;
                }
            }
        }
        self.now = now;
        log_events(&events[first..]);
    }

    pub fn add(&mut self, hit: Hit) {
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
        if !counted && !self.warned_late {
            self.warned_late = true;
            warn!(
                "Flow records for rule {} arrive with receive times older than its window, and are not counted; inputs are out of step",
                rule.name
            );
        }
    }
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
                exceeded.join(", ")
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

    fn rule(pps: f64, window: u32) -> Rule {
        Rule {
            name: "r".into(),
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
                detector.add(Hit {
                    rule: 0,
                    second: T0 + second,
                    bytes: packets * 100,
                    packets,
                });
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
            Event::Cleared { .. } => None,
        }
    }

    #[test]
    fn raises_after_raise_seconds_and_clears_after_clear_seconds() {
        // 10k pps arrive from second 100 to 399 over 10 pps; a 10 s window
        // reaches 5k pps once it holds 5 seconds of them.
        let mut detector = Detector::new(vec![rule(5000.0, 10)]);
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
        let mut detector = Detector::new(vec![rule(1000.0, 60)]);
        let events = run(
            &mut detector,
            0..600,
            |s| if s % 60 == 59 { 30_000 } else { 0 },
        );
        assert!(events.is_empty(), "{events:?}");

        let mut detector = Detector::new(vec![rule(1000.0, 10)]);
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
        let mut detector = Detector::new(vec![rule(1000.0, 1)]);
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
        let mut detector = Detector::new(vec![rule(1000.0, 10)]);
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
        let mut detector = Detector::new(vec![rule(1000.0, 10)]);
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
    fn records_from_before_the_window_are_not_counted() {
        let mut detector = Detector::new(vec![rule(1000.0, 10)]);
        let mut events = Vec::new();
        detector.advance(T0, &mut events);
        detector.add(Hit {
            rule: 0,
            second: T0 - 20,
            bytes: 0,
            packets: 1_000_000,
        });
        assert!(detector.warned_late);
    }
}
