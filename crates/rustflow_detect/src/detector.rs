use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use log::{Level, debug, info, log_enabled, warn};

use crate::event::{Event, Rates};
use crate::signature::Sample;
use crate::track::{Bucket, Track};
use crate::{MAX_LAG, Rule};

/// Rules whose flows are captured at once. One that goes over its
/// threshold while that many are raises its alert without a signature,
/// and has one to tell once another is no longer captured.
const MAX_CAPTURES: usize = 256;

/// The rules whose matching flows the probes hand over, and not just their
/// traffic: a rule that asks for a signature is captured while it is over
/// its threshold. Set by the detector alone.
#[derive(Debug)]
pub(crate) struct Capturing {
    /// How many of `rules` are set: none most of the time, which spares
    /// the probes a look at every rule a flow matches.
    count: AtomicUsize,
    rules: Box<[AtomicBool]>,
}

impl Capturing {
    pub fn none(rules: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            rules: (0..rules).map(|_| AtomicBool::new(false)).collect(),
        }
    }

    pub fn any(&self) -> bool {
        self.count.load(Ordering::Relaxed) > 0
    }

    pub fn has(&self, rule: u32) -> bool {
        self.rules[rule as usize].load(Ordering::Relaxed)
    }

    /// Captures `rule` while its flows are `wanted`, as long as no more
    /// than [`MAX_CAPTURES`] rules are.
    fn set(&self, rule: usize, wanted: bool) {
        let count = self.count.load(Ordering::Relaxed);
        let captured = &self.rules[rule];
        let set = captured.load(Ordering::Relaxed);
        if wanted && !set && count < MAX_CAPTURES {
            captured.store(true, Ordering::Relaxed);
            self.count.store(count + 1, Ordering::Relaxed);
        } else if !wanted && set {
            captured.store(false, Ordering::Relaxed);
            self.count.store(count - 1, Ordering::Relaxed);
        }
    }
}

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

/// Counts each rule's traffic and raises and clears its alerts, by the
/// time flows arrive rather than the wall clock.
pub(crate) struct Detector {
    rules: Arc<[Rule]>,
    /// Only rules with traffic in their window, or an alert, have one.
    tracks: Vec<Option<Box<Track>>>,
    capturing: Arc<Capturing>,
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
    /// Counted here and copied to `counters` on every tick, which spares
    /// an atomic write per hit.
    matches: u64,
    counters: Arc<Counters>,
}

impl Detector {
    pub fn new(rules: Vec<Rule>) -> Self {
        let tracks = rules.iter().map(|_| None).collect();
        let capturing = Arc::new(Capturing::none(rules.len()));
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
            capturing,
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

    /// For the probes to read.
    pub fn capturing(&self) -> Arc<Capturing> {
        Arc::clone(&self.capturing)
    }

    /// Lets other threads see the rules as they stand.
    fn publish(&self) {
        let states = (self.tracks.iter().zip(&self.raised).enumerate())
            .filter(|(_, (track, raised))| track.is_some() || **raised > 0)
            .map(|(rule, (track, &raised))| RuleState {
                rule,
                rates: track.as_ref().map_or_else(Rates::default, |t| t.judged()),
                alert: track.as_ref().is_some_and(|t| t.is_alerting()),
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
        let before = (self.rules.iter().zip(self.tracks.drain(..))).zip(&self.raised);
        for (((old, track), count), new) in before.zip(&previous) {
            match *new {
                Some(new) => {
                    let new = new as usize;
                    raised[new] = *count;
                    tracks[new] = track.map(|track| track.resized(rules[new].timing.window));
                }
                None => events.extend(track.and_then(|track| track.abandon(old))),
            }
        }
        let kept = previous.iter().flatten().count();
        info!(
            "Rules reloaded: {} kept, {} added, {} removed",
            kept,
            rules.len() - kept,
            self.rules.len() - kept
        );
        self.capturing = Arc::new(Capturing::none(rules.len()));
        self.rules = rules.into();
        self.tracks = tracks;
        for (rule, track) in self.tracks.iter().enumerate() {
            let wanted = track.as_ref().is_some_and(|track| track.is_capturing());
            self.capturing.set(rule, wanted);
        }
        self.raised = raised;
        self.previous = previous;
        self.version += 1;
        self.counters.reloads.fetch_add(1, Ordering::Relaxed);
        self.publish();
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
            for (rule, slot) in self.tracks.iter_mut().enumerate() {
                if let Some(track) = slot {
                    track.restart(now);
                    self.capturing.set(rule, track.is_capturing());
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
        let tracked = self
            .rules
            .iter()
            .zip(&mut self.tracks)
            .zip(&mut self.raised)
            .enumerate();
        for (index, ((rule, slot), raised)) in tracked {
            let Some(track) = slot else {
                continue;
            };
            while track.current() < now {
                // Nothing more can happen until traffic arrives. A track
                // goes a step after its window empties, so that the
                // rates just judged are still there to publish.
                if track.is_quiet() {
                    *slot = None;
                    break;
                }
                let event = track.close(rule);
                self.capturing.set(index, track.is_capturing());
                *raised += u64::from(matches!(event, Some(Event::Raised { .. })));
                events.extend(event);
            }
        }
        self.now = now;
        self.publish();
    }

    /// Counts the matches a probe made of records without a sampling rate.
    pub fn count_unrated(&self, assumed: u64, unscaled: u64) {
        self.counters.assumed.fetch_add(assumed, Ordering::Relaxed);
        self.counters
            .unscaled
            .fetch_add(unscaled, Ordering::Relaxed);
    }

    /// The rule that `rule` of the rules of `version` is now, if any.
    fn current(&self, version: u64, rule: u32) -> Option<u32> {
        if version == self.version {
            Some(rule)
        } else if version + 1 == self.version {
            self.previous[rule as usize]
        } else {
            // Matched by rules two reloads old: only a probe that sent
            // nothing through both can hold such hits.
            None
        }
    }

    /// Keeps `sample`, matched by the rules of `version`, for the
    /// signature of its rule's alert.
    pub fn sample(&mut self, version: u64, sample: Sample) {
        let track = (self.current(version, sample.rule))
            .and_then(|rule| self.tracks[rule as usize].as_mut());
        if let Some(track) = track {
            track.sample(sample.record);
        }
    }

    /// Counts `hit`, matched by the rules of `version`.
    pub fn add(&mut self, version: u64, hit: Hit) {
        self.matches += 1;
        let Some(rule) = self.current(version, hit.rule) else {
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
        if !track.add(hit.second, traffic) {
            self.counters.late.fetch_add(1, Ordering::Relaxed);
            if !self.warned_late {
                self.warned_late = true;
                warn!(
                    "Flow records for rule {} arrive with receive times older than its window, and are not counted; inputs are out of step",
                    rule.name
                );
            }
        } else if log_enabled!(Level::Debug) {
            debug!(
                "Rule {}: flow record of {} bytes, {} packets; over the last {}s: {}",
                rule.name,
                hit.bytes,
                hit.packets,
                rule.timing.window,
                track.rates()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use jiff::Timestamp;

    use super::*;
    use crate::event::names;
    use crate::signature::{Key, Record};
    use crate::track::SECOND_MAX;
    use crate::{SignatureSettings, Threshold, Timing};

    const T0: i64 = 1_800_000_000;

    fn timestamp(second: i64) -> Timestamp {
        Timestamp::from_second(second).unwrap()
    }

    fn rule(pps: u64, window: u32) -> Rule {
        Rule {
            name: "r".into(),
            labels: BTreeMap::new(),
            r#match: BTreeMap::new(),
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
            signature: None,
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

    /// A rule that asks for a signature.
    fn signed(name: &str) -> Rule {
        Rule {
            name: name.into(),
            signature: Some(SignatureSettings { share: 50, top: 5 }),
            ..rule(1000, 1)
        }
    }

    /// A second of `rule` over its threshold, in one flow record.
    fn hit(detector: &mut Detector, version: u64, rule: u32, second: i64) {
        let hit = Hit {
            rule,
            second: T0 + second,
            bytes: 100_000,
            packets: 1000,
        };
        detector.add(version, hit);
    }

    /// The flow of that record, to port `dst_port`.
    fn sample(detector: &mut Detector, version: u64, rule: u32, dst_port: u16) {
        let record = Record {
            key: Key {
                dst_port: Some(dst_port),
                ..Key::default()
            },
            sampler: [203, 0, 113, 1].into(),
            bytes: 100_000,
            packets: 1000,
        };
        detector.sample(version, Sample { rule, record });
    }

    /// What a probe hands over of such a record.
    fn flood_to(detector: &mut Detector, rule: u32, second: i64, dst_port: u16) {
        hit(detector, detector.version, rule, second);
        if capturing(detector)[rule as usize] {
            sample(detector, detector.version, rule, dst_port);
        }
    }

    fn flood(detector: &mut Detector, rule: u32, second: i64) {
        flood_to(detector, rule, second, 53);
    }

    fn capturing(detector: &Detector) -> Vec<bool> {
        let capturing = &detector.capturing;
        Vec::from_iter((0..capturing.rules.len()).map(|rule| capturing.has(rule as u32)))
    }

    /// The flow records the signature of each alert raised is drawn from.
    fn signatures(events: &[Event]) -> Vec<Option<u64>> {
        let records = |event: &Event| match event {
            Event::Raised { signature, .. } => Some(signature.as_ref().map(|s| s.records)),
            _ => None,
        };
        events.iter().filter_map(records).collect()
    }

    /// Of each update that tells a signature: its rule, when, the flow
    /// records it is drawn from and the port of its first pattern.
    fn refreshes(events: &[Event]) -> Vec<(&str, i64, u64, Option<u16>)> {
        let mut refreshes = Vec::new();
        for event in events {
            if let Event::Updated {
                alert,
                detected,
                signature: Some(signature),
                ..
            } = event
            {
                refreshes.push((
                    alert.rule.as_str(),
                    detected.as_second() - T0,
                    signature.records,
                    signature.top[0].r#match.dst_port,
                ));
            }
        }
        refreshes
    }

    #[test]
    fn flows_are_captured_from_the_first_second_over() {
        let mut detector = Detector::new(vec![signed("signed"), rule(1000, 1)]);
        let mut events = Vec::new();
        let mut asked = Vec::new();
        for second in 0..5 {
            detector.advance(T0 + second, &mut events);
            asked.push(capturing(&detector));
            flood(&mut detector, 0, second);
            flood(&mut detector, 1, second);
        }
        // Asked for after second 0, the first over; raised after second 2,
        // with the flows of seconds 1 and 2.
        assert_eq!(
            asked,
            [
                [false, false],
                [true, false],
                [true, false],
                [true, false],
                [true, false]
            ]
        );
        assert_eq!(signatures(&events), [Some(2), None]);
        assert_eq!(refreshes(&events), []);
    }

    #[test]
    fn a_signature_that_changes_updates_the_alert_once() {
        let mut detector = Detector::new(vec![signed("signed")]);
        let mut events = Vec::new();
        for second in 0..12 {
            detector.advance(T0 + second, &mut events);
            flood_to(&mut detector, 0, second, if second < 6 { 53 } else { 123 });
        }
        assert_eq!(signatures(&events), [Some(2)]);
        assert_eq!(refreshes(&events), [("signed", 6, 1, Some(123))]);
        assert_eq!(events.len(), 2, "{events:?}");
    }

    #[test]
    fn a_signature_is_refreshed_from_a_whole_window() {
        let mut windowed = signed("signed");
        windowed.timing = Timing {
            window: 3,
            raise: 2,
            clear: 60,
        };
        let mut detector = Detector::new(vec![windowed]);
        let mut events = Vec::new();
        // Over from second 2, raised after second 3; the windows after are
        // of seconds 4 to 6, 7 to 9 and 10 to 12.
        for second in 0..13 {
            detector.advance(T0 + second, &mut events);
            flood_to(&mut detector, 0, second, if second < 5 { 53 } else { 123 });
        }
        detector.advance(T0 + 13, &mut events);
        assert_eq!(signatures(&events), [Some(1)]);
        assert_eq!(refreshes(&events), [("signed", 6, 3, Some(123))]);
    }

    #[test]
    fn a_window_under_the_threshold_tells_no_signature() {
        let mut detector = Detector::new(vec![signed("signed")]);
        let mut events = Vec::new();
        let mut asked = Vec::new();
        // Raised after second 2, under in second 3, and over again after.
        for second in 0..7 {
            detector.advance(T0 + second, &mut events);
            asked.push(capturing(&detector)[0]);
            if second != 3 {
                flood_to(&mut detector, 0, second, if second < 3 { 53 } else { 123 });
            }
        }
        assert_eq!(asked, [false, true, true, true, false, true, true]);
        assert_eq!(refreshes(&events), [("signed", 5, 1, Some(123))]);
    }

    #[test]
    fn a_rule_that_no_longer_asks_for_a_signature_is_no_longer_captured() {
        let mut detector = Detector::new(vec![signed("signed")]);
        let mut events = Vec::new();
        for second in 0..4 {
            detector.advance(T0 + second, &mut events);
            flood(&mut detector, 0, second);
        }
        assert_eq!(capturing(&detector), [true]);

        let unsigned = Rule {
            signature: None,
            ..signed("signed")
        };
        detector.reload(vec![unsigned], &mut events);
        for second in 4..8 {
            detector.advance(T0 + second, &mut events);
            flood_to(&mut detector, 0, second, 123);
        }
        assert_eq!(capturing(&detector), [false]);
        assert_eq!(refreshes(&events), []);
    }

    #[test]
    fn a_rule_under_its_threshold_again_is_no_longer_captured() {
        let mut detector = Detector::new(vec![signed("signed")]);
        let mut events = Vec::new();
        detector.advance(T0, &mut events);
        flood(&mut detector, 0, 0);
        detector.advance(T0 + 1, &mut events);
        assert_eq!(capturing(&detector), [true]);
        detector.advance(T0 + 2, &mut events);
        assert_eq!(capturing(&detector), [false]);
        assert_eq!(events, []);
    }

    #[test]
    fn a_reload_keeps_what_is_captured() {
        let mut detector = Detector::new(vec![signed("signed")]);
        let mut events = Vec::new();
        detector.advance(T0, &mut events);
        flood(&mut detector, 0, 0);
        detector.advance(T0 + 1, &mut events);

        let version = detector.reload(vec![rule(1000, 1), signed("signed")], &mut events);
        assert_eq!(capturing(&detector), [false, true]);
        // From a probe that has not seen the reload yet, and from one that
        // has.
        hit(&mut detector, version - 1, 0, 1);
        sample(&mut detector, version - 1, 0, 53);
        flood(&mut detector, 1, 2);
        detector.advance(T0 + 3, &mut events);
        assert_eq!(signatures(&events), [Some(2)]);
        assert_eq!(capturing(&detector), [false, true]);
    }

    #[test]
    fn rules_past_the_most_captured_at_once_raise_without_a_signature() {
        let rules = (0..=MAX_CAPTURES).map(|rule| signed(&rule.to_string()));
        let mut detector = Detector::new(rules.collect());
        let mut events = Vec::new();
        // Rule 0 stops after second 3, which leaves the last rule its place.
        for second in 0..7 {
            detector.advance(T0 + second, &mut events);
            for rule in usize::from(second > 3)..=MAX_CAPTURES {
                flood(&mut detector, rule as u32, second);
            }
        }
        let signatures = signatures(&events);
        assert_eq!(signatures.len(), MAX_CAPTURES + 1);
        assert_eq!(signatures.iter().flatten().count(), MAX_CAPTURES);
        assert_eq!(signatures.last(), Some(&None));
        assert_eq!(refreshes(&events), [("256", 5, 1, Some(53))]);

        detector.advance(T0 + 1000, &mut events);
        assert!(!detector.capturing.any());
        assert!(!capturing(&detector).contains(&true));
    }

    fn raised(event: &Event) -> Option<(Timestamp, Timestamp, Rates)> {
        match event {
            Event::Raised {
                alert,
                detected,
                rates,
                ..
            } => Some((alert.start, *detected, *rates)),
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
            matches!(&events[..], [Event::Cleared { alert, .. }] if alert.rule == "b"),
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
        assert!(a.is_alerting());
        // The 10 seconds a's window held, and the hit after the reload, over
        // the 20 seconds it is now.
        assert_eq!(a.rates().pps, 11 * 20_000 / 20);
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
                alert,
                exceeded: raised,
                ..
            },
            Event::Updated {
                alert: updated,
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
        assert_eq!(updated.id, alert.id);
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
                alert, exceeded, ..
            },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(alert.threshold, threshold);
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
