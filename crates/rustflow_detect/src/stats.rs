//! What detection is doing, for its caller to export as metrics.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::detector::Counters;
use crate::notify::TargetCounters;
use crate::{Rates, Rule};

/// Reads the state of a running [`crate::Detection`], from any thread.
#[derive(Clone, Debug)]
pub struct Stats {
    pub(crate) detector: Arc<Counters>,
    pub(crate) targets: Arc<[Arc<TargetCounters>]>,
}

/// Detection at one moment.
#[derive(Debug)]
pub struct Snapshot {
    /// Rules loaded.
    pub rules: usize,
    /// Times the rules were replaced.
    pub reloads: u64,
    /// The detection clock, in Unix seconds: every second before it has
    /// been judged. `None` before the first datagram.
    pub clock: Option<i64>,
    /// Times the clock was set back, and rates counted over.
    pub set_back: u64,
    /// Flow records counted for a rule, once per rule they match.
    pub matches: u64,
    /// Those of `matches` left out, received before their rule's window.
    pub late: u64,
    /// Those of `matches` whose record carried no sampling rate, scaled
    /// by the one the rules file gives for its exporter.
    pub assumed: u64,
    /// Those whose record carried none and the rules file gives none,
    /// counted as if unsampled.
    pub unscaled: u64,
    pub targets: Vec<TargetSnapshot>,
    /// The rules with traffic in their window, or an alert now or before.
    pub active: Vec<RuleSnapshot>,
}

#[derive(Debug)]
pub struct TargetSnapshot {
    /// `stdout`, or a command's program.
    pub name: String,
    /// Alerts dropped because the target was not keeping up.
    pub dropped: u64,
    /// Alerts the target took and failed to deliver.
    pub failed: u64,
}

#[derive(Debug)]
pub struct RuleSnapshot {
    pub rule: Rule,
    /// The rates over the last window judged.
    pub rates: Rates,
    /// Whether the rule's alert is raised.
    pub alert: bool,
    /// Alerts the rule has raised.
    pub raised: u64,
}

impl Stats {
    pub fn snapshot(&self) -> Snapshot {
        let detector = &self.detector;
        let (rules, states) = &*detector.rules.lock().unwrap_or_else(|e| e.into_inner());
        let clock = detector.clock.load(Ordering::Relaxed);
        Snapshot {
            rules: rules.len(),
            reloads: detector.reloads.load(Ordering::Relaxed),
            clock: (clock != i64::MIN).then_some(clock),
            set_back: detector.set_back.load(Ordering::Relaxed),
            matches: detector.matches.load(Ordering::Relaxed),
            late: detector.late.load(Ordering::Relaxed),
            assumed: detector.assumed.load(Ordering::Relaxed),
            unscaled: detector.unscaled.load(Ordering::Relaxed),
            targets: (self.targets.iter())
                .map(|target| TargetSnapshot {
                    name: target.name.clone(),
                    dropped: target.dropped.load(Ordering::Relaxed),
                    failed: target.failed.load(Ordering::Relaxed),
                })
                .collect(),
            active: (states.iter())
                .map(|state| RuleSnapshot {
                    rule: rules[state.rule].clone(),
                    rates: state.rates,
                    alert: state.alert,
                    raised: state.raised,
                })
                .collect(),
        }
    }
}
