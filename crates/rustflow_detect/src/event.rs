use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use jiff::Timestamp;
use serde::Serialize;

use crate::Threshold;
use crate::config::Values;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Rates {
    pub bps: u64,
    pub pps: u64,
    pub fps: u64,
}

impl Rates {
    pub(crate) fn max(self, other: Self) -> Self {
        Self {
            bps: self.bps.max(other.bps),
            pps: self.pps.max(other.pps),
            fps: self.fps.max(other.fps),
        }
    }
}

impl fmt::Display for Rates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { bps, pps, fps } = self;
        write!(f, "{bps} bps, {pps} pps, {fps} fps")
    }
}

/// What every event of an alert tells about it. All but `id` and `start`
/// are its rule's, as of the event.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct AlertInfo {
    pub id: String,
    pub rule: String,
    pub labels: BTreeMap<String, String>,
    /// The rule's `match`, as the rules file gives it.
    pub r#match: BTreeMap<String, Values>,
    pub threshold: Threshold,
    /// Start of the first window over the threshold.
    pub start: Timestamp,
}

/// What a rule's alert tells its receivers. Times are when flows arrived,
/// as in `time_received_ns`.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum Event {
    /// The rule's rate has been at or over its threshold for `raise`
    /// seconds.
    Raised {
        #[serde(flatten)]
        alert: AlertInfo,
        /// The second the alert was raised at.
        detected: Timestamp,
        /// The highest rates of those `raise` seconds.
        rates: Rates,
        exceeded: BTreeSet<&'static str>,
    },
    /// A raised alert has reached a threshold it had not reached before.
    Updated {
        #[serde(flatten)]
        alert: AlertInfo,
        detected: Timestamp,
        /// The rates of the window that reached it.
        rates: Rates,
        /// Every threshold reached since the alert started.
        exceeded: BTreeSet<&'static str>,
    },
    /// The rate has stayed under the threshold for `clear` seconds, or the
    /// rule is gone.
    Cleared {
        #[serde(flatten)]
        alert: AlertInfo,
        /// End of the last window over the threshold.
        end: Timestamp,
        detected: Timestamp,
        peak: Rates,
        /// Every threshold reached while the alert was raised.
        exceeded: BTreeSet<&'static str>,
    },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Raised {
                alert,
                rates,
                exceeded,
                ..
            } => write!(
                f,
                "Alert {} raised: {rates}; over {}",
                alert.id,
                names(exceeded)
            ),
            Self::Updated {
                alert,
                rates,
                exceeded,
                ..
            } => write!(
                f,
                "Alert {} now over {}: {rates}",
                alert.id,
                names(exceeded)
            ),
            Self::Cleared {
                alert, end, peak, ..
            } => write!(f, "Alert {} cleared, ended {end}: peak {peak}", alert.id),
        }
    }
}

pub(crate) fn names(exceeded: &BTreeSet<&str>) -> String {
    Vec::from_iter(exceeded.iter().copied()).join(", ")
}
