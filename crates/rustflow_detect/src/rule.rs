use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use rustflow_core::common_flow::CommonFlow;
use serde::Serialize;

use crate::config;
use crate::matcher::Matcher;
use crate::sampling::Sampling;
use crate::values::Values;

/// Rates at or over which a rule's alert is raised; any one is enough.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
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

/// How to tell what most of a rule's traffic has in common, for its alert.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SignatureSettings {
    /// The percentage of the traffic a signature has to carry.
    pub share: u8,
    /// The most patterns a signature is made of.
    pub top: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub name: String,
    /// Names and values the rule's alerts and metrics carry.
    pub labels: BTreeMap<String, String>,
    /// The rule's `match`, as the rules file gives it, for its alerts.
    pub(crate) r#match: BTreeMap<String, Values>,
    pub threshold: Threshold,
    pub timing: Timing,
    /// `None` for alerts without a signature.
    pub signature: Option<SignatureSettings>,
}

/// The rules of a rules file.
pub struct Rules {
    pub(crate) rules: Vec<Rule>,
    pub(crate) matching: Matching,
}

/// The part of the rules the probes work by.
pub(crate) struct Matching {
    pub matcher: Matcher,
    pub sampling: Sampling,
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

    /// Calls `each` with the index of every rule `flow` matches. Only for the
    /// benchmark: a [`crate::Probe`] goes to the matcher itself.
    pub fn for_each_match(&self, flow: &CommonFlow, mut each: impl FnMut(usize)) {
        let matcher = &self.matching.matcher;
        matcher.for_each_match(flow, |rule| each(rule as usize));
    }
}
