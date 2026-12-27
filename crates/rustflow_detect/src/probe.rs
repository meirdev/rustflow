use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::SyncSender;

use jiff::Timestamp;
use rustflow_core::common_flow::CommonFlow;

use crate::detector::Hit;
use crate::rule::Matching;
use crate::sampling::{Rate, Unrated};
use crate::{Batch, DetectionGone, MAX_LAG, Message, Published};

/// Hits a probe collects before it hands them over, unless their second
/// ends first.
const BATCH_HITS: usize = 4096;

/// Matches flows against the rules in an ingest thread and sends what they
/// hit to the detection thread.
pub struct Probe {
    id: usize,
    published: Arc<Published>,
    /// The version of `matching`.
    version: u64,
    matching: Arc<Matching>,
    tx: SyncSender<Message>,
    /// The rules the flow at hand matches; kept to reuse its memory.
    matched: Vec<u32>,
    /// The hits of the second `now`, not handed over yet.
    hits: Vec<Hit>,
    assumed: u64,
    unscaled: u64,
    unrated: Unrated,
    /// The probe's clock, a Unix second: when its latest datagram arrived.
    now: i64,
}

impl Probe {
    pub(crate) fn new(id: usize, published: Arc<Published>, tx: SyncSender<Message>) -> Self {
        let (version, matching) = published.current();
        Self {
            id,
            published,
            version,
            matching,
            tx,
            matched: Vec::new(),
            hits: Vec::new(),
            assumed: 0,
            unscaled: 0,
            unrated: Unrated::default(),
            now: i64::MIN,
        }
    }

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
        for flow in flows {
            self.count(flow);
        }
        if self.hits.len() >= BATCH_HITS {
            self.send(self.now)?;
        }
        Ok(())
    }

    fn count(&mut self, flow: &CommonFlow) {
        let Matching { matcher, sampling } = &*self.matching;
        self.matched.clear();
        matcher.for_each_match(flow, |rule| self.matched.push(rule));
        if self.matched.is_empty() {
            return;
        }

        let rate = self.unrated.rate_of(sampling, flow, self.now);
        let matches = self.matched.len() as u64;
        match rate {
            Rate::Reported(_) => {}
            Rate::Assumed(_) => self.assumed += matches,
            Rate::Missing => self.unscaled += matches,
        }

        let (bytes, packets) = (rate.scale(flow.bytes), rate.scale(flow.packets));
        self.hits.extend(self.matched.iter().map(|&rule| Hit {
            rule,
            second: self.now,
            bytes,
            packets,
        }));
    }

    /// Moves the clock on while no datagrams arrive.
    pub fn idle(&mut self, now: Timestamp) -> Result<(), DetectionGone> {
        self.tick(now)
    }

    fn tick(&mut self, now: Timestamp) -> Result<(), DetectionGone> {
        let now = now.as_second();
        // A clock a little behind holds still; further back, it was set
        // back, and detection follows it.
        if now > self.now || now + MAX_LAG < self.now {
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
        // These fail only when the detection thread is gone, which
        // `Detection::finish` reports.
        let _ = self.send(self.now);
        let _ = self.tx.send(Message::Left(self.id));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::Rules;

    #[test]
    fn a_probe_reports_detection_gone() {
        let rules = Rules::parse("rules: [{ name: all, threshold: { pps: 1 } }]").unwrap();
        let (tx, _) = mpsc::sync_channel(1);
        let mut probe = Probe::new(0, Arc::new(Published::new(rules.matching)), tx);
        let at = |second| Timestamp::from_second(second).unwrap();
        assert!(probe.observe(at(0), &[]).is_err());
        assert!(probe.idle(at(1)).is_err());
    }
}
