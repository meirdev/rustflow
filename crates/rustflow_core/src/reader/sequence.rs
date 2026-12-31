use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::timed_map::BoundedTimedMap;

/// The most that is taken for lost. A number further ahead is that of an
/// exporter that restarted, often from zero and so around the wrap at 2^32.
const MAX_MISSING: u32 = 1 << 24;

/// How many datagrams behind one may be and still count as late. Further
/// back, the exporter is taken to have restarted its count.
const LATE_DATAGRAMS: u32 = 64;

/// Where a datagram's sequence number stands against the one its stream
/// was due to send next.
///
/// A stream is what an exporter numbers on its own: a NetFlow v5 engine, a
/// NetFlow v9 source ID, an IPFIX observation domain or an sFlow sub-agent.
/// What the numbers count depends on the protocol, and so does the unit of
/// [`Gap::missing`](Self::Gap) and [`Late::recovered`](Self::Late): flows
/// for NetFlow v5, data records (options data included) for IPFIX, and
/// datagrams for NetFlow v9 and sFlow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Sequence {
    /// There is nothing to compare with: the stream's first datagram, or
    /// one after an IPFIX message with an undecoded set, whose records
    /// cannot be counted.
    #[default]
    Unknown,
    InOrder,
    /// The numbers skipped ahead: this much was lost, or is still on its
    /// way and will show up as [`Late`](Self::Late).
    Gap {
        missing: u32,
    },
    /// A datagram from before the latest one: UDP delivered it out of
    /// order. It carries `recovered` of what earlier [`Gap`](Self::Gap)s
    /// reported missing, and never more than is still missing. One delivered
    /// twice is not told apart, and may recover what is really lost.
    Late {
        recovered: u32,
    },
    /// The numbers started over, as after a restart of the exporter.
    Restarted,
}

/// Where each stream stands.
#[derive(Debug)]
pub(super) struct Sequences<K> {
    streams: BoundedTimedMap<K, Stream>,
}

#[derive(Debug, Default)]
struct Stream {
    /// The sequence number due next, where known.
    expected: Option<u32>,
    /// How much gaps reported missing and no late datagram has brought yet.
    missing: u32,
    /// The furthest one datagram moved the number on. It turns a distance in
    /// numbers, which may count records, into one in datagrams.
    largest_step: u32,
}

impl Stream {
    fn observe(&mut self, number: u32, step: Option<u32>) -> Sequence {
        self.largest_step = self.largest_step.max(step.unwrap_or(0));
        let sequence = self.compare(number, step);
        match sequence {
            // It says nothing new about what comes next.
            Sequence::Late { recovered } => {
                self.missing -= recovered;
                return sequence;
            }
            Sequence::Gap { missing } => self.missing = self.missing.saturating_add(missing),
            Sequence::Restarted => self.missing = 0,
            Sequence::Unknown | Sequence::InOrder => {}
        }
        self.expected = step.map(|step| number.wrapping_add(step));
        sequence
    }

    fn compare(&self, number: u32, step: Option<u32>) -> Sequence {
        let Some(expected) = self.expected else {
            return Sequence::Unknown;
        };
        // The numbers wrap at 2^32, and so do the distances.
        let ahead = number.wrapping_sub(expected);
        let behind = expected.wrapping_sub(number);

        if ahead == 0 {
            Sequence::InOrder
        } else if ahead <= MAX_MISSING {
            Sequence::Gap { missing: ahead }
        } else if behind <= LATE_DATAGRAMS.saturating_mul(self.largest_step.max(1)) {
            Sequence::Late {
                recovered: step.unwrap_or(0).min(self.missing),
            }
        } else {
            Sequence::Restarted
        }
    }
}

impl<K: Hash + Eq + Clone> Sequences<K> {
    /// Follows `capacity` streams at most, each for `ttl` after its last
    /// datagram.
    pub(super) fn new(capacity: usize, ttl: Duration) -> Self {
        // A sixteenth of the streams, the oldest, make room for a new one.
        // Finding them means looking at every stream, too slow to do for
        // each datagram of an exporter that sends every one from another
        // port.
        let eviction = capacity.div_ceil(16);
        Self {
            streams: BoundedTimedMap::new(capacity, ttl).with_eviction(eviction),
        }
    }

    /// `step` is how far the datagram moves its stream's number on, `None`
    /// when that cannot be told.
    pub(super) fn observe(
        &mut self,
        stream: K,
        number: u32,
        step: Option<u32>,
        now: Instant,
    ) -> Sequence {
        (self.streams)
            .get_or_insert_with_at(stream, now, Stream::default)
            .map_or(Sequence::Unknown, |stream| stream.observe(number, step))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(datagrams: &[(u32, Option<u32>)]) -> Vec<Sequence> {
        let now = Instant::now();
        let mut sequences = Sequences::new(8, Duration::from_mins(30));
        datagrams
            .iter()
            .map(|&(number, step)| sequences.observe((), number, step, now))
            .collect()
    }

    #[test]
    fn datagrams_in_order_follow_each_other_by_their_step() {
        assert_eq!(
            observe(&[
                (100, Some(30)),
                (130, Some(0)),
                (130, Some(5)),
                (135, Some(1))
            ]),
            [
                Sequence::Unknown,
                Sequence::InOrder,
                Sequence::InOrder,
                Sequence::InOrder
            ]
        );
    }

    #[test]
    fn a_swapped_pair_is_a_gap_and_then_its_recovery() {
        assert_eq!(
            observe(&[
                (0, Some(10)),
                (20, Some(10)),
                (10, Some(10)),
                (30, Some(10))
            ]),
            [
                Sequence::Unknown,
                Sequence::Gap { missing: 10 },
                Sequence::Late { recovered: 10 },
                Sequence::InOrder
            ]
        );
    }

    #[test]
    fn a_late_datagram_recovers_no_more_than_is_missing() {
        assert_eq!(
            observe(&[
                (0, Some(10)),
                (10, Some(10)),
                (10, Some(10)),
                (30, Some(10)),
                (20, Some(10)),
                (20, Some(10)),
            ]),
            [
                Sequence::Unknown,
                Sequence::InOrder,
                Sequence::Late { recovered: 0 },
                Sequence::Gap { missing: 10 },
                Sequence::Late { recovered: 10 },
                Sequence::Late { recovered: 0 },
            ]
        );
    }

    #[test]
    fn the_numbers_wrap() {
        assert_eq!(
            observe(&[(u32::MAX - 1, Some(1)), (1, Some(1)), (u32::MAX, Some(1))]),
            [
                Sequence::Unknown,
                Sequence::Gap { missing: 2 },
                Sequence::Late { recovered: 1 }
            ]
        );
    }

    #[test]
    fn a_number_far_behind_is_a_restart() {
        assert_eq!(
            observe(&[(1_000_000, Some(1)), (0, Some(1)), (1, Some(1))]),
            [Sequence::Unknown, Sequence::Restarted, Sequence::InOrder]
        );
    }

    #[test]
    fn an_unknown_step_leaves_the_next_datagram_unjudged() {
        assert_eq!(
            observe(&[(0, Some(10)), (10, None), (500, Some(10)), (510, Some(10))]),
            [
                Sequence::Unknown,
                Sequence::InOrder,
                Sequence::Unknown,
                Sequence::InOrder
            ]
        );
    }

    #[test]
    fn streams_are_counted_apart() {
        let now = Instant::now();
        let mut sequences = Sequences::new(8, Duration::from_mins(30));
        sequences.observe("a", 0, Some(1), now);
        sequences.observe("b", 50, Some(1), now);
        assert_eq!(sequences.observe("a", 1, Some(1), now), Sequence::InOrder);
        assert_eq!(sequences.observe("b", 51, Some(1), now), Sequence::InOrder);
    }
}
