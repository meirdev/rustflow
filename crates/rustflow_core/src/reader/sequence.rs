use std::collections::VecDeque;
use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::timed_map::BoundedTimedMap;

const MAX_STREAMS: usize = 16_384;
const STREAM_TTL: Duration = Duration::from_mins(30);

/// How far behind a datagram may be and still count as late. Further back,
/// the exporter is taken to have restarted its count.
const LATE_WINDOW: u32 = 1024;

/// How many gaps a stream remembers. A datagram from an older one recovers
/// nothing.
const MAX_GAPS: usize = 32;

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
    /// order, or twice. It carries `recovered` of what an earlier
    /// [`Gap`](Self::Gap) reported missing and is still missing: a datagram
    /// delivered twice recovers nothing.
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
    /// What gaps reported missing and no late datagram has brought yet, each
    /// as its first number and how many follow it.
    gaps: VecDeque<(u32, u32)>,
}

impl Stream {
    fn lose(&mut self, first: u32, count: u32) {
        if self.gaps.len() == MAX_GAPS {
            self.gaps.pop_front();
        }
        self.gaps.push_back((first, count));
    }

    /// How many of the `count` numbers from `first` were missing, which
    /// they no longer are.
    fn recover(&mut self, first: u32, count: u32) -> u32 {
        let within = |&(start, length): &(u32, u32)| first.wrapping_sub(start) < length;
        let Some((start, length)) =
            (self.gaps.iter().position(within)).and_then(|gap| self.gaps.remove(gap))
        else {
            return 0;
        };
        let before = first.wrapping_sub(start);
        let recovered = count.min(length - before);
        let after = length - before - recovered;
        if before > 0 {
            self.lose(start, before);
        }
        if after > 0 {
            self.lose(first.wrapping_add(recovered), after);
        }
        recovered
    }
}

impl<K: Hash + Eq + Clone> Default for Sequences<K> {
    fn default() -> Self {
        Self {
            streams: BoundedTimedMap::new(MAX_STREAMS, STREAM_TTL),
        }
    }
}

impl<K: Hash + Eq + Clone> Sequences<K> {
    /// `step` is how far the datagram moves its stream's number on, `None`
    /// when that cannot be told.
    pub(super) fn observe(
        &mut self,
        stream: K,
        number: u32,
        step: Option<u32>,
        now: Instant,
    ) -> Sequence {
        let Some(stream) = (self.streams).get_or_insert_with_at(stream, now, Stream::default)
        else {
            return Sequence::Unknown;
        };
        let sequence = match stream.expected {
            None => Sequence::Unknown,
            Some(expected) => compare(number, expected),
        };
        let sequence = match sequence {
            Sequence::Gap { missing } => {
                stream.lose(number.wrapping_sub(missing), missing);
                sequence
            }
            Sequence::Late { .. } => Sequence::Late {
                recovered: stream.recover(number, step.unwrap_or(0)),
            },
            Sequence::Restarted => {
                stream.gaps.clear();
                sequence
            }
            Sequence::Unknown | Sequence::InOrder => sequence,
        };
        // A late datagram says nothing new about what comes next.
        if !matches!(sequence, Sequence::Late { .. }) {
            stream.expected = step.map(|step| number.wrapping_add(step));
        }
        sequence
    }
}

/// The numbers wrap at 2^32, so a number is ahead of the expected one when
/// it is less than half the range past it. What a late datagram recovers is
/// for the stream to say.
fn compare(number: u32, expected: u32) -> Sequence {
    let ahead = number.wrapping_sub(expected);
    let behind = expected.wrapping_sub(number);
    if ahead == 0 {
        Sequence::InOrder
    } else if ahead <= u32::MAX / 2 {
        Sequence::Gap { missing: ahead }
    } else if behind <= LATE_WINDOW {
        Sequence::Late { recovered: 0 }
    } else {
        Sequence::Restarted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(datagrams: &[(u32, Option<u32>)]) -> Vec<Sequence> {
        let now = Instant::now();
        let mut sequences = Sequences::default();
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
    fn a_datagram_delivered_twice_recovers_nothing_of_another_gap() {
        assert_eq!(
            observe(&[
                (0, Some(10)),
                (10, Some(10)),
                (40, Some(10)),
                (10, Some(10)),
                (30, Some(10)),
                (20, Some(10)),
                (20, Some(10)),
            ]),
            [
                Sequence::Unknown,
                Sequence::InOrder,
                Sequence::Gap { missing: 20 },
                Sequence::Late { recovered: 0 },
                Sequence::Late { recovered: 10 },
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
        let mut sequences = Sequences::default();
        sequences.observe("a", 0, Some(1), now);
        sequences.observe("b", 50, Some(1), now);
        assert_eq!(sequences.observe("a", 1, Some(1), now), Sequence::InOrder);
        assert_eq!(sequences.observe("b", 51, Some(1), now), Sequence::InOrder);
    }
}
