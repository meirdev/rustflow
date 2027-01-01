use std::collections::hash_map::Entry;
use std::hash::Hash;
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;

#[derive(Debug)]
struct TimedEntry<V> {
    value: V,
    refreshed_at: Instant,
}

#[derive(Debug)]
pub struct BoundedTimedMap<K, V> {
    map: FxHashMap<K, TimedEntry<V>>,
    capacity: usize,
    ttl: Duration,
    eviction: usize,
}

impl<V> TimedEntry<V> {
    fn is_live(&self, now: Instant, ttl: Duration) -> bool {
        now.saturating_duration_since(self.refreshed_at) < ttl
    }
}

impl<K: Hash + Eq, V> BoundedTimedMap<K, V> {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            map: FxHashMap::default(),
            capacity,
            ttl,
            eviction: 1,
        }
    }

    /// How many of the oldest entries make room for a new one when the map is
    /// full of live ones.
    pub fn with_eviction(mut self, eviction: usize) -> Self {
        self.eviction = eviction;
        self
    }

    pub fn insert_at(&mut self, key: K, value: V, now: Instant) -> Option<V> {
        if self.capacity == 0 {
            return None;
        }
        self.make_room_for(&key, now);

        let entry = TimedEntry {
            value,
            refreshed_at: now,
        };
        self.map.insert(key, entry).map(|old| old.value)
    }

    pub fn get_at(&self, key: &K, now: Instant) -> Option<&V> {
        self.map
            .get(key)
            .filter(|entry| entry.is_live(now, self.ttl))
            .map(|entry| &entry.value)
    }

    pub fn get_or_insert_with_at(
        &mut self,
        key: K,
        now: Instant,
        default: impl FnOnce() -> V,
    ) -> Option<&mut V> {
        if self.capacity == 0 {
            return None;
        }
        self.make_room_for(&key, now);

        let ttl = self.ttl;
        let entry = match self.map.entry(key) {
            Entry::Occupied(entry) => {
                let entry = entry.into_mut();
                if !entry.is_live(now, ttl) {
                    entry.value = default();
                }
                entry
            }
            Entry::Vacant(entry) => entry.insert(TimedEntry {
                value: default(),
                refreshed_at: now,
            }),
        };
        entry.refreshed_at = now;
        Some(&mut entry.value)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|entry| entry.value)
    }

    fn make_room_for(&mut self, key: &K, now: Instant) {
        if self.map.len() >= self.capacity && !self.map.contains_key(key) {
            self.purge_expired_at(now);
            if self.map.len() >= self.capacity {
                self.evict_oldest();
            }
        }
    }

    fn purge_expired_at(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.map.retain(|_, entry| entry.is_live(now, ttl));
    }

    fn evict_oldest(&mut self) {
        let mut times: Vec<_> = self.map.values().map(|entry| entry.refreshed_at).collect();
        let mut left = self.eviction.min(times.len());
        if left == 0 {
            return;
        }
        let (_, &mut newest_evicted, _) = times.select_nth_unstable(left - 1);
        // Counted, as more entries than that may be from the same moment.
        self.map.retain(|_, entry| {
            let evict = left > 0 && entry.refreshed_at <= newest_evicted;
            left -= usize::from(evict);
            !evict
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_mins(1);

    #[test]
    fn get_respects_ttl() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(4, TTL);
        map.insert_at(1, "a", t0);

        assert_eq!(map.get_at(&1, t0 + Duration::from_secs(59)), Some(&"a"));
        assert_eq!(map.get_at(&1, t0 + TTL), None);
    }

    #[test]
    fn insert_refreshes_ttl_and_returns_previous() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(4, TTL);
        map.insert_at(1, "a", t0);
        assert_eq!(
            map.insert_at(1, "b", t0 + Duration::from_secs(30)),
            Some("a")
        );

        assert_eq!(map.get_at(&1, t0 + Duration::from_secs(80)), Some(&"b"));
    }

    #[test]
    fn full_map_purges_expired_before_evicting() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(2, TTL);
        map.insert_at(1, "old", t0);
        map.insert_at(2, "live", t0 + Duration::from_secs(30));

        // Key 1 has expired by now, so it goes instead of a live entry.
        let now = t0 + Duration::from_secs(70);
        map.insert_at(3, "new", now);
        assert_eq!(map.map.len(), 2);
        assert_eq!(map.get_at(&2, now), Some(&"live"));
        assert_eq!(map.get_at(&3, now), Some(&"new"));
    }

    #[test]
    fn full_map_evicts_the_oldest() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(2, TTL);
        map.insert_at(1, "a", t0);
        map.insert_at(2, "b", t0 + Duration::from_secs(10));

        let now = t0 + Duration::from_secs(20);
        map.insert_at(3, "c", now);
        assert_eq!(map.map.len(), 2);
        assert_eq!(map.get_at(&1, now), None);
        assert_eq!(map.get_at(&2, now), Some(&"b"));
        assert_eq!(map.get_at(&3, now), Some(&"c"));
    }

    #[test]
    fn a_batch_evicts_no_more_than_its_size() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(8, TTL).with_eviction(4);
        for key in 0..8 {
            map.insert_at(key, (), t0);
        }

        map.insert_at(8, (), t0);
        assert_eq!(map.map.len(), 5);
        assert_eq!(map.get_at(&8, t0), Some(&()));
    }

    #[test]
    fn the_longest_ttl_does_not_overflow() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(2, Duration::MAX);
        map.insert_at(1, "a", t0);
        assert_eq!(map.get_at(&1, t0 + TTL), Some(&"a"));
    }

    #[test]
    fn refreshing_existing_key_when_full_evicts_nothing() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(2, TTL);
        map.insert_at(1, "a", t0);
        map.insert_at(2, "b", t0);
        map.insert_at(1, "a2", t0);

        assert_eq!(map.map.len(), 2);
        assert_eq!(map.get_at(&2, t0), Some(&"b"));
    }

    #[test]
    fn zero_capacity_stores_nothing() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(0, TTL);
        assert_eq!(map.insert_at(1, "a", t0), None);
        assert_eq!(map.get_or_insert_with_at(1, t0, || "a"), None);
        assert!(map.map.is_empty());
    }

    #[test]
    fn get_or_insert_keeps_a_live_value_and_refreshes_it() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(4, TTL);
        assert_eq!(map.get_or_insert_with_at(1, t0, || "a"), Some(&mut "a"));

        let later = t0 + Duration::from_secs(30);
        assert_eq!(map.get_or_insert_with_at(1, later, || "b"), Some(&mut "a"));
        assert_eq!(map.get_at(&1, t0 + Duration::from_secs(80)), Some(&"a"));
    }

    #[test]
    fn get_or_insert_replaces_an_expired_value() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(4, TTL);
        map.insert_at(1, "a", t0);

        let now = t0 + TTL;
        assert_eq!(map.get_or_insert_with_at(1, now, || "b"), Some(&mut "b"));
        assert_eq!(map.get_at(&1, now), Some(&"b"));
    }

    #[test]
    fn get_or_insert_makes_room_in_a_full_map() {
        let t0 = Instant::now();
        let mut map = BoundedTimedMap::new(2, TTL);
        map.insert_at(1, "a", t0);
        map.insert_at(2, "b", t0 + Duration::from_secs(10));

        let now = t0 + Duration::from_secs(20);
        assert_eq!(map.get_or_insert_with_at(3, now, || "c"), Some(&mut "c"));
        assert_eq!(map.map.len(), 2);
        assert_eq!(map.get_at(&1, now), None);
        assert_eq!(map.get_at(&2, now), Some(&"b"));
    }
}
