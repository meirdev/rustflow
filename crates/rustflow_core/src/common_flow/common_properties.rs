use std::time::{Duration, Instant};

use super::sets::visit_elements;
use crate::information_element::ElementId;
use crate::template::FieldSpecifier;
use crate::timed_map::BoundedTimedMap;
use crate::value::Value;

/// The most sets kept for an exporter. One more replaces the set that
/// expires soonest.
const CAPACITY: usize = 4096;

/// The most elements kept of a set of common properties, with those of the
/// sets it names. Sets that name each other in a circle, which RFC 5473
/// §7.2 forbids, would otherwise grow each time they are sent.
const MAX_ELEMENTS: usize = 128;

type Elements = [(ElementId, Value)];

/// The sets of common properties an exporter defines, which its data records
/// then name instead of repeating them (RFC 5473).
#[derive(Debug)]
pub(super) struct CommonProperties {
    sets: BoundedTimedMap<(u32, u64), Box<Elements>>,
}

impl CommonProperties {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            sets: BoundedTimedMap::new(CAPACITY, ttl),
        }
    }

    /// Learns from a record scoped to a commonPropertiesId, `id`. One with
    /// no fields withdraws the set (§5).
    pub(super) fn learn(
        &mut self,
        domain: u32,
        id: &Value,
        fields: &[FieldSpecifier],
        values: &[Value],
        now: Instant,
    ) {
        let Some(id) = id.as_u64() else {
            return;
        };
        if fields.is_empty() {
            self.sets.remove(&(domain, id));
            return;
        }
        let mut elements = Vec::new();
        visit_elements(
            fields,
            values,
            Some(self.of_domain(domain, now)),
            |id, value| {
                if elements.len() < MAX_ELEMENTS {
                    elements.push((id, value.clone()));
                }
            },
        );
        self.sets.insert_at((domain, id), elements.into(), now);
    }

    pub(super) fn of_domain(&self, domain: u32, now: Instant) -> DomainProperties<'_> {
        DomainProperties {
            properties: self,
            domain,
            now,
        }
    }
}

/// The common properties of one observation domain.
#[derive(Debug, Clone, Copy)]
pub(super) struct DomainProperties<'a> {
    properties: &'a CommonProperties,
    domain: u32,
    now: Instant,
}

impl<'a> DomainProperties<'a> {
    /// The set that a commonPropertiesId names, if it is known.
    pub(super) fn get(&self, id: &Value) -> Option<&'a Elements> {
        self.properties
            .sets
            .get_at(&(self.domain, id.as_u64()?), self.now)
            .map(|elements| &**elements)
    }
}
