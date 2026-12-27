use std::time::{Duration, Instant};

use super::sets::visit_elements;
use crate::information_element::ElementId;
use crate::template::FieldSpecifier;
use crate::timed_map::BoundedTimedMap;
use crate::value::{Value, natural_length};

/// The most sets kept for an exporter. One more replaces the set that
/// expires soonest.
const CAPACITY: usize = 4096;

/// The most elements kept of a set of common properties, with those of the
/// sets it names. Sets that name each other in a circle, which RFC 5473
/// §7.2 forbids, would otherwise grow each time they are sent.
const MAX_ELEMENTS: usize = 128;

/// The most octets kept of the values of a set, so that an exporter cannot
/// fill the memory with large ones. A value that does not fit is left out,
/// and so is a list, which has no length to count.
const MAX_OCTETS: usize = 1024;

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
        let mut octets = 0;
        visit_elements(
            fields,
            values,
            Some(self.of_domain(domain, now)),
            |id, value| {
                if elements.len() < MAX_ELEMENTS
                    && let Some(length) = natural_length(value)
                    && octets + length <= MAX_OCTETS
                {
                    octets += length;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn field(information_element_id: u16) -> FieldSpecifier {
        FieldSpecifier {
            information_element_id,
            field_length: 65535,
            enterprise_number: None,
        }
    }

    #[test]
    fn a_value_that_does_not_fit_is_left_out() {
        let now = Instant::now();
        let id = Value::Unsigned64(7);
        let (section, port) = (field(313), field(11));
        let large = Value::OctetArray(vec![0; MAX_OCTETS - 2]);
        let values = [
            large.clone(),
            Value::OctetArray(vec![0; 3]),
            Value::Unsigned16(443),
        ];
        let mut properties = CommonProperties::new(Duration::from_secs(60));
        properties.learn(1, &id, &[section, section, port], &values, now);
        assert_eq!(
            properties.of_domain(1, now).get(&id).unwrap(),
            [
                (section.element_id(), large),
                (port.element_id(), Value::Unsigned16(443))
            ]
        );
    }
}
