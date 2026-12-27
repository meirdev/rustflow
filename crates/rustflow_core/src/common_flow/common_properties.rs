use std::time::{Duration, Instant};

use crate::information_element::ElementId;
use crate::template::FieldSpecifier;
use crate::timed_map::BoundedTimedMap;
use crate::value::{Value, natural_length};

/// The most sets kept for an exporter. One more replaces the set that
/// expires soonest.
const CAPACITY: usize = 4096;

/// The most elements kept of a set of common properties, and the most a
/// record takes from one commonPropertiesId, with those of the sets that
/// the set names in turn.
const MAX_ELEMENTS: usize = 128;

/// How many sets deep a set that names another is followed. Sets that name
/// each other in a circle, which RFC 5473 §7.2 forbids, would otherwise
/// never end.
const MAX_DEPTH: usize = 8;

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
        for (field, value) in fields.iter().zip(values) {
            if elements.len() < MAX_ELEMENTS
                && let Some(length) = natural_length(value)
                && octets + length <= MAX_OCTETS
            {
                octets += length;
                elements.push((field.element_id(), value.clone()));
            }
        }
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
    /// Visits the elements of the set that a commonPropertiesId names and,
    /// right after each ID among them, those of the set it names in turn.
    /// A set is looked up when it is named, so that one defined again or
    /// withdrawn changes the sets that name it too.
    pub(super) fn visit(&self, id: &Value, mut visit: impl FnMut(ElementId, &'a Value)) {
        let mut left = MAX_ELEMENTS;
        self.visit_set(id, MAX_DEPTH, &mut left, &mut visit);
    }

    fn visit_set<F: FnMut(ElementId, &'a Value)>(
        &self,
        id: &Value,
        depth: usize,
        left: &mut usize,
        visit: &mut F,
    ) {
        for (element, value) in self.get(id).into_iter().flatten() {
            if *left == 0 {
                return;
            }
            *left -= 1;
            visit(*element, value);
            if *element == ElementId::COMMON_PROPERTIES_ID && depth > 1 {
                self.visit_set(value, depth - 1, left, visit);
            }
        }
    }

    fn get(&self, id: &Value) -> Option<&'a Elements> {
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

    fn visited(properties: &CommonProperties, id: u64, now: Instant) -> Vec<Value> {
        let mut values = Vec::new();
        properties
            .of_domain(1, now)
            .visit(&Value::Unsigned64(id), |_, value| {
                values.push(value.clone())
            });
        values
    }

    #[test]
    fn sets_in_a_circle_end() {
        let now = Instant::now();
        let (set, port) = (field(137), field(11));
        let (a, b) = (Value::Unsigned64(1), Value::Unsigned64(2));
        let (in_a, in_b) = (Value::Unsigned16(80), Value::Unsigned16(443));
        let mut properties = CommonProperties::new(Duration::from_secs(60));
        properties.learn(1, &a, &[set, port], &[b.clone(), in_a.clone()], now);
        properties.learn(1, &b, &[set, port], &[a.clone(), in_b.clone()], now);

        let values = visited(&properties, 1, now);
        assert_eq!(values.len(), 2 * MAX_DEPTH);
        assert!(values.contains(&in_a) && values.contains(&in_b));
    }

    #[test]
    fn a_record_takes_so_many_elements_from_one_id() {
        let now = Instant::now();
        let (set, port) = (field(137), field(11));
        let many = MAX_OCTETS / 8;
        let mut properties = CommonProperties::new(Duration::from_secs(60));
        properties.learn(
            1,
            &Value::Unsigned64(1),
            &vec![set; many],
            &vec![Value::Unsigned64(2); many],
            now,
        );
        properties.learn(
            1,
            &Value::Unsigned64(2),
            &[port, port],
            &[Value::Unsigned16(80), Value::Unsigned16(443)],
            now,
        );
        assert_eq!(visited(&properties, 1, now).len(), MAX_ELEMENTS);
    }
}
