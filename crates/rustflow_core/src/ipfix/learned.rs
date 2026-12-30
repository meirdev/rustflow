use std::time::{Duration, Instant};

use num_enum::TryFromPrimitive;

use super::parser::DomainId;
use super::{ENTERPRISE_BIT, OptionsTemplate};
use crate::information_element::{DataType, ElementId, Registry, Semantic};
use crate::set::DataSet;
use crate::timed_map::BoundedTimedMap;
use crate::value::Value;

/// The elements an exporter defines itself, in options records, each for
/// the observation domain the record was sent in (RFC 5610 §3.9).
#[derive(Debug)]
pub(super) struct LearnedElements {
    definitions: BoundedTimedMap<(DomainId, ElementId), Definition>,
}

/// What a type record says about how to read an element. Records that differ
/// in the rest, such as the element's name, do not conflict (RFC 5610 §3.9).
#[derive(Debug, PartialEq)]
enum Definition {
    Type {
        data_type: DataType,
        semantic: Option<Semantic>,
    },
    /// Defined in two ways, with no telling which one the values follow.
    Conflicting,
}

impl LearnedElements {
    pub(super) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            definitions: BoundedTimedMap::new(capacity, ttl),
        }
    }

    pub(super) fn data_type(
        &self,
        domain: DomainId,
        id: ElementId,
        now: Instant,
    ) -> Option<DataType> {
        match *self.definitions.get_at(&(domain, id), now)? {
            Definition::Type { data_type, .. } => Some(data_type),
            Definition::Conflicting => None,
        }
    }

    /// Learns the elements `data_set` defines, if that is what it is for,
    /// leaving out those of `registry`, which may not be redefined.
    pub(super) fn learn(
        &mut self,
        domain: DomainId,
        data_set: &DataSet<OptionsTemplate>,
        registry: &Registry,
        now: Instant,
    ) {
        if !is_type_template(&data_set.template) {
            return;
        }
        for record in &data_set.records {
            let Some((id, definition)) = parse_type_record(&data_set.template, record) else {
                continue;
            };
            if registry.get(id).is_some() {
                continue;
            }
            let key = (domain, id);
            let definition = match self.definitions.get_at(&key, now) {
                // Not refreshed, so the conflict ends and the element is
                // learned anew.
                Some(Definition::Conflicting) => continue,
                Some(known) if *known != definition => Definition::Conflicting,
                _ => definition,
            };
            // Inserting again also refreshes the expiry, like a resent
            // template.
            self.definitions.insert_at(key, definition, now);
        }
    }
}

fn is_type_template(template: &OptionsTemplate) -> bool {
    let has_scope = |id| template.scope_fields.iter().any(|f| f.element_id() == id);
    has_scope(ElementId::INFORMATION_ELEMENT_ID) && has_scope(ElementId::PRIVATE_ENTERPRISE_NUMBER)
}

/// `None` for a record that does not define an element, or gives it a
/// semantic its type cannot have, which is to be ignored (RFC 5610 §3.10).
fn parse_type_record(
    template: &OptionsTemplate,
    record: &[Value],
) -> Option<(ElementId, Definition)> {
    let (mut id, mut enterprise, mut data_type, mut semantic) = (None, None, None, None);
    let fields = template.scope_fields.iter().chain(&template.option_fields);
    for (field, value) in fields.zip(record) {
        let number = value.as_u64();
        match field.element_id() {
            // The Enterprise bit is ignored; the enterprise is in
            // privateEnterpriseNumber (RFC 5610 §3.8).
            ElementId::INFORMATION_ELEMENT_ID => {
                id = number
                    .and_then(|n| u16::try_from(n).ok())
                    .map(|n| n & !ENTERPRISE_BIT);
            }
            ElementId::PRIVATE_ENTERPRISE_NUMBER => {
                enterprise = number.and_then(|n| u32::try_from(n).ok());
            }
            ElementId::INFORMATION_ELEMENT_DATA_TYPE => data_type = number.and_then(enum_value),
            ElementId::INFORMATION_ELEMENT_SEMANTICS => {
                semantic = Some(Semantic::from(u8::try_from(number?).ok()?));
            }
            _ => {}
        }
    }

    let (enterprise, data_type): (_, DataType) = (enterprise?, data_type?);
    let id = ElementId::new((enterprise != 0).then_some(enterprise), id?).ok()?;
    semantic
        .is_none_or(|semantic| data_type.supports_semantic(semantic))
        .then_some((
            id,
            Definition::Type {
                data_type,
                semantic,
            },
        ))
}

fn enum_value<T: TryFromPrimitive>(number: u64) -> Option<T>
where
    T::Primitive: TryFrom<u64>,
{
    T::try_from_primitive(T::Primitive::try_from(number).ok()?).ok()
}
