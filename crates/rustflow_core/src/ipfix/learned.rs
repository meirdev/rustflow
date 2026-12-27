use std::borrow::Cow;
use std::time::{Duration, Instant};

use num_enum::TryFromPrimitive;

use super::{ENTERPRISE_BIT, OptionsTemplate};
use crate::information_element::{ElementId, InformationElement, Registry};
use crate::set::DataSet;
use crate::timed_map::BoundedTimedMap;
use crate::value::Value;

/// The elements an exporter defines itself, in options records (RFC 5610).
#[derive(Debug)]
pub(super) struct LearnedElements {
    definitions: BoundedTimedMap<ElementId, Definition>,
}

#[derive(Debug)]
enum Definition {
    Element(InformationElement),
    /// Defined in two ways, with no telling which one the values follow.
    Conflicting,
}

impl LearnedElements {
    pub(super) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            definitions: BoundedTimedMap::new(capacity, ttl),
        }
    }

    pub(super) fn get(&self, id: ElementId, now: Instant) -> Option<&InformationElement> {
        match self.definitions.get_at(&id, now)? {
            Definition::Element(element) => Some(element),
            Definition::Conflicting => None,
        }
    }

    /// Learns the elements `data_set` defines, if that is what it is for,
    /// leaving out those of `registry`, which may not be redefined.
    pub(super) fn learn(
        &mut self,
        data_set: &DataSet<OptionsTemplate>,
        registry: &Registry,
        now: Instant,
    ) {
        if !is_type_template(&data_set.template) {
            return;
        }
        for record in &data_set.records {
            let Some(element) = type_record_element(&data_set.template, record) else {
                continue;
            };
            if registry.get(element.id).is_some() || element.check().is_err() {
                continue;
            }
            let id = element.id;
            let definition = match self.definitions.get_at(&id, now) {
                Some(Definition::Element(known)) if *known != element => Definition::Conflicting,
                // Not refreshed, so the conflict ends and the element is
                // learned anew.
                Some(Definition::Conflicting) => continue,
                _ => Definition::Element(element),
            };
            // Inserting again also refreshes the expiry, like a resent
            // template.
            self.definitions.insert_at(id, definition, now);
        }
    }
}

fn is_type_template(template: &OptionsTemplate) -> bool {
    let has_scope = |id| template.scope_fields.iter().any(|f| f.element_id() == id);
    has_scope(ElementId::INFORMATION_ELEMENT_ID) && has_scope(ElementId::PRIVATE_ENTERPRISE_NUMBER)
}

fn type_record_element(template: &OptionsTemplate, record: &[Value]) -> Option<InformationElement> {
    let (mut id, mut enterprise, mut data_type) = (None, None, None);
    let (mut semantic, mut unit, mut name, mut description) = (None, None, None, None);
    let (mut range_begin, mut range_end) = (None, None);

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
            ElementId::INFORMATION_ELEMENT_SEMANTICS => semantic = number.and_then(enum_value),
            ElementId::INFORMATION_ELEMENT_UNITS => unit = number.and_then(enum_value),
            ElementId::INFORMATION_ELEMENT_RANGE_BEGIN => range_begin = number,
            ElementId::INFORMATION_ELEMENT_RANGE_END => range_end = number,
            ElementId::INFORMATION_ELEMENT_NAME => name = text(value),
            ElementId::INFORMATION_ELEMENT_DESCRIPTION => description = text(value),
            _ => {}
        }
    }

    let enterprise = enterprise?;
    let id = ElementId::new((enterprise != 0).then_some(enterprise), id?).ok()?;
    Some(InformationElement {
        id,
        name: name.unwrap_or_else(|| Cow::Owned(id.to_string())),
        data_type: data_type?,
        semantic,
        unit,
        range: range_begin.zip(range_end).map(|(begin, end)| begin..=end),
        description,
    })
}

fn enum_value<T: TryFromPrimitive>(number: u64) -> Option<T>
where
    T::Primitive: TryFrom<u64>,
{
    T::try_from_primitive(T::Primitive::try_from(number).ok()?).ok()
}

fn text(value: &Value) -> Option<Cow<'static, str>> {
    match value {
        Value::String(text) => Some(Cow::Owned(text.clone())),
        _ => None,
    }
}
