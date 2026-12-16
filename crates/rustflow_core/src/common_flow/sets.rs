use std::time::Instant;

use super::common_properties::DomainProperties;
use super::options::{ExporterOptions, Extent};
use crate::information_element::ElementId;
use crate::netflow_v9::{ScopeField, ScopeType};
use crate::set::Set;
use crate::template::FieldSpecifier;
use crate::value::Value;

pub(super) trait Scope {
    fn element_id(&self) -> Option<ElementId>;

    fn is_partial(&self) -> bool;

    fn is_system(&self) -> bool;
}

impl Scope for FieldSpecifier {
    fn element_id(&self) -> Option<ElementId> {
        Some(FieldSpecifier::element_id(self))
    }

    fn is_partial(&self) -> bool {
        matches!(
            FieldSpecifier::element_id(self),
            ElementId::INGRESS_INTERFACE
                | ElementId::EGRESS_INTERFACE
                | ElementId::LINE_CARD_ID
                | ElementId::COMMON_PROPERTIES_ID
        )
    }

    fn is_system(&self) -> bool {
        false
    }
}

impl Scope for ScopeField {
    fn element_id(&self) -> Option<ElementId> {
        None
    }

    fn is_partial(&self) -> bool {
        // A scope this crate does not know may be any part of the domain.
        matches!(
            self.field_type,
            ScopeType::Interface
                | ScopeType::LineCard
                | ScopeType::Template
                | ScopeType::Unassigned(_)
        )
    }

    fn is_system(&self) -> bool {
        self.field_type == ScopeType::System
    }
}

fn extent<S: Scope>(scopes: &[S]) -> Extent {
    if scopes.iter().any(Scope::is_partial) {
        Extent::Partial
    } else if scopes.iter().any(Scope::is_system) {
        Extent::System
    } else {
        Extent::Domain
    }
}

/// The data records of one set.
#[derive(Debug, Clone, Copy)]
pub(super) struct Records<'a> {
    pub(super) template_id: u16,
    pub(super) fields: &'a [FieldSpecifier],
    rows: &'a [Vec<Value>],
    /// Only where the template has a commonPropertiesId, so that the other
    /// records are not searched for one.
    common: Option<DomainProperties<'a>>,
}

impl<'a> Records<'a> {
    pub(super) fn iter(self) -> impl Iterator<Item = Record<'a>> {
        self.rows.iter().map(move |values| Record {
            set: self,
            values: values.as_slice(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Record<'a> {
    pub(super) set: Records<'a>,
    pub(super) values: &'a [Value],
}

impl<'a> Record<'a> {
    /// Visits the record's elements in order, the common properties it names
    /// right after the ID that names them.
    pub(super) fn visit_elements(&self, visit: impl FnMut(ElementId, &'a Value)) {
        visit_elements(self.set.fields, self.values, self.set.common, visit);
    }

    /// The first value of an element among the common properties the record
    /// names.
    pub(super) fn common_property(&self, id: ElementId) -> Option<&'a Value> {
        let common = self.set.common?;
        (self.set.fields.iter().zip(self.values))
            .filter(|(field, _)| field.element_id() == ElementId::COMMON_PROPERTIES_ID)
            .filter_map(|(_, set)| common.get(set))
            .flatten()
            .find(|(element, _)| *element == id)
            .map(|(_, value)| value)
    }
}

pub(super) fn visit_elements<'a>(
    fields: &[FieldSpecifier],
    values: &'a [Value],
    common: Option<DomainProperties<'a>>,
    mut visit: impl FnMut(ElementId, &'a Value),
) {
    for (field, value) in fields.iter().zip(values) {
        let id = field.element_id();
        visit(id, value);
        if let Some(common) = common
            && id == ElementId::COMMON_PROPERTIES_ID
        {
            for (id, value) in common.get(value).into_iter().flatten() {
                visit(*id, value);
            }
        }
    }
}

pub(super) fn data_sets<'a, S>(
    sets: &'a [Set<S>],
    common: Option<DomainProperties<'a>>,
) -> impl Iterator<Item = Records<'a>> {
    sets.iter().filter_map(Set::as_data).map(move |data_set| {
        let template = &data_set.template;
        Records {
            template_id: template.template_id,
            fields: &template.fields,
            rows: &data_set.records,
            common: common.filter(|_| {
                (template.fields.iter())
                    .any(|field| field.element_id() == ElementId::COMMON_PROPERTIES_ID)
            }),
        }
    })
}

pub(super) fn learn_options<S: Scope>(
    sets: &[Set<S>],
    domain: u32,
    options: &mut ExporterOptions,
    now: Instant,
) {
    for data_set in sets.iter().filter_map(Set::as_options_data) {
        let template = &data_set.template;
        if let [scope] = template.scope_fields.as_slice()
            && scope.element_id() == Some(ElementId::COMMON_PROPERTIES_ID)
        {
            let fields = &template.option_fields;
            for record in &data_set.records {
                if let [id, values @ ..] = record.as_slice() {
                    (options.common_properties).learn(domain, id, fields, values, now);
                }
            }
            continue;
        }
        let extent = extent(&template.scope_fields);
        let scope = template.scope_fields.iter().map(Scope::element_id);
        let option = template
            .option_fields
            .iter()
            .map(|field| Some(field.element_id()));
        let ids = scope.chain(option);
        for record in &data_set.records {
            let fields = ids
                .clone()
                .zip(record)
                .filter_map(|(id, value)| Some((id?, value)));
            options.learn(domain, extent, fields, now);
        }
    }
}
