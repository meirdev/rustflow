use std::time::Instant;

use super::common_properties::DomainProperties;
use super::options::{ExporterOptions, Extent};
use crate::information_element::ElementId;
use crate::netflow_v9::{ScopeField, ScopeType};
use crate::set::Set;
use crate::template::FieldSpecifier;
use crate::value::Value;

pub(super) trait Scope: Sized {
    fn element_id(&self) -> Option<ElementId>;

    /// The domain, and how much of it, that an options record sent in
    /// `domain` is about; `values` are those of its scope fields.
    fn subject(scopes: &[Self], values: &[Value], domain: u32) -> (u32, Extent);
}

impl Scope for FieldSpecifier {
    fn element_id(&self) -> Option<ElementId> {
        Some(FieldSpecifier::element_id(self))
    }

    /// The record can name the domain. If it does not, the one it was sent in
    /// is implied, unless that is 0, which stands for none in particular
    /// (RFC 7011 §3.4.2.1).
    fn subject(scopes: &[Self], values: &[Value], domain: u32) -> (u32, Extent) {
        let domain = scopes
            .iter()
            .zip(values)
            .filter(|(scope, _)| scope.element_id() == ElementId::OBSERVATION_DOMAIN_ID)
            .find_map(|(_, value)| u32::try_from(value.as_u64()?).ok())
            .filter(|&stated| stated != 0)
            .unwrap_or(domain);
        let is_partial = |scope: &Self| {
            matches!(
                scope.element_id(),
                ElementId::INGRESS_INTERFACE
                    | ElementId::EGRESS_INTERFACE
                    | ElementId::LINE_CARD_ID
                    | ElementId::COMMON_PROPERTIES_ID
            )
        };
        let is_exporter = |scope: &Self| {
            matches!(
                scope.element_id(),
                ElementId::OBSERVATION_DOMAIN_ID
                    | ElementId::EXPORTING_PROCESS_ID
                    | ElementId::EXPORTER_IPV4_ADDRESS
                    | ElementId::EXPORTER_IPV6_ADDRESS
            )
        };
        let extent = if scopes.iter().any(is_partial) {
            Extent::Partial
        } else if domain == 0 && scopes.iter().all(is_exporter) {
            Extent::Exporter
        } else {
            Extent::Domain
        };
        (domain, extent)
    }
}

impl Scope for ScopeField {
    fn element_id(&self) -> Option<ElementId> {
        None
    }

    fn subject(scopes: &[Self], _: &[Value], domain: u32) -> (u32, Extent) {
        // A scope this crate does not know may be any part of the domain.
        let is_partial = |scope: &Self| {
            matches!(
                scope.field_type,
                ScopeType::Interface
                    | ScopeType::LineCard
                    | ScopeType::Template
                    | ScopeType::Unassigned(_)
            )
        };
        let extent = if scopes.iter().any(is_partial) {
            Extent::Partial
        } else if (scopes.iter()).any(|scope| scope.field_type == ScopeType::System) {
            Extent::Exporter
        } else {
            Extent::Domain
        };
        (domain, extent)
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

    /// Whether a record may have an element `is_one` holds for: the
    /// template has one, or the records name common properties, which may.
    pub(super) fn may_have(&self, is_one: impl Fn(ElementId) -> bool) -> bool {
        self.common.is_some() || self.fields.iter().any(|field| is_one(field.element_id()))
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Record<'a> {
    set: Records<'a>,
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

/// Visits each element of `fields` with its value and, right after a
/// commonPropertiesId, the elements of the set it names in `common`.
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

/// The records of each data set. Those of a template with a
/// commonPropertiesId take the properties it names from `common`.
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
        // Properties scoped to several IDs at once (RFC 5473 figure 7) are
        // not read.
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
        let scope = template.scope_fields.iter().map(Scope::element_id);
        let option = template
            .option_fields
            .iter()
            .map(|field| Some(field.element_id()));
        let ids = scope.chain(option);
        for record in &data_set.records {
            let (domain, extent) = S::subject(&template.scope_fields, record, domain);
            let fields = ids
                .clone()
                .zip(record)
                .filter_map(|(id, value)| Some((id?, value)));
            options.learn(domain, extent, fields, now);
        }
    }
}
