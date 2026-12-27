use std::time::Instant;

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

/// Each data set's records with their template's ID and fields.
pub(super) fn data_sets<S>(
    sets: &[Set<S>],
) -> impl Iterator<Item = (u16, &[FieldSpecifier], &[Vec<Value>])> {
    sets.iter().filter_map(Set::as_data).map(|data_set| {
        let template = &data_set.template;
        (
            template.template_id,
            template.fields.as_slice(),
            data_set.records.as_slice(),
        )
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
