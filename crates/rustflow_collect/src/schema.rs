//! What the output holds: the flow's own fields, then the fields added to
//! it, by extra fields and by enrichment.

use std::collections::HashSet;

use anyhow::{Result, bail};
use rustflow_core::common_flow::CommonFlow;

use crate::field::{Field, Kind, Scalar, Value};

/// The protobuf field numbers below this are the flow's own fields, now
/// or later.
const FIRST_ADDED_NUMBER: u32 = 1000;
const MAX_NUMBER: u32 = (1 << 29) - 1;
/// Protobuf keeps these for its implementation.
const RESERVED_NUMBERS: std::ops::RangeInclusive<u32> = 19_000..=19_999;

/// Whether each of the flow's fields is written, in the order of
/// `CommonFlow::FIELD_NAMES`.
pub type FlowFields = [bool; CommonFlow::FIELD_NAMES.len()];

pub const ALL_FLOW_FIELDS: FlowFields = [true; CommonFlow::FIELD_NAMES.len()];

/// A field added to the flow.
#[derive(Debug, Clone)]
pub struct Added {
    pub name: String,
    pub kind: Kind,
    /// Its protobuf field number.
    pub number: u32,
    source: Source,
}

#[derive(Debug, Clone, Copy)]
enum Source {
    /// A value of `CommonFlow::extra`, by its position.
    Extra(usize),
    /// A value the enrichment looked up, by its position in the row.
    Lookup(usize),
}

impl Added {
    /// The field's value for `flow`, if it has one; `enriched` is the row
    /// the enrichment looked up for it.
    pub fn value<'a>(
        &self,
        flow: &'a CommonFlow,
        enriched: &'a [Option<Value>],
    ) -> Option<Scalar<'a>> {
        match self.source {
            Source::Extra(index) => {
                Scalar::of_record(flow.extra().get(index)?.as_ref()?, self.kind)
            }
            Source::Lookup(index) => enriched.get(index)?.as_ref().map(Scalar::of_table),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Schema {
    /// The fields of the flow that are written; `None` for all of them.
    selection: Option<FlowFields>,
    added: Vec<Added>,
}

impl Schema {
    /// Every field of the flow, then `extra`, the fields of
    /// `CommonFlow::extra`, then `enriched`, the fields of the enrichment's
    /// row. A name or a protobuf number may not be used twice; a field
    /// without a number is given the next free one.
    pub fn new(extra: &[Field], enriched: &[Field]) -> Result<Self> {
        let extra = extra.iter().enumerate().map(|(i, f)| (Source::Extra(i), f));
        let enriched = (enriched.iter().enumerate()).map(|(i, f)| (Source::Lookup(i), f));
        let fields: Vec<_> = extra.chain(enriched).collect();

        let mut taken = HashSet::new();
        for (_, field) in &fields {
            let Some(number) = field.number else { continue };
            if !(FIRST_ADDED_NUMBER..=MAX_NUMBER).contains(&number)
                || RESERVED_NUMBERS.contains(&number)
            {
                bail!(
                    "Field '{}': number {number} is not between {FIRST_ADDED_NUMBER} and \
                     {MAX_NUMBER}, or is one of the reserved {RESERVED_NUMBERS:?}",
                    field.name
                );
            }
            if !taken.insert(number) {
                bail!("Field '{}': number {number} is used twice", field.name);
            }
        }

        let mut free = (FIRST_ADDED_NUMBER..=MAX_NUMBER).filter(|n| !RESERVED_NUMBERS.contains(n));
        let mut added: Vec<Added> = Vec::new();
        for (source, field) in fields {
            let name = field.name.as_str();
            if CommonFlow::FIELD_NAMES.contains(&name) || added.iter().any(|a| a.name == name) {
                bail!("Field '{name}' is already the name of a field");
            }
            let number = match field.number {
                Some(number) => number,
                None => free
                    .find(|number| !taken.contains(number))
                    .expect("there are more numbers than fields"),
            };
            added.push(Added {
                name: field.name.clone(),
                kind: field.kind,
                number,
                source,
            });
        }
        Ok(Self {
            selection: None,
            added,
        })
    }

    /// The schema of only the fields `names` list. They keep the order
    /// they have here, whatever the order of the list.
    pub fn select(&self, names: &[String]) -> Result<Self> {
        let mut listed = HashSet::new();
        for name in names {
            if !self.names().any(|known| known == name) {
                bail!("Unknown field '{name}'");
            }
            if !listed.insert(name.as_str()) {
                bail!("Field '{name}' is selected twice");
            }
        }
        let mut flow = *self.flow();
        for (written, name) in flow.iter_mut().zip(CommonFlow::FIELD_NAMES) {
            *written &= listed.contains(name);
        }
        let added = self.added.iter();
        Ok(Self {
            selection: Some(flow),
            added: added
                .filter(|added| listed.contains(added.name.as_str()))
                .cloned()
                .collect(),
        })
    }

    /// Which of the flow's fields are written.
    pub fn flow(&self) -> &FlowFields {
        self.selection.as_ref().unwrap_or(&ALL_FLOW_FIELDS)
    }

    /// The same, as `None` when it is all of them. An encoder that then
    /// gives the function writing its flow fields [`ALL_FLOW_FIELDS`], a
    /// constant, has the function's test of each field compiled away;
    /// the tests cost a text encoder a few percent.
    pub fn selection(&self) -> Option<&FlowFields> {
        self.selection.as_ref()
    }

    pub fn added(&self) -> &[Added] {
        &self.added
    }

    /// The names of the fields, in the order they are written.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        let flow = (self.flow().iter().zip(CommonFlow::FIELD_NAMES))
            .filter_map(|(written, name)| written.then_some(*name));
        flow.chain(self.added.iter().map(|added| added.name.as_str()))
    }

    /// The lines that declare the added fields in `rustflow.proto`.
    pub fn proto_lines(&self) -> impl Iterator<Item = String> {
        self.added.iter().map(
            |Added {
                 name, kind, number, ..
             }| { format!("optional {} {name} = {number};", kind.proto_type()) },
        )
    }
}

#[cfg(test)]
mod tests {
    use rustflow_core::common_flow::FlowType;
    use rustflow_core::value;

    use super::*;

    fn field(name: &str, kind: Kind, number: Option<u32>) -> Field {
        Field {
            name: name.into(),
            kind,
            number,
        }
    }

    fn vrf_and_site() -> Schema {
        Schema::new(
            &[field("vrf", Kind::U64, None)],
            &[field("site", Kind::Text, None)],
        )
        .unwrap()
    }

    #[test]
    fn the_fields_are_the_flow_then_the_added_ones() {
        let schema = vrf_and_site();
        let names: Vec<_> = schema.names().collect();
        let flow_fields = CommonFlow::FIELD_NAMES.len();
        assert_eq!(names[..flow_fields], *CommonFlow::FIELD_NAMES);
        assert_eq!(names[flow_fields..], ["vrf", "site"]);
    }

    #[test]
    fn a_selection_is_the_listed_fields_in_the_order_of_the_schema() {
        let schema = vrf_and_site();
        let select = |names: &[&str]| {
            let names: Vec<_> = names.iter().map(|name| name.to_string()).collect();
            schema.select(&names)
        };

        let selected = select(&["site", "bytes", "flow_type"]).unwrap();
        assert_eq!(
            selected.names().collect::<Vec<_>>(),
            ["flow_type", "bytes", "site"]
        );
        // The number of a field does not depend on the selection.
        assert_eq!(
            selected.proto_lines().collect::<Vec<_>>(),
            ["optional string site = 1001;"]
        );

        assert!(select(&["no_such_field"]).is_err());
        assert!(select(&["bytes", "bytes"]).is_err());
    }

    #[test]
    fn a_field_cannot_reuse_a_name() {
        let text = |name| field(name, Kind::Text, None);
        assert!(Schema::new(&[text("src_addr")], &[]).is_err());
        assert!(Schema::new(&[text("a"), text("a")], &[]).is_err());
        assert!(Schema::new(&[text("site")], &[text("site")]).is_err());
    }

    #[test]
    fn numbers_are_the_given_ones_then_the_next_free() {
        let schema = Schema::new(
            &[
                field("a", Kind::U64, None),
                field("b", Kind::Text, Some(1000)),
            ],
            &[field("c", Kind::F64, None)],
        )
        .unwrap();

        let lines: Vec<_> = schema.proto_lines().collect();
        assert_eq!(
            lines,
            [
                "optional uint64 a = 1001;",
                "optional string b = 1000;",
                "optional double c = 1002;",
            ]
        );
    }

    #[test]
    fn a_number_must_be_free_and_allowed() {
        let numbered = |a, b| {
            Schema::new(
                &[
                    field("a", Kind::Text, Some(a)),
                    field("b", Kind::Text, Some(b)),
                ],
                &[],
            )
        };
        assert!(numbered(1000, 1001).is_ok());
        assert!(numbered(1000, 1000).is_err());
        assert!(numbered(38, 1000).is_err());
        assert!(numbered(19_500, 1000).is_err());
        assert!(numbered(1 << 29, 1000).is_err());
    }

    #[test]
    fn an_added_value_comes_from_the_record_or_the_lookup() {
        let schema = vrf_and_site();
        let mut flow = CommonFlow::new(FlowType::Ipfix, 5, [192, 0, 2, 1].into(), 0);
        flow.set_extra(vec![Some(value::Value::Unsigned32(7))]);
        let enriched = vec![Some(Value::Text("lab".into()))];

        let [vrf, site] = schema.added() else {
            panic!("two added fields");
        };
        assert_eq!(vrf.value(&flow, &enriched), Some(Scalar::Unsigned(7)));
        assert_eq!(site.value(&flow, &enriched), Some(Scalar::String("lab")));
        assert_eq!(site.value(&flow, &[None]), None);
    }
}
