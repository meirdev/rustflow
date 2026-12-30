//! What the output holds: the flow's own fields, then the fields added to
//! it, by extra fields and by enrichment.

use std::collections::HashSet;

use anyhow::{Result, bail};
use rustflow_core::common_flow::CommonFlow;

use crate::field::{Field, Kind, Value};

/// The protobuf field numbers below this are the flow's own fields, now
/// or later.
const FIRST_ADDED_NUMBER: u32 = 1000;
const MAX_NUMBER: u32 = (1 << 29) - 1;
/// Protobuf keeps these for its implementation.
const RESERVED_NUMBERS: std::ops::RangeInclusive<u32> = 19_000..=19_999;

/// Whether each of the flow's fields is written, in the order of
/// `CommonFlow::FIELD_NAMES`.
pub type FlowFields = [bool; CommonFlow::FIELD_NAMES.len()];

const ALL_FLOW_FIELDS: FlowFields = [true; CommonFlow::FIELD_NAMES.len()];

/// A field added to the flow.
#[derive(Debug, Clone)]
pub struct Added {
    pub name: String,
    pub kind: Kind,
    /// Its protobuf field number.
    pub number: u32,
    /// Its position among the added fields, whatever the selection.
    index: usize,
}

impl Added {
    /// The field's value among `values`, a flow's value for each of the
    /// added fields.
    pub fn value<'a, 'v>(&self, values: &'a [Option<Value<'v>>]) -> Option<&'a Value<'v>> {
        values.get(self.index)?.as_ref()
    }
}

#[derive(Debug, Clone)]
pub struct Schema {
    /// The fields of the flow that are written; `None` for all of them.
    selection: Option<FlowFields>,
    added: Vec<Added>,
}

impl Schema {
    /// Every field of the flow, then `fields`, the ones added to it. A
    /// name or a protobuf number may not be used twice; a field without a
    /// number is given the next free one.
    pub fn new(fields: &[Field]) -> Result<Self> {
        let mut taken = HashSet::new();
        for field in fields {
            let Some(number) = field.number else { continue };
            if !(FIRST_ADDED_NUMBER..=MAX_NUMBER).contains(&number) {
                bail!(
                    "Field '{}': number {number} is not between {FIRST_ADDED_NUMBER} and \
                     {MAX_NUMBER}",
                    field.name
                );
            }
            if RESERVED_NUMBERS.contains(&number) {
                bail!(
                    "Field '{}': number {number} is one that protobuf reserves, {} to {}",
                    field.name,
                    RESERVED_NUMBERS.start(),
                    RESERVED_NUMBERS.end()
                );
            }
            if !taken.insert(number) {
                bail!("Field '{}': number {number} is used twice", field.name);
            }
        }

        let mut free = (FIRST_ADDED_NUMBER..=MAX_NUMBER).filter(|n| !RESERVED_NUMBERS.contains(n));
        let mut added: Vec<Added> = Vec::new();
        for (index, field) in fields.iter().enumerate() {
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
                index,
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

    /// Calls `write` with which of the flow's fields are written. When
    /// that is all of them it is given a constant, so that a `write`
    /// which is inlined has its test of each field compiled away; the
    /// tests cost a text encoder a few percent.
    #[inline(always)]
    pub fn with_flow<R>(&self, write: impl FnOnce(&FlowFields) -> R) -> R {
        match &self.selection {
            None => write(&ALL_FLOW_FIELDS),
            Some(selected) => write(selected),
        }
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

    /// The lines that declare the added fields in `rustflow.proto`; an
    /// error for a field whose name protobuf does not allow.
    pub fn proto_lines(&self) -> impl Iterator<Item = Result<String>> {
        self.added.iter().map(
            |Added {
                 name, kind, number, ..
             }| {
                if !is_proto_name(name) {
                    bail!(
                        "Field '{name}': a protobuf field name is letters, digits and \
                         underscores, and does not start with a digit"
                    );
                }
                Ok(format!("optional {} {name} = {number};", kind.proto_type()))
            },
        )
    }
}

fn is_proto_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
