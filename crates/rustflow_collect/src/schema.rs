//! What the output holds: the flow's own fields, then the fields added to
//! it, by extra fields and by enrichment.

use std::collections::HashSet;

use anyhow::{Result, bail};
use rustflow_core::common_flow::CommonFlow;

use crate::enrich::engine::Snapshot;
use crate::field::{Field, Kind, Value};
use crate::{extra_field, flow_field};

/// The protobuf field numbers below this are the flow's own fields, now
/// or later.
const FIRST_ADDED_NUMBER: u32 = 1000;
const MAX_NUMBER: u32 = (1 << 29) - 1;
/// Protobuf keeps these for its implementation.
const RESERVED_NUMBERS: std::ops::RangeInclusive<u32> = 19_000..=19_999;

/// A field that is written.
#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub kind: Kind,
    /// The bits an unsigned value of it needs: 64, or fewer for the flow's
    /// own narrower fields, which the columnar encoders store in as many.
    pub bits: u8,
    /// Its protobuf field number.
    pub number: u32,
    /// Whether every flow has it.
    pub required: bool,
    /// The position of its value in a [`Row`], which holds the values of
    /// all fields, whatever the selection.
    pub index: usize,
}

/// The default has no columns: for packets, which are not made of fields.
#[derive(Debug, Clone, Default)]
pub struct Schema {
    columns: Vec<Column>,
    /// The kinds of the extra fields.
    extra: Vec<Kind>,
    /// How many fields the enrichment adds.
    enriched: usize,
}

impl Schema {
    /// Every field of the flow, then the ones added to it: the `extra`
    /// fields, then the `enriched`. A name or a protobuf number may not be
    /// used twice; a field without a number is given the next free one.
    pub fn new(extra: &[Field], enriched: &[Field]) -> Result<Self> {
        let added = || extra.iter().chain(enriched);
        let mut taken = HashSet::new();
        for field in added() {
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
        let mut columns = flow_field::columns();
        for field in added() {
            let name = field.name.as_str();
            if columns.iter().any(|column| column.name == name) {
                bail!("Field '{name}' is already the name of a field");
            }
            let number = match field.number {
                Some(number) => number,
                None => free
                    .find(|number| !taken.contains(number))
                    .expect("there are more numbers than fields"),
            };
            columns.push(Column {
                name: field.name.clone(),
                kind: field.kind,
                bits: 64,
                number,
                required: false,
                index: columns.len(),
            });
        }
        Ok(Self {
            columns,
            extra: extra.iter().map(|field| field.kind).collect(),
            enriched: enriched.len(),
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
        let mut columns = self.columns.clone();
        columns.retain(|column| listed.contains(column.name.as_str()));
        Ok(Self {
            columns,
            extra: self.extra.clone(),
            enriched: self.enriched,
        })
    }

    /// A row for the flows of this schema, with no values yet.
    pub fn row(&self) -> Row<'_> {
        Row {
            values: vec![None; flow_field::COUNT + self.extra.len() + self.enriched],
            extra: &self.extra,
        }
    }

    /// In the order they are written.
    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    /// The names of the columns.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.columns.iter().map(|column| column.name.as_str())
    }

    /// The lines that declare the added fields in `rustflow.proto`; an
    /// error for a field whose name protobuf does not allow.
    pub fn proto_lines(&self) -> impl Iterator<Item = Result<String>> {
        let added = (self.columns.iter()).filter(|column| column.number >= FIRST_ADDED_NUMBER);
        added.map(
            |Column {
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

/// The values of a flow's fields: the flow's own first, then the extra
/// fields', then the enrichment's.
pub struct Row<'a> {
    values: Vec<Option<Value<'a>>>,
    /// The kinds of the extra fields.
    extra: &'a [Kind],
}

impl<'a> Row<'a> {
    /// The fields a row has the values of before enrichment, in its order:
    /// the ones a table can be looked up by.
    pub fn known_fields(extra: &[Field]) -> Vec<(String, Kind)> {
        let own = flow_field::columns();
        let own = own.into_iter().map(|column| (column.name, column.kind));
        let extra = extra.iter().map(|field| (field.name.clone(), field.kind));
        own.chain(extra).collect()
    }

    /// Sets the values to those of `flow`, and to what `tables` hold for it.
    pub fn fill(&mut self, flow: &'a CommonFlow, tables: &'a Snapshot<'_>) {
        let (known, enriched) = self
            .values
            .split_at_mut(flow_field::COUNT + self.extra.len());
        let (own, extra) = known
            .split_first_chunk_mut()
            .expect("the flow's own fields are first");
        flow_field::read(flow, own);
        extra_field::read(flow, self.extra, extra);
        tables.enrich(known, enriched);
    }

    /// The values, each at the `index` of its column.
    pub fn values(&self) -> &[Option<Value<'a>>] {
        &self.values
    }
}

fn is_proto_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
