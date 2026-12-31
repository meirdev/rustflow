//! `--enrich`: fields added to a flow from tables, looked up by its other
//! fields.

mod config;
mod metrics;
mod source;
mod table;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result};
use arrayvec::ArrayVec;
use log::info;
pub use metrics::TableMetrics;
use source::Source;
use table::Table;

use crate::field::{Field, Kind, Value};
use crate::schema::Row;

/// The most fields that together form a key.
const MAX_KEYS: usize = 4;

/// A field's value, to look up a row by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Ip(IpAddr),
    Number(u64),
}

impl Key {
    /// Whether the values of `kind` are keys.
    fn accepts(kind: Kind) -> bool {
        matches!(kind, Kind::Address | Kind::Unsigned)
    }

    fn of(value: &Value<'_>) -> Option<Self> {
        match *value {
            Value::Address(address) => Some(Self::Ip(address)),
            Value::Unsigned(number) => Some(Self::Number(number)),
            _ => None,
        }
    }
}

/// One lookup in a table. A table can have several, such as one by the
/// source address of a flow and one by the destination.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Group {
    /// The fields that together form the key, by their position in a flow's
    /// [`Row`].
    keys: Vec<usize>,
    /// A column of the table, and the output its values go to, by their
    /// positions.
    fields: Vec<(usize, usize)>,
}

/// The tables of the `--enrich` arguments, and the fields they fill.
pub struct Enrichment {
    tables: Vec<Table>,
    outputs: Vec<Field>,
}

impl Enrichment {
    /// The lookup keys are the flow's fields and `extra`, the extra fields.
    /// Setting `stop` gives up on a command still running.
    pub fn load(
        args: &[String],
        extra: &[Field],
        metrics: &TableMetrics,
        stop: &AtomicBool,
    ) -> Result<Self> {
        let known = Row::known_fields(extra);
        let (mut tables, mut outputs) = (Vec::new(), Vec::new());
        for arg in args {
            let config = config::parse(arg, &known, &mut outputs)
                .with_context(|| format!("Invalid --enrich '{arg}'"))?;
            let source = config.source.path.display().to_string();
            let table = Table::load(config, metrics, stop)
                .with_context(|| format!("Failed to load enrichment from {source}"))?;
            info!("Loaded {} rows from {source}", table.source().len());
            tables.push(table);
        }
        Ok(Self { tables, outputs })
    }

    pub fn outputs(&self) -> &[Field] {
        &self.outputs
    }

    /// The tables as they are now. Taking them once per chunk keeps the
    /// per-flow path free of locks; a reload shows up on the next chunk.
    pub fn snapshot(&self) -> Snapshot<'_> {
        let tables = self.tables.iter();
        Snapshot(tables.map(|t| (t.groups.as_slice(), t.source())).collect())
    }
}

pub struct Snapshot<'a>(Vec<(&'a [Group], Arc<Source>)>);

impl Snapshot<'_> {
    /// Sets `out`, a value for each output, to what the tables hold for a
    /// flow; `known` has the values of its own and its extra fields.
    pub fn enrich<'a>(&'a self, known: &[Option<Value<'_>>], out: &mut [Option<Value<'a>>]) {
        out.fill(None);
        for (groups, source) in &self.0 {
            for group in *groups {
                // Every key field must be present for the group to match.
                let keys: Option<ArrayVec<Key, MAX_KEYS>> = (group.keys.iter())
                    .map(|&index| known[index].as_ref().and_then(Key::of))
                    .collect();
                if let Some(keys) = keys {
                    source.lookup(&keys, &group.fields, out);
                }
            }
        }
    }
}
