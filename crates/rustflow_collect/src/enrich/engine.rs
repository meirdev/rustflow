use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use arrayvec::ArrayVec;
use rustflow_core::common_flow::CommonFlow;

use crate::enrich::config::{EnrichmentConfig, LookupKey, MAX_KEYS};
use crate::enrich::table::Table;
use crate::enrich::table::metrics::TableMetrics;
use crate::enrich::{Error, Key, Result, Source};
use crate::field::{Field, Value};

struct Lookup {
    table: Table,
    groups: Vec<Group>,
}

struct Group {
    keys: Vec<LookupKey>,
    /// Source column to output field index.
    fields: Vec<(usize, usize)>,
}

pub struct EnrichmentEngine {
    lookups: Vec<Lookup>,
    output_fields: Vec<Field>,
    metrics: TableMetrics,
}

impl EnrichmentEngine {
    pub fn new(metrics: TableMetrics) -> Self {
        Self {
            lookups: Vec::new(),
            output_fields: Vec::new(),
            metrics,
        }
    }

    /// Loads the table of `config`, and returns how many rows it has.
    /// Setting `stop` gives up on a command still running.
    pub fn add(&mut self, config: EnrichmentConfig, stop: &AtomicBool) -> Result<usize> {
        let columns = config.source.columns();
        let mut groups: Vec<Group> = Vec::new();
        for mapping in &config.mappings {
            let field = mapping.output.clone();
            let output = match self.output_fields.iter().position(|f| f.name == field.name) {
                // Several lookups may fill one field, when they agree on it.
                Some(index) if self.output_fields[index] == field => index,
                Some(_) => {
                    return Err(Error::Config(format!(
                        "Output field '{}' is given two types or numbers",
                        field.name
                    )));
                }
                None => {
                    self.output_fields.push(field);
                    self.output_fields.len() - 1
                }
            };
            let column = columns
                .iter()
                .position(|(c, _)| *c == mapping.source_column)
                .expect("mapping columns are the source columns");
            // Only with the group before it: when two groups fill one field,
            // the later one is to win.
            match groups.last_mut() {
                Some(group) if group.keys == mapping.keys => group.fields.push((column, output)),
                _ => groups.push(Group {
                    keys: mapping.keys.clone(),
                    fields: vec![(column, output)],
                }),
            }
        }
        let table = Table::new(config.source, &self.metrics, stop)?;
        let loaded = table.len();
        self.lookups.push(Lookup { table, groups });
        Ok(loaded)
    }

    pub fn output_fields(&self) -> &[Field] {
        &self.output_fields
    }

    /// Pins the current version of every table. Taking one per chunk
    /// keeps the per-flow path free of locks; a reload shows up on the
    /// next chunk.
    pub fn snapshot(&self) -> Snapshot<'_> {
        Snapshot {
            engine: self,
            sources: self.lookups.iter().map(|l| l.table.snapshot()).collect(),
        }
    }
}

/// The tables as they were when the snapshot was taken.
pub struct Snapshot<'a> {
    engine: &'a EnrichmentEngine,
    sources: Vec<Arc<dyn Source>>,
}

impl Snapshot<'_> {
    /// Sets `out` to what the tables hold for `flow`, a value for each
    /// output field; `extra` are the values of the flow's extra fields.
    pub fn enrich<'a>(
        &'a self,
        flow: &CommonFlow,
        extra: &[Option<Value<'_>>],
        out: &mut [Option<Value<'a>>],
    ) {
        out.fill(None);
        for (lookup, source) in self.engine.lookups.iter().zip(&self.sources) {
            for group in &lookup.groups {
                // Every key field must be present for the group to match.
                let keys: Option<ArrayVec<Key, MAX_KEYS>> =
                    (group.keys.iter().map(|key| key.extract(flow, extra))).collect();
                if let Some(keys) = keys {
                    source.lookup(&keys, &group.fields, out);
                }
            }
        }
    }
}
