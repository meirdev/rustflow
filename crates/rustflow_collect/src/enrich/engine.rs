use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result, bail};
use arrayvec::ArrayVec;
use log::info;

use crate::enrich::config::{EnrichmentConfig, FieldMapping, MAX_KEYS, parse_enrich_arg};
use crate::enrich::table::Table;
use crate::enrich::table::metrics::TableMetrics;
use crate::enrich::{Key, Source};
use crate::field::{Field, Value};

struct Lookup {
    table: Table,
    groups: Vec<Group>,
}

struct Group {
    /// The positions of the key fields in a flow's row.
    keys: Vec<usize>,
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

    /// Loads the tables of the `--enrich` arguments. Their lookup keys are
    /// the flow's fields and `extra`, the extra fields. Setting `stop` gives
    /// up on a command still running.
    pub fn load(
        args: &[String],
        extra: &[Field],
        metrics: &TableMetrics,
        stop: &AtomicBool,
    ) -> Result<Self> {
        let mut engine = Self::new(metrics.clone());
        for arg in args {
            let config = parse_enrich_arg(arg, extra)
                .with_context(|| format!("Invalid --enrich '{arg}'"))?;
            let source = config.source.path.display().to_string();
            let count = engine
                .add(config, stop)
                .with_context(|| format!("Failed to load enrichment from {source}"))?;
            info!("Loaded {count} rows from {source}");
        }
        Ok(engine)
    }

    /// Loads the table of `config`, and returns how many rows it has.
    /// Setting `stop` gives up on a command still running.
    fn add(&mut self, config: EnrichmentConfig, stop: &AtomicBool) -> Result<usize> {
        let mut groups = Vec::new();
        for FieldMapping { keys, fields } in config.mappings {
            let fields = (fields.into_iter())
                .map(|(column, field)| Ok((column, self.output(field)?)))
                .collect::<Result<_>>()?;
            let keys = keys.iter().map(|key| key.index).collect();
            groups.push(Group { keys, fields });
        }
        let table = Table::new(config.source, &self.metrics, stop)?;
        let loaded = table.len();
        self.lookups.push(Lookup { table, groups });
        Ok(loaded)
    }

    /// The position of `field` among the output fields. Several lookups may
    /// fill one field, when they agree on it.
    fn output(&mut self, field: Field) -> Result<usize> {
        match self.output_fields.iter().position(|f| f.name == field.name) {
            Some(index) if self.output_fields[index] == field => Ok(index),
            Some(_) => bail!(
                "Output field '{}' is given two types or numbers",
                field.name
            ),
            None => {
                self.output_fields.push(field);
                Ok(self.output_fields.len() - 1)
            }
        }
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
    /// Sets `out`, a value for each output field, to what the tables hold
    /// for a flow; `row` has the values of its own and its extra fields.
    pub fn enrich<'a>(&'a self, row: &[Option<Value<'_>>], out: &mut [Option<Value<'a>>]) {
        out.fill(None);
        for (lookup, source) in self.engine.lookups.iter().zip(&self.sources) {
            for group in &lookup.groups {
                // Every key field must be present for the group to match.
                let keys: Option<ArrayVec<Key, MAX_KEYS>> = (group.keys.iter())
                    .map(|&index| row[index].as_ref().and_then(Key::of))
                    .collect();
                if let Some(keys) = keys {
                    source.lookup(&keys, &group.fields, out);
                }
            }
        }
    }
}
