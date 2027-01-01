use jiff::Timestamp;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

use crate::metrics::register;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TableLabel {
    source: String,
}

pub struct TableMetrics {
    loaded_rows: Family<TableLabel, Gauge>,
    last_load: Family<TableLabel, Gauge>,
    loads: Family<TableLabel, Counter>,
    reload_failures: Family<TableLabel, Counter>,
}

impl TableMetrics {
    pub fn new(registry: &mut Registry) -> Self {
        Self {
            loaded_rows: register(
                registry,
                "enrichment_loaded_rows",
                "Number of rows currently loaded from an enrichment source",
            ),
            last_load: register(
                registry,
                "enrichment_last_reload_timestamp_seconds",
                "Unix timestamp of the latest successful enrichment load",
            ),
            loads: register(
                registry,
                "enrichment_loads",
                "Number of successful enrichment loads",
            ),
            reload_failures: register(
                registry,
                "enrichment_reload_failures",
                "Number of failed enrichment reloads",
            ),
        }
    }

    pub fn for_source(&self, source: &str) -> SourceMetrics {
        let label = TableLabel {
            source: source.to_owned(),
        };
        SourceMetrics {
            loaded_rows: self.loaded_rows.get_or_create_owned(&label),
            last_load: self.last_load.get_or_create_owned(&label),
            loads: self.loads.get_or_create_owned(&label),
            reload_failures: self.reload_failures.get_or_create_owned(&label),
        }
    }
}

/// The metrics of one source.
pub struct SourceMetrics {
    loaded_rows: Gauge,
    last_load: Gauge,
    loads: Counter,
    pub reload_failures: Counter,
}

impl SourceMetrics {
    pub fn loaded(&self, rows: usize) {
        self.loaded_rows.set(rows as i64);
        self.last_load.set(Timestamp::now().as_second());
        self.loads.inc();
    }
}
