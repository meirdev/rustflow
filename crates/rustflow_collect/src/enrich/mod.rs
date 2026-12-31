//! `--enrich`: fields added to a flow from tables, looked up by its other
//! fields.

pub mod config;
pub mod engine;
pub mod key;
pub mod source;
pub mod table;

pub use config::{SourceConfig, parse_enrich_arg};
pub use engine::EnrichmentEngine;
pub use key::Key;
pub use source::Source;
pub use table::metrics::TableMetrics;
