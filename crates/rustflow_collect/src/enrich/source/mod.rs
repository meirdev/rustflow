pub mod command;
pub mod csv;
pub mod exact;
pub mod mmdb;
pub mod prefix;

use std::fs::File;
use std::process::Command;
use std::sync::atomic::AtomicBool;

pub use exact::ExactTable;
pub use mmdb::MmdbSource;
pub use prefix::PrefixTable;

use crate::enrich::config::{Origin, SourceConfig, SourceFormat};
use crate::enrich::key::Key;
use crate::enrich::{Error, Result};
use crate::field::Value;

/// What a table holds for a key: a value for each of its columns, or
/// `None` where the row has none.
pub type Row = Box<[Option<Value<'static>>]>;

/// Sets `out[output]`, for each `(column, output)` of `fields`, to the
/// value `row` has in the column, where it has one.
fn copy<'a>(row: &'a Row, fields: &[(usize, usize)], out: &mut [Option<Value<'a>>]) {
    for &(column, output) in fields {
        if let Some(value) = &row[column] {
            out[output] = Some(value.borrowed());
        }
    }
}

pub trait Source: Send + Sync {
    /// Sets `out[output]`, for each `(column, output)` of `fields`, to
    /// the value the row of `key` has in the column. An output is left as
    /// it is when no row matches, or the row has no value in the column.
    fn lookup<'a>(&'a self, key: &[Key], fields: &[(usize, usize)], out: &mut [Option<Value<'a>>]);

    fn len(&self) -> usize;
}

/// Loads the source. Setting `cancel` gives up on a command still running.
pub fn open(config: &SourceConfig, cancel: &AtomicBool) -> Result<Box<dyn Source>> {
    load(config, cancel).map_err(|error| Error::Load {
        path: config.source().to_owned(),
        error: Box::new(error),
    })
}

fn load(config: &SourceConfig, cancel: &AtomicBool) -> Result<Box<dyn Source>> {
    let columns = config.columns();

    match (config.format(), config.origin()) {
        (
            SourceFormat::Csv {
                key_columns,
                lookup,
            },
            Origin::File(path),
        ) => csv::open(File::open(path)?, key_columns, lookup, columns),
        (
            SourceFormat::Csv {
                key_columns,
                lookup,
            },
            Origin::Command { program, timeout },
        ) => command::read(Command::new(program), *timeout, cancel, |output| {
            let source = csv::open(output, key_columns, lookup, columns)?;
            // A script that ignores a failed step still exits successfully,
            // and would replace a good table with an empty one.
            if source.len() == 0 {
                return Err(Error::Data("Command printed no rows".into()));
            }
            Ok(source)
        }),
        (SourceFormat::Mmdb, Origin::File(path)) => Ok(Box::new(MmdbSource::open(path, columns)?)),
        (SourceFormat::Mmdb, Origin::Command { .. }) => {
            Err(Error::Config("A command supports only CSV".into()))
        }
    }
}
