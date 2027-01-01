mod command;
mod csv;
mod mmdb;

use std::fs::File;
use std::process::Command;
use std::sync::atomic::AtomicBool;

use anyhow::{Result, bail};
use csv::CsvTable;
use mmdb::Mmdb;

use super::Key;
use super::config::{Format, SourceConfig};
use crate::fields::Value;

/// The rows of a table.
pub enum Source {
    Csv(CsvTable),
    Mmdb(Mmdb),
}

impl Source {
    /// Setting `cancel` gives up on a command still running.
    pub fn open(config: &SourceConfig, cancel: &AtomicBool) -> Result<Self> {
        let SourceConfig { path, columns, .. } = config;
        Ok(match &config.format {
            Format::Mmdb => Self::Mmdb(Mmdb::open(path, columns)?),
            Format::Csv { lookup, keys } => Self::Csv(CsvTable::read(
                path,
                File::open(path)?,
                *lookup,
                keys,
                columns,
            )?),
            Format::Command {
                lookup,
                keys,
                timeout,
            } => {
                let output = command::output(Command::new(path), *timeout, cancel)?;
                let table = CsvTable::read(path, output.as_slice(), *lookup, keys, columns)?;
                // A script that ignores a failed step still exits
                // successfully, and would replace a good table with an empty
                // one.
                if table.len() == 0 {
                    bail!("Command printed no rows");
                }
                Self::Csv(table)
            }
        })
    }

    /// Sets `out[output]`, for each `(column, output)` of `fields`, to the
    /// value the row of `key` has in the column. An output is left as it is
    /// when no row matches, or the row has no value in the column.
    pub fn lookup<'a>(
        &'a self,
        key: &[Key],
        fields: &[(usize, usize)],
        out: &mut [Option<Value<'a>>],
    ) {
        match self {
            Self::Csv(table) => table.lookup(key, fields, out),
            Self::Mmdb(table) => table.lookup(key, fields, out),
        }
    }

    /// How many rows it has.
    pub fn len(&self) -> usize {
        match self {
            Self::Csv(table) => table.len(),
            Self::Mmdb(table) => table.len(),
        }
    }
}
