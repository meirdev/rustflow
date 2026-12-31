use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

use log::warn;

use super::{ExactTable, PrefixTable, Row, Source};
use crate::enrich::config::CsvLookup;
use crate::enrich::key::Key;
use crate::enrich::{Error, Result};
use crate::field::{Kind, Value};

/// The error is what is wrong with a cell; the caller adds the line.
type CellResult<T> = std::result::Result<T, String>;

/// Reads a table from `input`, the CSV of the file or command `name`.
pub fn open(
    name: &Path,
    input: impl Read,
    key_columns: &[String],
    lookup: &CsvLookup,
    columns: &[(String, Kind)],
) -> Result<Box<dyn Source>> {
    Ok(match lookup {
        CsvLookup::Exact(key_kinds) => {
            let mut table = ExactTable::default();
            read(name, input, key_columns, columns, |keys, row| {
                let keys = keys.iter().zip(key_columns).zip(key_kinds);
                let key = keys
                    .map(|((cell, column), kind)| {
                        let key = value_of(cell, *kind).as_ref().and_then(Key::of);
                        key.ok_or_else(|| wrong_cell(cell, column, describe(*kind)))
                    })
                    .collect::<CellResult<_>>()?;
                Ok(table.insert(key, row))
            })?;
            Box::new(table)
        }
        CsvLookup::Prefix => {
            let mut table = PrefixTable::default();
            read(name, input, key_columns, columns, |keys, row| {
                let net = keys[0].parse().map_err(|_| {
                    wrong_cell(keys[0], &key_columns[0], "a prefix like 192.0.2.0/24")
                })?;
                Ok(table.insert(net, row))
            })?;
            Box::new(table)
        }
    })
}

/// Calls `insert` with the key cells, in `key_columns` order, and the row of
/// every record. It returns whether they replaced an earlier record's.
fn read(
    name: &Path,
    input: impl Read,
    key_columns: &[String],
    columns: &[(String, Kind)],
    mut insert: impl FnMut(&[&str], Row) -> CellResult<bool>,
) -> Result<()> {
    let mut reader = ::csv::Reader::from_reader(input);

    let headers: Vec<_> = reader
        .headers()?
        .iter()
        .map(str::trim)
        .map(str::to_owned)
        .collect();

    let mut seen = HashSet::new();
    if headers.iter().any(|h| h.is_empty() || !seen.insert(h)) {
        return Err(Error::Data(
            "CSV headers must be nonempty and unique".into(),
        ));
    }

    let key_indexes = key_columns
        .iter()
        .map(|column| {
            headers
                .iter()
                .position(|h| h == column)
                .ok_or_else(|| Error::Data(format!("CSV key column '{column}' not found")))
        })
        .collect::<Result<Vec<_>>>()?;

    let column_indexes = columns
        .iter()
        .map(|(column, kind)| {
            let index = headers
                .iter()
                .position(|h| h == column)
                .ok_or_else(|| Error::Data(format!("CSV field column '{column}' not found")))?;
            Ok((index, column, *kind))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut repeated = 0;
    let mut first_repeated = None;

    for result in reader.records() {
        let record = result?;
        let line = record.position().map_or(0, |position| position.line());
        let at_line = |error: String| Error::Data(format!("line {line}: {error}"));

        let cell = |i: usize| record.get(i).unwrap_or_default().trim();

        let keys: Vec<_> = key_indexes.iter().map(|&i| cell(i)).collect();
        if keys.iter().any(|key| key.is_empty()) {
            return Err(at_line("empty key".into()));
        }

        let values = column_indexes
            .iter()
            .map(|&(i, column, kind)| match cell(i) {
                "" => Ok(None),
                value => value_of(value, kind)
                    .map(Some)
                    .ok_or_else(|| wrong_cell(value, column, describe(kind))),
            })
            .collect::<CellResult<Row>>()
            .map_err(at_line)?;

        if insert(&keys, values).map_err(at_line)? {
            repeated += 1;
            first_repeated.get_or_insert_with(|| (keys.join(","), line));
        }
    }

    if let Some((key, line)) = first_repeated {
        warn!(
            "{}: rows that replaced an earlier one with the same key: {repeated}, the first on \
             line {line} ('{key}')",
            name.display()
        );
    }

    Ok(())
}

fn wrong_cell(cell: &str, column: &str, expected: &str) -> String {
    format!("'{cell}' in column '{column}' is not {expected}")
}

fn describe(kind: Kind) -> &'static str {
    match kind {
        Kind::Unsigned => "an unsigned number",
        Kind::Signed => "a signed number",
        Kind::Float => "a number",
        Kind::Boolean => "true or false",
        Kind::Timestamp => "a time in nanoseconds",
        Kind::Address => "an IP address",
        _ => "of a type a CSV column can have",
    }
}

/// A cell as a column of `kind` holds it; `None` when it is not of that
/// kind, or the kind is not one a table column can have.
fn value_of(cell: &str, kind: Kind) -> Option<Value<'static>> {
    Some(match kind {
        Kind::Unsigned => Value::Unsigned(cell.parse().ok()?),
        Kind::Signed => Value::Signed(cell.parse().ok()?),
        Kind::Float => Value::Float(cell.parse().ok()?),
        Kind::Boolean => Value::Boolean(cell.parse().ok()?),
        Kind::Timestamp => Value::Timestamp(cell.parse().ok()?),
        Kind::Text => Value::Text(cell.to_owned().into()),
        Kind::Address => Value::Address(cell.parse().ok()?),
        Kind::Mac
        | Kind::Octets
        | Kind::Unsigned8
        | Kind::Unsigned16
        | Kind::Unsigned32
        | Kind::FlowType => return None,
    })
}
