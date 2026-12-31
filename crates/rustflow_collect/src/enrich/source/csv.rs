use std::collections::HashSet;
use std::io::Read;

use super::{ExactTable, PrefixTable, Row, Source};
use crate::enrich::config::CsvLookup;
use crate::enrich::key::{Key, parse_prefix};
use crate::enrich::{Error, Result};
use crate::field::{Kind, Value};

pub fn open(
    input: impl Read,
    key_columns: &[String],
    lookup: &CsvLookup,
    columns: &[(String, Kind)],
) -> Result<Box<dyn Source>> {
    Ok(match lookup {
        CsvLookup::Exact(key_kinds) => {
            let mut table = ExactTable::default();
            read(input, key_columns, columns, |keys, row| {
                let key = keys
                    .iter()
                    .zip(key_kinds)
                    .map(|(key, kind)| Key::parse(*kind, key))
                    .collect::<Result<_>>()?;
                table.insert(key, row);
                Ok(())
            })?;
            Box::new(table)
        }
        CsvLookup::Prefix => {
            let mut table = PrefixTable::default();
            read(input, key_columns, columns, |keys, row| {
                table.insert(parse_prefix(keys[0])?, row);
                Ok(())
            })?;
            Box::new(table)
        }
    })
}

/// Calls `emit` with the key cells, in `key_columns` order, and the row of
/// every record.
fn read(
    input: impl Read,
    key_columns: &[String],
    columns: &[(String, Kind)],
    mut emit: impl FnMut(&[&str], Row) -> Result<()>,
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

    for (index, result) in reader.records().enumerate() {
        let record = result?;

        let cell = |i: usize| record.get(i).unwrap_or_default().trim();

        let keys: Vec<_> = key_indexes.iter().map(|&i| cell(i)).collect();
        if keys.iter().any(|key| key.is_empty()) {
            return Err(Error::Data(format!(
                "Empty CSV key at record {}",
                index + 1
            )));
        }

        let values = column_indexes
            .iter()
            .map(|&(i, column, kind)| match cell(i) {
                "" => Ok(None),
                value => value_of(value, kind).map(Some).ok_or_else(|| {
                    Error::Data(format!(
                        "'{value}' in CSV column '{column}' at record {} is not of the \
                         column's type",
                        index + 1
                    ))
                }),
            })
            .collect::<Result<Row>>()?;

        emit(&keys, values)?;
    }

    Ok(())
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
        Kind::Address
        | Kind::Mac
        | Kind::Octets
        | Kind::Unsigned8
        | Kind::Unsigned16
        | Kind::Unsigned32
        | Kind::FlowType => return None,
    })
}
