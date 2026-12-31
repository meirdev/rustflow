use std::path::Path;

use anyhow::{Result, bail};
use arrayvec::ArrayVec;
use log::warn;
use maxminddb::{LookupResult, PathElement, Reader};
use serde_json::Value as Json;

use crate::enrich::Key;
use crate::fields::{Kind, Value};

/// How deep in a record a column can be, so that its path is built without
/// allocating for every flow.
const MAX_DEPTH: usize = 8;

/// A MaxMind DB, whose records are decoded as they are looked up.
pub struct Mmdb {
    reader: Reader<Vec<u8>>,
    columns: Vec<Column>,
    networks: usize,
}

struct Column {
    path: Vec<Step>,
    kind: Kind,
    /// Whether the first record that has it holds a string.
    string: bool,
}

/// A part of a column's path: `subdivisions.0.iso_code` is the code of the
/// first subdivision.
enum Step {
    Key(String),
    Index(usize),
}

impl Mmdb {
    pub fn open(file: &Path, names: &[(String, Kind)]) -> Result<Self> {
        let reader = Reader::open_readfile(file)?;
        let mut columns = names
            .iter()
            .map(|(name, kind)| Column::new(name, *kind))
            .collect::<Result<Vec<_>>>()?;

        let mut networks = 0;
        let mut missing: Vec<usize> = (0..columns.len()).collect();
        for record in reader.networks(Default::default())? {
            let record = record?;
            if record.has_data() {
                networks += 1;
                missing.retain(|&column| {
                    let column = &mut columns[column];
                    let value = record.decode_path::<Json>(&column.path());
                    let Ok(Some(value)) = value else { return true };
                    column.string = value.is_string();
                    false
                });
            }
        }
        for column in missing {
            warn!(
                "{}: no record has a column '{}'",
                file.display(),
                names[column].0
            );
        }

        Ok(Self {
            reader,
            columns,
            networks,
        })
    }

    pub fn lookup<'a>(
        &'a self,
        key: &[Key],
        fields: &[(usize, usize)],
        out: &mut [Option<Value<'a>>],
    ) {
        let [Key::Ip(ip)] = key else {
            return;
        };
        let Ok(record) = self.reader.lookup(*ip) else {
            return;
        };
        if !record.has_data() {
            return;
        }
        for &(column, output) in fields {
            if let Some(value) = self.columns[column].decode(&record) {
                out[output] = Some(value);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.networks
    }
}

impl Column {
    fn new(name: &str, kind: Kind) -> Result<Self> {
        let path: Vec<_> = (name.split('.'))
            .map(|part| match part.parse() {
                Ok(index) => Step::Index(index),
                Err(_) => Step::Key(part.to_owned()),
            })
            .collect();
        if path.len() > MAX_DEPTH {
            bail!("Column '{name}' is more than {MAX_DEPTH} levels deep");
        }
        Ok(Self {
            path,
            kind,
            string: false,
        })
    }

    fn path(&self) -> ArrayVec<PathElement<'_>, MAX_DEPTH> {
        let steps = self.path.iter().map(|step| match step {
            Step::Key(key) => PathElement::Key(key),
            Step::Index(index) => PathElement::Index(*index),
        });
        steps.collect()
    }

    /// The value `record` has in the column; `None` when it is not of the
    /// column's kind. Any value has a text form.
    fn decode<'a>(&self, record: &LookupResult<'a, Vec<u8>>) -> Option<Value<'a>> {
        let path = self.path();
        // A string is borrowed from the database, which saves copying it for
        // every flow. Not tried on other values: failing to is slow.
        if self.kind == Kind::Text
            && self.string
            && let Ok(text) = record.decode_path::<&str>(&path)
        {
            return text
                .filter(|text| !text.is_empty())
                .map(|text| Value::Text(text.into()));
        }
        let value: Json = record.decode_path(&path).ok()??;
        Some(match (self.kind, value) {
            (Kind::Text, Json::String(text)) if text.is_empty() => return None,
            (Kind::Text, Json::String(text)) => Value::Text(text.into()),
            (Kind::Text, value) => Value::Text(value.to_string().into()),
            (Kind::Unsigned, value) => Value::Unsigned(value.as_u64()?),
            (Kind::Signed, value) => Value::Signed(value.as_i64()?),
            (Kind::Timestamp, value) => Value::Timestamp(value.as_i64()?),
            (Kind::Float, value) => Value::Float(value.as_f64()?),
            (Kind::Boolean, value) => Value::Boolean(value.as_bool()?),
            // Not the kinds a table column can have.
            (Kind::Address | Kind::Mac | Kind::Octets | Kind::FlowType, _) => return None,
        })
    }
}
