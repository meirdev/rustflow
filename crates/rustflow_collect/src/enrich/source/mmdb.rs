use std::fmt;
use std::path::Path;

use arrayvec::ArrayVec;
use log::warn;
use maxminddb::{PathElement, Reader};
use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value as Json;

use super::Source;
use crate::enrich::key::Key;
use crate::enrich::{Error, Result};
use crate::field::{Kind, Value};

/// How deep in a record a column can be, so that its path is built without
/// allocating for every flow.
const MAX_DEPTH: usize = 8;

/// A part of a column's path: `subdivisions.0.iso_code` is the code of the
/// first subdivision.
enum Step {
    Key(String),
    Index(usize),
}

impl Step {
    fn parse(part: &str) -> Self {
        match part.parse() {
            Ok(index) => Self::Index(index),
            Err(_) => Self::Key(part.to_owned()),
        }
    }
}

fn path(steps: &[Step]) -> ArrayVec<PathElement<'_>, MAX_DEPTH> {
    let steps = steps.iter().map(|step| match step {
        Step::Key(key) => PathElement::Key(key),
        Step::Index(index) => PathElement::Index(*index),
    });
    steps.collect()
}

pub struct MmdbSource {
    reader: Reader<Vec<u8>>,
    /// The path of each column in a record, and the kind of its values.
    columns: Vec<(Vec<Step>, Kind)>,
    networks: usize,
}

impl MmdbSource {
    pub fn open(file: &Path, names: &[(String, Kind)]) -> Result<Self> {
        let reader = Reader::open_readfile(file)?;

        let columns = names
            .iter()
            .map(|(column, kind)| {
                let path: Vec<_> = column.split('.').map(Step::parse).collect();
                if path.len() > MAX_DEPTH {
                    return Err(Error::Config(format!(
                        "Column '{column}' is more than {MAX_DEPTH} levels deep"
                    )));
                }
                Ok((path, *kind))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut networks = 0;
        let mut missing: Vec<usize> = (0..columns.len()).collect();
        for result in reader.networks(Default::default())? {
            let result = result?;
            if result.has_data() {
                networks += 1;
                missing.retain(|&column| {
                    let value = result.decode_path::<IgnoredAny>(&path(&columns[column].0));
                    !matches!(value, Ok(Some(_)))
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
}

impl Source for MmdbSource {
    fn lookup<'a>(&'a self, key: &[Key], fields: &[(usize, usize)], out: &mut [Option<Value<'a>>]) {
        let [Key::Ip(ip)] = key else {
            return;
        };
        let Ok(result) = self.reader.lookup(*ip) else {
            return;
        };
        if !result.has_data() {
            return;
        }

        for &(column, output) in fields {
            let (steps, kind) = &self.columns[column];
            let cell = result.decode_path::<Cell>(&path(steps)).ok().flatten();
            if let Some(value) = cell.and_then(|cell| value_of(cell, *kind)) {
                out[output] = Some(value);
            }
        }
    }

    fn len(&self) -> usize {
        self.networks
    }
}

/// A database value. Text is borrowed from the database, which saves
/// copying it for every flow.
enum Cell<'a> {
    Text(&'a str),
    Other(Json),
}

impl<'de> Deserialize<'de> for Cell<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(CellVisitor)
    }
}

struct CellVisitor;

impl<'de> Visitor<'de> for CellVisitor {
    type Value = Cell<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a database value")
    }

    fn visit_borrowed_str<E>(self, text: &'de str) -> std::result::Result<Self::Value, E> {
        Ok(Cell::Text(text))
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(Cell::Other(value.into()))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(Cell::Other(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(Cell::Other(value.into()))
    }

    fn visit_u128<E: de::Error>(self, value: u128) -> std::result::Result<Self::Value, E> {
        let value = u64::try_from(value).map_err(E::custom)?;
        Ok(Cell::Other(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> std::result::Result<Self::Value, E> {
        Ok(Cell::Other(value.into()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> std::result::Result<Self::Value, A::Error> {
        Json::deserialize(SeqAccessDeserializer::new(seq)).map(Cell::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<Self::Value, A::Error> {
        Json::deserialize(MapAccessDeserializer::new(map)).map(Cell::Other)
    }
}

/// A database value as a column of `kind` holds it; `None` when it is not
/// of that kind. Any value has a text form.
fn value_of(cell: Cell<'_>, kind: Kind) -> Option<Value<'_>> {
    let value = match cell {
        Cell::Text(text) if kind == Kind::Text && !text.is_empty() => {
            return Some(Value::Text(text.into()));
        }
        Cell::Text(_) => return None,
        Cell::Other(value) => value,
    };
    Some(match (kind, value) {
        (Kind::Unsigned, value) => Value::Unsigned(value.as_u64()?),
        (Kind::Signed, value) => Value::Signed(value.as_i64()?),
        (Kind::Timestamp, value) => Value::Timestamp(value.as_i64()?),
        (Kind::Float, value) => Value::Float(value.as_f64()?),
        (Kind::Boolean, value) => Value::Boolean(value.as_bool()?),
        (Kind::Text, value) => Value::Text(value.to_string().into()),
        // Not the kinds a table column can have.
        _ => return None,
    })
}
