use std::path::Path;

use maxminddb::{PathElement, Reader};
use serde_json::Value as Json;

use super::Source;
use crate::enrich::Result;
use crate::enrich::key::Key;
use crate::field::{Kind, Value};

pub struct MmdbSource {
    reader: Reader<Vec<u8>>,
    /// The path of each column in a record, and the kind of its values.
    columns: Vec<(Vec<String>, Kind)>,
    networks: usize,
}

impl MmdbSource {
    pub fn open(path: &Path, columns: &[(String, Kind)]) -> Result<Self> {
        let reader = Reader::open_readfile(path)?;

        let networks = reader
            .networks(Default::default())?
            .map(|result| Ok(usize::from(result?.has_data())))
            .sum::<Result<usize>>()?;

        let columns = columns
            .iter()
            .map(|(column, kind)| (column.split('.').map(str::to_owned).collect(), *kind))
            .collect();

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
            let (path, kind) = &self.columns[column];
            let path: Vec<_> = path.iter().map(|k| PathElement::Key(k)).collect();
            let value = result.decode_path::<Json>(&path).ok().flatten();
            if let Some(value) = value.and_then(|value| value_of(value, *kind)) {
                out[output] = Some(value);
            }
        }
    }

    fn len(&self) -> usize {
        self.networks
    }
}

/// A database value as a column of `kind` holds it; `None` when it is not
/// of that kind. Any value has a text form.
fn value_of(value: Json, kind: Kind) -> Option<Value<'static>> {
    Some(match (kind, value) {
        (Kind::Unsigned, value) => Value::Unsigned(value.as_u64()?),
        (Kind::Signed, value) => Value::Signed(value.as_i64()?),
        (Kind::Timestamp, value) => Value::Timestamp(value.as_i64()?),
        (Kind::Float, value) => Value::Float(value.as_f64()?),
        (Kind::Boolean, value) => Value::Boolean(value.as_bool()?),
        (Kind::Text, Json::Null) => return None,
        (Kind::Text, Json::String(text)) if text.is_empty() => return None,
        (Kind::Text, Json::String(text)) => Value::Text(text.into()),
        (Kind::Text, value) => Value::Text(value.to_string().into()),
        // Not the kinds a table column can have.
        _ => return None,
    })
}
