use super::{Encoder, IN_MEMORY};
use crate::field::Value;
use crate::schema::Schema;

/// Newline-delimited JSON, one object per record, with a member for each
/// field that has a value.
pub struct Ndjson {
    schema: Schema,
    /// `,"name":` for each field.
    keys: Vec<Vec<u8>>,
}

/// Writes a field's member, preceded by a comma.
fn write_member(line: &mut Vec<u8>, key: &[u8], value: &Value<'_>) {
    match value {
        // JSON has no NaN or infinity.
        Value::Float(v) if !v.is_finite() => {}
        Value::Text(v) => {
            line.extend_from_slice(key);
            serde_json::to_writer(line, &**v).expect(IN_MEMORY);
        }
        Value::Unsigned(_)
        | Value::Signed(_)
        | Value::Float(_)
        | Value::Boolean(_)
        | Value::Timestamp(_) => {
            line.extend_from_slice(key);
            value.write_text(line);
        }
        // These need no escaping.
        Value::FlowType(_) | Value::Address(_) | Value::Mac(_) | Value::Octets(_) => {
            line.extend_from_slice(key);
            line.push(b'"');
            value.write_text(line);
            line.push(b'"');
        }
    }
}

impl Ndjson {
    pub fn new(schema: &Schema) -> Self {
        let key = |name| format!(",{}:", serde_json::Value::from(name)).into_bytes();
        Self {
            schema: schema.clone(),
            keys: schema.names().map(key).collect(),
        }
    }
}

impl Encoder for Ndjson {
    fn encode(&mut self, row: &[Option<Value<'_>>], out: &mut Vec<u8>) {
        let start = out.len();
        for (key, column) in self.keys.iter().zip(self.schema.columns()) {
            if let Some(value) = &row[column.index] {
                write_member(out, key, value);
            }
        }
        // Every member starts with a comma; the first one's opens the
        // object. A flow with none of the selected fields is empty.
        match out.get_mut(start) {
            Some(first) => *first = b'{',
            None => out.push(b'{'),
        }
        out.extend_from_slice(b"}\n");
    }
}
