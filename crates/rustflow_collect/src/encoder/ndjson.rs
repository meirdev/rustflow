use rustflow_core::common_flow::CommonFlow;
use rustflow_core::for_each_flow_field;

use super::{Encoder, IN_MEMORY};
use crate::field::Value;
use crate::schema::{FlowFields, Schema};
use crate::text::Text;

/// Newline-delimited JSON, one object per record, with a member for each
/// field that has a value.
pub struct Ndjson {
    schema: Schema,
    /// `,"name":` for each added field.
    keys: Vec<Vec<u8>>,
}

fn write_value<T: Text>(line: &mut Vec<u8>, value: &T) {
    if T::NUMERIC {
        value.write_text(line);
    } else {
        line.push(b'"');
        value.write_text(line);
        line.push(b'"');
    }
}

macro_rules! member {
    ($line:ident, $name:ident, required, $value:expr) => {
        $line.extend_from_slice(concat!(",\"", stringify!($name), "\":").as_bytes());
        write_value($line, $value);
    };
    ($line:ident, $name:ident, optional, $value:expr) => {
        if let Some(value) = $value {
            member!($line, $name, required, value);
        }
    };
}

macro_rules! flow_fields {
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
        /// Writes the selected fields of the flow as members, each
        /// preceded by a comma.
        #[inline(always)]
        fn write_flow(line: &mut Vec<u8>, flow: &CommonFlow, selected: &FlowFields) {
            let [ $( $name, )* ] = *selected;
            $(
                if $name {
                    member!(line, $name, $presence, &flow.$name);
                }
            )*
        }
    };
}
for_each_flow_field!(flow_fields);

/// Writes an added field's member, preceded by a comma.
fn write_added(line: &mut Vec<u8>, key: &[u8], value: &Value<'_>) {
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
        Value::Address(_) | Value::Mac(_) | Value::Octets(_) => {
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
        let added = schema.added().iter();
        Self {
            schema: schema.clone(),
            keys: added.map(|added| key(added.name.as_str())).collect(),
        }
    }
}

impl Encoder for Ndjson {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>], out: &mut Vec<u8>) {
        let start = out.len();
        self.schema
            .with_flow(|selected| write_flow(out, flow, selected));
        for (key, field) in self.keys.iter().zip(self.schema.added()) {
            if let Some(value) = field.value(added) {
                write_added(out, key, value);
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
