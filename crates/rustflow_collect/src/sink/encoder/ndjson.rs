use std::io::{self, BufWriter, Write};

use rustflow_core::common_flow::CommonFlow;
use rustflow_core::for_each_flow_field;

use super::text::Text;
use super::{Encoder, WRITE_BUFFER_BYTES, Writer};
use crate::field::Value;
use crate::schema::{FlowFields, Schema};

/// Newline-delimited JSON, one object per record, with a member for each
/// field that has a value.
pub struct Ndjson {
    out: BufWriter<Writer>,
    schema: Schema,
    /// `,"name":` for each added field.
    keys: Vec<Vec<u8>>,
    /// One record, written in a single call so a failed write leaves no
    /// partial line in the buffer.
    line: Vec<u8>,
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
fn write_added(line: &mut Vec<u8>, key: &[u8], value: &Value<'_>) -> io::Result<()> {
    match value {
        // JSON has no NaN or infinity.
        Value::Float(v) if !v.is_finite() => return Ok(()),
        Value::Text(v) => {
            line.extend_from_slice(key);
            serde_json::to_writer(&mut *line, &**v)?;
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
    Ok(())
}

impl Ndjson {
    pub fn open(out: Writer, schema: &Schema) -> io::Result<Self> {
        let keys = (schema.added().iter())
            .map(|added| Ok(format!(",{}:", serde_json::to_string(&added.name)?).into_bytes()))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            out: BufWriter::with_capacity(WRITE_BUFFER_BYTES, out),
            schema: schema.clone(),
            keys,
            line: Vec::with_capacity(1024),
        })
    }
}

impl Encoder for Ndjson {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) -> io::Result<()> {
        let line = &mut self.line;
        line.clear();
        self.schema
            .with_flow(|selected| write_flow(line, flow, selected));
        for (key, field) in self.keys.iter().zip(self.schema.added()) {
            if let Some(value) = field.value(added) {
                write_added(line, key, value)?;
            }
        }
        // Every member starts with a comma; the first one's opens the
        // object. A flow with none of the selected fields is empty.
        match line.first_mut() {
            Some(first) => *first = b'{',
            None => line.push(b'{'),
        }
        line.extend_from_slice(b"}\n");
        self.out.write_all(line)
    }

    /// One write per line, so a failed write cannot leave half a line.
    fn write_raw(&mut self, lines: &[u8]) -> io::Result<()> {
        for line in lines.split_inclusive(|b| *b == b'\n') {
            self.out.write_all(line)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    fn finish(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
