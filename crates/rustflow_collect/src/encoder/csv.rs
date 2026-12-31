use rustflow_core::common_flow::CommonFlow;
use rustflow_core::for_each_flow_field;

use super::Encoder;
use crate::field::Value;
use crate::schema::{FlowFields, Schema};
use crate::text::Text;

/// Comma-separated values with a header row: the flow's fields followed by
/// the fields added to it.
pub struct Csv {
    schema: Schema,
}

macro_rules! field {
    ($record:ident, required, $value:expr) => {
        $value.write_text($record);
    };
    ($record:ident, optional, $value:expr) => {
        if let Some(value) = $value {
            value.write_text($record);
        }
    };
}

macro_rules! flow_fields {
    ($( $name:ident : $type:ident $presence:ident ),* $(,)?) => {
        /// Writes the selected fields of the flow, each followed by a
        /// comma.
        #[inline(always)]
        fn write_flow(record: &mut Vec<u8>, flow: &CommonFlow, selected: &FlowFields) {
            let [ $( $name, )* ] = *selected;
            $(
                if $name {
                    field!(record, $presence, &flow.$name);
                    record.push(b',');
                }
            )*
        }
    };
}
for_each_flow_field!(flow_fields);

/// Writes `value` followed by a comma, quoted when it holds a delimiter, a
/// quote or a line break.
fn write_field(record: &mut Vec<u8>, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        record.push(b'"');
        for byte in value.bytes() {
            if byte == b'"' {
                record.push(b'"');
            }
            record.push(byte);
        }
        record.push(b'"');
    } else {
        record.extend_from_slice(value.as_bytes());
    }
    record.push(b',');
}

impl Csv {
    pub fn start(schema: &Schema, out: &mut Vec<u8>) -> Self {
        let start = out.len();
        for name in schema.names() {
            write_field(out, name);
        }
        end_record(out, start);
        Self {
            schema: schema.clone(),
        }
    }
}

/// Replaces the comma after the last field of the record at `start` with
/// the line end.
fn end_record(out: &mut Vec<u8>, start: usize) {
    if out[start..] == *b"," {
        // The only field is empty, and readers skip a blank line.
        out.splice(start..start, *b"\"\"");
    }
    if let Some(last) = out.last_mut() {
        *last = b'\n';
    }
}

impl Encoder for Csv {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>], out: &mut Vec<u8>) {
        let start = out.len();
        self.schema
            .with_flow(|selected| write_flow(out, flow, selected));
        for field in self.schema.added() {
            match field.value(added) {
                // Only a string can hold what needs quoting.
                Some(Value::Text(value)) => write_field(out, value),
                Some(value) => {
                    value.write_text(out);
                    out.push(b',');
                }
                None => out.push(b','),
            }
        }
        end_record(out, start);
    }
}
