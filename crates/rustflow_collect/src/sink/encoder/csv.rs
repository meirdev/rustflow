use std::io::{self, BufWriter, Write};

use rustflow_core::common_flow::CommonFlow;
use rustflow_core::for_each_flow_field;

use super::text::Text;
use super::{Encoder, WRITE_BUFFER_BYTES, Writer};
use crate::field::Value;
use crate::schema::{FlowFields, Schema};

/// Comma-separated values with a header row: the flow's fields followed by
/// the fields added to it.
pub struct Csv {
    out: BufWriter<Writer>,
    schema: Schema,
    /// One record, written in a single call so a failed write leaves no
    /// partial record behind.
    record: Vec<u8>,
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
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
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
    pub fn open(out: Writer, schema: &Schema) -> io::Result<Self> {
        let mut csv = Self {
            out: BufWriter::with_capacity(WRITE_BUFFER_BYTES, out),
            schema: schema.clone(),
            record: Vec::with_capacity(1024),
        };
        for name in schema.names() {
            write_field(&mut csv.record, name);
        }
        csv.write_record()?;
        Ok(csv)
    }

    /// Replaces the last field's comma with the line end, moves the record
    /// to `out`, and starts the next.
    fn write_record(&mut self) -> io::Result<()> {
        if let Some(last) = self.record.last_mut() {
            *last = b'\n';
        }
        let written = self.out.write_all(&self.record);
        self.record.clear();
        written
    }
}

impl Encoder for Csv {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) -> io::Result<()> {
        let record = &mut self.record;
        self.schema
            .with_flow(|selected| write_flow(record, flow, selected));
        for field in self.schema.added() {
            match field.value(added) {
                // Only a string can hold what needs quoting.
                Some(Value::Text(value)) => write_field(record, value),
                Some(value) => {
                    value.write_text(record);
                    record.push(b',');
                }
                None => record.push(b','),
            }
        }
        self.write_record()
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    fn finish(&mut self) -> io::Result<()> {
        self.flush()
    }
}
