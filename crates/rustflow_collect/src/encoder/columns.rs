use std::sync::Arc;

use arrow_array::builder::{
    BooleanBuilder, PrimitiveBuilder, StringBuilder, TimestampNanosecondBuilder,
};
use arrow_array::types::{Float64Type, Int64Type, UInt8Type, UInt16Type, UInt32Type, UInt64Type};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema as ArrowSchema, TimeUnit};

use super::IN_MEMORY;
use crate::field::{Kind, Value};
use crate::schema::Schema;

/// Rows per record batch when nothing flushes earlier.
pub const BATCH_ROWS: usize = 32_768;

const UTC: &str = "UTC";

fn timestamp_type() -> DataType {
    DataType::Timestamp(TimeUnit::Nanosecond, Some(UTC.into()))
}

/// The values of a column, until taken as an array.
enum Builder {
    Unsigned8(PrimitiveBuilder<UInt8Type>),
    Unsigned16(PrimitiveBuilder<UInt16Type>),
    Unsigned32(PrimitiveBuilder<UInt32Type>),
    Unsigned(PrimitiveBuilder<UInt64Type>),
    Signed(PrimitiveBuilder<Int64Type>),
    Float(PrimitiveBuilder<Float64Type>),
    Boolean(BooleanBuilder),
    Timestamp(TimestampNanosecondBuilder),
    Text(StringBuilder),
}

impl Builder {
    fn new(kind: Kind, bits: u8) -> (DataType, Self) {
        match kind {
            Kind::Unsigned => match bits {
                8 => (DataType::UInt8, Self::Unsigned8(PrimitiveBuilder::new())),
                16 => (DataType::UInt16, Self::Unsigned16(PrimitiveBuilder::new())),
                32 => (DataType::UInt32, Self::Unsigned32(PrimitiveBuilder::new())),
                _ => (DataType::UInt64, Self::Unsigned(PrimitiveBuilder::new())),
            },
            Kind::Signed => (DataType::Int64, Self::Signed(PrimitiveBuilder::new())),
            Kind::Float => (DataType::Float64, Self::Float(PrimitiveBuilder::new())),
            Kind::Boolean => (DataType::Boolean, Self::Boolean(BooleanBuilder::new())),
            Kind::Timestamp => (
                timestamp_type(),
                Self::Timestamp(TimestampNanosecondBuilder::new().with_timezone(UTC)),
            ),
            Kind::FlowType | Kind::Text | Kind::Address | Kind::Mac | Kind::Octets => {
                (DataType::Utf8, Self::Text(StringBuilder::new()))
            }
        }
    }

    /// `value` as its column holds it; null when there is none, or it is
    /// not of the field's kind.
    fn append(&mut self, text: &mut Vec<u8>, value: Option<&Value<'_>>) {
        match (self, value) {
            // The flow has these in no more bits than their column.
            (Self::Unsigned8(b), Some(Value::Unsigned(v))) => b.append_value(*v as u8),
            (Self::Unsigned16(b), Some(Value::Unsigned(v))) => b.append_value(*v as u16),
            (Self::Unsigned32(b), Some(Value::Unsigned(v))) => b.append_value(*v as u32),
            (Self::Unsigned(b), Some(Value::Unsigned(v))) => b.append_value(*v),
            (Self::Signed(b), Some(Value::Signed(v))) => b.append_value(*v),
            (Self::Float(b), Some(Value::Float(v))) => b.append_value(*v),
            (Self::Boolean(b), Some(Value::Boolean(v))) => b.append_value(*v),
            (Self::Timestamp(b), Some(Value::Timestamp(v))) => b.append_value(*v),
            (Self::Text(b), Some(Value::Text(v))) => b.append_value(v),
            (Self::Text(b), Some(value)) => {
                text.clear();
                value.write_text(text);
                b.append_value(std::str::from_utf8(text).expect("text is ASCII"));
            }
            (Self::Unsigned8(b), _) => b.append_null(),
            (Self::Unsigned16(b), _) => b.append_null(),
            (Self::Unsigned32(b), _) => b.append_null(),
            (Self::Unsigned(b), _) => b.append_null(),
            (Self::Signed(b), _) => b.append_null(),
            (Self::Float(b), _) => b.append_null(),
            (Self::Boolean(b), _) => b.append_null(),
            (Self::Timestamp(b), _) => b.append_null(),
            (Self::Text(b), None) => b.append_null(),
        }
    }

    fn finish(&mut self) -> ArrayRef {
        match self {
            Self::Unsigned8(b) => Arc::new(b.finish()),
            Self::Unsigned16(b) => Arc::new(b.finish()),
            Self::Unsigned32(b) => Arc::new(b.finish()),
            Self::Unsigned(b) => Arc::new(b.finish()),
            Self::Signed(b) => Arc::new(b.finish()),
            Self::Float(b) => Arc::new(b.finish()),
            Self::Boolean(b) => Arc::new(b.finish()),
            Self::Timestamp(b) => Arc::new(b.finish()),
            Self::Text(b) => Arc::new(b.finish()),
        }
    }
}

/// Rows accumulating in per-column builders until taken as a batch.
pub struct Columns {
    arrow_schema: Arc<ArrowSchema>,
    schema: Schema,
    /// One for each of the schema's columns.
    builders: Vec<Builder>,
    text: Vec<u8>,
    rows: usize,
}

impl Columns {
    pub fn new(schema: &Schema) -> Self {
        let mut fields = Vec::new();
        let mut builders = Vec::new();
        for column in schema.columns() {
            let (data_type, builder) = Builder::new(column.kind, column.bits);
            fields.push(Field::new(&column.name, data_type, !column.required));
            builders.push(builder);
        }
        Self {
            arrow_schema: Arc::new(ArrowSchema::new(fields)),
            schema: schema.clone(),
            builders,
            text: Vec::new(),
            rows: 0,
        }
    }

    pub fn schema(&self) -> &Arc<ArrowSchema> {
        &self.arrow_schema
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn append(&mut self, row: &[Option<Value<'_>>]) {
        for (column, builder) in self.schema.columns().iter().zip(&mut self.builders) {
            builder.append(&mut self.text, row[column.index].as_ref());
        }
        self.rows += 1;
    }

    /// The rows appended so far as one batch, leaving the builders empty;
    /// `None` when there are none.
    pub fn take_batch(&mut self) -> Option<RecordBatch> {
        if self.rows == 0 {
            return None;
        }
        self.rows = 0;
        let columns = self.builders.iter_mut().map(Builder::finish).collect();
        Some(RecordBatch::try_new(Arc::clone(&self.arrow_schema), columns).expect(IN_MEMORY))
    }
}
