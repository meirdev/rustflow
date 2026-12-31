use std::net::IpAddr;
use std::sync::Arc;

use arrow_array::builder::{
    ArrayBuilder, BooleanBuilder, PrimitiveBuilder, StringBuilder, TimestampNanosecondBuilder,
};
use arrow_array::types::{
    Float64Type, Int64Type, TimestampNanosecondType, UInt8Type, UInt16Type, UInt32Type, UInt64Type,
};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema as ArrowSchema, TimeUnit};
use rustflow_core::common_flow::{CommonFlow, FlowType};
use rustflow_core::for_each_flow_field;
use rustflow_core::mac_address::MacAddress;

use super::IN_MEMORY;
use crate::field::{Kind, Value};
use crate::schema::{FlowFields, Schema};
use crate::text::Text;

/// Rows per record batch when nothing flushes earlier.
pub const BATCH_ROWS: usize = 32_768;

const UTC: &str = "UTC";

fn timestamp_type() -> DataType {
    DataType::Timestamp(TimeUnit::Nanosecond, Some(UTC.into()))
}

/// The values of an added field, until taken as an array.
enum Builder {
    Unsigned(PrimitiveBuilder<UInt64Type>),
    Signed(PrimitiveBuilder<Int64Type>),
    Float(PrimitiveBuilder<Float64Type>),
    Boolean(BooleanBuilder),
    Timestamp(TimestampNanosecondBuilder),
    Text(StringBuilder),
}

impl Builder {
    fn new(kind: Kind) -> (DataType, Self) {
        match kind {
            Kind::Unsigned => (DataType::UInt64, Self::Unsigned(PrimitiveBuilder::new())),
            Kind::Signed => (DataType::Int64, Self::Signed(PrimitiveBuilder::new())),
            Kind::Float => (DataType::Float64, Self::Float(PrimitiveBuilder::new())),
            Kind::Boolean => (DataType::Boolean, Self::Boolean(BooleanBuilder::new())),
            Kind::Timestamp => (
                timestamp_type(),
                Self::Timestamp(TimestampNanosecondBuilder::new().with_timezone(UTC)),
            ),
            Kind::Text | Kind::Address | Kind::Mac | Kind::Octets => {
                (DataType::Utf8, Self::Text(StringBuilder::new()))
            }
        }
    }

    /// `value` as its column holds it; null when there is none, or it is
    /// not of the field's kind.
    fn append(&mut self, text: &mut Vec<u8>, value: Option<&Value<'_>>) {
        match (self, value) {
            (Self::Unsigned(b), Some(Value::Unsigned(v))) => b.append_value(*v),
            (Self::Signed(b), Some(Value::Signed(v))) => b.append_value(*v),
            (Self::Float(b), Some(Value::Float(v))) => b.append_value(*v),
            (Self::Boolean(b), Some(Value::Boolean(v))) => b.append_value(*v),
            (Self::Timestamp(b), Some(Value::Timestamp(v))) => b.append_value(*v),
            (Self::Text(b), Some(Value::Text(v))) => b.append_value(v),
            (Self::Text(b), Some(value)) => append_text(b, text, |out| value.write_text(out)),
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
            Self::Unsigned(b) => Arc::new(b.finish()),
            Self::Signed(b) => Arc::new(b.finish()),
            Self::Float(b) => Arc::new(b.finish()),
            Self::Boolean(b) => Arc::new(b.finish()),
            Self::Timestamp(b) => Arc::new(b.finish()),
            Self::Text(b) => Arc::new(b.finish()),
        }
    }
}

fn append_text(b: &mut StringBuilder, text: &mut Vec<u8>, write: impl FnOnce(&mut Vec<u8>)) {
    text.clear();
    write(text);
    b.append_value(std::str::from_utf8(text).expect("text is ASCII"));
}

/// The column for a type of the flow's fields.
trait Column: Sized {
    type Builder: ArrayBuilder;

    fn data_type() -> DataType;
    fn builder() -> Self::Builder;
    fn append(b: &mut Self::Builder, text: &mut Vec<u8>, value: Option<Self>);
}

macro_rules! primitive {
    ($($type:ty: $arrow_type:ty = $data_type:expr;)*) => {
        $(
            impl Column for $type {
                type Builder = PrimitiveBuilder<$arrow_type>;

                fn data_type() -> DataType {
                    $data_type
                }

                fn builder() -> Self::Builder {
                    PrimitiveBuilder::new().with_data_type($data_type)
                }

                fn append(b: &mut Self::Builder, _text: &mut Vec<u8>, value: Option<Self>) {
                    b.append_option(value);
                }
            }
        )*
    };
}
primitive! {
    u8: UInt8Type = DataType::UInt8;
    u16: UInt16Type = DataType::UInt16;
    u32: UInt32Type = DataType::UInt32;
    u64: UInt64Type = DataType::UInt64;
    // Only the flow's times are signed.
    i64: TimestampNanosecondType = timestamp_type();
}

macro_rules! text {
    ($($type:ty),*) => {
        $(
            impl Column for $type {
                type Builder = StringBuilder;

                fn data_type() -> DataType {
                    DataType::Utf8
                }

                fn builder() -> Self::Builder {
                    StringBuilder::new()
                }

                fn append(b: &mut Self::Builder, text: &mut Vec<u8>, value: Option<Self>) {
                    match value {
                        Some(value) => append_text(b, text, |out| value.write_text(out)),
                        None => b.append_null(),
                    }
                }
            }
        )*
    };
}
text!(FlowType, IpAddr, MacAddress);

macro_rules! nullable {
    (required) => {
        false
    };
    (optional) => {
        true
    };
}

macro_rules! flow_columns {
    ($( $name:ident : $type:ident $presence:ident ),* $(,)?) => {
        /// A builder of its own type for each of the flow's fields.
        struct FlowColumns {
            $( $name: <$type as Column>::Builder, )*
        }

        impl FlowColumns {
            fn new() -> Self {
                Self {
                    $( $name: <$type>::builder(), )*
                }
            }

            fn fields(selected: &FlowFields) -> Vec<Field> {
                let [ $( $name, )* ] = *selected;
                let fields = [ $(
                    $name.then(|| {
                        Field::new(stringify!($name), <$type>::data_type(), nullable!($presence))
                    }),
                )* ];
                fields.into_iter().flatten().collect()
            }

            /// Appends to the builders of the selected fields; the others
            /// stay empty.
            #[inline(always)]
            fn append(&mut self, text: &mut Vec<u8>, flow: &CommonFlow, selected: &FlowFields) {
                let [ $( $name, )* ] = *selected;
                $(
                    if $name {
                        // A required field's value becomes an option too.
                        <$type>::append(&mut self.$name, text, flow.$name.into());
                    }
                )*
            }

            /// The array of each selected field, in the fields' order.
            fn finish(&mut self, selected: &FlowFields) -> Vec<ArrayRef> {
                let [ $( $name, )* ] = *selected;
                let arrays = [ $( $name.then(|| Arc::new(self.$name.finish()) as ArrayRef), )* ];
                arrays.into_iter().flatten().collect()
            }
        }
    };
}
for_each_flow_field!(flow_columns);

/// Rows accumulating in per-column builders until taken as a batch.
pub struct Columns {
    arrow_schema: Arc<ArrowSchema>,
    schema: Schema,
    flow: FlowColumns,
    /// A builder for each of the schema's added fields.
    added: Vec<Builder>,
    text: Vec<u8>,
    rows: usize,
}

impl Columns {
    pub fn new(schema: &Schema) -> Self {
        let mut fields = FlowColumns::fields(schema.flow());
        let mut added = Vec::new();
        for field in schema.added() {
            let (data_type, builder) = Builder::new(field.kind);
            fields.push(Field::new(&field.name, data_type, true));
            added.push(builder);
        }
        Self {
            arrow_schema: Arc::new(ArrowSchema::new(fields)),
            schema: schema.clone(),
            flow: FlowColumns::new(),
            added,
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

    /// A row: `flow` with `added`, its value for each of the added fields.
    pub fn append(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) {
        self.schema
            .with_flow(|selected| self.flow.append(&mut self.text, flow, selected));
        for (field, builder) in self.schema.added().iter().zip(&mut self.added) {
            builder.append(&mut self.text, field.value(added));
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
        let mut columns = self.flow.finish(self.schema.flow());
        columns.extend(self.added.iter_mut().map(Builder::finish));
        Some(RecordBatch::try_new(Arc::clone(&self.arrow_schema), columns).expect(IN_MEMORY))
    }
}
