use std::io;
use std::sync::Arc;

use arrow_array::builder::{
    BooleanBuilder, PrimitiveBuilder, StringBuilder, TimestampNanosecondBuilder,
};
use arrow_array::types::{Float64Type, Int64Type, UInt8Type, UInt16Type, UInt32Type, UInt64Type};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema as ArrowSchema, TimeUnit};
use rustflow_core::common_flow::CommonFlow;
use rustflow_core::for_each_flow_field;

use super::text::Text;
use crate::field::{Kind, Value};
use crate::schema::{FlowFields, Schema};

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
            (Self::Text(b), Some(value)) => {
                text.clear();
                value.write_text(text);
                b.append_value(std::str::from_utf8(text).expect("text is ASCII"));
            }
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

macro_rules! builder {
    (Protocol) => { StringBuilder };
    (Timestamp) => { TimestampNanosecondBuilder };
    (U8) => { PrimitiveBuilder<UInt8Type> };
    (U16) => { PrimitiveBuilder<UInt16Type> };
    (U32) => { PrimitiveBuilder<UInt32Type> };
    (U64) => { PrimitiveBuilder<UInt64Type> };
    (Ip) => { StringBuilder };
    (Mac) => { StringBuilder };
}

macro_rules! new_builder {
    (Timestamp) => {
        TimestampNanosecondBuilder::new().with_timezone(UTC)
    };
    ($kind:ident) => {
        <builder!($kind)>::new()
    };
}

macro_rules! append {
    ($b:expr, $text:expr, Protocol required, $v:expr) => {
        append_text($b, $text, $v)
    };
    ($b:expr, $text:expr, Ip required, $v:expr) => {
        append_text($b, $text, $v)
    };
    ($b:expr, $text:expr, Ip optional, $v:expr) => {
        append_text_option($b, $text, $v)
    };
    ($b:expr, $text:expr, Mac optional, $v:expr) => {
        append_text_option($b, $text, $v)
    };
    ($b:expr, $text:expr, $kind:ident optional, $v:expr) => {
        $b.append_option($v)
    };
    ($b:expr, $text:expr, $kind:ident required, $v:expr) => {
        $b.append_value($v)
    };
}

fn append_text(b: &mut StringBuilder, text: &mut Vec<u8>, v: impl Text) {
    text.clear();
    v.write_text(text);
    b.append_value(std::str::from_utf8(text).expect("text is ASCII"));
}

fn append_text_option(b: &mut StringBuilder, text: &mut Vec<u8>, v: Option<impl Text>) {
    match v {
        Some(v) => append_text(b, text, v),
        None => b.append_null(),
    }
}

macro_rules! data_type {
    (Protocol) => {
        DataType::Utf8
    };
    (Timestamp) => {
        timestamp_type()
    };
    (U8) => {
        DataType::UInt8
    };
    (U16) => {
        DataType::UInt16
    };
    (U32) => {
        DataType::UInt32
    };
    (U64) => {
        DataType::UInt64
    };
    (Ip) => {
        DataType::Utf8
    };
    (Mac) => {
        DataType::Utf8
    };
}

macro_rules! nullable {
    (required) => {
        false
    };
    (optional) => {
        true
    };
}

macro_rules! flow_columns {
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
        /// A builder of its own type for each of the flow's fields.
        struct FlowColumns {
            $( $name: builder!($kind), )*
        }

        impl FlowColumns {
            fn new() -> Self {
                Self {
                    $( $name: new_builder!($kind), )*
                }
            }

            fn fields(selected: &FlowFields) -> Vec<Field> {
                let [ $( $name, )* ] = *selected;
                let fields = [ $(
                    $name.then(|| {
                        Field::new(stringify!($name), data_type!($kind), nullable!($presence))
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
                        append!(&mut self.$name, text, $kind $presence, flow.$name);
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
    pub fn take_batch(&mut self) -> io::Result<Option<RecordBatch>> {
        if self.rows == 0 {
            return Ok(None);
        }
        self.rows = 0;
        let mut columns = self.flow.finish(self.schema.flow());
        columns.extend(self.added.iter_mut().map(Builder::finish));
        RecordBatch::try_new(Arc::clone(&self.arrow_schema), columns)
            .map(Some)
            .map_err(io::Error::other)
    }
}
