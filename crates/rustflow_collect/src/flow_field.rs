//! The flow's own fields as columns of the output, and their values.

use std::net::IpAddr;

use rustflow_core::common_flow::{CommonFlow, FlowType};
use rustflow_core::for_each_flow_field;
use rustflow_core::mac_address::MacAddress;

use crate::field::{Kind, Value};
use crate::schema::Column;

pub const COUNT: usize = CommonFlow::FIELD_NAMES.len();

/// A type of the flow's fields.
trait FieldType {
    const KIND: Kind;
    const COLUMN_BITS: u8 = 64;

    fn value(self) -> Value<'static>;
}

macro_rules! field_type {
    ($($type:ty: $kind:ident $(in $bits:literal bits)?;)*) => {
        $(
            impl FieldType for $type {
                const KIND: Kind = Kind::$kind;
                $( const COLUMN_BITS: u8 = $bits; )?

                fn value(self) -> Value<'static> {
                    Value::$kind(self.into())
                }
            }
        )*
    };
}
field_type! {
    FlowType: FlowType;
    u8: Unsigned in 8 bits;
    u16: Unsigned in 16 bits;
    u32: Unsigned in 32 bits;
    u64: Unsigned;
    // Only the flow's times are signed.
    i64: Timestamp;
    IpAddr: Address;
    MacAddress: Mac;
}

macro_rules! flow_fields {
    ($( $name:ident : $type:ident $presence:ident ),* $(,)?) => {
        /// The columns of the flow's own fields, numbered from 1 in their
        /// order as in `rustflow.proto`.
        pub fn columns() -> Vec<Column> {
            let fields = [ $(
                (
                    stringify!($name),
                    <$type>::KIND,
                    <$type>::COLUMN_BITS,
                    stringify!($presence) == "required",
                ),
            )* ];
            let columns = (1..).zip(fields).enumerate();
            columns
                .map(|(index, (number, (name, kind, bits, required)))| Column {
                    name: name.into(),
                    kind,
                    bits,
                    number,
                    required,
                    index,
                })
                .collect()
        }

        /// Sets `values` to those of the flow's own fields.
        pub fn read(flow: &CommonFlow, values: &mut [Option<Value<'_>>; COUNT]) {
            let [ $( $name, )* ] = values;
            // `from` makes an option of a required field's value too.
            $( *$name = Option::<$type>::from(flow.$name).map(FieldType::value); )*
        }
    };
}
for_each_flow_field!(flow_fields);
