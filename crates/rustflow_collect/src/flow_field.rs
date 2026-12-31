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

    fn value(self) -> Value<'static>;
}

macro_rules! field_type {
    ($($type:ty: $kind:ident, $value:ident;)*) => {
        $(
            impl FieldType for $type {
                const KIND: Kind = Kind::$kind;

                fn value(self) -> Value<'static> {
                    Value::$value(self.into())
                }
            }
        )*
    };
}
field_type! {
    FlowType: FlowType, FlowType;
    u8: Unsigned8, Unsigned;
    u16: Unsigned16, Unsigned;
    u32: Unsigned32, Unsigned;
    u64: Unsigned, Unsigned;
    // Only the flow's times are signed.
    i64: Timestamp, Timestamp;
    IpAddr: Address, Address;
    MacAddress: Mac, Mac;
}

macro_rules! flow_fields {
    ($( $name:ident : $type:ident $presence:ident ),* $(,)?) => {
        /// The columns of the flow's own fields, numbered from 1 in their
        /// order as in `rustflow.proto`.
        pub fn columns() -> Vec<Column> {
            let fields = [ $(
                (stringify!($name), <$type>::KIND, stringify!($presence) == "required"),
            )* ];
            let columns = (1..).zip(fields).enumerate();
            columns
                .map(|(index, (number, (name, kind, required)))| Column {
                    name: name.into(),
                    kind,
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
