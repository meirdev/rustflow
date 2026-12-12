use std::io::{self, BufWriter, Write};
use std::net::IpAddr;

use prost::encoding::{WireType, encode_key, encode_varint};
use rustflow_core::common_flow::{CommonFlow, FlowType};
use rustflow_core::for_each_flow_field;
use rustflow_core::mac_address::MacAddress;

use super::{Encoder, WRITE_BUFFER_BYTES, Writer};
use crate::field::Value;
use crate::schema::{FlowFields, Schema};

fn encode_number(buf: &mut Vec<u8>, number: u32, value: u64) {
    encode_key(number, WireType::Varint, buf);
    encode_varint(value, buf);
}

fn encode_bytes(buf: &mut Vec<u8>, number: u32, value: &[u8]) {
    encode_key(number, WireType::LengthDelimited, buf);
    encode_varint(value.len() as u64, buf);
    buf.extend_from_slice(value);
}

/// A field of the flow in the wire form of its type in `rustflow.proto`.
trait Wire: Copy {
    fn encode(self, buf: &mut Vec<u8>, number: u32);

    /// The default of proto3, which a field without presence does not
    /// write.
    fn is_default(self) -> bool {
        false
    }
}

macro_rules! varint {
    ($($type:ty),*) => {
        $(
            impl Wire for $type {
                fn encode(self, buf: &mut Vec<u8>, number: u32) {
                    // int64: a negative value as its two's complement.
                    encode_number(buf, number, self as u64);
                }

                fn is_default(self) -> bool {
                    self == 0
                }
            }
        )*
    };
}
varint!(u8, u16, u32, u64, i64);

impl Wire for FlowType {
    /// The value of `rustflow.FlowType`.
    fn encode(self, buf: &mut Vec<u8>, number: u32) {
        let value = match self {
            Self::NetflowV5 => 1,
            Self::NetflowV9 => 2,
            Self::Ipfix => 3,
            Self::SflowV5 => 4,
        };
        encode_number(buf, number, value);
    }
}

impl Wire for IpAddr {
    /// 4 bytes for IPv4, 16 for IPv6.
    fn encode(self, buf: &mut Vec<u8>, number: u32) {
        match self {
            Self::V4(address) => encode_bytes(buf, number, &address.octets()),
            Self::V6(address) => encode_bytes(buf, number, &address.octets()),
        }
    }
}

impl Wire for MacAddress {
    fn encode(self, buf: &mut Vec<u8>, number: u32) {
        encode_bytes(buf, number, &self.octets());
    }
}

macro_rules! field {
    ($buf:ident, $number:ident, required, $value:expr) => {
        if !$value.is_default() {
            $value.encode($buf, $number);
        }
    };
    ($buf:ident, $number:ident, optional, $value:expr) => {
        if let Some(value) = $value {
            value.encode($buf, $number);
        }
    };
}

macro_rules! flow_fields {
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
        /// Appends the selected fields of the flow, numbered from 1 in
        /// their order as in `rustflow.proto`.
        #[inline(always)]
        fn encode_flow(buf: &mut Vec<u8>, flow: &CommonFlow, selected: &FlowFields) {
            let [ $( $name, )* ] = *selected;
            let mut number = 0;
            $(
                number += 1;
                if $name {
                    field!(buf, number, $presence, flow.$name);
                }
            )*
        }
    };
}
for_each_flow_field!(flow_fields);

/// Appends an added field in the wire form of its type in the lines that
/// `Schema::proto_lines` gives.
fn encode_added(buf: &mut Vec<u8>, number: u32, value: &Value<'_>) {
    match *value {
        Value::Unsigned(v) => encode_number(buf, number, v),
        Value::Timestamp(v) => v.encode(buf, number),
        // sint64: zigzag, so that small negative numbers stay short.
        Value::Signed(v) => encode_number(buf, number, ((v << 1) ^ (v >> 63)) as u64),
        Value::Boolean(v) => encode_number(buf, number, v.into()),
        Value::Float(v) => {
            encode_key(number, WireType::SixtyFourBit, buf);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        Value::Text(ref v) => encode_bytes(buf, number, v.as_bytes()),
        Value::Octets(v) => encode_bytes(buf, number, v),
        Value::Address(v) => v.encode(buf, number),
        Value::Mac(v) => v.encode(buf, number),
    }
}

/// Length-delimited protobuf, one `rustflow.CommonFlow` per record: each
/// field that has a value, under its field number.
pub struct Protobuf {
    out: BufWriter<Writer>,
    schema: Schema,
    /// One message, written in a single call.
    buf: Vec<u8>,
    length: Vec<u8>,
}

impl Protobuf {
    pub fn open(out: Writer, schema: &Schema) -> io::Result<Self> {
        Ok(Self {
            out: BufWriter::with_capacity(WRITE_BUFFER_BYTES, out),
            schema: schema.clone(),
            buf: Vec::with_capacity(512),
            length: Vec::with_capacity(4),
        })
    }
}

impl Encoder for Protobuf {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) -> io::Result<()> {
        self.buf.clear();
        self.schema
            .with_flow(|selected| encode_flow(&mut self.buf, flow, selected));
        for field in self.schema.added() {
            if let Some(value) = field.value(added) {
                encode_added(&mut self.buf, field.number, value);
            }
        }
        self.length.clear();
        encode_varint(self.buf.len() as u64, &mut self.length);
        self.out.write_all(&self.length)?;
        self.out.write_all(&self.buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    fn finish(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
