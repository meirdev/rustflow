use std::net::IpAddr;

use prost::encoding::{WireType, encode_key, encode_varint};
use rustflow_core::common_flow::FlowType;

use super::Encoder;
use crate::field::Value;
use crate::schema::Schema;

fn encode_number(buf: &mut Vec<u8>, number: u32, value: u64) {
    encode_key(number, WireType::Varint, buf);
    encode_varint(value, buf);
}

fn encode_bytes(buf: &mut Vec<u8>, number: u32, value: &[u8]) {
    encode_key(number, WireType::LengthDelimited, buf);
    encode_varint(value.len() as u64, buf);
    buf.extend_from_slice(value);
}

/// The value of `rustflow.FlowType`.
fn flow_type_number(flow_type: FlowType) -> u64 {
    match flow_type {
        FlowType::NetflowV5 => 1,
        FlowType::NetflowV9 => 2,
        FlowType::Ipfix => 3,
        FlowType::SflowV5 => 4,
    }
}

/// Appends a field in the wire form of its type in `rustflow.proto`, or in
/// the lines that `Schema::proto_lines` gives.
fn encode_field(buf: &mut Vec<u8>, number: u32, value: &Value<'_>) {
    match *value {
        Value::Unsigned(v) => encode_number(buf, number, v),
        // int64: a negative value as its two's complement.
        Value::Timestamp(v) => encode_number(buf, number, v as u64),
        // sint64: zigzag, so that small negative numbers stay short.
        Value::Signed(v) => encode_number(buf, number, ((v << 1) ^ (v >> 63)) as u64),
        Value::Boolean(v) => encode_number(buf, number, v.into()),
        Value::Float(v) => {
            encode_key(number, WireType::SixtyFourBit, buf);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        Value::Text(ref v) => encode_bytes(buf, number, v.as_bytes()),
        Value::Octets(v) => encode_bytes(buf, number, v),
        Value::Address(IpAddr::V4(v)) => encode_bytes(buf, number, &v.octets()),
        Value::Address(IpAddr::V6(v)) => encode_bytes(buf, number, &v.octets()),
        Value::Mac(v) => encode_bytes(buf, number, &v.octets()),
        Value::FlowType(v) => encode_number(buf, number, flow_type_number(v)),
    }
}

/// Length-delimited protobuf, one `rustflow.CommonFlow` per record: each
/// field that has a value, under its field number.
pub struct Protobuf {
    schema: Schema,
    /// One message, whose length goes before it.
    message: Vec<u8>,
}

impl Protobuf {
    pub fn new(schema: &Schema) -> Self {
        Self {
            schema: schema.clone(),
            message: Vec::with_capacity(512),
        }
    }
}

impl Encoder for Protobuf {
    fn encode(&mut self, row: &[Option<Value<'_>>], out: &mut Vec<u8>) {
        self.message.clear();
        for column in self.schema.columns() {
            match &row[column.index] {
                None => {}
                // proto3 does not write the default of a field without
                // presence.
                Some(Value::Unsigned(0) | Value::Timestamp(0)) if column.required => {}
                Some(value) => encode_field(&mut self.message, column.number, value),
            }
        }
        encode_varint(self.message.len() as u64, out);
        out.extend_from_slice(&self.message);
    }
}
