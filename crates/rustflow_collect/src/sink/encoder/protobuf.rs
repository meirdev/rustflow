use std::io::{self, BufWriter, Write};
use std::net::IpAddr;

use prost::encoding::{WireType, encode_key, encode_varint};
use rustflow_core::common_flow::{CommonFlow, FlowType};
use rustflow_core::for_each_flow_field;
use rustflow_core::mac_address::MacAddress;

use super::{Encoder, WRITE_BUFFER_BYTES, Writer};
use crate::enrich::Enriched;
use crate::field::Scalar;
use crate::schema::{ALL_FLOW_FIELDS, FlowFields, Schema};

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
fn encode_added(buf: &mut Vec<u8>, number: u32, value: Scalar<'_>) {
    match value {
        Scalar::Unsigned(v) => encode_number(buf, number, v),
        Scalar::Timestamp(v) => v.encode(buf, number),
        // sint64: zigzag, so that small negative numbers stay short.
        Scalar::Signed(v) => encode_number(buf, number, ((v << 1) ^ (v >> 63)) as u64),
        Scalar::Boolean(v) => encode_number(buf, number, v.into()),
        Scalar::Float(v) => {
            encode_key(number, WireType::SixtyFourBit, buf);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Text(v) => encode_bytes(buf, number, v.as_bytes()),
        Scalar::Octets(v) => encode_bytes(buf, number, v),
        Scalar::Address(v) => v.encode(buf, number),
        Scalar::Mac(v) => v.encode(buf, number),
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
    fn encode(&mut self, flow: &CommonFlow, enriched: &Enriched) -> io::Result<()> {
        self.buf.clear();
        match self.schema.selection() {
            None => encode_flow(&mut self.buf, flow, &ALL_FLOW_FIELDS),
            Some(selected) => encode_flow(&mut self.buf, flow, selected),
        }
        for added in self.schema.added() {
            if let Some(value) = added.value(flow, enriched) {
                encode_added(&mut self.buf, added.number, value);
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
#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use prost::Message;
    use rustflow_core::value::Value;

    use super::*;
    use crate::field::{self, Field, Kind};

    /// Some of the flow's fields and the added fields of the test, as a
    /// consumer would declare them.
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct Consumer {
        #[prost(int32, tag = "1")]
        flow_type: i32,
        #[prost(int64, tag = "2")]
        time_received_ns: i64,
        #[prost(bytes = "vec", tag = "3")]
        sampler_address: Vec<u8>,
        #[prost(uint32, tag = "4")]
        sequence_num: u32,
        #[prost(uint32, optional, tag = "16")]
        src_port: Option<u32>,
        #[prost(uint32, optional, tag = "17")]
        dst_port: Option<u32>,
        #[prost(uint64, optional, tag = "1000")]
        count: Option<u64>,
        #[prost(sint64, optional, tag = "1001")]
        delta: Option<i64>,
        #[prost(double, optional, tag = "1002")]
        ratio: Option<f64>,
        #[prost(bool, optional, tag = "1003")]
        ok: Option<bool>,
        #[prost(int64, optional, tag = "2000")]
        start: Option<i64>,
        #[prost(bytes = "vec", optional, tag = "1004")]
        host: Option<Vec<u8>>,
        #[prost(string, optional, tag = "1005")]
        missing: Option<String>,
        #[prost(string, optional, tag = "1006")]
        site: Option<String>,
    }

    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<Vec<u8>>>);

    impl Write for Memory {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn added_fields_are_fields_of_the_message() {
        let field = |name: &str, kind, number| Field {
            name: name.into(),
            kind,
            number,
        };
        let schema = Schema::new(
            &[
                field("count", Kind::Unsigned, None),
                field("delta", Kind::Signed, None),
                field("ratio", Kind::Float, None),
                field("ok", Kind::Boolean, None),
                field("start", Kind::Timestamp, Some(2000)),
                field("host", Kind::Address, None),
                field("missing", Kind::Text, None),
            ],
            &[field("site", Kind::Text, None)],
        )
        .unwrap();
        let memory = Memory::default();
        let mut protobuf = Protobuf::open(Box::new(memory.clone()), &schema).unwrap();
        let mut flow = CommonFlow::new(FlowType::Ipfix, 0, [192, 0, 2, 1].into(), 9);
        flow.src_port = Some(0);
        flow.set_extra(vec![
            Some(Value::Unsigned32(7)),
            Some(Value::Signed32(-3)),
            Some(Value::Float64(0.5)),
            Some(Value::Boolean(true)),
            Some(Value::DateTimeSeconds(2)),
            Some(Value::Ipv4Address([192, 0, 2, 7].into())),
            None,
        ]);
        let enriched = vec![Some(field::Value::Text("lab".into()))];
        protobuf.encode(&flow, &enriched).unwrap();
        protobuf.finish().unwrap();

        let written = memory.0.lock().unwrap();
        let message = Consumer::decode_length_delimited(written.as_slice()).unwrap();
        assert_eq!(
            message,
            Consumer {
                flow_type: 3,
                time_received_ns: 0,
                sampler_address: vec![192, 0, 2, 1],
                sequence_num: 9,
                src_port: Some(0),
                dst_port: None,
                count: Some(7),
                delta: Some(-3),
                ratio: Some(0.5),
                ok: Some(true),
                start: Some(2_000_000_000),
                host: Some(vec![192, 0, 2, 7]),
                missing: None,
                site: Some("lab".into()),
            }
        );
    }
}
