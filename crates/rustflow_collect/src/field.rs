//! The kinds and the values of fields, and the fields that `--extra-field`
//! and `--enrich` add to a flow.

use std::borrow::Cow;
use std::io::Write;
use std::net::IpAddr;

use rustflow_core::common_flow::FlowType;
use rustflow_core::mac_address::MacAddress;

use crate::text::Text;

/// The kind of a field's values, which is how they are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Unsigned,
    Signed,
    Float,
    Boolean,
    /// Unix time in nanoseconds.
    Timestamp,
    Text,
    /// An IP address: text in its usual notation, octets in protobuf.
    Address,
    /// A MAC address: text in its usual notation, octets in protobuf.
    Mac,
    /// Text in hex, octets in protobuf.
    Octets,
    // Only the flow's own fields are of these.
    Unsigned8,
    Unsigned16,
    Unsigned32,
    FlowType,
}

impl Kind {
    /// The type of a field of this kind in a `.proto` file.
    pub fn proto_type(self) -> &'static str {
        match self {
            Self::Unsigned => "uint64",
            Self::Signed => "sint64",
            Self::Float => "double",
            Self::Boolean => "bool",
            Self::Timestamp => "int64",
            Self::Text => "string",
            Self::Address | Self::Mac | Self::Octets => "bytes",
            Self::Unsigned8 | Self::Unsigned16 | Self::Unsigned32 => "uint32",
            Self::FlowType => "FlowType",
        }
    }
}

/// A field added to the flow, by `--extra-field` or `--enrich`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub kind: Kind,
    /// Its protobuf field number, when given one.
    pub number: Option<u32>,
}

/// A field's value. It borrows its text from the record or the table that
/// holds it; a table's own values are `Value<'static>`.
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Boolean(bool),
    Timestamp(i64),
    Text(Cow<'a, str>),
    Address(IpAddr),
    Mac(MacAddress),
    Octets(&'a [u8]),
    FlowType(FlowType),
}

impl Value<'_> {
    /// The same value, with its text borrowed from this one.
    pub fn borrowed(&self) -> Value<'_> {
        match self {
            Self::Text(text) => Value::Text(Cow::Borrowed(text)),
            // Nothing else is owned.
            other => other.clone(),
        }
    }

    pub fn write_text(&self, out: &mut Vec<u8>) {
        match self {
            Self::Unsigned(v) => v.write_text(out),
            Self::Signed(v) | Self::Timestamp(v) => v.write_text(out),
            Self::Float(v) => write!(out, "{v}").expect("writing to a Vec cannot fail"),
            Self::Boolean(v) => out.extend_from_slice(if *v { b"true" } else { b"false" }),
            Self::Text(v) => out.extend_from_slice(v.as_bytes()),
            Self::Address(v) => v.write_text(out),
            Self::Mac(v) => v.write_text(out),
            Self::FlowType(v) => v.write_text(out),
            Self::Octets(v) => {
                for byte in v.iter() {
                    write!(out, "{byte:02x}").expect("writing to a Vec cannot fail");
                }
            }
        }
    }
}
