use std::net::IpAddr;

use crate::field::{Kind, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Ip(IpAddr),
    Number(u64),
}

impl Key {
    /// Whether the values of a column of `kind` can be keys: addresses
    /// and unsigned numbers can.
    pub fn accepts(kind: Kind) -> bool {
        matches!(kind, Kind::Address | Kind::Unsigned)
    }

    /// A column's value as a key.
    pub fn of(value: &Value<'_>) -> Option<Self> {
        match *value {
            Value::Address(address) => Some(Self::Ip(address)),
            Value::Unsigned(number) => Some(Self::Number(number)),
            _ => None,
        }
    }
}
