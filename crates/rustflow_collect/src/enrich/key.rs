use std::net::IpAddr;

use crate::field::{Kind, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Ip(IpAddr),
    Number(u64),
}

impl Key {
    /// The kind a table's key column has to look up a field of `kind`:
    /// addresses and unsigned numbers can be keys.
    pub fn kind(kind: Kind) -> Option<Kind> {
        match kind {
            Kind::Address => Some(Kind::Address),
            Kind::Unsigned | Kind::Unsigned8 | Kind::Unsigned16 | Kind::Unsigned32 => {
                Some(Kind::Unsigned)
            }
            _ => None,
        }
    }

    /// A field's value as a key.
    pub fn of(value: &Value<'_>) -> Option<Self> {
        match *value {
            Value::Address(address) => Some(Self::Ip(address)),
            Value::Unsigned(number) => Some(Self::Number(number)),
            _ => None,
        }
    }
}
