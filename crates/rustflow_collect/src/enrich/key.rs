use std::net::IpAddr;

use ipnet::IpNet;

use crate::enrich::{Error, Result};
use crate::field::{Kind, Scalar};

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
    pub fn of(value: Scalar<'_>) -> Option<Self> {
        match value {
            Scalar::Address(address) => Some(Self::Ip(address)),
            Scalar::Unsigned(number) => Some(Self::Number(number)),
            _ => None,
        }
    }

    /// The key that `raw` is in a key column of `kind`.
    pub fn parse(kind: Kind, raw: &str) -> Result<Self> {
        let (key, what) = match kind {
            Kind::Address => (raw.parse().ok().map(Self::Ip), "IP"),
            Kind::Unsigned => (raw.parse().ok().map(Self::Number), "unsigned numeric"),
            _ => (None, "lookup"),
        };
        key.ok_or_else(|| Error::Data(format!("Invalid {what} key '{raw}'")))
    }
}

pub fn parse_prefix(raw: &str) -> Result<IpNet> {
    raw.parse()
        .map_err(|_| Error::Data(format!("Invalid prefix '{raw}'")))
}
