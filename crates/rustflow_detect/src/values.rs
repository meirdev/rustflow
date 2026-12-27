//! The values of the rules file, and what each kind of field reads them as.

use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use anyhow::{Context, Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net};
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::matcher::TcpFlags;

/// The longest `window`, `raise` or `clear`. An hour is far past any useful
/// one, and keeps small the seconds a rule has to remember.
pub(crate) const MAX_SECONDS: u32 = 3600;

/// A value as written; parsed once its field is known, so errors can say
/// which field and rule it belongs to.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(
    untagged,
    expecting = "expected a whole number or text; quote anything else"
)]
pub(crate) enum Scalar {
    Number(u64),
    Text(String),
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => n.fmt(f),
            Self::Text(text) => text.fmt(f),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(
    untagged,
    expecting = "expected a whole number, text, or a list of them; quote anything else"
)]
pub(crate) enum Values {
    One(Scalar),
    Many(Vec<Scalar>),
}

impl Values {
    fn iter(&self) -> impl Iterator<Item = &Scalar> {
        match self {
            Self::One(value) => std::slice::from_ref(value).iter(),
            Self::Many(values) => values.iter(),
        }
    }

    pub fn parse<T>(&self, mut parse: impl FnMut(&Scalar) -> Result<T>) -> Result<Vec<T>> {
        let parsed = self.iter().map(&mut parse).collect::<Result<Vec<_>>>()?;
        ensure!(!parsed.is_empty(), "the list is empty");
        Ok(parsed)
    }
}

/// Whole seconds: a number, or a duration such as `10s` or `2m`.
pub(crate) fn seconds_or(value: &Option<Scalar>, default: u32) -> Result<u32> {
    let Some(value) = value else {
        return Ok(default);
    };
    let seconds = match value {
        Scalar::Number(n) => *n,
        Scalar::Text(text) => {
            let duration: SignedDuration = text
                .parse()
                .with_context(|| format!("'{text}' is not a duration such as 10s or 2m"))?;
            ensure!(
                duration.subsec_nanos() == 0,
                "'{text}' is not a whole number of seconds"
            );
            u64::try_from(duration.as_secs()).unwrap_or(0)
        }
    };
    ensure!(
        (1..=u64::from(MAX_SECONDS)).contains(&seconds),
        "'{value}' is not between 1s and {MAX_SECONDS}s"
    );
    Ok(seconds as u32)
}

/// A rate per second: a whole number with an optional decimal unit, `k`,
/// `m`, `g` or `t`, such as `300k`.
pub(crate) fn rate(value: &Scalar) -> Result<u64> {
    let rate = match value {
        Scalar::Number(n) => *n,
        Scalar::Text(text) => {
            let text = text.trim();
            let number = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
            let scale = match text[number.len()..].to_ascii_lowercase().as_str() {
                "" => 1,
                "k" => 1_000,
                "m" => 1_000_000,
                "g" => 1_000_000_000,
                "t" => 1_000_000_000_000,
                _ => bail!("'{text}' has an unknown unit; use k, m, g or t"),
            };
            let number: u64 = number
                .parse()
                .with_context(|| format!("'{text}' is not a whole rate such as 300k"))?;
            number
                .checked_mul(scale)
                .with_context(|| format!("'{text}' is too large"))?
        }
    };
    ensure!(rate > 0, "'{value}' is not a positive rate");
    Ok(rate)
}

pub(crate) fn sampling_rate(value: &Scalar) -> Result<u32> {
    let rate = number::<u32>(value)?;
    ensure!(rate >= 1, "a sampling rate is 1 or more");
    Ok(rate)
}

pub(crate) fn number<T: TryFrom<u64>>(value: &Scalar) -> Result<T> {
    let n = match value {
        Scalar::Number(n) => Some(*n),
        Scalar::Text(text) => text.trim().parse().ok(),
    };
    n.and_then(|n| T::try_from(n).ok())
        .with_context(|| format!("'{value}' is not a valid number here"))
}

/// Prefixes, or addresses as single-address prefixes. Overlapping ones are
/// merged, so a flow is never counted twice for one rule.
pub(crate) fn networks(values: &Values) -> Result<Vec<IpNet>> {
    let nets = values.parse(|value| {
        let text = value.to_string();
        let text = text.trim();
        text.parse::<IpNet>()
            .map(|net| net.trunc())
            .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
            .with_context(|| format!("'{text}' is not an address or prefix"))
    })?;
    Ok(IpNet::aggregate(&nets))
}

/// The networks of exporters. Theirs are matched as plain IPv4 also when heard
/// on a dual-stack socket, so IPv4-mapped IPv6 ones are turned into that.
pub(crate) fn exporter_networks(values: &Values) -> Result<Vec<IpNet>> {
    let plain = |net| match net {
        IpNet::V6(v6) => v6
            .addr()
            .to_ipv4_mapped()
            .zip(v6.prefix_len().checked_sub(96))
            .and_then(|(addr, len)| Ipv4Net::new(addr, len).ok())
            .map_or(net, IpNet::from),
        IpNet::V4(_) => net,
    };
    let nets: Vec<IpNet> = networks(values)?.into_iter().map(plain).collect();
    Ok(IpNet::aggregate(&nets))
}

pub(crate) fn ports(value: &Scalar) -> Result<RangeInclusive<u16>> {
    if let Scalar::Text(text) = value
        && let Some((low, high)) = text.split_once('-')
    {
        let low: u16 = number(&Scalar::Text(low.into()))?;
        let high: u16 = number(&Scalar::Text(high.into()))?;
        ensure!(low <= high, "'{text}' is an empty range");
        return Ok(low..=high);
    }
    let port = number(value)?;
    Ok(port..=port)
}

pub(crate) fn protocol(value: &Scalar) -> Result<u8> {
    if let Scalar::Text(text) = value {
        let number = match text.trim().to_ascii_lowercase().as_str() {
            "icmp" => Some(1),
            "tcp" => Some(6),
            "udp" => Some(17),
            "gre" => Some(47),
            "esp" => Some(50),
            "ah" => Some(51),
            "icmp6" | "ipv6-icmp" => Some(58),
            "sctp" => Some(132),
            _ => None,
        };
        if let Some(number) = number {
            return Ok(number);
        }
    }
    number(value).with_context(|| {
        format!(
            "'{value}' is not a protocol: a number or tcp, udp, icmp, icmp6, gre, esp, ah, sctp"
        )
    })
}

/// Flags that must be set, and with `!` flags that must be clear:
/// `syn !ack`. A number is a mask of flags that must be set.
pub(crate) fn tcp_flags(values: &Values) -> Result<TcpFlags> {
    let mut flags = TcpFlags::default();
    for value in values.iter() {
        let text = match value {
            Scalar::Number(_) => {
                flags.set |= number::<u16>(value)?;
                continue;
            }
            Scalar::Text(text) => text,
        };
        for word in text.split([' ', ',']).filter(|word| !word.is_empty()) {
            let (clear, name) = match word.strip_prefix('!') {
                Some(name) => (true, name),
                None => (false, word),
            };
            let bit = match name.to_ascii_lowercase().as_str() {
                "fin" => 0x01,
                "syn" => 0x02,
                "rst" => 0x04,
                "psh" => 0x08,
                "ack" => 0x10,
                "urg" => 0x20,
                "ece" => 0x40,
                "cwr" => 0x80,
                _ => bail!(
                    "'{word}' is not a flag: fin, syn, rst, psh, ack, urg, ece or cwr, with ! for clear"
                ),
            };
            if clear {
                flags.clear |= bit;
            } else {
                flags.set |= bit;
            }
        }
    }
    ensure!(
        flags.set & flags.clear == 0,
        "a flag cannot be both set and clear"
    );
    ensure!(flags.set | flags.clear != 0, "no flags given");
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exporters_are_matched_as_plain_ipv4() {
        let nets = |text: &str| exporter_networks(&Values::One(Scalar::Text(text.into()))).unwrap();
        let net = |text: &str| vec![text.parse::<IpNet>().unwrap()];
        assert_eq!(nets("::ffff:192.0.2.1"), net("192.0.2.1/32"));
        assert_eq!(nets("::ffff:192.0.2.0/120"), net("192.0.2.0/24"));
        assert_eq!(nets("2001:db8::/32"), net("2001:db8::/32"));
        assert_eq!(nets("::/0"), net("::/0"));
    }

    #[test]
    fn merges_overlapping_prefixes() {
        let nets = networks(&Values::Many(vec![
            Scalar::Text("10.0.0.0/8".into()),
            Scalar::Text("10.1.2.3".into()),
            Scalar::Text("10.1.0.0/16".into()),
        ]))
        .unwrap();
        assert_eq!(nets, vec!["10.0.0.0/8".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn rates_are_whole_numbers_per_second() {
        let rate = |text: &str| rate(&Scalar::Text(text.into()));
        assert_eq!(rate("300k").unwrap(), 300_000);
        assert_eq!(rate("2G").unwrap(), 2_000_000_000);
        assert_eq!(rate("18446744073709551615").unwrap(), u64::MAX);
        assert_eq!(super::rate(&Scalar::Number(500)).unwrap(), 500);
        for bad in [
            "1.5g",
            "0.5",
            "0",
            "0k",
            "",
            "k",
            "-5",
            "1e3",
            "5x",
            "20000000t",
        ] {
            assert!(rate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_values() {
        assert_eq!(
            ports(&Scalar::Text("1024-65535".into())).unwrap(),
            1024..=65535
        );
        assert_eq!(protocol(&Scalar::Number(47)).unwrap(), 47);
        assert_eq!(
            seconds_or(&Some(Scalar::Text("2m".into())), 1).unwrap(),
            120
        );
    }
}
