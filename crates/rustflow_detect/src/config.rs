use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::matcher::{ByteSet, Conditions, TcpFlags};
use crate::sampling::Sampling;
use crate::{Rule, Threshold, Timing};

/// A minute's window is at least the usual active timeout, so the reports
/// of long flows average out instead of spiking.
const DEFAULT_TIMING: Timing = Timing {
    window: 60,
    raise: 3,
    clear: 60,
};

/// An hour, far past any useful window, keeps a rule's history small.
pub(crate) const MAX_SECONDS: u32 = 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Empty when every setting under it is left out.
    defaults: Option<Defaults>,
    #[serde(default)]
    exporters: Vec<ExporterConfig>,
    rules: Vec<RuleConfig>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Defaults {
    window: Option<Scalar>,
    raise: Option<Scalar>,
    clear: Option<Scalar>,
    sampling: Option<Scalar>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExporterConfig {
    address: Values,
    sampling: Scalar,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleConfig {
    name: String,
    #[serde(default)]
    labels: BTreeMap<String, Scalar>,
    #[serde(rename = "match", default)]
    conditions: MatchConfig,
    threshold: ThresholdConfig,
    window: Option<Scalar>,
    raise: Option<Scalar>,
    clear: Option<Scalar>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MatchConfig {
    src_addr: Option<Values>,
    dst_addr: Option<Values>,
    sampler_address: Option<Values>,
    proto: Option<Values>,
    src_port: Option<Values>,
    dst_port: Option<Values>,
    tcp_flags: Option<Values>,
    icmp_type: Option<Values>,
    in_if: Option<Values>,
    out_if: Option<Values>,
    src_as: Option<Values>,
    dst_as: Option<Values>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThresholdConfig {
    bps: Option<Scalar>,
    pps: Option<Scalar>,
    fps: Option<Scalar>,
}

/// A value as written; parsed once its field is known, so errors can say
/// which field and rule it belongs to.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Scalar {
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

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Values {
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

    fn parse<T>(&self, mut parse: impl FnMut(&Scalar) -> Result<T>) -> Result<Vec<T>> {
        let parsed = self.iter().map(&mut parse).collect::<Result<Vec<_>>>()?;
        ensure!(!parsed.is_empty(), "the list is empty");
        Ok(parsed)
    }
}

/// The rules of a file, ready to match against.
pub(crate) struct Parsed {
    pub rules: Vec<Rule>,
    pub conditions: Vec<Conditions>,
    pub sampling: Sampling,
}

pub(crate) fn parse(text: &str) -> Result<Parsed> {
    // The parser's budget guards against hostile documents; a rules file is
    // the operator's own, and 100,000 rules are far past it.
    let mut options = serde_saphyr::Options::default();
    options.budget = None;
    let file: File = serde_saphyr::from_str_with_options(text, options)?;
    let file_defaults = file.defaults.unwrap_or_default();
    let defaults = Timing {
        window: seconds_or(&file_defaults.window, DEFAULT_TIMING.window)
            .context("defaults: window")?,
        raise: seconds_or(&file_defaults.raise, DEFAULT_TIMING.raise).context("defaults: raise")?,
        clear: seconds_or(&file_defaults.clear, DEFAULT_TIMING.clear).context("defaults: clear")?,
    };

    let mut names = std::collections::HashSet::new();
    let mut rules = Vec::with_capacity(file.rules.len());
    let mut conditions = Vec::with_capacity(file.rules.len());
    for rule in &file.rules {
        ensure!(
            names.insert(rule.name.as_str()),
            "rule '{}' is defined twice",
            rule.name
        );
        let (parsed, matching) =
            parse_rule(rule, defaults).with_context(|| format!("rule '{}'", rule.name))?;
        rules.push(parsed);
        conditions.push(matching);
    }
    let default = file_defaults.sampling.as_ref().map(sampling_rate);
    let default = default.transpose().context("defaults: sampling")?;
    let mut exporters = Vec::new();
    for (index, exporter) in file.exporters.iter().enumerate() {
        let entry = || format!("exporters: entry {}", index + 1);
        let nets = networks(&exporter.address)
            .context("address")
            .with_context(entry)?;
        let rate = sampling_rate(&exporter.sampling)
            .context("sampling")
            .with_context(entry)?;
        exporters.extend(nets.into_iter().map(|net| (net, rate)));
    }
    Ok(Parsed {
        rules,
        conditions,
        sampling: Sampling::new(exporters, default),
    })
}

fn sampling_rate(value: &Scalar) -> Result<u32> {
    let rate = number::<u32>(value)?;
    ensure!(rate >= 1, "a sampling rate is 1 or more");
    Ok(rate)
}

fn parse_rule(rule: &RuleConfig, defaults: Timing) -> Result<(Rule, Conditions)> {
    let timing = Timing {
        window: seconds_or(&rule.window, defaults.window).context("window")?,
        raise: seconds_or(&rule.raise, defaults.raise).context("raise")?,
        clear: seconds_or(&rule.clear, defaults.clear).context("clear")?,
    };
    let rate = |value: &Option<Scalar>, name| {
        value
            .as_ref()
            .map(rate)
            .transpose()
            .with_context(|| format!("threshold: {name}"))
    };
    let threshold = Threshold {
        bps: rate(&rule.threshold.bps, "bps")?,
        pps: rate(&rule.threshold.pps, "pps")?,
        fps: rate(&rule.threshold.fps, "fps")?,
    };
    ensure!(
        threshold.bps.is_some() || threshold.pps.is_some() || threshold.fps.is_some(),
        "threshold needs at least one of bps, pps or fps"
    );
    let Ok(serde_json::Value::Object(mut written)) = serde_json::to_value(&rule.conditions) else {
        unreachable!("a match serializes to an object");
    };
    written.retain(|_, value| !value.is_null());
    let rule_out = Rule {
        name: rule.name.clone(),
        labels: labels(&rule.labels).context("labels")?,
        r#match: written,
        threshold,
        timing,
    };
    Ok((rule_out, parse_match(&rule.conditions)?))
}

/// Labels by the rules Prometheus has for their names. `rule` and `rate`
/// are the labels the metrics have already.
fn labels(labels: &BTreeMap<String, Scalar>) -> Result<BTreeMap<String, String>> {
    let named = labels.iter().map(|(name, value)| {
        let mut rest = name.chars();
        let first = rest.next();
        ensure!(
            first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && rest.all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.starts_with("__"),
            "'{name}' is not a label name: use letters, digits and underscores, starting with a letter"
        );
        ensure!(
            name != "rule" && name != "rate",
            "'{name}' is a label the metrics have already"
        );
        Ok((name.clone(), value.to_string()))
    });
    named.collect()
}

fn parse_match(config: &MatchConfig) -> Result<Conditions> {
    fn field<T>(
        name: &str,
        values: &Option<Values>,
        parse: impl Fn(&Values) -> Result<T>,
    ) -> Result<Option<T>> {
        values
            .as_ref()
            .map(parse)
            .transpose()
            .with_context(|| format!("match: {name}"))
    }
    let numbers = |values: &Values| values.parse(number::<u32>);
    Ok(Conditions {
        src_addr: field("src_addr", &config.src_addr, networks)?,
        dst_addr: field("dst_addr", &config.dst_addr, networks)?,
        sampler_address: field("sampler_address", &config.sampler_address, networks)?,
        proto: field("proto", &config.proto, |values| {
            Ok(ByteSet::from_iter(values.parse(protocol)?))
        })?,
        src_port: field("src_port", &config.src_port, |values| values.parse(ports))?,
        dst_port: field("dst_port", &config.dst_port, |values| values.parse(ports))?,
        tcp_flags: field("tcp_flags", &config.tcp_flags, tcp_flags)?,
        icmp_type: field("icmp_type", &config.icmp_type, |values| {
            Ok(ByteSet::from_iter(values.parse(number::<u8>)?))
        })?,
        in_if: field("in_if", &config.in_if, numbers)?,
        out_if: field("out_if", &config.out_if, numbers)?,
        src_as: field("src_as", &config.src_as, numbers)?,
        dst_as: field("dst_as", &config.dst_as, numbers)?,
    })
}

/// Whole seconds: a number, or a duration such as `10s` or `2m`.
fn seconds_or(value: &Option<Scalar>, default: u32) -> Result<u32> {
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
/// `m`, `g` or `t`, such as `300k`. Rates over a window are rounded down to
/// whole numbers, which reach a whole threshold exactly when the unrounded
/// rates do.
fn rate(value: &Scalar) -> Result<u64> {
    let rate = match value {
        Scalar::Number(n) => *n,
        Scalar::Text(text) => {
            let text = text.trim();
            let (number, scale) = match text.char_indices().last() {
                Some((at, unit)) if unit.is_ascii_alphabetic() => {
                    let scale = match unit.to_ascii_lowercase() {
                        'k' => 1_000,
                        'm' => 1_000_000,
                        'g' => 1_000_000_000,
                        't' => 1_000_000_000_000,
                        _ => bail!("'{text}' has an unknown unit; use k, m, g or t"),
                    };
                    (&text[..at], scale)
                }
                _ => (text, 1),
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

fn number<T: TryFrom<u64>>(value: &Scalar) -> Result<T> {
    let n = match value {
        Scalar::Number(n) => Some(*n),
        Scalar::Text(text) => text.trim().parse().ok(),
    };
    n.and_then(|n| T::try_from(n).ok())
        .with_context(|| format!("'{value}' is not a valid number here"))
}

/// Prefixes, or addresses as single-address prefixes. Overlapping ones are
/// merged, so a flow is never counted twice for one rule.
fn networks(values: &Values) -> Result<Vec<IpNet>> {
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

fn ports(value: &Scalar) -> Result<RangeInclusive<u16>> {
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

fn protocol(value: &Scalar) -> Result<u8> {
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
fn tcp_flags(values: &Values) -> Result<TcpFlags> {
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

    const EXAMPLE: &str = "
defaults:
  window: 10s
  raise: 3s
  clear: 60s

rules:
  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24 }
    threshold: { bps: 1g, pps: 300k }

  - name: acme-web-syn
    match: { dst_addr: 192.0.2.0/24, proto: tcp, tcp_flags: syn !ack }
    threshold: { pps: 50k }

  - name: acme-dns-udp
    match: { dst_addr: 192.0.2.53/32, proto: udp, dst_port: 53 }
    threshold: { pps: 20k }
    clear: 2m

  - name: acme-v6-icmp
    match: { dst_addr: 2001:db8:10::/48, proto: icmp6 }
    threshold: { pps: 10k }
";

    #[test]
    fn parses_the_example() {
        let parsed = parse(EXAMPLE).unwrap();
        assert_eq!(parsed.rules.len(), 4);
        assert_eq!(parsed.rules[0].timing.window, 10);
        let total = &parsed.rules[0];
        assert_eq!(total.threshold.bps, Some(1_000_000_000));
        assert_eq!(total.threshold.pps, Some(300_000));
        assert_eq!(parsed.rules[2].timing.clear, 120);
        let syn = &parsed.conditions[1];
        assert_eq!(
            syn.tcp_flags,
            Some(TcpFlags {
                set: 0x02,
                clear: 0x10
            })
        );
        assert_eq!(
            parsed.conditions[3].dst_addr,
            Some(vec!["2001:db8:10::/48".parse().unwrap()])
        );
        assert_eq!(parsed.conditions[2].dst_port.as_ref().unwrap()[0], 53..=53);
    }

    #[test]
    fn reads_labels() {
        let rule = |labels: &str| {
            let text = format!(
                "rules:\n  - name: r\n    labels: {labels}\n    threshold: {{ pps: 1k }}\n"
            );
            parse(&text).map(|parsed| parsed.rules[0].labels.clone())
        };
        let label = |name: &str, value: &str| (name.to_string(), value.to_string());
        assert_eq!(
            rule("{ service: dns, customer: acme, tier: 1 }").unwrap(),
            BTreeMap::from([
                label("customer", "acme"),
                label("service", "dns"),
                label("tier", "1")
            ])
        );
        assert!(parse(EXAMPLE).unwrap().rules[0].labels.is_empty());

        for labels in [
            "{ 1st: a }",
            "{ a-b: c }",
            "{ __name__: a }",
            "{ rule: a }",
            "{ rate: a }",
        ] {
            let error = format!("{:#}", rule(labels).err().unwrap());
            assert!(error.contains("rule 'r': labels"), "{error}");
        }
    }

    #[test]
    fn keeps_the_match_as_written() {
        let rule = |text: &str| {
            let text = format!("rules:\n  - name: r\n{text}    threshold: {{ pps: 1k }}\n");
            serde_json::Value::Object(parse(&text).unwrap().rules[0].r#match.clone())
        };
        assert_eq!(
            rule(
                "    match: { dst_addr: [192.0.2.0/24, 198.51.100.7], proto: udp, dst_port: 53 }\n"
            ),
            serde_json::json!({
                "dst_addr": ["192.0.2.0/24", "198.51.100.7"],
                "proto": "udp",
                "dst_port": 53,
            })
        );
        assert_eq!(
            rule("    match: { src_port: \"1024-65535\", tcp_flags: syn !ack }\n"),
            serde_json::json!({ "src_port": "1024-65535", "tcp_flags": "syn !ack" })
        );
        assert_eq!(rule(""), serde_json::json!({}));
    }

    #[test]
    fn reads_sampling_rates_for_exporters() {
        let rules = "rules:\n  - name: r\n    threshold: { pps: 1k }\n";
        let parsed = parse(&format!(
            "defaults: {{ sampling: 1000 }}\nexporters:\n  - address: [192.0.2.1, 2001:db8::/32]\n    sampling: 2000\n{rules}"
        ))
        .unwrap();
        let net = |text: &str| text.parse::<IpNet>().unwrap();
        let exporters = vec![(net("192.0.2.1/32"), 2000), (net("2001:db8::/32"), 2000)];
        assert_eq!(parsed.sampling, Sampling::new(exporters, Some(1000)));
        assert_eq!(parse(rules).unwrap().sampling, Sampling::default());

        let error = |text: &str| format!("{:#}", parse(&format!("{text}{rules}")).err().unwrap());
        assert!(error("defaults: { sampling: 0 }\n").contains("defaults: sampling"));
        let entry = error("exporters:\n  - address: 192.0.2.1\n    sampling: many\n");
        assert!(entry.contains("exporters: entry 1: sampling"), "{entry}");
    }

    #[test]
    fn defaults_may_be_empty() {
        let parsed = parse("defaults:\nrules:\n  - name: r\n    threshold: { pps: 1k }\n").unwrap();
        assert_eq!(parsed.rules[0].timing, DEFAULT_TIMING);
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
        let unquoted = "rules:\n  - name: r\n    threshold: { pps: 0.5 }\n";
        assert!(parse(unquoted).is_err());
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

    #[test]
    fn errors_name_the_rule_and_field() {
        let cases = [
            ("dst_port: 70000", "match: dst_port"),
            ("proto: tpc", "match: proto"),
            ("tcp_flags: syn !syn", "match: tcp_flags"),
            ("dst_addr: 192.0.2.300", "match: dst_addr"),
        ];
        for (condition, expected) in cases {
            let text = format!(
                "rules:\n  - name: r\n    match: {{ {condition} }}\n    threshold: {{ pps: 1k }}\n"
            );
            let error = format!("{:#}", parse(&text).err().unwrap());
            assert!(error.starts_with("rule 'r'"), "{error}");
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_bad_rules() {
        let cases = [
            "rules:\n  - name: r\n    threshold: {}\n",
            "rules:\n  - name: r\n    threshold: { pps: 0 }\n",
            "rules:\n  - name: r\n    threshold: { pps: 1k }\n    window: 1.5s\n",
            "rules:\n  - name: r\n    match: { dst_ip: 192.0.2.1 }\n    threshold: { pps: 1k }\n",
            "rules:\n  - name: r\n    threshold: { pps: 1k }\n  - name: r\n    threshold: { pps: 1k }\n",
        ];
        for text in cases {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
