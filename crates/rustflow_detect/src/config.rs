use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::matcher::{ByteSet, Conditions};
use crate::sampling::Sampling;
use crate::values::{
    Scalar, Values, exporter_networks, networks, number, percentage, ports, protocol, rate,
    sampling_rate, seconds_or, tcp_flags,
};
use crate::{Rule, SignatureSettings, Threshold, Timing};

/// A minute's window is at least the usual active timeout, so the reports
/// of long flows average out instead of spiking.
const DEFAULT_TIMING: Timing = Timing {
    window: 60,
    raise: 3,
    clear: 60,
};

const DEFAULT_SIGNATURE: SignatureSettings = SignatureSettings { share: 50, top: 5 };

/// The most patterns a signature may be asked to tell.
const MAX_TOP: u8 = 10;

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
    signature: Option<SignatureConfig>,
}

/// Whether alerts have a signature, or the settings of one that differ.
#[derive(Deserialize)]
#[serde(
    untagged,
    expecting = "expected true, false, or a map of share and top"
)]
enum SignatureConfig {
    Enabled(bool),
    Settings(SignatureFields),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureFields {
    share: Option<Scalar>,
    top: Option<Scalar>,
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
    /// By field, as is `threshold` by rate: a map and not a struct, whose
    /// optional fields would read one left empty as one left out, and make
    /// the rule match more than it says.
    #[serde(default)]
    r#match: BTreeMap<String, Values>,
    threshold: BTreeMap<String, Scalar>,
    window: Option<Scalar>,
    raise: Option<Scalar>,
    clear: Option<Scalar>,
    signature: Option<SignatureConfig>,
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
    let defaults = file.defaults.unwrap_or_default();
    let timing = parse_timing(
        &defaults.window,
        &defaults.raise,
        &defaults.clear,
        DEFAULT_TIMING,
    )
    .context("defaults")?;
    let signature = parse_signature(&defaults.signature, None).context("defaults: signature")?;

    let mut names = HashSet::new();
    let mut rules = Vec::with_capacity(file.rules.len());
    let mut conditions = Vec::with_capacity(file.rules.len());
    for rule in &file.rules {
        let name = &rule.name;
        ensure!(!name.trim().is_empty(), "a rule has an empty name");
        ensure!(names.insert(name), "rule '{name}' is defined twice");
        let (parsed, matching) =
            parse_rule(rule, timing, signature).with_context(|| format!("rule '{name}'"))?;
        rules.push(parsed);
        conditions.push(matching);
    }
    Ok(Parsed {
        rules,
        conditions,
        sampling: parse_sampling(&defaults.sampling, &file.exporters)?,
    })
}

fn parse_timing(
    window: &Option<Scalar>,
    raise: &Option<Scalar>,
    clear: &Option<Scalar>,
    defaults: Timing,
) -> Result<Timing> {
    Ok(Timing {
        window: seconds_or(window, defaults.window).context("window")?,
        raise: seconds_or(raise, defaults.raise).context("raise")?,
        clear: seconds_or(clear, defaults.clear).context("clear")?,
    })
}

fn parse_sampling(default: &Option<Scalar>, exporters: &[ExporterConfig]) -> Result<Sampling> {
    let default = default.as_ref().map(sampling_rate).transpose();
    let default = default.context("defaults: sampling")?;
    let mut rates = Vec::new();
    let mut listed = HashSet::new();
    for (index, exporter) in exporters.iter().enumerate() {
        let entry = || format!("exporters: entry {}", index + 1);
        let nets = exporter_networks(&exporter.address)
            .context("address")
            .with_context(entry)?;
        let rate = sampling_rate(&exporter.sampling)
            .context("sampling")
            .with_context(entry)?;
        for net in nets {
            ensure!(listed.insert(net), "exporters: {net} is listed twice");
            rates.push((net, rate));
        }
    }
    Ok(Sampling::new(rates, default))
}

/// The settings of `config`, which takes what it leaves out from
/// `defaults`.
fn parse_signature(
    config: &Option<SignatureConfig>,
    defaults: Option<SignatureSettings>,
) -> Result<Option<SignatureSettings>> {
    let inherited = defaults.unwrap_or(DEFAULT_SIGNATURE);
    let fields = match config {
        None => return Ok(defaults),
        Some(SignatureConfig::Enabled(false)) => return Ok(None),
        Some(SignatureConfig::Enabled(true)) => return Ok(Some(inherited)),
        Some(SignatureConfig::Settings(fields)) => fields,
    };
    let share = fields.share.as_ref().map(percentage).transpose();
    let top = fields.top.as_ref().map(number::<u8>).transpose();
    let top = top.context("top")?.unwrap_or(inherited.top);
    ensure!(
        (1..=MAX_TOP).contains(&top),
        "top: '{top}' is not between 1 and {MAX_TOP}"
    );
    Ok(Some(SignatureSettings {
        share: share.context("share")?.unwrap_or(inherited.share),
        top,
    }))
}

fn parse_rule(
    rule: &RuleConfig,
    timing: Timing,
    signature: Option<SignatureSettings>,
) -> Result<(Rule, Conditions)> {
    let parsed = Rule {
        timing: parse_timing(&rule.window, &rule.raise, &rule.clear, timing)?,
        threshold: parse_threshold(&rule.threshold).context("threshold")?,
        name: rule.name.clone(),
        labels: parse_labels(&rule.labels).context("labels")?,
        r#match: rule.r#match.clone(),
        signature: parse_signature(&rule.signature, signature).context("signature")?,
    };
    // A signature is told from the flows that arrive between the first
    // second over the threshold and the raise.
    ensure!(
        parsed.signature.is_none() || parsed.timing.raise >= 2,
        "signature: needs a raise of 2s or more, or 'signature: false'"
    );
    Ok((parsed, parse_match(&rule.r#match)?))
}

/// Labels by the rules Prometheus has for their names. `rule` and `rate`
/// are the labels the metrics have already.
fn parse_labels(labels: &BTreeMap<String, Scalar>) -> Result<BTreeMap<String, String>> {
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

fn parse_threshold(rates: &BTreeMap<String, Scalar>) -> Result<Threshold> {
    ensure!(!rates.is_empty(), "give at least one of bps, pps or fps");
    let mut threshold = Threshold::default();
    for (name, value) in rates {
        let limit = match name.as_str() {
            "bps" => &mut threshold.bps,
            "pps" => &mut threshold.pps,
            "fps" => &mut threshold.fps,
            _ => bail!("'{name}' is not a rate: bps, pps or fps"),
        };
        *limit = Some(rate(value).with_context(|| name.clone())?);
    }
    Ok(threshold)
}

fn parse_match(fields: &BTreeMap<String, Values>) -> Result<Conditions> {
    let mut conditions = Conditions::default();
    for (name, values) in fields {
        set_condition(&mut conditions, name, values).with_context(|| format!("match: {name}"))?;
    }
    Ok(conditions)
}

fn set_condition(conditions: &mut Conditions, name: &str, values: &Values) -> Result<()> {
    match name {
        "src_addr" => conditions.src_addr = Some(networks(values)?),
        "dst_addr" => conditions.dst_addr = Some(networks(values)?),
        "sampler_address" => conditions.sampler_address = Some(exporter_networks(values)?),
        "proto" => conditions.proto = Some(ByteSet::from_iter(values.parse(protocol)?)),
        "src_port" => conditions.src_port = Some(values.parse(ports)?),
        "dst_port" => conditions.dst_port = Some(values.parse(ports)?),
        "tcp_flags" => conditions.tcp_flags = Some(tcp_flags(values)?),
        "icmp_type" => conditions.icmp_type = Some(ByteSet::from_iter(values.parse(number::<u8>)?)),
        "in_if" => conditions.in_if = Some(values.parse(number)?),
        "out_if" => conditions.out_if = Some(values.parse(number)?),
        "src_as" => conditions.src_as = Some(values.parse(number)?),
        "dst_as" => conditions.dst_as = Some(values.parse(number)?),
        _ => bail!(
            "not a field: src_addr, dst_addr, sampler_address, proto, src_port, dst_port, \
             tcp_flags, icmp_type, in_if, out_if, src_as or dst_as"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ipnet::IpNet;

    use super::*;
    use crate::matcher::TcpFlags;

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
            serde_json::to_value(&parse(&text).unwrap().rules[0].r#match).unwrap()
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
    fn an_exporter_has_one_rate() {
        let rules = "rules:\n  - name: r\n    threshold: { pps: 1k }\n";
        for second in ["192.0.2.1", "\"::ffff:192.0.2.1\""] {
            let text = format!(
                "exporters:\n  - {{ address: 192.0.2.1, sampling: 10 }}\n  - {{ address: {second}, sampling: 1000 }}\n{rules}"
            );
            let error = format!("{:#}", parse(&text).err().unwrap());
            assert!(error.contains("192.0.2.1/32 is listed twice"), "{error}");
        }
    }

    #[test]
    fn a_field_left_empty_is_an_error() {
        let fields = [
            "src_addr",
            "dst_addr",
            "sampler_address",
            "proto",
            "src_port",
            "dst_port",
            "tcp_flags",
            "icmp_type",
            "in_if",
            "out_if",
            "src_as",
            "dst_as",
        ];
        for field in fields {
            let text = format!(
                "rules:\n  - name: r\n    match:\n      {field}:\n    threshold: {{ pps: 1k }}\n"
            );
            assert!(parse(&text).is_err(), "{field}");
        }
        let text = "rules:\n  - name: r\n    threshold:\n      pps:\n      bps: 1g\n";
        assert!(parse(text).is_err());
    }

    #[test]
    fn values_of_other_types_are_told_what_to_be() {
        for rule in [
            "threshold: { pps: 0.5 }",
            "labels: { critical: true }\n    threshold: { pps: 1k }",
            "match: { dst_port: 1.5 }\n    threshold: { pps: 1k }",
        ] {
            let error = parse(&format!("rules:\n  - name: r\n    {rule}\n"))
                .err()
                .unwrap();
            let error = format!("{error:#}");
            assert!(error.contains("expected a whole number"), "{error}");
        }
    }

    #[test]
    fn defaults_may_be_empty() {
        let parsed = parse("defaults:\nrules:\n  - name: r\n    threshold: { pps: 1k }\n").unwrap();
        assert_eq!(parsed.rules[0].timing, DEFAULT_TIMING);
    }

    #[test]
    fn errors_name_the_rule_and_field() {
        let cases = [
            ("dst_port: 70000", "match: dst_port"),
            ("proto: tpc", "match: proto"),
            ("tcp_flags: syn !syn", "match: tcp_flags"),
            ("dst_addr: 192.0.2.300", "match: dst_addr"),
            ("dst_ip: 192.0.2.1", "match: dst_ip: not a field"),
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
    fn reads_whether_alerts_have_a_signature() {
        let signatures = |defaults: &str, rule: &str| {
            let text = format!(
                "defaults: {{ {defaults} }}\nrules:\n  - name: r\n    threshold: {{ pps: 1k }}\n    \
                 {rule}\n  - name: plain\n    threshold: {{ pps: 1k }}\n"
            );
            parse(&text).map(|parsed| [0, 1].map(|rule| parsed.rules[rule].signature))
        };
        let settings = |share, top| Some(SignatureSettings { share, top });
        let read = |defaults: &str, rule: &str| signatures(defaults, rule).unwrap();
        assert_eq!(read("", ""), [None, None]);
        assert_eq!(read("", "signature: true"), [settings(50, 5), None]);
        assert_eq!(
            read("signature: true", "signature: false"),
            [None, settings(50, 5)]
        );
        // What a rule leaves out is as the defaults have it.
        assert_eq!(
            read("signature: { top: 3 }", "signature: { share: 80% }"),
            [settings(80, 3), settings(50, 3)]
        );
        assert_eq!(
            read("signature: { share: 70 }", "signature: { top: 1 }"),
            [settings(70, 1), settings(70, 5)]
        );

        let error =
            |defaults: &str, rule: &str| format!("{:#}", signatures(defaults, rule).err().unwrap());
        for share in ["0", "101", "half", "50.5%"] {
            let found = error(&format!("signature: {{ share: {share} }}"), "");
            assert!(found.contains("defaults: signature: share"), "{found}");
        }
        for top in ["0", "11"] {
            let found = error("", &format!("signature: {{ top: {top} }}"));
            assert!(found.contains("rule 'r': signature: top"), "{found}");
        }
        assert!(signatures("", "signature: { fields: 2 }").is_err());
        // There are no flows to tell it from when an alert is raised by
        // the first second over.
        let found = error("signature: true", "raise: 1s");
        assert!(
            found.contains("rule 'r': signature: needs a raise"),
            "{found}"
        );
        assert!(signatures("signature: true", "raise: 1s\n    signature: false").is_ok());
    }

    #[test]
    fn rejects_bad_rules() {
        let cases = [
            "rules:\n  - name: r\n    threshold: {}\n",
            "rules:\n  - name: \"\"\n    threshold: { pps: 1k }\n",
            "rules:\n  - name: r\n    threshold: { ppm: 1k }\n",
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
