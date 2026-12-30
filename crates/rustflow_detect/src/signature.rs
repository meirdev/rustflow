//! What most of a rule's traffic has in common when its alert is raised.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use rustc_hash::FxHashMap;
use rustflow_core::common_flow::CommonFlow;
use serde::Serialize;

use crate::SignatureSettings;

/// Flow records a capture keeps. Of more, it keeps an even sample, so a
/// flood of flows that are all different takes no more memory.
const MAX_SAMPLES: usize = 4096;

const IP_PROTOCOL_TCP: u8 = 6;

const SRC_ADDR: u8 = 1 << 0;
const SRC_PORT: u8 = 1 << 1;
const DST_ADDR: u8 = 1 << 2;
const DST_PORT: u8 = 1 << 3;
const PROTO: u8 = 1 << 4;
const TCP_FLAGS: u8 = 1 << 5;

/// The fields a pattern may be of, next to `etype`, from the narrowest set
/// to the widest: the first whose most common values carry enough of the
/// traffic is the signature.
const LADDER: [u8; 12] = [
    SRC_ADDR | SRC_PORT | DST_ADDR | DST_PORT | PROTO | TCP_FLAGS,
    SRC_ADDR | DST_ADDR | DST_PORT | PROTO | TCP_FLAGS,
    DST_ADDR | DST_PORT | PROTO | TCP_FLAGS,
    SRC_ADDR | SRC_PORT | PROTO | TCP_FLAGS,
    SRC_PORT | DST_ADDR | PROTO | TCP_FLAGS,
    DST_ADDR | PROTO | TCP_FLAGS,
    SRC_ADDR | PROTO | TCP_FLAGS,
    DST_PORT | PROTO | TCP_FLAGS,
    SRC_PORT | PROTO | TCP_FLAGS,
    SRC_ADDR,
    DST_ADDR,
    PROTO | TCP_FLAGS,
];

/// The fields of a flow a signature is made of, named and written as in
/// the collector's output. An absent one is a field the flow does not
/// have, or one its pattern leaves out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub(crate) struct Key {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etype: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_addr: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_addr: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<u16>,
}

impl Key {
    pub fn of(flow: &CommonFlow) -> Self {
        Self {
            etype: flow.etype,
            src_addr: flow.src_addr,
            src_port: flow.src_port,
            dst_addr: flow.dst_addr,
            dst_port: flow.dst_port,
            proto: flow.proto,
            // Some exporters send zero flags for other protocols and some
            // send none, which would split one pattern in two.
            tcp_flags: (flow.tcp_flags).filter(|_| flow.proto == Some(IP_PROTOCOL_TCP)),
        }
    }

    fn only(self, fields: u8) -> Self {
        let kept = |field| fields & field != 0;
        Self {
            etype: self.etype,
            src_addr: self.src_addr.filter(|_| kept(SRC_ADDR)),
            src_port: self.src_port.filter(|_| kept(SRC_PORT)),
            dst_addr: self.dst_addr.filter(|_| kept(DST_ADDR)),
            dst_port: self.dst_port.filter(|_| kept(DST_PORT)),
            proto: self.proto.filter(|_| kept(PROTO)),
            tcp_flags: self.tcp_flags.filter(|_| kept(TCP_FLAGS)),
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            etype,
            src_addr,
            src_port,
            dst_addr,
            dst_port,
            proto,
            tcp_flags,
        } = self;
        let fields: [(&str, Option<&dyn fmt::Display>); 7] = [
            ("etype", etype.as_ref().map(|v| v as _)),
            ("src_addr", src_addr.as_ref().map(|v| v as _)),
            ("src_port", src_port.as_ref().map(|v| v as _)),
            ("dst_addr", dst_addr.as_ref().map(|v| v as _)),
            ("dst_port", dst_port.as_ref().map(|v| v as _)),
            ("proto", proto.as_ref().map(|v| v as _)),
            ("tcp_flags", tcp_flags.as_ref().map(|v| v as _)),
        ];
        let mut separator = "";
        for (name, value) in fields {
            if let Some(value) = value {
                write!(f, "{separator}{name}={value}")?;
                separator = " ";
            }
        }
        Ok(())
    }
}

/// What a flow record tells of its flow, with its traffic scaled by the
/// sampling rate.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Record {
    pub key: Key,
    /// The exporter that sent it.
    pub sampler: IpAddr,
    pub bytes: u64,
    pub packets: u64,
}

/// A flow record of a rule whose flows are captured.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sample {
    pub rule: u32,
    pub record: Record,
}

/// What the shares of a signature are of.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Measure {
    Bytes,
    Packets,
    Records,
}

impl Measure {
    /// The measure of the first of bps, pps and fps among `exceeded`.
    pub fn of(exceeded: &BTreeSet<&str>) -> Self {
        if exceeded.contains("bps") {
            Self::Bytes
        } else if exceeded.contains("pps") {
            Self::Packets
        } else {
            Self::Records
        }
    }

    fn weigh(self, record: &Record) -> u128 {
        match self {
            Self::Bytes => record.bytes.into(),
            Self::Packets => record.packets.into(),
            Self::Records => 1,
        }
    }
}

impl fmt::Display for Measure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bytes => "bytes",
            Self::Packets => "packets",
            Self::Records => "records",
        })
    }
}

/// The least and the most bytes per packet among flow records.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub(crate) struct PacketLength {
    pub min: u64,
    pub max: u64,
}

/// How much of a pattern's traffic an exporter reported.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Sampler {
    pub sampler_address: IpAddr,
    /// From 0 to 1.
    pub share: f64,
}

/// Values that flows share, and how much of the traffic those flows are.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Pattern {
    /// From 0 to 1.
    pub share: f64,
    pub r#match: Key,
    /// Absent when none of its flow records tells both bytes and packets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_length: Option<PacketLength>,
    /// The exporters that reported it, the one with the most first.
    pub samplers: Vec<Sampler>,
}

#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Signature {
    pub by: Measure,
    /// The flow records it is drawn from.
    pub records: u64,
    /// Whether the one pattern in `top` carries the share asked for by
    /// itself.
    pub dominant: bool,
    /// The patterns with the most traffic, of the same fields.
    pub top: Vec<Pattern>,
}

impl Signature {
    /// What its patterns match, in an order by which signatures of the
    /// same patterns are equal.
    pub fn matches(&self) -> Vec<Key> {
        let mut matches = Vec::from_iter(self.top.iter().map(|pattern| pattern.r#match));
        matches.sort_unstable();
        matches
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(first) = self.top.first() else {
            return Ok(());
        };
        let percent = first.share * 100.0;
        write!(f, "{percent:.0}% of {} is {}", self.by, first.r#match)
    }
}

/// Flow records a rule matched while over its threshold.
#[derive(Debug)]
pub(crate) struct Capture {
    records: Vec<Record>,
    /// Records offered so far.
    seen: u64,
    random: u64,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            seen: 0,
            random: 0x9e37_79b9_7f4a_7c15,
        }
    }
}

impl Capture {
    pub fn add(&mut self, record: Record) {
        self.seen += 1;
        if self.records.len() < MAX_SAMPLES {
            self.records.push(record);
            return;
        }
        // Reservoir sampling: every record offered so far is as likely to
        // be among those kept.
        let at = self.random() % self.seen;
        if let Some(kept) = usize::try_from(at)
            .ok()
            .and_then(|at| self.records.get_mut(at))
        {
            *kept = record;
        }
    }

    /// Xorshift, which is random enough to sample by, and from a fixed
    /// seed gives the same records the same signature.
    fn random(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    /// The narrowest pattern that carries the share `settings` ask for; or,
    /// when no single one does, the narrowest ones that carry it together;
    /// or else the widest. `None` when no traffic was captured.
    pub fn signature(&self, settings: SignatureSettings, by: Measure) -> Option<Signature> {
        let total: u128 = self.records.iter().map(|record| by.weigh(record)).sum();
        if total == 0 {
            return None;
        }
        let carries = |weight: u128| weight * 100 >= total * u128::from(settings.share);
        let signature = |dominant, fields, top: &[(Key, u128)]| Signature {
            by,
            records: self.seen,
            dominant,
            top: (top.iter())
                .map(|&(key, weight)| self.pattern(fields, key, weight, total, by))
                .collect(),
        };

        let mut together = None;
        let mut widest = (0, Vec::new());
        for fields in LADDER {
            let top = self.top(fields, by, settings.top.into());
            if top.first().is_some_and(|&(_, weight)| carries(weight)) {
                return Some(signature(true, fields, &top[..1]));
            }
            if together.is_none() {
                let mut sum = 0;
                let enough = top.iter().position(|(_, weight)| {
                    sum += weight;
                    carries(sum)
                });
                together = enough.map(|last| (fields, top[..=last].to_vec()));
            }
            widest = (fields, top);
        }
        let (fields, top) = together.unwrap_or(widest);
        Some(signature(false, fields, &top))
    }

    /// The `count` values of `fields` with the most traffic, most first.
    fn top(&self, fields: u8, by: Measure, count: usize) -> Vec<(Key, u128)> {
        let mut weights: FxHashMap<Key, u128> = FxHashMap::default();
        for record in &self.records {
            *weights.entry(record.key.only(fields)).or_default() += by.weigh(record);
        }
        let mut top = Vec::from_iter(weights);
        top.sort_unstable_by(|(a, a_weight), (b, b_weight)| b_weight.cmp(a_weight).then(a.cmp(b)));
        top.truncate(count);
        top
    }

    fn pattern(&self, fields: u8, key: Key, weight: u128, total: u128, by: Measure) -> Pattern {
        let records = || (self.records.iter()).filter(|record| record.key.only(fields) == key);
        let lengths = records()
            .filter(|record| record.packets > 0 && record.bytes > 0)
            .map(|record| record.bytes / record.packets);
        let packet_length = lengths.fold(None, |range, length| {
            let PacketLength { min, max } = range.unwrap_or(PacketLength {
                min: length,
                max: length,
            });
            Some(PacketLength {
                min: min.min(length),
                max: max.max(length),
            })
        });
        let mut weights: FxHashMap<IpAddr, u128> = FxHashMap::default();
        for record in records() {
            *weights.entry(record.sampler).or_default() += by.weigh(record);
        }
        let mut samplers = Vec::from_iter(weights);
        samplers
            .sort_unstable_by(|(a, a_weight), (b, b_weight)| b_weight.cmp(a_weight).then(a.cmp(b)));
        let samplers = samplers.into_iter().map(|(sampler_address, part)| Sampler {
            sampler_address,
            share: share(part, weight),
        });
        Pattern {
            share: share(weight, total),
            r#match: key,
            packet_length,
            samplers: samplers.collect(),
        }
    }
}

/// The part `part` is of `whole`, in thousandths, which is as fine as a
/// sample tells.
fn share(part: u128, whole: u128) -> f64 {
    match whole {
        0 => 0.0,
        _ => (part * 1000 / whole) as f64 / 1000.0,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use serde_json::json;

    use super::*;

    const UDP: u8 = 17;
    const SETTINGS: SignatureSettings = SignatureSettings { share: 50, top: 5 };

    fn address(last: u32) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::from(0xc633_6400 + last)))
    }

    fn victim() -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)))
    }

    const ROUTER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

    fn record(key: Key, packets: u64, length: u64) -> Record {
        let key = Key {
            etype: Some(0x0800),
            ..key
        };
        Record {
            key,
            sampler: ROUTER,
            bytes: packets * length,
            packets,
        }
    }

    fn capture(records: impl IntoIterator<Item = Record>) -> Capture {
        let mut capture = Capture::default();
        records.into_iter().for_each(|record| capture.add(record));
        capture
    }

    fn signature(records: impl IntoIterator<Item = Record>) -> serde_json::Value {
        let signature = capture(records).signature(SETTINGS, Measure::Packets);
        serde_json::to_value(signature).unwrap()
    }

    /// An NTP reflection from `sources` reflectors.
    fn reflection(sources: u32) -> impl Iterator<Item = Record> {
        (0..sources).map(|source| {
            let key = Key {
                src_addr: address(source),
                src_port: Some(123),
                dst_addr: victim(),
                dst_port: Some(40_000),
                proto: Some(UDP),
                ..Key::default()
            };
            record(key, 10, 468)
        })
    }

    #[test]
    fn one_flow_with_most_of_the_traffic_is_the_signature_whole() {
        let background = reflection(10);
        let key = Key {
            src_addr: address(200),
            src_port: Some(4444),
            dst_addr: victim(),
            dst_port: Some(80),
            proto: Some(IP_PROTOCOL_TCP),
            tcp_flags: Some(0x02),
            ..Key::default()
        };
        assert_eq!(
            signature(background.chain([record(key, 300, 60)])),
            json!({
                "by": "packets",
                "records": 11,
                "dominant": true,
                "top": [{
                    "share": 0.75,
                    "match": {
                        "etype": 2048, "src_addr": "198.51.100.200", "src_port": 4444,
                        "dst_addr": "192.0.2.53", "dst_port": 80, "proto": 6, "tcp_flags": 2,
                    },
                    "packet_length": { "min": 60, "max": 60 },
                    "samplers": [{ "sampler_address": "203.0.113.1", "share": 1.0 }],
                }],
            })
        );
    }

    #[test]
    fn fields_that_differ_between_the_flows_are_left_out() {
        assert_eq!(
            signature(reflection(1000)),
            json!({
                "by": "packets",
                "records": 1000,
                "dominant": true,
                "top": [{
                    "share": 1.0,
                    "match": { "etype": 2048, "dst_addr": "192.0.2.53", "dst_port": 40000, "proto": 17 },
                    "packet_length": { "min": 468, "max": 468 },
                    "samplers": [{ "sampler_address": "203.0.113.1", "share": 1.0 }],
                }],
            })
        );
    }

    #[test]
    fn a_reflection_is_told_by_the_port_it_comes_from() {
        // Each reflector answers to a port of its own.
        let answers = reflection(1000).zip(1024..).map(|(mut record, port)| {
            record.key.dst_port = Some(port);
            record
        });
        assert_eq!(
            signature(answers)["top"][0]["match"],
            json!({ "etype": 2048, "src_port": 123, "dst_addr": "192.0.2.53", "proto": 17 })
        );
    }

    #[test]
    fn patterns_that_carry_the_share_only_together_are_all_told() {
        // To a hundred hosts from a hundred others, so that no address,
        // and no protocol, has half of it.
        let to = |proto, dst_port, tcp_flags, packets| {
            (0..100).map(move |host| {
                let key = Key {
                    src_addr: address(host),
                    dst_addr: address(100 + host),
                    dst_port,
                    proto: Some(proto),
                    tcp_flags,
                    ..Key::default()
                };
                record(key, packets, 100)
            })
        };
        let dns = to(UDP, Some(53), None, 40);
        let syn = to(IP_PROTOCOL_TCP, Some(80), Some(0x02), 35);
        let ping = to(1, None, None, 25);
        assert_eq!(
            signature(dns.chain(syn).chain(ping)),
            json!({
                "by": "packets",
                "records": 300,
                "dominant": false,
                "top": [
                    {
                        "share": 0.4,
                        "match": { "etype": 2048, "dst_port": 53, "proto": 17 },
                        "packet_length": { "min": 100, "max": 100 },
                        "samplers": [{ "sampler_address": "203.0.113.1", "share": 1.0 }],
                    },
                    {
                        "share": 0.35,
                        "match": { "etype": 2048, "dst_port": 80, "proto": 6, "tcp_flags": 2 },
                        "packet_length": { "min": 100, "max": 100 },
                        "samplers": [{ "sampler_address": "203.0.113.1", "share": 1.0 }],
                    },
                ],
            })
        );
    }

    #[test]
    fn the_shares_are_of_what_the_alert_is_over() {
        let flow = |port, packets, length| {
            let key = Key {
                dst_addr: victim(),
                dst_port: Some(port),
                proto: Some(UDP),
                ..Key::default()
            };
            record(key, packets, length)
        };
        let records = [flow(53, 90, 100), flow(443, 10, 9000)];
        let port_by = |measure| {
            let found = capture(records).signature(SETTINGS, measure).unwrap();
            found.top[0].r#match.dst_port
        };
        assert_eq!(port_by(Measure::Packets), Some(53));
        assert_eq!(port_by(Measure::Bytes), Some(443));
        assert_eq!(Measure::of(&BTreeSet::from(["bps", "pps"])), Measure::Bytes);
        assert_eq!(
            Measure::of(&BTreeSet::from(["fps", "pps"])),
            Measure::Packets
        );
        assert_eq!(Measure::of(&BTreeSet::from(["fps"])), Measure::Records);
    }

    #[test]
    fn a_pattern_tells_how_much_of_it_each_exporter_reported() {
        let key = Key {
            dst_addr: victim(),
            proto: Some(UDP),
            ..Key::default()
        };
        let from = |last, packets| Record {
            sampler: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)),
            ..record(key, packets, 100)
        };
        // Of another pattern, which is not counted with this one.
        let other = from(9, 100);
        let other = Record {
            key: Key::default(),
            ..other
        };
        let records = [from(1, 150), from(2, 600), from(1, 50), from(3, 200), other];
        assert_eq!(
            signature(records)["top"][0]["samplers"],
            json!([
                { "sampler_address": "203.0.113.2", "share": 0.6 },
                { "sampler_address": "203.0.113.1", "share": 0.2 },
                { "sampler_address": "203.0.113.3", "share": 0.2 },
            ])
        );
    }

    #[test]
    fn packet_lengths_are_told_as_the_range_they_span() {
        let key = Key {
            dst_addr: victim(),
            proto: Some(UDP),
            ..Key::default()
        };
        let range = |records: &[Record]| {
            let found = capture(records.iter().copied()).signature(SETTINGS, Measure::Packets);
            found.unwrap().top[0].packet_length
        };
        let lengths = [1216, 1162, 1492].map(|length| record(key, 10, length));
        let (min, max) = (1162, 1492);
        assert_eq!(range(&lengths), Some(PacketLength { min, max }));
        // Without bytes, as from an exporter that counts packets alone.
        assert_eq!(range(&[record(key, 10, 0)]), None);
    }

    #[test]
    fn a_flood_of_flows_is_sampled_evenly() {
        let key = |port| Key {
            dst_addr: victim(),
            dst_port: Some(port),
            proto: Some(UDP),
            ..Key::default()
        };
        // A quarter to port 53, spread over the whole flood.
        let flood = (0..100_000).map(|i| record(key(if i % 4 == 0 { 53 } else { 80 }), 1, 100));
        let capture = capture(flood);
        assert_eq!(capture.records.len(), MAX_SAMPLES);

        let found = capture.signature(SETTINGS, Measure::Packets).unwrap();
        assert_eq!(found.records, 100_000);
        assert_eq!(found.top[0].r#match.dst_port, Some(80));
        assert!((0.72..0.78).contains(&found.top[0].share), "{found:?}");
    }

    #[test]
    fn nothing_captured_has_no_signature() {
        assert_eq!(capture([]).signature(SETTINGS, Measure::Packets), None);
        let empty = record(Key::default(), 0, 0);
        assert_eq!(capture([empty]).signature(SETTINGS, Measure::Bytes), None);
    }

    #[test]
    fn flags_are_told_of_tcp_only() {
        let mut flow = CommonFlow::new(
            rustflow_core::common_flow::FlowType::Ipfix,
            0,
            [198, 51, 100, 1].into(),
            0,
        );
        flow.tcp_flags = Some(0);
        flow.proto = Some(UDP);
        assert_eq!(Key::of(&flow).tcp_flags, None);
        flow.proto = Some(IP_PROTOCOL_TCP);
        assert_eq!(Key::of(&flow).tcp_flags, Some(0));
    }

    #[test]
    fn a_signature_is_logged_by_its_first_pattern() {
        let found = capture(reflection(1000)).signature(SETTINGS, Measure::Packets);
        assert_eq!(
            found.unwrap().to_string(),
            "100% of packets is etype=2048 dst_addr=192.0.2.53 dst_port=40000 proto=17"
        );
    }
}
