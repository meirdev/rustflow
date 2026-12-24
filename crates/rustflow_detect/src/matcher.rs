use std::hash::Hash;
use std::net::IpAddr;
use std::ops::{BitAnd, RangeInclusive};

use ipnet::IpNet;
use rustc_hash::FxHashMap;
use rustflow_core::common_flow::CommonFlow;

/// A set of byte values, such as protocol numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct ByteSet([u64; 4]);

impl ByteSet {
    fn contains(&self, value: u8) -> bool {
        self.0[usize::from(value >> 6)] & (1 << (value & 63)) != 0
    }
}

impl FromIterator<u8> for ByteSet {
    fn from_iter<I: IntoIterator<Item = u8>>(values: I) -> Self {
        let mut set = Self::default();
        for value in values {
            set.0[usize::from(value >> 6)] |= 1 << (value & 63);
        }
        set
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct TcpFlags {
    pub set: u16,
    pub clear: u16,
}

impl TcpFlags {
    fn matches(&self, flags: u16) -> bool {
        flags & self.set == self.set && flags & self.clear == 0
    }
}

/// What a flow must have to match a rule; an absent field matches any
/// flow, a present one only flows that have the field.
#[derive(Debug, Default)]
pub(crate) struct Conditions {
    pub src_addr: Option<Vec<IpNet>>,
    pub dst_addr: Option<Vec<IpNet>>,
    pub sampler_address: Option<Vec<IpNet>>,
    pub proto: Option<ByteSet>,
    pub src_port: Option<Vec<RangeInclusive<u16>>>,
    pub dst_port: Option<Vec<RangeInclusive<u16>>>,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_type: Option<ByteSet>,
    pub in_if: Option<Vec<u32>>,
    pub out_if: Option<Vec<u32>>,
    pub src_as: Option<Vec<u32>>,
    pub dst_as: Option<Vec<u32>>,
}

fn test<C, V>(condition: &Option<C>, value: Option<V>, test: impl Fn(&C, V) -> bool) -> bool {
    match condition {
        None => true,
        Some(condition) => value.is_some_and(|value| test(condition, value)),
    }
}

fn within(nets: &[IpNet], addr: IpAddr) -> bool {
    nets.iter().any(|net| net.contains(&addr))
}

impl Conditions {
    fn matches(&self, flow: &CommonFlow) -> bool {
        test(&self.proto, flow.proto, ByteSet::contains)
            && test(&self.dst_port, flow.dst_port, |ranges, port| {
                ranges.iter().any(|range| range.contains(&port))
            })
            && test(&self.src_port, flow.src_port, |ranges, port| {
                ranges.iter().any(|range| range.contains(&port))
            })
            && test(&self.tcp_flags, flow.tcp_flags, TcpFlags::matches)
            && test(&self.icmp_type, flow.icmp_type, ByteSet::contains)
            && test(&self.in_if, flow.in_if, |values, v| values.contains(&v))
            && test(&self.out_if, flow.out_if, |values, v| values.contains(&v))
            && test(&self.src_as, flow.src_as, |values, v| values.contains(&v))
            && test(&self.dst_as, flow.dst_as, |values, v| values.contains(&v))
            && test(&self.dst_addr, flow.dst_addr, |nets, addr| {
                within(nets, addr)
            })
            && test(&self.src_addr, flow.src_addr, |nets, addr| {
                within(nets, addr)
            })
            // An IPv4 exporter heard on a dual-stack socket comes as an
            // IPv4-mapped IPv6 address.
            && test(
                &self.sampler_address,
                Some(flow.sampler_address.to_canonical()),
                |nets, addr| within(nets, addr),
            )
    }
}

/// The rules under each prefix of one address family, in a table per
/// prefix length: finding every prefix holding an address takes one lookup
/// per length the rules use, however many rules there are.
struct ByLength<A> {
    tables: Vec<(A, FxHashMap<A, Vec<u32>>)>,
}

impl<A> Default for ByLength<A> {
    fn default() -> Self {
        Self { tables: Vec::new() }
    }
}

impl<A: Copy + Eq + Hash + BitAnd<Output = A>> ByLength<A> {
    fn insert(&mut self, network: A, mask: A, rule: u32) {
        let at = match self.tables.iter().position(|(m, _)| *m == mask) {
            Some(at) => at,
            None => {
                self.tables.push((mask, FxHashMap::default()));
                self.tables.len() - 1
            }
        };
        self.tables[at].1.entry(network).or_default().push(rule);
    }

    fn covering(&self, addr: A, each: &mut impl FnMut(&[u32])) {
        for (mask, table) in &self.tables {
            if let Some(rules) = table.get(&(addr & *mask)) {
                each(rules);
            }
        }
    }
}

/// The rules under each prefix.
#[derive(Default)]
struct Prefixes {
    v4: ByLength<u32>,
    v6: ByLength<u128>,
}

impl Prefixes {
    fn insert(&mut self, net: IpNet, rule: u32) {
        match net {
            IpNet::V4(net) => self
                .v4
                .insert(net.network().into(), net.netmask().into(), rule),
            IpNet::V6(net) => self
                .v6
                .insert(net.network().into(), net.netmask().into(), rule),
        }
    }

    /// The rules of every prefix holding `addr`.
    fn covering(&self, addr: IpAddr, mut each: impl FnMut(&[u32])) {
        match addr {
            IpAddr::V4(addr) => self.v4.covering(addr.into(), &mut each),
            IpAddr::V6(addr) => self.v6.covering(addr.into(), &mut each),
        }
    }
}

/// Finds the rules a flow matches without trying every rule, the way a
/// router classifies packets: rules are filed under their destination
/// prefixes, or their source prefixes when they have no destination, so a
/// flow is tested only against the rules of the prefixes holding its
/// addresses. Rules with neither are tested on every flow.
pub(crate) struct Matcher {
    dst: Prefixes,
    src: Prefixes,
    unindexed: Vec<u32>,
    conditions: Vec<Conditions>,
}

impl Matcher {
    pub fn new(mut conditions: Vec<Conditions>) -> Self {
        let mut dst = Prefixes::default();
        let mut src = Prefixes::default();
        let mut unindexed = Vec::new();
        for (rule, conditions) in (0..).zip(&mut conditions) {
            // Being filed under the prefix tests it, so the conditions no
            // longer have to.
            if let Some(nets) = conditions.dst_addr.take() {
                nets.into_iter().for_each(|net| dst.insert(net, rule));
            } else if let Some(nets) = conditions.src_addr.take() {
                nets.into_iter().for_each(|net| src.insert(net, rule));
            } else {
                unindexed.push(rule);
            }
        }
        Self {
            dst,
            src,
            unindexed,
            conditions,
        }
    }

    /// Calls `each` with every rule `flow` matches, once per rule.
    pub fn for_each_match(&self, flow: &CommonFlow, mut each: impl FnMut(u32)) {
        let mut test = |rules: &[u32]| {
            for &rule in rules {
                if self.conditions[rule as usize].matches(flow) {
                    each(rule);
                }
            }
        };
        if let Some(addr) = flow.dst_addr {
            self.dst.covering(addr, &mut test);
        }
        if let Some(addr) = flow.src_addr {
            self.src.covering(addr, &mut test);
        }
        test(&self.unindexed);
    }

    pub fn unindexed(&self) -> usize {
        self.unindexed.len()
    }
}

#[cfg(test)]
mod tests {
    use rustflow_core::common_flow::FlowType;

    use super::*;

    fn flow(dst: &str, proto: u8, dst_port: u16) -> CommonFlow {
        let mut flow = CommonFlow::new(FlowType::Ipfix, 0, "198.51.100.1".parse().unwrap(), 0);
        flow.src_addr = Some("203.0.113.7".parse().unwrap());
        flow.dst_addr = Some(dst.parse().unwrap());
        flow.proto = Some(proto);
        flow.dst_port = Some(dst_port);
        flow
    }

    fn net(text: &str) -> Option<Vec<IpNet>> {
        Some(vec![text.parse().unwrap()])
    }

    fn matches(matcher: &Matcher, flow: &CommonFlow) -> Vec<u32> {
        let mut rules = Vec::new();
        matcher.for_each_match(flow, |rule| rules.push(rule));
        rules.sort_unstable();
        rules
    }

    #[test]
    fn finds_every_covering_rule() {
        let matcher = Matcher::new(vec![
            Conditions {
                dst_addr: net("192.0.2.0/24"),
                ..Default::default()
            },
            Conditions {
                dst_addr: net("192.0.2.53/32"),
                proto: Some(ByteSet::from_iter([17])),
                dst_port: Some(vec![53..=53, 853..=853]),
                ..Default::default()
            },
            Conditions {
                src_addr: net("203.0.113.0/24"),
                ..Default::default()
            },
            Conditions {
                proto: Some(ByteSet::from_iter([6])),
                ..Default::default()
            },
            Conditions {
                dst_addr: net("2001:db8::/32"),
                ..Default::default()
            },
        ]);
        assert_eq!(matcher.unindexed(), 1);
        assert_eq!(matches(&matcher, &flow("192.0.2.53", 17, 53)), [0, 1, 2]);
        assert_eq!(matches(&matcher, &flow("192.0.2.53", 6, 53)), [0, 2, 3]);
        assert_eq!(matches(&matcher, &flow("192.0.2.9", 17, 53)), [0, 2]);
        assert_eq!(matches(&matcher, &flow("2001:db8::1", 17, 53)), [2, 4]);
    }

    #[test]
    fn an_ipv4_exporter_matches_when_heard_over_ipv6() {
        let matcher = Matcher::new(vec![Conditions {
            sampler_address: net("127.0.0.1/32"),
            ..Default::default()
        }]);
        let mut flow = flow("192.0.2.1", 17, 53);
        flow.sampler_address = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(matches(&matcher, &flow), [0]);
        flow.sampler_address = "127.0.0.1".parse().unwrap();
        assert_eq!(matches(&matcher, &flow), [0]);
        flow.sampler_address = "::ffff:127.0.0.2".parse().unwrap();
        assert!(matches(&matcher, &flow).is_empty());
    }

    #[test]
    fn a_missing_field_does_not_match() {
        let matcher = Matcher::new(vec![Conditions {
            tcp_flags: Some(TcpFlags {
                set: 0x02,
                clear: 0x10,
            }),
            ..Default::default()
        }]);
        let mut syn = flow("192.0.2.1", 6, 80);
        assert!(matches(&matcher, &syn).is_empty());
        syn.tcp_flags = Some(0x02);
        assert_eq!(matches(&matcher, &syn), [0]);
        syn.tcp_flags = Some(0x12);
        assert!(matches(&matcher, &syn).is_empty());
    }
}
