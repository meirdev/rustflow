//! Parsers of the headers of a packet that may be cut short, as the header
//! of a sampled packet is. Each takes its header off the front of the
//! input, as much of it as is there, and gives `None` for a field past the
//! cut: none of them fails.

mod icmp;
mod ip;
mod link;
mod sll;
mod tcp;
mod tunnel;
mod udp;

pub use self::icmp::{Icmp, icmp};
pub use self::ip::{Ipv4, Ipv6, ipv4, ipv6};
pub use self::link::{Ethernet, Vlan, ethernet, vlan};
pub use self::sll::{Sll, Sll2, sll, sll2};
pub use self::tcp::{Tcp, tcp, tcp_flag};
pub use self::tunnel::{Geneve, Gre, Mpls, Vxlan, geneve, gre, mpls, vxlan};
pub use self::udp::{Udp, udp};

pub(crate) const ETHER_TYPE_IPV4: u16 = 0x0800;
pub(crate) const ETHER_TYPE_IPV6: u16 = 0x86dd;
const ETHER_TYPE_MPLS_UNICAST: u16 = 0x8847;
const ETHER_TYPE_MPLS_MULTICAST: u16 = 0x8848;
/// Transparent Ethernet bridging: how GRE and Geneve name an inner
/// Ethernet frame.
const ETHER_TYPE_TRANSPARENT_ETHERNET_BRIDGING: u16 = 0x6558;
/// 802.1Q, 802.1ad and the older QinQ tag.
const ETHER_TYPE_VLAN: u16 = 0x8100;
const ETHER_TYPE_SERVICE_VLAN: u16 = 0x88a8;
const ETHER_TYPE_QINQ: u16 = 0x9100;

const IP_PROTOCOL_IPV4: u8 = 4;
pub(crate) const IP_PROTOCOL_ICMP: u8 = 1;
const IP_PROTOCOL_TCP: u8 = 6;
const IP_PROTOCOL_UDP: u8 = 17;
const IP_PROTOCOL_IPV6: u8 = 41;
const IP_PROTOCOL_GRE: u8 = 47;
const IP_PROTOCOL_ESP: u8 = 50;
const IP_PROTOCOL_AH: u8 = 51;
const IP_PROTOCOL_ICMPV6: u8 = 58;
const IP_PROTOCOL_SCTP: u8 = 132;
/// MPLS in IP (RFC 4023).
const IP_PROTOCOL_MPLS: u8 = 137;

const IP_PROTOCOLS: [(&str, u8); 9] = [
    ("icmp", IP_PROTOCOL_ICMP),
    ("tcp", IP_PROTOCOL_TCP),
    ("udp", IP_PROTOCOL_UDP),
    ("gre", IP_PROTOCOL_GRE),
    ("esp", IP_PROTOCOL_ESP),
    ("ah", IP_PROTOCOL_AH),
    ("icmp6", IP_PROTOCOL_ICMPV6),
    ("ipv6-icmp", IP_PROTOCOL_ICMPV6),
    ("sctp", IP_PROTOCOL_SCTP),
];

/// The number of the IP protocol `name`, in either case.
pub fn ip_protocol(name: &str) -> Option<u8> {
    IP_PROTOCOLS
        .iter()
        .find(|(protocol, _)| protocol.eq_ignore_ascii_case(name))
        .map(|&(_, number)| number)
}

const UDP_PORT_VXLAN: u16 = 4789;
const UDP_PORT_GENEVE: u16 = 6081;

/// What a header says comes after it. The first variants are the headers
/// this module has a parser for, of the same name; [`icmp`] is for both
/// ICMP and ICMPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protocol {
    Ethernet,
    Vlan,
    Ipv4,
    Ipv6,
    Mpls,
    Tcp,
    Icmp,
    Icmpv6,
    Udp,
    Gre,
    Vxlan,
    Geneve,
    /// Something this module does not step over, by its EtherType.
    EtherType(u16),
    /// Something this module does not step over, by its IP protocol number.
    IpProtocol(u8),
    /// A UDP payload that is not a tunnel this module knows, by its
    /// destination port.
    UdpPort(u16),
    /// The rest of a fragment other than the first: the middle of some
    /// payload, not a header.
    Fragment,
}

impl Protocol {
    pub fn from_ether_type(ether_type: u16) -> Self {
        match ether_type {
            ETHER_TYPE_IPV4 => Self::Ipv4,
            ETHER_TYPE_IPV6 => Self::Ipv6,
            ETHER_TYPE_MPLS_UNICAST | ETHER_TYPE_MPLS_MULTICAST => Self::Mpls,
            ETHER_TYPE_TRANSPARENT_ETHERNET_BRIDGING => Self::Ethernet,
            ETHER_TYPE_VLAN | ETHER_TYPE_SERVICE_VLAN | ETHER_TYPE_QINQ => Self::Vlan,
            other => Self::EtherType(other),
        }
    }

    pub fn from_ip_protocol(ip_protocol: u8) -> Self {
        match ip_protocol {
            IP_PROTOCOL_IPV4 => Self::Ipv4,
            IP_PROTOCOL_IPV6 => Self::Ipv6,
            IP_PROTOCOL_ICMP => Self::Icmp,
            IP_PROTOCOL_ICMPV6 => Self::Icmpv6,
            IP_PROTOCOL_TCP => Self::Tcp,
            IP_PROTOCOL_UDP => Self::Udp,
            IP_PROTOCOL_GRE => Self::Gre,
            IP_PROTOCOL_MPLS => Self::Mpls,
            other => Self::IpProtocol(other),
        }
    }

    /// By UDP destination port.
    pub fn from_udp_port(port: u16) -> Self {
        match port {
            UDP_PORT_VXLAN => Self::Vxlan,
            UDP_PORT_GENEVE => Self::Geneve,
            other => Self::UdpPort(other),
        }
    }
}

fn clipped<'a>(input: &mut &'a [u8], length: usize) -> &'a [u8] {
    let (header, rest) = input.split_at(input.len().min(length));
    *input = rest;
    header
}

fn octets_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_protocols_are_named_in_either_case() {
        assert_eq!(ip_protocol("tcp"), Some(6));
        assert_eq!(ip_protocol("UDP"), Some(17));
        assert_eq!(ip_protocol("icmp6"), ip_protocol("ipv6-icmp"));
        assert_eq!(ip_protocol("6"), None);
        assert_eq!(ip_protocol(""), None);
    }
}
