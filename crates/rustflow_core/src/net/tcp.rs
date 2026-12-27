use std::fmt;

use super::{clipped, octets_at};

const HEADER_LENGTH: usize = 20;

const FLAGS: [(&str, u16); 9] = [
    ("fin", 0x001),
    ("syn", 0x002),
    ("rst", 0x004),
    ("psh", 0x008),
    ("ack", 0x010),
    ("urg", 0x020),
    ("ece", 0x040),
    ("cwr", 0x080),
    ("ns", 0x100),
];

/// The bit in `tcpControlBits` of the TCP flag `name`, in either case.
pub fn tcp_flag(name: &str) -> Option<u16> {
    FLAGS
        .iter()
        .find(|(flag, _)| flag.eq_ignore_ascii_case(name))
        .map(|&(_, bit)| bit)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tcp<'a> {
    header: &'a [u8],
}

impl Tcp<'_> {
    pub fn source(&self) -> Option<u16> {
        octets_at(self.header, 0).map(u16::from_be_bytes)
    }

    pub fn destination(&self) -> Option<u16> {
        octets_at(self.header, 2).map(u16::from_be_bytes)
    }

    pub fn flags(&self) -> Option<u8> {
        self.header.get(13).copied()
    }
}

impl fmt::Debug for Tcp<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tcp")
            .field("source", &self.source())
            .field("destination", &self.destination())
            .field("flags", &self.flags())
            .finish()
    }
}

pub fn tcp<'a>(input: &mut &'a [u8]) -> Tcp<'a> {
    Tcp {
        header: clipped(input, HEADER_LENGTH),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_are_named_in_either_case() {
        assert_eq!(tcp_flag("syn"), Some(0x002));
        assert_eq!(tcp_flag("ACK"), Some(0x010));
        assert_eq!(tcp_flag("ns"), Some(0x100));
        assert_eq!(tcp_flag("push"), None);
        assert_eq!(tcp_flag(""), None);
    }
}
