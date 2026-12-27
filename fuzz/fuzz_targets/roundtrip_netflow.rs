#![no_main]

use std::fmt::Debug;
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use rustflow_core::information_element::Registry;
use rustflow_core::reader::{NetflowPacket, NetflowProcessor, Processor};
use rustflow_core::{ipfix, netflow_v5, netflow_v9};

/// Not every packet that parses can be written again, but its values are of
/// the types of their elements.
fn encode(packet: &NetflowPacket, registry: &Registry) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let written = match packet {
        NetflowPacket::V5(packet) => netflow_v5::encode_packet(&mut out, packet).is_ok(),
        NetflowPacket::V9(packet) => {
            let result = netflow_v9::encode_packet(&mut out, packet, registry);
            assert!(!matches!(
                result,
                Err(netflow_v9::EncodeError::WrongType { .. })
            ));
            result.is_ok()
        }
        NetflowPacket::Ipfix(packet) => {
            let result = ipfix::encode_packet(&mut out, packet, registry);
            assert!(!matches!(result, Err(ipfix::EncodeError::WrongType { .. })));
            result.is_ok()
        }
    };
    written.then_some(out)
}

/// Compared as they print: a NaN is not equal to itself.
fn assert_same(first: &impl Debug, second: &impl Debug) {
    assert_eq!(format!("{first:?}"), format!("{second:?}"));
}

fuzz_target!(|data: &[u8]| {
    let registry = Registry::iana();
    let mut original = NetflowProcessor::default();
    let mut rewritten = NetflowProcessor::default();
    let from = ([192, 0, 2, 1], 2055).into();
    let now = Instant::now();

    let mut rest = data;
    while let [high, low, tail @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low])).min(tail.len());
        let (datagram, tail) = tail.split_at(length);
        rest = tail;

        let written = (original.parse(from, datagram, now).ok())
            .and_then(|packet| Some((encode(&packet, &registry)?, packet)));
        let Some((written, mut packet)) = written else {
            // The second processor still learns what this datagram taught.
            let _ = rewritten.parse(from, datagram, now);
            continue;
        };
        let again = rewritten
            .parse(from, &written, now)
            .expect("a written packet parses");
        match (&mut packet, &again) {
            // The encoder pads a set to four octets where the message as sent
            // may not have, so the length of the message can differ.
            (NetflowPacket::Ipfix(packet), NetflowPacket::Ipfix(again)) => {
                packet.header.length = again.header.length;
            }
            // The encoder counts the records, and the packet as sent may have
            // counted them wrong.
            (NetflowPacket::V9(packet), NetflowPacket::V9(again)) => {
                packet.header.count = again.header.count;
            }
            _ => {}
        }
        assert_same(&packet, &again);
        assert_eq!(
            encode(&again, &registry).as_deref(),
            Some(written.as_slice())
        );
    }
});
