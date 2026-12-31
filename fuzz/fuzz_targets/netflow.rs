#![no_main]

use std::time::Instant;

use jiff::Timestamp;
use libfuzzer_sys::fuzz_target;
use rustflow_core::information_element::Registry;
use rustflow_core::reader::{Datagram, NetflowPacket, NetflowProcessor, Processor};
use rustflow_core::{ipfix, netflow_v5, netflow_v9};

fn datagram(payload: &[u8]) -> Datagram<'_> {
    Datagram {
        payload,
        from: ([192, 0, 2, 1], 2055).into(),
        received: Timestamp::UNIX_EPOCH,
        now: Instant::now(),
    }
}

fuzz_target!(|data: &[u8]| {
    let registry = Registry::iana();
    let mut processor = NetflowProcessor::default();
    let mut flows = Vec::new();
    let mut encoded = Vec::new();

    let mut rest = data;
    while let [high, low, tail @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low])).min(tail.len());
        let (payload, tail) = tail.split_at(length);
        rest = tail;

        let datagram = datagram(payload);
        let Ok((packet, summary)) = processor.parse(&datagram) else {
            continue;
        };
        flows.clear();
        processor.convert(&datagram, &packet, &mut flows);
        assert_eq!(flows.len(), summary.flows);

        serde_json::to_writer(std::io::sink(), &packet).expect("a packet serializes");
        // Not every packet that parses can be written again, but writing
        // must not panic.
        encoded.clear();
        let _ = match &packet {
            NetflowPacket::V5(packet) => netflow_v5::encode_packet(&mut encoded, packet).is_ok(),
            NetflowPacket::V9(packet) => {
                netflow_v9::encode_packet(&mut encoded, packet, &registry).is_ok()
            }
            NetflowPacket::Ipfix(packet) => {
                ipfix::encode_packet(&mut encoded, packet, &registry).is_ok()
            }
        };
    }
    let _ = processor.process(&datagram(rest), &mut flows);
});
