#![no_main]

use std::time::Instant;

use jiff::Timestamp;
use libfuzzer_sys::fuzz_target;
use rustflow_core::reader::{Datagram, Processor, SflowPacket, SflowProcessor};
use rustflow_core::sflow_v5;

fuzz_target!(|data: &[u8]| {
    let mut processor = SflowProcessor::default();
    let datagram = Datagram {
        payload: data,
        from: ([192, 0, 2, 1], 6343).into(),
        received: Timestamp::UNIX_EPOCH,
        now: Instant::now(),
    };

    let Ok((packet, summary)) = processor.parse(&datagram) else {
        return;
    };
    let mut flows = Vec::new();
    processor.convert(&datagram, &packet, &mut flows);
    assert_eq!(flows.len(), summary.flows);

    serde_json::to_writer(std::io::sink(), &packet).expect("a packet serializes");
    // Not every packet that parses can be written again, but writing must
    // not panic.
    let SflowPacket::V5(packet) = &packet;
    let _ = sflow_v5::encode_packet(&mut Vec::new(), packet);
});
