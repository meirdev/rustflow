use std::fs;
use std::path::Path;

use rustflow_core::reader::{PcapSource, Recv, Source};
use rustflow_core::sflow_v5::{encode_packet, parse};

#[test]
fn the_conformance_captures_survive_a_round_trip() {
    let captures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/conformance/sflow_v5");
    let mut packets = 0;
    for entry in fs::read_dir(captures).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "pcap") {
            continue;
        }
        let mut source = PcapSource::open(&path).unwrap();
        while let Recv::Datagram(datagram) = source.recv().unwrap() {
            // Some captures hold datagrams that must not parse.
            let Ok(packet) = parse(datagram.payload) else {
                continue;
            };
            let mut encoded = Vec::new();
            encode_packet(&mut encoded, &packet).unwrap();
            assert_eq!(parse(&encoded).unwrap(), packet, "{}", path.display());
            packets += 1;
        }
    }
    assert!(packets > 0);
}
