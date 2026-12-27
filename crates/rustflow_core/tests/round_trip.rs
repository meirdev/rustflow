use std::fmt::Debug;
use std::fs;
use std::path::Path;

use rustflow_core::reader::{PcapSource, Recv, Source};
use rustflow_core::{ParseError, netflow_v5, sflow_v5};

/// Parses, encodes and parses again each datagram of a protocol's conformance
/// captures.
fn round_trip<P: PartialEq + Debug, E: Debug>(
    protocol: &str,
    parse: impl Fn(&[u8]) -> Result<P, ParseError>,
    encode_packet: impl Fn(&mut Vec<u8>, &P) -> Result<usize, E>,
) {
    let captures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/conformance")
        .join(protocol);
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

#[test]
fn netflow_v5() {
    round_trip("netflow_v5", netflow_v5::parse, netflow_v5::encode_packet);
}

#[test]
fn sflow_v5() {
    round_trip("sflow_v5", sflow_v5::parse, sflow_v5::encode_packet);
}
