use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};

use rustflow_core::information_element::Registry;
use rustflow_core::reader::{
    Datagram, NetflowPacket, NetflowProcessor, PcapSource, Processor, ReadError, Recv,
    SflowProcessor, Source,
};
use rustflow_core::{ParseError, ipfix, netflow_v5, netflow_v9, sflow_v5};

fn captures(directory: &str) -> Vec<PathBuf> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/conformance")
        .join(directory);
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "pcap")
        })
        .collect()
}

/// Parses, encodes and parses again each datagram of a protocol's conformance
/// captures.
fn round_trip<P: PartialEq + Debug, E: Debug>(
    protocol: &str,
    parse: impl Fn(&[u8]) -> Result<P, ParseError>,
    encode_packet: impl Fn(&mut Vec<u8>, &P) -> Result<usize, E>,
) {
    let mut packets = 0;
    for path in captures(protocol) {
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

/// Not every packet that parses can be written again: one with a Set of an
/// unknown template, for example.
fn encode(packet: &NetflowPacket, registry: &Registry) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let written = match packet {
        NetflowPacket::V5(packet) => netflow_v5::encode_packet(&mut out, packet).is_ok(),
        NetflowPacket::V9(packet) => netflow_v9::encode_packet(&mut out, packet, registry).is_ok(),
        NetflowPacket::Ipfix(packet) => ipfix::encode_packet(&mut out, packet, registry).is_ok(),
    };
    written.then_some(out)
}

/// NetFlow v9 and IPFIX are read with the templates of earlier datagrams, so
/// one processor reads a capture as sent and another reads what the encoder
/// makes of each of its packets.
fn round_trip_with_templates(directory: &str) {
    let registry = Registry::iana();
    let mut packets = 0;
    for path in captures(directory) {
        let mut original = NetflowProcessor::default();
        let mut rewritten = NetflowProcessor::default();
        let mut source = PcapSource::open(&path).unwrap();
        while let Recv::Datagram(datagram) = source.recv().unwrap() {
            let written = (original.parse(&datagram).ok())
                .and_then(|(packet, _)| Some((encode(&packet, &registry)?, packet)));
            let Some((written, mut packet)) = written else {
                // The second processor still learns what this datagram taught.
                let _ = rewritten.parse(&datagram);
                continue;
            };
            let written = Datagram {
                payload: &written,
                ..datagram
            };
            let (again, _) = rewritten.parse(&written).unwrap();
            match (&mut packet, &again) {
                // The encoder pads a set to four octets where the message as
                // sent may not have.
                (NetflowPacket::Ipfix(packet), NetflowPacket::Ipfix(again)) => {
                    packet.header.length = again.header.length;
                }
                // The encoder counts the records, and the packet as sent may
                // have counted them wrong.
                (NetflowPacket::V9(packet), NetflowPacket::V9(again)) => {
                    packet.header.count = again.header.count;
                }
                _ => {}
            }
            // Compared as they print: a NaN is not equal to itself.
            assert_eq!(
                format!("{packet:?}"),
                format!("{again:?}"),
                "{}",
                path.display()
            );
            packets += 1;
        }
    }
    assert!(packets > 0);
}

#[test]
fn netflow_v9() {
    round_trip_with_templates("netflow_v9");
}

#[test]
fn ipfix() {
    round_trip_with_templates("ipfix");
}

#[test]
fn vendors() {
    round_trip_with_templates("vendors");
}

/// The captures of the examples the RFCs print octet by octet (RFC 3954
/// section 11, RFC 7011 appendix A): the encoder writes each datagram back
/// as it stands there.
fn written_as_printed(capture: &str) {
    let registry = Registry::iana();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/conformance")
        .join(capture);
    let mut processor = NetflowProcessor::default();
    let mut source = PcapSource::open(&path).unwrap();
    let mut packets = 0;
    while let Recv::Datagram(datagram) = source.recv().unwrap() {
        let (packet, _) = processor.parse(&datagram).unwrap();
        assert_eq!(
            encode(&packet, &registry).as_deref(),
            Some(datagram.payload)
        );
        packets += 1;
    }
    assert!(packets > 0);
}

#[test]
fn the_examples_of_rfc_3954_are_written_as_printed() {
    written_as_printed("netflow_v9/s11_examples.pcap");
}

#[test]
fn the_examples_of_rfc_7011_are_written_as_printed() {
    written_as_printed("ipfix/appendix_a_examples.pcap");
}

/// Reads the datagrams of a protocol's captures, and the start of each cut
/// off at every length.
fn errors_have_a_label<P: Processor + Default>(directory: &str) {
    let mut processor = P::default();
    let mut errors = 0;
    for path in captures(directory) {
        let mut source = PcapSource::open(&path).unwrap();
        while let Recv::Datagram(datagram) = source.recv().unwrap() {
            let payload = datagram.payload;
            let cuts = (0..payload.len().min(500)).chain([payload.len()]);
            for length in cuts {
                let read = processor.parse(&Datagram {
                    payload: &payload[..length],
                    ..datagram
                });
                if let Err(ReadError::Parse { error, .. }) = read {
                    assert!(error.label().is_some(), "{} at {length}", path.display());
                    errors += 1;
                }
            }
        }
    }
    assert!(errors > 0);
}

#[test]
fn an_error_says_what_did_not_parse() {
    for directory in ["netflow_v5", "netflow_v9", "ipfix"] {
        errors_have_a_label::<NetflowProcessor>(directory);
    }
    errors_have_a_label::<SflowProcessor>("sflow_v5");
}
