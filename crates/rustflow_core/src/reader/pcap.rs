use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{Block, PcapNgReader};

use super::source::{Datagram, Recv, Source};
use crate::net::{self, Protocol};

/// How a pcapng file starts: its Section Header Block type.
const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// The most a capture's clock runs ahead of its first datagram: more than
/// any capture spans, and little enough that a timestamp no clock gave does
/// not overflow the `Instant`.
const MAX_ELAPSED: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// The UDP datagrams of a pcap or pcapng capture, received when they were
/// captured.
pub struct PcapSource<R: Read> {
    capture: Capture<R>,
    port: Option<u16>,
    /// The capture time of the first datagram, and the `Instant` it stands
    /// for, so that templates expire by the capture's clock rather than by
    /// how fast it is read.
    clock: Option<(Duration, Instant)>,
    buffer: Vec<u8>,
    /// The packets of a link type or pcapng block type that is not supported.
    /// One that is merely not a UDP datagram, or not of `port`, is not counted.
    skipped: u64,
    failed: bool,
}

enum Capture<R: Read> {
    Pcap(PcapReader<R>),
    PcapNg {
        reader: PcapNgReader<R>,
        /// By interface ID.
        interfaces: Vec<Interface>,
    },
}

/// What a pcapng interface says of the packets captured on it.
#[derive(Debug, Clone, Copy)]
struct Interface {
    link: DataLink,
    /// `if_tsresol`: the unit of a timestamp. The top bit set, the rest is
    /// a negative power of 2; clear, of 10.
    resolution: u8,
    /// `if_tsoffset`: seconds to add to a timestamp, signed.
    offset: i64,
}

impl Interface {
    /// Microseconds, when `if_tsresol` is absent.
    const DEFAULT_RESOLUTION: u8 = 6;
    const BINARY_RESOLUTION: u8 = 0x80;

    fn new(block: &InterfaceDescriptionBlock<'_>) -> Self {
        let mut interface = Self {
            link: block.linktype,
            ..Self::default()
        };
        for option in &block.options {
            match *option {
                InterfaceDescriptionOption::IfTsResol(resolution) => {
                    interface.resolution = resolution;
                }
                InterfaceDescriptionOption::IfTsOffset(offset) => interface.offset = offset as i64,
                _ => {}
            }
        }
        interface
    }

    /// The time since the Unix epoch of a timestamp, given as pcap-file
    /// gives it: its ticks, as nanoseconds whatever the resolution.
    fn time(&self, timestamp: Duration) -> Duration {
        let ticks = timestamp.as_nanos();
        let power = u32::from(self.resolution & !Self::BINARY_RESOLUTION);
        let nanos = if self.resolution & Self::BINARY_RESOLUTION != 0 {
            (ticks * 1_000_000_000).checked_shr(power).unwrap_or(0)
        } else if power <= 9 {
            ticks * 10u128.pow(9 - power)
        } else {
            ticks / 10u128.checked_pow(power - 9).unwrap_or(u128::MAX)
        };
        let time = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        let offset = Duration::from_secs(self.offset.unsigned_abs());
        if self.offset < 0 {
            time.saturating_sub(offset)
        } else {
            time.saturating_add(offset)
        }
    }
}

impl Default for Interface {
    /// For a packet of an interface no block described.
    fn default() -> Self {
        Self {
            link: DataLink::ETHERNET,
            resolution: Self::DEFAULT_RESOLUTION,
            offset: 0,
        }
    }
}

impl<R: Read> fmt::Debug for PcapSource<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapSource")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl PcapSource<BufReader<File>> {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::new(BufReader::new(File::open(path)?))
    }
}

impl<R: BufRead> PcapSource<R> {
    pub fn new(mut reader: R) -> io::Result<Self> {
        let capture = if reader.fill_buf()?.starts_with(&PCAPNG_MAGIC) {
            Capture::PcapNg {
                reader: PcapNgReader::new(reader).map_err(invalid_data)?,
                interfaces: Vec::new(),
            }
        } else {
            Capture::Pcap(PcapReader::new(reader).map_err(invalid_data)?)
        };
        Ok(Self {
            capture,
            port: None,
            clock: None,
            buffer: Vec::new(),
            skipped: 0,
            failed: false,
        })
    }
}

impl<R: Read> PcapSource<R> {
    /// Only the datagrams sent to or from `port`.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Reads the next datagram's payload into the buffer, and gives its
    /// capture time and source.
    fn next_datagram(&mut self) -> io::Result<Option<(Duration, SocketAddr)>> {
        loop {
            let datagram = match &mut self.capture {
                Capture::Pcap(reader) => {
                    let link = reader.header().datalink;
                    let Some(packet) = reader.next_packet() else {
                        return Ok(None);
                    };
                    let packet = packet.map_err(invalid_data)?;
                    udp_payload(
                        link,
                        &packet.data,
                        self.port,
                        &mut self.buffer,
                        &mut self.skipped,
                    )
                    .map(|from| (packet.timestamp, from))
                }
                Capture::PcapNg { reader, interfaces } => {
                    let Some(block) = reader.next_block() else {
                        return Ok(None);
                    };
                    match block.map_err(invalid_data)? {
                        // A new section numbers its interfaces anew.
                        Block::SectionHeader(_) => {
                            interfaces.clear();
                            None
                        }
                        Block::InterfaceDescription(block) => {
                            interfaces.push(Interface::new(&block));
                            None
                        }
                        Block::EnhancedPacket(packet) => {
                            let interface = interfaces
                                .get(packet.interface_id as usize)
                                .copied()
                                .unwrap_or_default();
                            udp_payload(
                                interface.link,
                                &packet.data,
                                self.port,
                                &mut self.buffer,
                                &mut self.skipped,
                            )
                            .map(|from| (interface.time(packet.timestamp), from))
                        }
                        // One has no capture time, the other is obsolete.
                        Block::SimplePacket(_) | Block::Packet(_) => {
                            self.skipped += 1;
                            None
                        }
                        _ => None,
                    }
                }
            };
            if datagram.is_some() {
                return Ok(datagram);
            }
        }
    }
}

impl<R: Read> Source for PcapSource<R> {
    fn recv(&mut self) -> io::Result<Recv<'_>> {
        // pcap-file does not get past an error: it would give the same one
        // forever.
        if self.failed {
            return Ok(Recv::End);
        }
        let datagram = self.next_datagram();
        self.failed = datagram.is_err();
        let Some((captured, from)) = datagram? else {
            return Ok(Recv::End);
        };

        let (first_capture, first_instant) = *self.clock.get_or_insert((captured, Instant::now()));
        Ok(Recv::Datagram(Datagram {
            payload: &self.buffer,
            from,
            // A time past what a `Timestamp` holds is one no clock gave.
            received: Timestamp::UNIX_EPOCH
                .checked_add(captured)
                .unwrap_or(Timestamp::UNIX_EPOCH),
            now: first_instant + captured.saturating_sub(first_capture).min(MAX_ELAPSED),
        }))
    }

    fn skipped(&self) -> u64 {
        self.skipped
    }
}

/// Copies the UDP payload of a link-layer frame into `buffer`, if it is one
/// to or from `port`, and gives its source. Tunnels are not looked into:
/// this is the outermost UDP datagram. Fragments are not put together: the
/// first one gives the part of the datagram it holds, the others nothing.
/// `skipped` counts the frames of a link type that is not supported.
fn udp_payload(
    link: DataLink,
    frame: &[u8],
    port: Option<u16>,
    buffer: &mut Vec<u8>,
    skipped: &mut u64,
) -> Option<SocketAddr> {
    let mut input = frame;
    let mut protocol = match link {
        DataLink::ETHERNET => net::ethernet(&mut input).protocol()?,
        DataLink::LINUX_SLL => net::sll(&mut input).protocol()?,
        DataLink::LINUX_SLL2 => net::sll2(&mut input).protocol()?,
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => ip_version(input)?,
        // BSD loopback: a 4-octet address family, then the IP packet.
        DataLink::NULL | DataLink::LOOP => {
            input = input.get(4..)?;
            ip_version(input)?
        }
        _ => {
            *skipped += 1;
            return None;
        }
    };
    while protocol == Protocol::Vlan {
        protocol = net::vlan(&mut input).protocol()?;
    }

    let (source, protocol): (IpAddr, Protocol) = match protocol {
        Protocol::Ipv4 => {
            let ip = net::ipv4(&mut input);
            (ip.source()?.into(), ip.protocol()?)
        }
        Protocol::Ipv6 => {
            let ip = net::ipv6(&mut input);
            (ip.source()?.into(), ip.protocol()?)
        }
        _ => return None,
    };
    if protocol != Protocol::Udp {
        return None;
    }
    let udp = net::udp(&mut input);
    let (source_port, destination_port) = (udp.source()?, udp.destination()?);
    if port.is_some_and(|port| source_port != port && destination_port != port) {
        return None;
    }
    // The UDP length leaves out any link-layer padding after the datagram.
    let payload_length = usize::from(udp.length()?).checked_sub(8)?;
    let payload = input.get(..payload_length).unwrap_or(input);

    buffer.clear();
    buffer.extend_from_slice(payload);
    Some(SocketAddr::new(source, source_port))
}

fn ip_version(packet: &[u8]) -> Option<Protocol> {
    match packet.first()? >> 4 {
        4 => Some(Protocol::Ipv4),
        6 => Some(Protocol::Ipv6),
        _ => None,
    }
}

fn invalid_data(error: pcap_file::PcapError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_capture_gives_one_error_and_ends() {
        // A little-endian pcap header, and one octet of a packet.
        let mut capture = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        capture.extend([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
        capture.push(0);

        let mut source = PcapSource::new(&capture[..]).unwrap();
        assert!(source.recv().is_err());
        assert!(matches!(source.recv(), Ok(Recv::End)));
    }
}
