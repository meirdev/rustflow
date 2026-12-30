use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use jiff::Timestamp;

use super::ReadError;
use super::sequence::{Sequence, Sequences};
use crate::common_flow::{
    CommonFlow, ExporterOptions, ExtraFields, FlowType, from_ipfix, from_netflow_v5,
    from_netflow_v9, from_sflow_v5,
};
use crate::information_element::Registry;
use crate::set::Set;
use crate::sflow_v5::Sample;
use crate::timed_map::BoundedTimedMap;
use crate::{ipfix, netflow_v5, netflow_v9, sflow_v5};

const TEMPLATE_CAPACITY: usize = 4096;
const TEMPLATE_TTL: Duration = Duration::from_mins(30);

const OPTIONS_CAPACITY: usize = 1024;
const MAX_EXPORTERS: usize = 4096;

pub trait Processor {
    type Packet;

    fn parse(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> Result<Self::Packet, ReadError>;

    fn convert(
        &mut self,
        from: SocketAddr,
        packet: &Self::Packet,
        received_ns: i64,
        now: Instant,
        flows: &mut Vec<CommonFlow>,
    );

    /// What a packet holds. Its [`Summary::sequence`] is not known here;
    /// [`sequence`](Self::sequence) tells it.
    fn summary(packet: &Self::Packet) -> Summary;

    /// Where the packet's sequence number stands in its stream, which the
    /// packet then moves on: to be asked once for each packet received, in
    /// the order they were.
    fn sequence(&mut self, from: SocketAddr, packet: &Self::Packet, now: Instant) -> Sequence;

    /// Parses a datagram and adds its flows to `flows`, in one step.
    fn process(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        received: Timestamp,
        now: Instant,
        flows: &mut Vec<CommonFlow>,
    ) -> Result<Summary, ReadError> {
        let packet = self.parse(from, payload, now)?;
        self.convert(from, &packet, nanoseconds(received), now, flows);
        let sequence = self.sequence(from, &packet, now);
        Ok(Self::summary(&packet).with_sequence(sequence))
    }
}

/// What one datagram held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    pub flow_type: FlowType,
    /// The flows it carries: one for each data record or flow sample.
    pub flows: usize,
    /// The data sets it could not decode, for lack of a template that
    /// matches them. How many records they held is not known.
    pub undecoded_sets: usize,
    /// The sFlow samples of a standard format whose data does not follow it.
    /// `flows` leaves them out.
    pub undecoded_samples: usize,
    /// Whether datagrams of its stream went missing before it.
    pub sequence: Sequence,
}

impl Summary {
    pub fn new(flow_type: FlowType, flows: usize) -> Self {
        Self {
            flow_type,
            flows,
            undecoded_sets: 0,
            undecoded_samples: 0,
            sequence: Sequence::Unknown,
        }
    }

    pub fn with_undecoded_sets(mut self, undecoded_sets: usize) -> Self {
        self.undecoded_sets = undecoded_sets;
        self
    }

    pub fn with_undecoded_samples(mut self, undecoded_samples: usize) -> Self {
        self.undecoded_samples = undecoded_samples;
        self
    }

    pub fn with_sequence(mut self, sequence: Sequence) -> Self {
        self.sequence = sequence;
        self
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "protocol", content = "packet"))]
pub enum NetflowPacket {
    #[cfg_attr(feature = "serde", serde(rename = "netflow_v5"))]
    V5(netflow_v5::Packet),
    #[cfg_attr(feature = "serde", serde(rename = "netflow_v9"))]
    V9(netflow_v9::Packet),
    #[cfg_attr(feature = "serde", serde(rename = "ipfix"))]
    Ipfix(ipfix::Packet),
}

impl NetflowPacket {
    pub fn flow_type(&self) -> FlowType {
        match self {
            Self::V5(_) => FlowType::NetflowV5,
            Self::V9(_) => FlowType::NetflowV9,
            Self::Ipfix(_) => FlowType::Ipfix,
        }
    }

    pub fn flow_count(&self) -> usize {
        match self {
            Self::V5(packet) => packet.flow_records.len(),
            Self::V9(packet) => data_records(&packet.flow_sets),
            Self::Ipfix(packet) => data_records(&packet.sets),
        }
    }

    pub fn undecoded_sets(&self) -> usize {
        match self {
            Self::V5(_) => 0,
            Self::V9(packet) => undecoded(&packet.flow_sets),
            Self::Ipfix(packet) => undecoded(&packet.sets),
        }
    }

    /// The stream that numbers the packet, its sequence number, and how far
    /// the packet moves that number on.
    fn sequence(&self) -> (NetflowStream, u32, Option<u32>) {
        match self {
            Self::V5(packet) => {
                let header = &packet.header;
                let stream = NetflowStream::V5 {
                    engine_type: header.engine_type,
                    engine_id: header.engine_id,
                };
                let flows = u32::try_from(packet.flow_records.len()).ok();
                (stream, header.flow_sequence, flows)
            }
            Self::V9(packet) => {
                let header = &packet.header;
                let stream = NetflowStream::V9 {
                    source_id: header.source_id,
                };
                (stream, header.sequence_number, Some(1))
            }
            Self::Ipfix(packet) => {
                let header = &packet.header;
                let stream = NetflowStream::Ipfix {
                    observation_domain_id: header.observation_domain_id,
                };
                (stream, header.sequence_number, ipfix_records(&packet.sets))
            }
        }
    }
}

/// What an exporter numbers on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NetflowStream {
    V5 { engine_type: u8, engine_id: u8 },
    V9 { source_id: u32 },
    Ipfix { observation_domain_id: u32 },
}

/// The records an IPFIX sequence number counts (RFC 7011 §3.1): those of
/// data sets, options data included, and not template records. An undecoded
/// set holds a number of them that is not known.
fn ipfix_records(sets: &[ipfix::Set]) -> Option<u32> {
    let mut records = 0;
    for set in sets {
        records += match set {
            Set::Data(data_set) => data_set.records.len(),
            Set::OptionsData(data_set) => data_set.records.len(),
            Set::Undecoded { .. } => return None,
            Set::Templates(_) | Set::OptionsTemplates(_) | Set::Unknown { .. } => 0,
        };
    }
    u32::try_from(records).ok()
}

fn data_records<S>(sets: &[Set<S>]) -> usize {
    sets.iter()
        .filter_map(Set::as_data)
        .map(|set| set.records.len())
        .sum()
}

fn undecoded<S>(sets: &[Set<S>]) -> usize {
    sets.iter()
        .filter(|set| matches!(set, Set::Undecoded { .. }))
        .count()
}

#[derive(Debug)]
pub struct NetflowProcessor {
    registry: Registry,
    template_ttl: Duration,
    exporters: BoundedTimedMap<SocketAddr, Exporter>,
    per_port: bool,
    extra_fields: ExtraFields,
    sequences: Sequences<(SocketAddr, NetflowStream)>,
}

#[derive(Debug)]
struct Exporter {
    netflow_v9: netflow_v9::Parser,
    ipfix: ipfix::Parser,
    options: ExporterOptions,
}

impl Exporter {
    fn new(registry: &Registry, ttl: Duration) -> Self {
        Self {
            netflow_v9: netflow_v9::Parser::new(registry.clone(), TEMPLATE_CAPACITY, ttl),
            ipfix: ipfix::Parser::new(registry.clone(), TEMPLATE_CAPACITY, OPTIONS_CAPACITY, ttl),
            options: ExporterOptions::new(OPTIONS_CAPACITY, ttl),
        }
    }
}

impl NetflowProcessor {
    pub fn new(registry: Registry) -> Self {
        Self {
            registry,
            template_ttl: TEMPLATE_TTL,
            exporters: BoundedTimedMap::new(MAX_EXPORTERS, TEMPLATE_TTL),
            per_port: false,
            extra_fields: ExtraFields::default(),
            sequences: Sequences::default(),
        }
    }

    pub fn with_extra_fields(mut self, extra_fields: ExtraFields) -> Self {
        self.extra_fields = extra_fields;
        self
    }

    pub fn extra_fields(&self) -> &ExtraFields {
        &self.extra_fields
    }

    /// How long a template lasts unless the exporter sends it again. What
    /// else exporters say of themselves, such as their sampling rates, and
    /// exporters not heard from last as long.
    pub fn with_template_ttl(mut self, ttl: Duration) -> Self {
        self.template_ttl = ttl;
        self.exporters = BoundedTimedMap::new(MAX_EXPORTERS, ttl);
        self
    }

    pub fn with_per_port(mut self, per_port: bool) -> Self {
        self.per_port = per_port;
        self
    }

    fn exporter(&mut self, from: SocketAddr, now: Instant) -> &mut Exporter {
        self.exporter_and_extra_fields(from, now).0
    }

    /// The exporter at `from` with the extra fields, which a conversion
    /// borrows together.
    fn exporter_and_extra_fields(
        &mut self,
        from: SocketAddr,
        now: Instant,
    ) -> (&mut Exporter, &ExtraFields) {
        let key = exporter_key(from, self.per_port);
        let exporter = self
            .exporters
            .get_or_insert_with_at(key, now, || {
                Exporter::new(&self.registry, self.template_ttl)
            })
            .expect("the exporter map has room");
        (exporter, &self.extra_fields)
    }
}

fn exporter_key(mut from: SocketAddr, per_port: bool) -> SocketAddr {
    if !per_port {
        from.set_port(0);
    }
    from
}

impl Default for NetflowProcessor {
    fn default() -> Self {
        Self::new(Registry::iana())
    }
}

impl Processor for NetflowProcessor {
    type Packet = NetflowPacket;

    fn parse(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> Result<NetflowPacket, ReadError> {
        let version = match *payload {
            [high, low, ..] => u16::from_be_bytes([high, low]),
            _ => return Err(ReadError::Truncated),
        };
        let (flow_type, packet) = match version {
            5 => (
                FlowType::NetflowV5,
                netflow_v5::parse(payload).map(NetflowPacket::V5),
            ),
            9 => (
                FlowType::NetflowV9,
                self.exporter(from, now)
                    .netflow_v9
                    .parse_at(payload, now)
                    .map(NetflowPacket::V9),
            ),
            10 => (
                FlowType::Ipfix,
                self.exporter(from, now)
                    .ipfix
                    .parse_at(payload, now)
                    .map(NetflowPacket::Ipfix),
            ),
            version => return Err(ReadError::UnknownVersion(version.into())),
        };
        packet.map_err(|error| ReadError::Parse { flow_type, error })
    }

    fn convert(
        &mut self,
        from: SocketAddr,
        packet: &NetflowPacket,
        received_ns: i64,
        now: Instant,
        flows: &mut Vec<CommonFlow>,
    ) {
        let address = from.ip();
        match packet {
            NetflowPacket::V5(packet) => {
                flows.extend(from_netflow_v5(packet, address, received_ns));
            }
            NetflowPacket::V9(packet) => {
                let (exporter, extra) = self.exporter_and_extra_fields(from, now);
                let options = &mut exporter.options;
                from_netflow_v9(packet, address, received_ns, options, extra, now, flows);
            }
            NetflowPacket::Ipfix(packet) => {
                let (exporter, extra) = self.exporter_and_extra_fields(from, now);
                let options = &mut exporter.options;
                from_ipfix(packet, address, received_ns, options, extra, now, flows);
            }
        }
    }

    fn summary(packet: &NetflowPacket) -> Summary {
        Summary::new(packet.flow_type(), packet.flow_count())
            .with_undecoded_sets(packet.undecoded_sets())
    }

    fn sequence(&mut self, from: SocketAddr, packet: &NetflowPacket, now: Instant) -> Sequence {
        let (stream, number, step) = packet.sequence();
        // Each source port is a stream of its own, with or without
        // `per_port`: IPFIX numbers the records of one UDP session
        // (RFC 7011 section 3.1).
        self.sequences.observe((from, stream), number, step, now)
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "protocol", content = "packet"))]
pub enum SflowPacket {
    #[cfg_attr(feature = "serde", serde(rename = "sflow_v5"))]
    V5(sflow_v5::Packet),
}

impl SflowPacket {
    pub fn flow_type(&self) -> FlowType {
        match self {
            Self::V5(_) => FlowType::SflowV5,
        }
    }

    pub fn flow_count(&self) -> usize {
        match self {
            Self::V5(packet) => packet
                .samples
                .iter()
                .filter(|sample| matches!(sample, Sample::Flow(_) | Sample::ExpandedFlow(_)))
                .count(),
        }
    }

    pub fn undecoded_samples(&self) -> usize {
        match self {
            Self::V5(packet) => packet
                .samples
                .iter()
                .filter(|sample| sample.is_undecoded())
                .count(),
        }
    }
}

#[derive(Debug, Default)]
pub struct SflowProcessor {
    per_port: bool,
    sequences: Sequences<SflowStream>,
}

impl SflowProcessor {
    pub fn with_per_port(mut self, per_port: bool) -> Self {
        self.per_port = per_port;
        self
    }
}

/// A sub-agent, which numbers its datagrams on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SflowStream {
    /// Without its port, unless the processor is told to tell the ports
    /// apart: the sub-agent ID is what names an agent's processes.
    from: SocketAddr,
    agent_address: Option<IpAddr>,
    sub_agent_id: u32,
}

impl Processor for SflowProcessor {
    type Packet = SflowPacket;

    fn parse(
        &mut self,
        _from: SocketAddr,
        payload: &[u8],
        _now: Instant,
    ) -> Result<SflowPacket, ReadError> {
        let version = match *payload {
            [a, b, c, d, ..] => u32::from_be_bytes([a, b, c, d]),
            _ => return Err(ReadError::Truncated),
        };
        match version {
            5 => sflow_v5::parse(payload)
                .map(SflowPacket::V5)
                .map_err(|error| ReadError::Parse {
                    flow_type: FlowType::SflowV5,
                    error,
                }),
            version => Err(ReadError::UnknownVersion(version)),
        }
    }

    fn convert(
        &mut self,
        _from: SocketAddr,
        packet: &SflowPacket,
        received_ns: i64,
        _now: Instant,
        flows: &mut Vec<CommonFlow>,
    ) {
        match packet {
            SflowPacket::V5(packet) => flows.extend(from_sflow_v5(packet, received_ns)),
        }
    }

    fn summary(packet: &SflowPacket) -> Summary {
        Summary::new(packet.flow_type(), packet.flow_count())
            .with_undecoded_samples(packet.undecoded_samples())
    }

    fn sequence(&mut self, from: SocketAddr, packet: &SflowPacket, now: Instant) -> Sequence {
        let SflowPacket::V5(packet) = packet;
        let header = &packet.header;
        let stream = SflowStream {
            from: exporter_key(from, self.per_port),
            agent_address: header.agent_address,
            sub_agent_id: header.sub_agent_id,
        };
        self.sequences
            .observe(stream, header.sequence_number, Some(1), now)
    }
}

fn nanoseconds(time: Timestamp) -> i64 {
    i64::try_from(time.as_nanosecond()).unwrap_or(i64::MAX)
}
