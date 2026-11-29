use std::net::IpAddr;
use std::time::{Duration, Instant};

use jiff::Timestamp;

use super::sequence::{Sequence, Sequences};
use super::{ReadError, nanoseconds};
use crate::common_flow::{
    CommonFlow, ExporterOptions, ExtraFields, FlowType, extend_with_extra, from_ipfix,
    from_netflow_v5, from_netflow_v9, from_sflow_v5,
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
        from: IpAddr,
        payload: &[u8],
        now: Instant,
    ) -> Result<Self::Packet, ReadError>;

    fn convert(
        &mut self,
        from: IpAddr,
        packet: &Self::Packet,
        received_ns: i64,
        now: Instant,
        flows: &mut impl Extend<CommonFlow>,
    );

    /// What a packet holds. Its [`Summary::sequence`] is not known here;
    /// [`sequence`](Self::sequence) tells it.
    fn summary(packet: &Self::Packet) -> Summary;

    /// Where the packet's sequence number stands in its stream, which the
    /// packet then moves on: to be asked once for each packet received, in
    /// the order they were.
    fn sequence(&mut self, from: IpAddr, packet: &Self::Packet, now: Instant) -> Sequence;

    /// Parses a datagram and adds its flows to `flows`, in one step.
    fn process(
        &mut self,
        from: IpAddr,
        payload: &[u8],
        received: Timestamp,
        now: Instant,
        flows: &mut impl Extend<CommonFlow>,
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
    /// Whether datagrams of its stream went missing before it.
    pub sequence: Sequence,
}

impl Summary {
    pub fn new(flow_type: FlowType, flows: usize) -> Self {
        Self {
            flow_type,
            flows,
            undecoded_sets: 0,
            sequence: Sequence::Unknown,
        }
    }

    pub fn with_undecoded_sets(mut self, undecoded_sets: usize) -> Self {
        self.undecoded_sets = undecoded_sets;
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
            Set::Templates(_) | Set::OptionsTemplates(_) | Set::Unknown(_) => 0,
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
    exporters: BoundedTimedMap<IpAddr, Exporter>,
    extra_fields: ExtraFields,
    sequences: Sequences<(IpAddr, NetflowStream)>,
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
            netflow_v9: netflow_v9::Parser::new(
                registry.clone(),
                BoundedTimedMap::new(TEMPLATE_CAPACITY, ttl),
            ),
            ipfix: ipfix::Parser::new(
                registry.clone(),
                BoundedTimedMap::new(TEMPLATE_CAPACITY, ttl),
                BoundedTimedMap::new(OPTIONS_CAPACITY, ttl),
            ),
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

    pub fn with_template_ttl(mut self, ttl: Duration) -> Self {
        self.template_ttl = ttl;
        self.exporters = BoundedTimedMap::new(MAX_EXPORTERS, ttl);
        self
    }

    fn exporter(&mut self, from: IpAddr, now: Instant) -> &mut Exporter {
        exporter(
            &mut self.exporters,
            &self.registry,
            self.template_ttl,
            from,
            now,
        )
    }
}

fn exporter<'a>(
    exporters: &'a mut BoundedTimedMap<IpAddr, Exporter>,
    registry: &Registry,
    ttl: Duration,
    from: IpAddr,
    now: Instant,
) -> &'a mut Exporter {
    exporters
        .get_or_insert_with_at(from, now, || Exporter::new(registry, ttl))
        .expect("the exporter map has room")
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
        from: IpAddr,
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
        from: IpAddr,
        packet: &NetflowPacket,
        received_ns: i64,
        now: Instant,
        flows: &mut impl Extend<CommonFlow>,
    ) {
        let Self {
            registry,
            template_ttl,
            exporters,
            extra_fields,
            ..
        } = self;
        match packet {
            NetflowPacket::V5(packet) => flows.extend(from_netflow_v5(packet, from, received_ns)),
            NetflowPacket::V9(packet) => {
                let options = &mut exporter(exporters, registry, *template_ttl, from, now).options;
                let converted = from_netflow_v9(packet, from, received_ns, options, now);
                extend_with_extra(flows, converted, &packet.flow_sets, extra_fields);
            }
            NetflowPacket::Ipfix(packet) => {
                let options = &mut exporter(exporters, registry, *template_ttl, from, now).options;
                let converted = from_ipfix(packet, from, received_ns, options, now);
                extend_with_extra(flows, converted, &packet.sets, extra_fields);
            }
        }
    }

    fn summary(packet: &NetflowPacket) -> Summary {
        Summary::new(packet.flow_type(), packet.flow_count())
            .with_undecoded_sets(packet.undecoded_sets())
    }

    fn sequence(&mut self, from: IpAddr, packet: &NetflowPacket, now: Instant) -> Sequence {
        let (stream, number, step) = packet.sequence();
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
}

#[derive(Debug, Default)]
pub struct SflowProcessor {
    sequences: Sequences<SflowStream>,
}

/// A sub-agent, which numbers its datagrams on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SflowStream {
    from: IpAddr,
    agent_address: Option<IpAddr>,
    sub_agent_id: u32,
}

impl Processor for SflowProcessor {
    type Packet = SflowPacket;

    fn parse(
        &mut self,
        _from: IpAddr,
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
        _from: IpAddr,
        packet: &SflowPacket,
        received_ns: i64,
        _now: Instant,
        flows: &mut impl Extend<CommonFlow>,
    ) {
        match packet {
            SflowPacket::V5(packet) => flows.extend(from_sflow_v5(packet, received_ns)),
        }
    }

    fn summary(packet: &SflowPacket) -> Summary {
        Summary::new(packet.flow_type(), packet.flow_count())
    }

    fn sequence(&mut self, from: IpAddr, packet: &SflowPacket, now: Instant) -> Sequence {
        let SflowPacket::V5(packet) = packet;
        let header = &packet.header;
        let stream = SflowStream {
            from,
            agent_address: header.agent_address,
            sub_agent_id: header.sub_agent_id,
        };
        self.sequences
            .observe(stream, header.sequence_number, Some(1), now)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::set::DataSet;
    use crate::template::{OptionsTemplate, Template};
    use crate::value::Value;

    fn records(count: usize) -> Vec<Vec<Value>> {
        vec![vec![Value::Unsigned8(0)]; count]
    }

    #[test]
    fn an_ipfix_sequence_number_counts_data_and_options_data_records() {
        let template = Arc::new(Template {
            template_id: 256,
            fields: Vec::new(),
        });
        let options_template = Arc::new(OptionsTemplate {
            template_id: 257,
            scope_fields: Vec::new(),
            option_fields: Vec::new(),
        });
        let mut sets = vec![
            Set::Templates(vec![Arc::clone(&template)]),
            Set::Data(DataSet {
                template,
                records: records(2),
            }),
            Set::OptionsData(DataSet {
                template: options_template,
                records: records(1),
            }),
            Set::Unknown(4),
        ];
        assert_eq!(ipfix_records(&sets), Some(3));

        sets.push(Set::Undecoded {
            set_id: 258,
            body: vec![0; 8],
        });
        assert_eq!(ipfix_records(&sets), None);
    }
}
