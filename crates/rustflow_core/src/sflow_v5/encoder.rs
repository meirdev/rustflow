use std::fmt;

use bytes::BufMut;

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    BufferTooSmall { needed: usize, remaining: usize },
    DataFormat(DataFormat),
    DataSource(DataSource),
    Interface(Interface),
    TooLong { length: usize },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, remaining } => write!(
                f,
                "the datagram needs {needed} octets, the buffer has room for {remaining}"
            ),
            Self::DataFormat(format) => write!(
                f,
                "data format {}:{} does not fit 20 and 12 bits",
                format.enterprise, format.format
            ),
            Self::DataSource(source) => write!(
                f,
                "source ID {}:{} does not fit a compact sample's 8 and 24 bits",
                source.source_id_type, source.source_id_index
            ),
            Self::Interface(interface) => write!(
                f,
                "interface {}:{} does not fit a compact sample's 2 and 30 bits",
                interface.format, interface.value
            ),
            Self::TooLong { length } => {
                write!(f, "{length} is more than a 32-bit length holds")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

type Result<T = ()> = std::result::Result<T, EncodeError>;

/// Writes a datagram of version 5, whatever its header says.
pub fn encode_packet(out: &mut impl BufMut, packet: &Packet) -> Result<usize> {
    // Written aside: lengths are filled in once what they count is written,
    // and an error leaves nothing in `out`.
    let mut datagram = Vec::new();
    encode_datagram(&mut datagram, packet)?;
    let needed = datagram.len();
    let remaining = out.remaining_mut();
    if remaining < needed {
        return Err(EncodeError::BufferTooSmall { needed, remaining });
    }
    out.put_slice(&datagram);
    Ok(needed)
}

fn encode_datagram(out: &mut Vec<u8>, packet: &Packet) -> Result {
    let header = &packet.header;
    out.put_u32(VERSION);
    put_address(out, header.agent_address);
    out.put_u32(header.sub_agent_id);
    out.put_u32(header.sequence_number);
    out.put_u32(header.uptime);
    encode_array(out, &packet.samples, encode_sample)
}

fn encode_formatted(
    out: &mut Vec<u8>,
    format: DataFormat,
    body: impl FnOnce(&mut Vec<u8>) -> Result,
) -> Result {
    out.put_u32(format_word(format)?);
    let length_at = out.len();
    out.put_u32(0);
    body(out)?;

    let length = out.len() - length_at - 4;
    // The opaques and arrays inside a sample or record are shorter than it,
    // so this is the only length that needs checking.
    let field = u32::try_from(length).map_err(|_| EncodeError::TooLong { length })?;
    out[length_at..length_at + 4].copy_from_slice(&field.to_be_bytes());
    out.put_bytes(0, xdr_padding(length));
    Ok(())
}

fn encode_array<T>(
    out: &mut Vec<u8>,
    items: &[T],
    mut encode: impl FnMut(&mut Vec<u8>, &T) -> Result,
) -> Result {
    out.put_u32(items.len() as u32);
    items.iter().try_for_each(|item| encode(out, item))
}

fn put_u32s(out: &mut impl BufMut, values: &[u32]) {
    out.put_u32(values.len() as u32);
    for value in values {
        out.put_u32(*value);
    }
}

fn put_opaque(out: &mut impl BufMut, octets: &[u8]) {
    out.put_u32(octets.len() as u32);
    out.put_slice(octets);
    out.put_bytes(0, xdr_padding(octets.len()));
}

fn put_address(out: &mut impl BufMut, address: Option<IpAddr>) {
    match address {
        None => out.put_u32(UNKNOWN_ADDRESS),
        Some(IpAddr::V4(address)) => {
            out.put_u32(IPV4_ADDRESS);
            out.put_slice(&address.octets());
        }
        Some(IpAddr::V6(address)) => {
            out.put_u32(IPV6_ADDRESS);
            out.put_slice(&address.octets());
        }
    }
}

fn standard(format: u32) -> DataFormat {
    DataFormat {
        enterprise: 0,
        format,
    }
}

fn format_word(format: DataFormat) -> Result<u32> {
    if format.enterprise >> (32 - FORMAT_BITS) != 0 || format.format >> FORMAT_BITS != 0 {
        return Err(EncodeError::DataFormat(format));
    }
    Ok(format.enterprise << FORMAT_BITS | format.format)
}

// Samples.

fn sample_format(sample: &Sample) -> DataFormat {
    match sample {
        Sample::Flow(_) => standard(FLOW_SAMPLE),
        Sample::Counters(_) => standard(COUNTERS_SAMPLE),
        Sample::ExpandedFlow(_) => standard(FLOW_SAMPLE_EXPANDED),
        Sample::ExpandedCounters(_) => standard(COUNTERS_SAMPLE_EXPANDED),
        Sample::Discarded(_) => standard(DISCARDED_PACKET),
        Sample::Unknown { format, .. } => *format,
    }
}

fn encode_sample(out: &mut Vec<u8>, sample: &Sample) -> Result {
    encode_formatted(out, sample_format(sample), |out| match sample {
        Sample::Flow(sample) => encode_flow_sample(out, sample, false),
        Sample::Counters(sample) => encode_counters_sample(out, sample, false),
        Sample::ExpandedFlow(sample) => encode_flow_sample(out, sample, true),
        Sample::ExpandedCounters(sample) => encode_counters_sample(out, sample, true),
        Sample::Discarded(sample) => encode_discarded_packet(out, sample),
        Sample::Unknown { data, .. } => {
            out.put_slice(data);
            Ok(())
        }
    })
}

fn encode_data_source(out: &mut Vec<u8>, source: DataSource, expanded: bool) -> Result {
    if expanded {
        out.put_u32(source.source_id_type);
        out.put_u32(source.source_id_index);
        return Ok(());
    }
    if source.source_id_type >> (32 - SOURCE_INDEX_BITS) != 0
        || source.source_id_index >> SOURCE_INDEX_BITS != 0
    {
        return Err(EncodeError::DataSource(source));
    }
    out.put_u32(source.source_id_type << SOURCE_INDEX_BITS | source.source_id_index);
    Ok(())
}

/// An interface: compact, the format in the high 2 bits and the value in the
/// low 30, or `expanded`, a word each.
fn encode_interface(out: &mut Vec<u8>, interface: Interface, expanded: bool) -> Result {
    if expanded {
        out.put_u32(interface.format);
        out.put_u32(interface.value);
        return Ok(());
    }
    if interface.format >> (32 - INTERFACE_VALUE_BITS) != 0
        || interface.value >> INTERFACE_VALUE_BITS != 0
    {
        return Err(EncodeError::Interface(interface));
    }
    out.put_u32(interface.format << INTERFACE_VALUE_BITS | interface.value);
    Ok(())
}

fn encode_flow_sample(out: &mut Vec<u8>, sample: &FlowSample, expanded: bool) -> Result {
    out.put_u32(sample.sequence_number);
    encode_data_source(out, sample.source_id, expanded)?;
    out.put_u32(sample.sampling_rate);
    out.put_u32(sample.sample_pool);
    out.put_u32(sample.drops);
    encode_interface(out, sample.input, expanded)?;
    encode_interface(out, sample.output, expanded)?;
    encode_array(out, &sample.records, encode_flow_record)
}

fn encode_counters_sample(out: &mut Vec<u8>, sample: &CountersSample, expanded: bool) -> Result {
    out.put_u32(sample.sequence_number);
    encode_data_source(out, sample.source_id, expanded)?;
    encode_array(out, &sample.records, encode_counter_record)
}

fn encode_discarded_packet(out: &mut Vec<u8>, sample: &DiscardedPacket) -> Result {
    out.put_u32(sample.sequence_number);
    encode_data_source(out, sample.source_id, true)?;
    out.put_u32(sample.drops);
    out.put_u32(sample.input_if_index);
    out.put_u32(sample.output_if_index);
    out.put_u32(sample.reason.into());
    encode_array(out, &sample.records, encode_flow_record)
}

// Records.

fn encode_flow_record(out: &mut Vec<u8>, record: &FlowRecord) -> Result {
    encode_formatted(out, flow_record_format(record), |out| {
        put_flow_record_body(out, record);
        Ok(())
    })
}

fn encode_counter_record(out: &mut Vec<u8>, record: &CounterRecord) -> Result {
    encode_formatted(out, counter_record_format(record), |out| {
        put_counter_record_body(out, record);
        Ok(())
    })
}

fn flow_record_format(record: &FlowRecord) -> DataFormat {
    match record {
        FlowRecord::SampledHeader(_) => standard(SAMPLED_HEADER),
        FlowRecord::SampledEthernet(_) => standard(SAMPLED_ETHERNET),
        FlowRecord::SampledIpv4(_) => standard(SAMPLED_IPV4),
        FlowRecord::SampledIpv6(_) => standard(SAMPLED_IPV6),
        FlowRecord::ExtendedSwitch(_) => standard(EXTENDED_SWITCH),
        FlowRecord::ExtendedRouter(_) => standard(EXTENDED_ROUTER),
        FlowRecord::ExtendedGateway(_) => standard(EXTENDED_GATEWAY),
        FlowRecord::ExtendedUser(_) => standard(EXTENDED_USER),
        FlowRecord::ExtendedUrl(_) => standard(EXTENDED_URL),
        FlowRecord::ExtendedMpls(_) => standard(EXTENDED_MPLS),
        FlowRecord::ExtendedNat(_) => standard(EXTENDED_NAT),
        FlowRecord::ExtendedMplsTunnel(_) => standard(EXTENDED_MPLS_TUNNEL),
        FlowRecord::ExtendedMplsVc(_) => standard(EXTENDED_MPLS_VC),
        FlowRecord::ExtendedMplsFtn(_) => standard(EXTENDED_MPLS_FTN),
        FlowRecord::ExtendedMplsLdpFec(_) => standard(EXTENDED_MPLS_LDP_FEC),
        FlowRecord::ExtendedVlanTunnel(_) => standard(EXTENDED_VLAN_TUNNEL),
        FlowRecord::ExtendedEgressQueue(_) => standard(EXTENDED_EGRESS_QUEUE),
        FlowRecord::ExtendedAcl(_) => standard(EXTENDED_ACL),
        FlowRecord::ExtendedFunction(_) => standard(EXTENDED_FUNCTION),
        FlowRecord::Unknown { format, .. } => *format,
    }
}

fn counter_record_format(record: &CounterRecord) -> DataFormat {
    match record {
        CounterRecord::IfCounters(_) => standard(IF_COUNTERS),
        CounterRecord::EthernetCounters(_) => standard(ETHERNET_COUNTERS),
        CounterRecord::TokenringCounters(_) => standard(TOKENRING_COUNTERS),
        CounterRecord::VgCounters(_) => standard(VG_COUNTERS),
        CounterRecord::VlanCounters(_) => standard(VLAN_COUNTERS),
        CounterRecord::Processor(_) => standard(PROCESSOR),
        CounterRecord::Unknown { format, .. } => *format,
    }
}

fn put_flow_record_body(out: &mut impl BufMut, record: &FlowRecord) {
    match record {
        FlowRecord::SampledHeader(record) => {
            out.put_u32(record.protocol.into());
            out.put_u32(record.frame_length);
            out.put_u32(record.stripped);
            put_opaque(out, &record.header);
        }
        FlowRecord::SampledEthernet(record) => {
            out.put_u32(record.length);
            // MAC addresses are padded to 8 octets, as XDR pads fixed-length
            // opaque data.
            out.put_slice(&record.src_mac.octets());
            out.put_bytes(0, xdr_padding(6));
            out.put_slice(&record.dst_mac.octets());
            out.put_bytes(0, xdr_padding(6));
            out.put_u32(record.r#type);
        }
        FlowRecord::SampledIpv4(record) => {
            out.put_u32(record.length);
            out.put_u32(record.protocol);
            out.put_slice(&record.src_ip.octets());
            out.put_slice(&record.dst_ip.octets());
            out.put_u32(record.src_port);
            out.put_u32(record.dst_port);
            out.put_u32(record.tcp_flags);
            out.put_u32(record.tos);
        }
        FlowRecord::SampledIpv6(record) => {
            out.put_u32(record.length);
            out.put_u32(record.protocol);
            out.put_slice(&record.src_ip.octets());
            out.put_slice(&record.dst_ip.octets());
            out.put_u32(record.src_port);
            out.put_u32(record.dst_port);
            out.put_u32(record.tcp_flags);
            out.put_u32(record.priority);
        }
        FlowRecord::ExtendedSwitch(record) => {
            out.put_u32(record.src_vlan);
            out.put_u32(record.src_priority);
            out.put_u32(record.dst_vlan);
            out.put_u32(record.dst_priority);
        }
        FlowRecord::ExtendedRouter(record) => {
            put_address(out, record.nexthop);
            out.put_u32(record.src_mask_len);
            out.put_u32(record.dst_mask_len);
        }
        FlowRecord::ExtendedGateway(record) => {
            put_address(out, record.nexthop);
            out.put_u32(record.r#as);
            out.put_u32(record.src_as);
            out.put_u32(record.src_peer_as);
            out.put_u32(record.dst_as_path.len() as u32);
            for segment in &record.dst_as_path {
                let (segment_type, ases) = match segment {
                    AsPathSegment::AsSet(ases) => (AS_SET, ases),
                    AsPathSegment::AsSequence(ases) => (AS_SEQUENCE, ases),
                };
                out.put_u32(segment_type);
                put_u32s(out, ases);
            }
            put_u32s(out, &record.communities);
            out.put_u32(record.localpref);
        }
        FlowRecord::ExtendedUser(record) => {
            out.put_u32(record.src_charset);
            put_opaque(out, &record.src_user);
            out.put_u32(record.dst_charset);
            put_opaque(out, &record.dst_user);
        }
        FlowRecord::ExtendedUrl(record) => {
            out.put_u32(record.direction.into());
            put_opaque(out, record.url.as_bytes());
            put_opaque(out, record.host.as_bytes());
        }
        FlowRecord::ExtendedMpls(record) => {
            put_address(out, record.nexthop);
            put_u32s(out, &record.in_stack);
            put_u32s(out, &record.out_stack);
        }
        FlowRecord::ExtendedNat(record) => {
            put_address(out, record.src_address);
            put_address(out, record.dst_address);
        }
        FlowRecord::ExtendedMplsTunnel(record) => {
            put_opaque(out, record.tunnel_lsp_name.as_bytes());
            out.put_u32(record.tunnel_id);
            out.put_u32(record.tunnel_cos);
        }
        FlowRecord::ExtendedMplsVc(record) => {
            put_opaque(out, record.vc_instance_name.as_bytes());
            out.put_u32(record.vll_vc_id);
            out.put_u32(record.vc_label_cos);
        }
        FlowRecord::ExtendedMplsFtn(record) => {
            put_opaque(out, record.mpls_ftn_descr.as_bytes());
            out.put_u32(record.mpls_ftn_mask);
        }
        FlowRecord::ExtendedMplsLdpFec(record) => {
            out.put_u32(record.mpls_fec_addr_prefix_length);
        }
        FlowRecord::ExtendedVlanTunnel(record) => {
            put_u32s(out, &record.stack);
        }
        FlowRecord::ExtendedEgressQueue(record) => {
            out.put_u32(record.queue);
        }
        FlowRecord::ExtendedAcl(record) => {
            out.put_u32(record.number);
            put_opaque(out, record.name.as_bytes());
            out.put_u32(record.direction.into());
        }
        FlowRecord::ExtendedFunction(record) => {
            put_opaque(out, record.symbol.as_bytes());
        }
        FlowRecord::Unknown { data, .. } => out.put_slice(data),
    }
}

fn put_counter_record_body(out: &mut impl BufMut, record: &CounterRecord) {
    match record {
        CounterRecord::IfCounters(record) => {
            out.put_u32(record.if_index);
            out.put_u32(record.if_type);
            out.put_u64(record.if_speed);
            out.put_u32(record.if_direction);
            out.put_u32(record.if_status);
            out.put_u64(record.if_in_octets);
            out.put_u32(record.if_in_ucast_pkts);
            out.put_u32(record.if_in_multicast_pkts);
            out.put_u32(record.if_in_broadcast_pkts);
            out.put_u32(record.if_in_discards);
            out.put_u32(record.if_in_errors);
            out.put_u32(record.if_in_unknown_protos);
            out.put_u64(record.if_out_octets);
            out.put_u32(record.if_out_ucast_pkts);
            out.put_u32(record.if_out_multicast_pkts);
            out.put_u32(record.if_out_broadcast_pkts);
            out.put_u32(record.if_out_discards);
            out.put_u32(record.if_out_errors);
            out.put_u32(record.if_promiscuous_mode);
        }
        CounterRecord::EthernetCounters(record) => {
            out.put_u32(record.dot3_stats_alignment_errors);
            out.put_u32(record.dot3_stats_fcs_errors);
            out.put_u32(record.dot3_stats_single_collision_frames);
            out.put_u32(record.dot3_stats_multiple_collision_frames);
            out.put_u32(record.dot3_stats_sqe_test_errors);
            out.put_u32(record.dot3_stats_deferred_transmissions);
            out.put_u32(record.dot3_stats_late_collisions);
            out.put_u32(record.dot3_stats_excessive_collisions);
            out.put_u32(record.dot3_stats_internal_mac_transmit_errors);
            out.put_u32(record.dot3_stats_carrier_sense_errors);
            out.put_u32(record.dot3_stats_frame_too_longs);
            out.put_u32(record.dot3_stats_internal_mac_receive_errors);
            out.put_u32(record.dot3_stats_symbol_errors);
        }
        CounterRecord::TokenringCounters(record) => {
            out.put_u32(record.dot5_stats_line_errors);
            out.put_u32(record.dot5_stats_burst_errors);
            out.put_u32(record.dot5_stats_ac_errors);
            out.put_u32(record.dot5_stats_abort_trans_errors);
            out.put_u32(record.dot5_stats_internal_errors);
            out.put_u32(record.dot5_stats_lost_frame_errors);
            out.put_u32(record.dot5_stats_receive_congestions);
            out.put_u32(record.dot5_stats_frame_copied_errors);
            out.put_u32(record.dot5_stats_token_errors);
            out.put_u32(record.dot5_stats_soft_errors);
            out.put_u32(record.dot5_stats_hard_errors);
            out.put_u32(record.dot5_stats_signal_loss);
            out.put_u32(record.dot5_stats_transmit_beacons);
            out.put_u32(record.dot5_stats_recoverys);
            out.put_u32(record.dot5_stats_lobe_wires);
            out.put_u32(record.dot5_stats_removes);
            out.put_u32(record.dot5_stats_singles);
            out.put_u32(record.dot5_stats_freq_errors);
        }
        CounterRecord::VgCounters(record) => {
            out.put_u32(record.dot12_in_high_priority_frames);
            out.put_u64(record.dot12_in_high_priority_octets);
            out.put_u32(record.dot12_in_norm_priority_frames);
            out.put_u64(record.dot12_in_norm_priority_octets);
            out.put_u32(record.dot12_in_ipm_errors);
            out.put_u32(record.dot12_in_oversize_frame_errors);
            out.put_u32(record.dot12_in_data_errors);
            out.put_u32(record.dot12_in_null_addressed_frames);
            out.put_u32(record.dot12_out_high_priority_frames);
            out.put_u64(record.dot12_out_high_priority_octets);
            out.put_u32(record.dot12_transition_into_trainings);
            out.put_u64(record.dot12_hc_in_high_priority_octets);
            out.put_u64(record.dot12_hc_in_norm_priority_octets);
            out.put_u64(record.dot12_hc_out_high_priority_octets);
        }
        CounterRecord::VlanCounters(record) => {
            out.put_u32(record.vlan_id);
            out.put_u64(record.octets);
            out.put_u32(record.ucast_pkts);
            out.put_u32(record.multicast_pkts);
            out.put_u32(record.broadcast_pkts);
            out.put_u32(record.discards);
        }
        CounterRecord::Processor(record) => {
            out.put_i32(record.cpu_5s);
            out.put_i32(record.cpu_1m);
            out.put_i32(record.cpu_5m);
            out.put_u64(record.total_memory);
            out.put_u64(record.free_memory);
        }
        CounterRecord::Unknown { data, .. } => out.put_slice(data),
    }
}
