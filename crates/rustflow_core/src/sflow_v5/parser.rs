use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use winnow::binary::{be_i32, be_u32, be_u64, be_u128};
use winnow::combinator::{fail, repeat, seq};
use winnow::error::{StrContext, StrContextValue};
use winnow::token::take;
use winnow::{Parser as _, Result};

use super::*;
use crate::ParseError;
use crate::mac_address::MacAddress;

pub fn parse(mut input: &[u8]) -> Result<Packet, ParseError> {
    parse_packet.parse_next(&mut input).map_err(ParseError)
}

fn parse_packet(input: &mut &[u8]) -> Result<Packet> {
    let header = parse_header(input)?;
    let samples = (|input: &mut _| parse_array(input, parse_sample))
        .context(StrContext::Label("samples"))
        .parse_next(input)?;

    Ok(Packet { header, samples })
}

fn parse_header(input: &mut &[u8]) -> Result<Header> {
    seq!(Header {
        version: be_u32
            .verify(|&version| version == VERSION)
            .context(StrContext::Label("version"))
            .context(StrContext::Expected(StrContextValue::Description("5"))),
        agent_address: parse_address,
        sub_agent_id: be_u32,
        sequence_number: be_u32,
        uptime: be_u32,
    })
    .context(StrContext::Label("header"))
    .parse_next(input)
}

// XDR (RFC 4506) building blocks.

/// A variable-length array: its length, then its elements.
fn parse_array<'i, T>(
    input: &mut &'i [u8],
    element: impl FnMut(&mut &'i [u8]) -> Result<T>,
) -> Result<Vec<T>> {
    let count = parse_length(input)?;
    repeat(count, element).parse_next(input)
}

fn parse_u32s(input: &mut &[u8]) -> Result<Vec<u32>> {
    parse_array(input, be_u32)
}

fn parse_length(input: &mut &[u8]) -> Result<usize> {
    be_u32
        .map(|length| usize::try_from(length).unwrap_or(usize::MAX))
        .parse_next(input)
}

/// Variable-length opaque data: its length, then its bytes, padded to a
/// multiple of four. The padding may be missing at the end of the input, for
/// an agent that leaves it out of the enclosing length.
fn parse_opaque<'i>(input: &mut &'i [u8]) -> Result<&'i [u8]> {
    let length = parse_length(input)?;
    let bytes = take(length).parse_next(input)?;
    take(xdr_padding(length).min(input.len())).parse_next(input)?;

    Ok(bytes)
}

/// Fails on invalid UTF-8, which keeps the enclosing record as bytes.
fn parse_string(input: &mut &[u8]) -> Result<String> {
    parse_opaque
        .try_map(|bytes| std::str::from_utf8(bytes).map(str::to_owned))
        .context(StrContext::Label("UTF-8 string"))
        .parse_next(input)
}

fn parse_address(input: &mut &[u8]) -> Result<Option<IpAddr>> {
    match be_u32.parse_next(input)? {
        UNKNOWN_ADDRESS => Ok(None),
        IPV4_ADDRESS => Ok(Some(IpAddr::V4(parse_ipv4(input)?))),
        IPV6_ADDRESS => Ok(Some(IpAddr::V6(parse_ipv6(input)?))),
        _ => fail
            .context(StrContext::Label("address type"))
            .parse_next(input),
    }
}

fn parse_ipv4(input: &mut &[u8]) -> Result<Ipv4Addr> {
    be_u32.map(Ipv4Addr::from).parse_next(input)
}

fn parse_ipv6(input: &mut &[u8]) -> Result<Ipv6Addr> {
    be_u128.map(Ipv6Addr::from).parse_next(input)
}

/// A MAC address, padded to eight bytes as XDR pads fixed-length opaque
/// data.
fn parse_mac(input: &mut &[u8]) -> Result<MacAddress> {
    let [a, b, c, d, e, f, _, _] = be_u64.map(u64::to_be_bytes).parse_next(input)?;

    Ok(MacAddress::from([a, b, c, d, e, f]))
}

/// A sample or a record: its format, then its data, which `standard` parses if
/// the format is one of sFlow's own. Another format, or data that does not
/// parse, is kept as `unknown`.
fn parse_formatted<T>(
    input: &mut &[u8],
    standard: impl FnOnce(&mut &[u8], u32) -> Result<T>,
    unknown: impl FnOnce(DataFormat, Vec<u8>) -> T,
) -> Result<T> {
    let format = be_u32.map(DataFormat::from).parse_next(input)?;
    let data = parse_opaque(input)?;

    if format.enterprise == 0 {
        // An enterprise may extend any structure at its end, the standard ones
        // included, so octets left after it are not an error (sFlow v5,
        // `data_format`).
        if let Ok(parsed) = standard(&mut &*data, format.format) {
            return Ok(parsed);
        }
    }
    Ok(unknown(format, data.to_vec()))
}

// Samples.

fn parse_sample(input: &mut &[u8]) -> Result<Sample> {
    parse_formatted(input, parse_standard_sample, |format, data| {
        Sample::Unknown { format, data }
    })
}

fn parse_standard_sample(input: &mut &[u8], format: u32) -> Result<Sample> {
    Ok(match format {
        FLOW_SAMPLE => Sample::Flow(parse_flow_sample(input, false)?),
        COUNTERS_SAMPLE => Sample::Counters(parse_counters_sample(input, false)?),
        FLOW_SAMPLE_EXPANDED => Sample::ExpandedFlow(parse_flow_sample(input, true)?),
        COUNTERS_SAMPLE_EXPANDED => Sample::ExpandedCounters(parse_counters_sample(input, true)?),
        DISCARDED_PACKET => Sample::Discarded(parse_discarded_packet(input)?),
        _ => fail.parse_next(input)?,
    })
}

/// A source ID, compact (8-bit type, 24-bit index) or `expanded`.
fn parse_data_source(input: &mut &[u8], expanded: bool) -> Result<DataSource> {
    if expanded {
        return seq!(DataSource {
            source_id_type: be_u32,
            source_id_index: be_u32,
        })
        .parse_next(input);
    }
    let source_id = be_u32.parse_next(input)?;

    Ok(DataSource {
        source_id_type: source_id >> SOURCE_INDEX_BITS,
        source_id_index: source_id & ((1 << SOURCE_INDEX_BITS) - 1),
    })
}

/// An interface, compact (2-bit format, 30-bit value) or `expanded`.
fn parse_interface(input: &mut &[u8], expanded: bool) -> Result<Interface> {
    if expanded {
        return seq!(Interface {
            format: be_u32,
            value: be_u32,
        })
        .parse_next(input);
    }
    let interface = be_u32.parse_next(input)?;

    Ok(Interface {
        format: interface >> INTERFACE_VALUE_BITS,
        value: interface & ((1 << INTERFACE_VALUE_BITS) - 1),
    })
}

fn parse_flow_sample(input: &mut &[u8], expanded: bool) -> Result<FlowSample> {
    seq!(FlowSample {
        sequence_number: be_u32,
        source_id: |i: &mut &[u8]| parse_data_source(i, expanded),
        sampling_rate: be_u32,
        sample_pool: be_u32,
        drops: be_u32,
        input: |i: &mut &[u8]| parse_interface(i, expanded),
        output: |i: &mut &[u8]| parse_interface(i, expanded),
        records: |i: &mut &[u8]| parse_array(i, parse_flow_record),
    })
    .parse_next(input)
}

fn parse_counters_sample(input: &mut &[u8], expanded: bool) -> Result<CountersSample> {
    seq!(CountersSample {
        sequence_number: be_u32,
        source_id: |i: &mut &[u8]| parse_data_source(i, expanded),
        records: |i: &mut &[u8]| parse_array(i, parse_counter_record),
    })
    .parse_next(input)
}

fn parse_discarded_packet(input: &mut &[u8]) -> Result<DiscardedPacket> {
    seq!(DiscardedPacket {
        sequence_number: be_u32,
        source_id: |i: &mut &[u8]| parse_data_source(i, true),
        drops: be_u32,
        input_if_index: be_u32,
        output_if_index: be_u32,
        reason: be_u32.map(DropReason::from),
        records: |i: &mut &[u8]| parse_array(i, parse_flow_record),
    })
    .parse_next(input)
}

// Flow records.

fn parse_flow_record(input: &mut &[u8]) -> Result<FlowRecord> {
    parse_formatted(input, parse_standard_flow_record, |format, data| {
        FlowRecord::Unknown { format, data }
    })
}

fn parse_standard_flow_record(input: &mut &[u8], format: u32) -> Result<FlowRecord> {
    Ok(match format {
        SAMPLED_HEADER => FlowRecord::SampledHeader(parse_sampled_header(input)?),
        SAMPLED_ETHERNET => FlowRecord::SampledEthernet(parse_sampled_ethernet(input)?),
        SAMPLED_IPV4 => FlowRecord::SampledIpv4(parse_sampled_ipv4(input)?),
        SAMPLED_IPV6 => FlowRecord::SampledIpv6(parse_sampled_ipv6(input)?),
        EXTENDED_SWITCH => FlowRecord::ExtendedSwitch(parse_extended_switch(input)?),
        EXTENDED_ROUTER => FlowRecord::ExtendedRouter(parse_extended_router(input)?),
        EXTENDED_GATEWAY => FlowRecord::ExtendedGateway(parse_extended_gateway(input)?),
        EXTENDED_USER => FlowRecord::ExtendedUser(parse_extended_user(input)?),
        EXTENDED_URL => FlowRecord::ExtendedUrl(parse_extended_url(input)?),
        EXTENDED_MPLS => FlowRecord::ExtendedMpls(parse_extended_mpls(input)?),
        EXTENDED_NAT => FlowRecord::ExtendedNat(parse_extended_nat(input)?),
        EXTENDED_MPLS_TUNNEL => FlowRecord::ExtendedMplsTunnel(parse_extended_mpls_tunnel(input)?),
        EXTENDED_MPLS_VC => FlowRecord::ExtendedMplsVc(parse_extended_mpls_vc(input)?),
        EXTENDED_MPLS_FTN => FlowRecord::ExtendedMplsFtn(parse_extended_mpls_ftn(input)?),
        EXTENDED_MPLS_LDP_FEC => {
            FlowRecord::ExtendedMplsLdpFec(parse_extended_mpls_ldp_fec(input)?)
        }
        EXTENDED_VLAN_TUNNEL => FlowRecord::ExtendedVlanTunnel(parse_extended_vlan_tunnel(input)?),
        EXTENDED_EGRESS_QUEUE => {
            FlowRecord::ExtendedEgressQueue(parse_extended_egress_queue(input)?)
        }
        EXTENDED_ACL => FlowRecord::ExtendedAcl(parse_extended_acl(input)?),
        EXTENDED_FUNCTION => FlowRecord::ExtendedFunction(parse_extended_function(input)?),
        _ => fail.parse_next(input)?,
    })
}

fn parse_sampled_header(input: &mut &[u8]) -> Result<SampledHeader> {
    seq!(SampledHeader {
        protocol: be_u32.map(HeaderProtocol::from),
        frame_length: be_u32,
        stripped: be_u32,
        header: parse_opaque.map(<[u8]>::to_vec),
    })
    .parse_next(input)
}

fn parse_sampled_ethernet(input: &mut &[u8]) -> Result<SampledEthernet> {
    seq!(SampledEthernet {
        length: be_u32,
        src_mac: parse_mac,
        dst_mac: parse_mac,
        r#type: be_u32,
    })
    .parse_next(input)
}

fn parse_sampled_ipv4(input: &mut &[u8]) -> Result<SampledIpv4> {
    seq!(SampledIpv4 {
        length: be_u32,
        protocol: be_u32,
        src_ip: parse_ipv4,
        dst_ip: parse_ipv4,
        src_port: be_u32,
        dst_port: be_u32,
        tcp_flags: be_u32,
        tos: be_u32,
    })
    .parse_next(input)
}

fn parse_sampled_ipv6(input: &mut &[u8]) -> Result<SampledIpv6> {
    seq!(SampledIpv6 {
        length: be_u32,
        protocol: be_u32,
        src_ip: parse_ipv6,
        dst_ip: parse_ipv6,
        src_port: be_u32,
        dst_port: be_u32,
        tcp_flags: be_u32,
        priority: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_switch(input: &mut &[u8]) -> Result<ExtendedSwitch> {
    seq!(ExtendedSwitch {
        src_vlan: be_u32,
        src_priority: be_u32,
        dst_vlan: be_u32,
        dst_priority: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_router(input: &mut &[u8]) -> Result<ExtendedRouter> {
    seq!(ExtendedRouter {
        nexthop: parse_address,
        src_mask_len: be_u32,
        dst_mask_len: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_gateway(input: &mut &[u8]) -> Result<ExtendedGateway> {
    seq!(ExtendedGateway {
        nexthop: parse_address,
        r#as: be_u32,
        src_as: be_u32,
        src_peer_as: be_u32,
        dst_as_path: |i: &mut &[u8]| parse_array(i, parse_as_path_segment),
        communities: parse_u32s,
        localpref: be_u32,
    })
    .parse_next(input)
}

fn parse_as_path_segment(input: &mut &[u8]) -> Result<AsPathSegment> {
    match be_u32.parse_next(input)? {
        AS_SET => Ok(AsPathSegment::AsSet(parse_u32s(input)?)),
        AS_SEQUENCE => Ok(AsPathSegment::AsSequence(parse_u32s(input)?)),
        _ => fail
            .context(StrContext::Label("AS path segment type"))
            .parse_next(input),
    }
}

fn parse_extended_user(input: &mut &[u8]) -> Result<ExtendedUser> {
    seq!(ExtendedUser {
        src_charset: be_u32,
        src_user: parse_opaque.map(<[u8]>::to_vec),
        dst_charset: be_u32,
        dst_user: parse_opaque.map(<[u8]>::to_vec),
    })
    .parse_next(input)
}

fn parse_extended_url(input: &mut &[u8]) -> Result<ExtendedUrl> {
    seq!(ExtendedUrl {
        direction: be_u32.map(UrlDirection::from),
        url: parse_string,
        host: parse_string,
    })
    .parse_next(input)
}

fn parse_extended_mpls(input: &mut &[u8]) -> Result<ExtendedMpls> {
    seq!(ExtendedMpls {
        nexthop: parse_address,
        in_stack: parse_u32s,
        out_stack: parse_u32s,
    })
    .parse_next(input)
}

fn parse_extended_nat(input: &mut &[u8]) -> Result<ExtendedNat> {
    seq!(ExtendedNat {
        src_address: parse_address,
        dst_address: parse_address,
    })
    .parse_next(input)
}

fn parse_extended_mpls_tunnel(input: &mut &[u8]) -> Result<ExtendedMplsTunnel> {
    seq!(ExtendedMplsTunnel {
        tunnel_lsp_name: parse_string,
        tunnel_id: be_u32,
        tunnel_cos: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_mpls_vc(input: &mut &[u8]) -> Result<ExtendedMplsVc> {
    seq!(ExtendedMplsVc {
        vc_instance_name: parse_string,
        vll_vc_id: be_u32,
        vc_label_cos: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_mpls_ftn(input: &mut &[u8]) -> Result<ExtendedMplsFtn> {
    seq!(ExtendedMplsFtn {
        mpls_ftn_descr: parse_string,
        mpls_ftn_mask: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_mpls_ldp_fec(input: &mut &[u8]) -> Result<ExtendedMplsLdpFec> {
    seq!(ExtendedMplsLdpFec {
        mpls_fec_addr_prefix_length: be_u32,
    })
    .parse_next(input)
}

fn parse_extended_vlan_tunnel(input: &mut &[u8]) -> Result<ExtendedVlanTunnel> {
    seq!(ExtendedVlanTunnel { stack: parse_u32s }).parse_next(input)
}

fn parse_extended_egress_queue(input: &mut &[u8]) -> Result<ExtendedEgressQueue> {
    seq!(ExtendedEgressQueue { queue: be_u32 }).parse_next(input)
}

fn parse_extended_acl(input: &mut &[u8]) -> Result<ExtendedAcl> {
    seq!(ExtendedAcl {
        number: be_u32,
        name: parse_string,
        direction: be_u32.map(AclDirection::from),
    })
    .parse_next(input)
}

fn parse_extended_function(input: &mut &[u8]) -> Result<ExtendedFunction> {
    seq!(ExtendedFunction {
        symbol: parse_string,
    })
    .parse_next(input)
}

// Counter records.

fn parse_counter_record(input: &mut &[u8]) -> Result<CounterRecord> {
    parse_formatted(input, parse_standard_counter_record, |format, data| {
        CounterRecord::Unknown { format, data }
    })
}

fn parse_standard_counter_record(input: &mut &[u8], format: u32) -> Result<CounterRecord> {
    Ok(match format {
        IF_COUNTERS => CounterRecord::IfCounters(parse_if_counters(input)?),
        ETHERNET_COUNTERS => CounterRecord::EthernetCounters(parse_ethernet_counters(input)?),
        TOKENRING_COUNTERS => CounterRecord::TokenringCounters(parse_tokenring_counters(input)?),
        VG_COUNTERS => CounterRecord::VgCounters(parse_vg_counters(input)?),
        VLAN_COUNTERS => CounterRecord::VlanCounters(parse_vlan_counters(input)?),
        PROCESSOR => CounterRecord::Processor(parse_processor(input)?),
        _ => fail.parse_next(input)?,
    })
}

fn parse_if_counters(input: &mut &[u8]) -> Result<IfCounters> {
    seq!(IfCounters {
        if_index: be_u32,
        if_type: be_u32,
        if_speed: be_u64,
        if_direction: be_u32,
        if_status: be_u32,
        if_in_octets: be_u64,
        if_in_ucast_pkts: be_u32,
        if_in_multicast_pkts: be_u32,
        if_in_broadcast_pkts: be_u32,
        if_in_discards: be_u32,
        if_in_errors: be_u32,
        if_in_unknown_protos: be_u32,
        if_out_octets: be_u64,
        if_out_ucast_pkts: be_u32,
        if_out_multicast_pkts: be_u32,
        if_out_broadcast_pkts: be_u32,
        if_out_discards: be_u32,
        if_out_errors: be_u32,
        if_promiscuous_mode: be_u32,
    })
    .parse_next(input)
}

fn parse_ethernet_counters(input: &mut &[u8]) -> Result<EthernetCounters> {
    seq!(EthernetCounters {
        dot3_stats_alignment_errors: be_u32,
        dot3_stats_fcs_errors: be_u32,
        dot3_stats_single_collision_frames: be_u32,
        dot3_stats_multiple_collision_frames: be_u32,
        dot3_stats_sqe_test_errors: be_u32,
        dot3_stats_deferred_transmissions: be_u32,
        dot3_stats_late_collisions: be_u32,
        dot3_stats_excessive_collisions: be_u32,
        dot3_stats_internal_mac_transmit_errors: be_u32,
        dot3_stats_carrier_sense_errors: be_u32,
        dot3_stats_frame_too_longs: be_u32,
        dot3_stats_internal_mac_receive_errors: be_u32,
        dot3_stats_symbol_errors: be_u32,
    })
    .parse_next(input)
}

fn parse_tokenring_counters(input: &mut &[u8]) -> Result<TokenringCounters> {
    seq!(TokenringCounters {
        dot5_stats_line_errors: be_u32,
        dot5_stats_burst_errors: be_u32,
        dot5_stats_ac_errors: be_u32,
        dot5_stats_abort_trans_errors: be_u32,
        dot5_stats_internal_errors: be_u32,
        dot5_stats_lost_frame_errors: be_u32,
        dot5_stats_receive_congestions: be_u32,
        dot5_stats_frame_copied_errors: be_u32,
        dot5_stats_token_errors: be_u32,
        dot5_stats_soft_errors: be_u32,
        dot5_stats_hard_errors: be_u32,
        dot5_stats_signal_loss: be_u32,
        dot5_stats_transmit_beacons: be_u32,
        dot5_stats_recoverys: be_u32,
        dot5_stats_lobe_wires: be_u32,
        dot5_stats_removes: be_u32,
        dot5_stats_singles: be_u32,
        dot5_stats_freq_errors: be_u32,
    })
    .parse_next(input)
}

fn parse_vg_counters(input: &mut &[u8]) -> Result<VgCounters> {
    seq!(VgCounters {
        dot12_in_high_priority_frames: be_u32,
        dot12_in_high_priority_octets: be_u64,
        dot12_in_norm_priority_frames: be_u32,
        dot12_in_norm_priority_octets: be_u64,
        dot12_in_ipm_errors: be_u32,
        dot12_in_oversize_frame_errors: be_u32,
        dot12_in_data_errors: be_u32,
        dot12_in_null_addressed_frames: be_u32,
        dot12_out_high_priority_frames: be_u32,
        dot12_out_high_priority_octets: be_u64,
        dot12_transition_into_trainings: be_u32,
        dot12_hc_in_high_priority_octets: be_u64,
        dot12_hc_in_norm_priority_octets: be_u64,
        dot12_hc_out_high_priority_octets: be_u64,
    })
    .parse_next(input)
}

fn parse_vlan_counters(input: &mut &[u8]) -> Result<VlanCounters> {
    seq!(VlanCounters {
        vlan_id: be_u32,
        octets: be_u64,
        ucast_pkts: be_u32,
        multicast_pkts: be_u32,
        broadcast_pkts: be_u32,
        discards: be_u32,
    })
    .parse_next(input)
}

fn parse_processor(input: &mut &[u8]) -> Result<Processor> {
    seq!(Processor {
        cpu_5s: be_i32,
        cpu_1m: be_i32,
        cpu_5m: be_i32,
        total_memory: be_u64,
        free_memory: be_u64,
    })
    .parse_next(input)
}
