use std::net::{IpAddr, Ipv4Addr};

use super::packet::dissect;
use super::{CommonFlow, FlowType};
use crate::net::{ETHER_TYPE_IPV4, ETHER_TYPE_IPV6, Protocol};
use crate::reader::Datagram;
use crate::sflow_v5::{
    AsPathSegment, ExtendedGateway, ExtendedRouter, ExtendedSwitch, FlowRecord, FlowSample,
    HeaderProtocol, Interface, Packet, Sample, SampledEthernet, SampledHeader, SampledIpv4,
    SampledIpv6,
};

/// An interface given by its ifIndex.
const INTERFACE_FORMAT_INDEX: u32 = 0;
/// The ifIndex standing for the agent itself. The specification defines it for
/// compact samples only, but Host sFlow sends it in expanded ones too.
const INTERFACE_INTERNAL: u32 = 0x3fff_ffff;

/// Adds a flow to `flows` for each flow sample of `packet`, the packet of
/// `datagram`.
pub fn from_sflow_v5(packet: &Packet, datagram: &Datagram<'_>, flows: &mut Vec<CommonFlow>) {
    let header = &packet.header;
    // An agent address of the unknown type carries no address.
    let sampler_address = header
        .agent_address
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let base = CommonFlow {
        packets: Some(1),
        ..CommonFlow::new(
            FlowType::SflowV5,
            datagram.received_ns(),
            sampler_address,
            header.sequence_number,
        )
    };
    for sample in &packet.samples {
        if let Sample::Flow(sample) | Sample::ExpandedFlow(sample) = sample {
            // Filled in place: a flow is large, and slow to move once it is
            // written field by field.
            sample_flow(flows.push_mut(base.clone()), sample);
        }
    }
}

fn sample_flow(flow: &mut CommonFlow, sample: &FlowSample) {
    flow.sampling_rate = (sample.sampling_rate != 0).then_some(sample.sampling_rate);
    flow.in_if = interface(sample.input);
    flow.out_if = interface(sample.output);
    for record in &sample.records {
        match record {
            FlowRecord::SampledHeader(header) => add_header(flow, header),
            FlowRecord::SampledEthernet(ethernet) => add_ethernet(flow, ethernet),
            FlowRecord::SampledIpv4(ipv4) => add_ipv4(flow, ipv4),
            FlowRecord::SampledIpv6(ipv6) => add_ipv6(flow, ipv6),
            FlowRecord::ExtendedSwitch(switch) => add_switch(flow, switch),
            FlowRecord::ExtendedRouter(router) => add_router(flow, router),
            FlowRecord::ExtendedGateway(gateway) => add_gateway(flow, gateway),
            _ => {}
        }
    }
}

/// The ifIndex of an interface, unless it is unknown (0), the agent itself,
/// or not an ifIndex at all (a drop reason, a count of interfaces).
fn interface(Interface { format, value }: Interface) -> Option<u32> {
    let known = format == INTERFACE_FORMAT_INDEX && value != 0 && value != INTERFACE_INTERNAL;
    known.then_some(value)
}

fn add_header(flow: &mut CommonFlow, sampled: &SampledHeader) {
    flow.bytes = Some(sampled.frame_length.into());
    let protocol = match sampled.protocol {
        HeaderProtocol::EthernetIso88023 => Protocol::Ethernet,
        HeaderProtocol::Ipv4 => Protocol::Ipv4,
        HeaderProtocol::Ipv6 => Protocol::Ipv6,
        HeaderProtocol::Mpls => Protocol::Mpls,
        _ => return,
    };
    dissect(flow, protocol, &mut sampled.header.as_slice());
}

fn add_ethernet(flow: &mut CommonFlow, ethernet: &SampledEthernet) {
    flow.bytes.get_or_insert(ethernet.length.into());
    flow.src_mac.get_or_insert(ethernet.src_mac);
    flow.dst_mac.get_or_insert(ethernet.dst_mac);
    fill(&mut flow.etype, ethernet.r#type);
}

fn add_ipv4(flow: &mut CommonFlow, ipv4: &SampledIpv4) {
    flow.bytes.get_or_insert(ipv4.length.into());
    flow.etype.get_or_insert(ETHER_TYPE_IPV4);
    flow.src_addr.get_or_insert(ipv4.src_ip.into());
    flow.dst_addr.get_or_insert(ipv4.dst_ip.into());
    fill(&mut flow.proto, ipv4.protocol);
    fill(&mut flow.src_port, ipv4.src_port);
    fill(&mut flow.dst_port, ipv4.dst_port);
    fill(&mut flow.tcp_flags, ipv4.tcp_flags);
    fill(&mut flow.ip_tos, ipv4.tos);
}

fn add_ipv6(flow: &mut CommonFlow, ipv6: &SampledIpv6) {
    flow.bytes.get_or_insert(ipv6.length.into());
    flow.etype.get_or_insert(ETHER_TYPE_IPV6);
    flow.src_addr.get_or_insert(ipv6.src_ip.into());
    flow.dst_addr.get_or_insert(ipv6.dst_ip.into());
    fill(&mut flow.proto, ipv6.protocol);
    fill(&mut flow.src_port, ipv6.src_port);
    fill(&mut flow.dst_port, ipv6.dst_port);
    fill(&mut flow.tcp_flags, ipv6.tcp_flags);
}

fn add_switch(flow: &mut CommonFlow, switch: &ExtendedSwitch) {
    // 0xFFFFFFFF when the VLAN is unknown, which does not fit.
    flow.src_vlan = u16::try_from(switch.src_vlan).ok().or(flow.src_vlan);
    flow.dst_vlan = u16::try_from(switch.dst_vlan).ok().or(flow.dst_vlan);
}

fn add_router(flow: &mut CommonFlow, router: &ExtendedRouter) {
    flow.next_hop = router.nexthop.or(flow.next_hop);
    flow.src_net = u8::try_from(router.src_mask_len).ok().or(flow.src_net);
    flow.dst_net = u8::try_from(router.dst_mask_len).ok().or(flow.dst_net);
}

fn add_gateway(flow: &mut CommonFlow, gateway: &ExtendedGateway) {
    flow.bgp_next_hop = gateway.nexthop.or(flow.bgp_next_hop);
    flow.src_as = Some(gateway.src_as);
    // The destination is the last AS on the path to it. An AS_SET, from
    // aggregated routes, is unordered and has no last AS.
    let last_as = gateway
        .dst_as_path
        .last()
        .and_then(|segment| match segment {
            AsPathSegment::AsSequence(ases) => ases.last().copied(),
            AsPathSegment::AsSet(_) => None,
        });
    flow.dst_as = last_as.or(flow.dst_as);
}

fn fill<T: TryFrom<u32>>(field: &mut Option<T>, number: u32) {
    if field.is_none() {
        *field = T::try_from(number).ok();
    }
}
