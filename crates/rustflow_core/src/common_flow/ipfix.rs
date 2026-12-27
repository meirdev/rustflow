use std::net::IpAddr;
use std::time::Instant;

use super::extra::{ExtraFields, add_extra};
use super::fields::{ExportTime, Sampling, record_flow};
use super::options::ExporterOptions;
use super::packet::dissect;
use super::sets::{Record, data_sets, learn_options};
use super::{CommonFlow, FlowType};
use crate::information_element::ElementId;
use crate::ipfix::Packet;
use crate::net::Protocol;
use crate::value::Value;

/// IEEE 802.3 Ethernet, as `dataLinkFrameType` names it.
const DATA_LINK_FRAME_TYPE_ETHERNET: u64 = 0x0001;

/// Adds a flow to `flows` for each data record of `packet`, with the values
/// of `extra` from the record.
pub fn from_ipfix(
    packet: &Packet,
    sampler_address: IpAddr,
    time_received_ns: i64,
    options: &mut ExporterOptions,
    extra: &ExtraFields,
    now: Instant,
    flows: &mut Vec<CommonFlow>,
) {
    let header = &packet.header;
    let domain = header.observation_domain_id;

    learn_options(&packet.sets, domain, options, now);
    let options = &*options;

    let uptime = options
        .system_init_ms(domain, now)
        .and_then(|init_ms| uptime_at(header.export_time, init_ms));
    let export = ExportTime::new(header.unix_time(), uptime);
    let base = CommonFlow {
        observation_domain_id: Some(domain),
        ..CommonFlow::new(
            FlowType::Ipfix,
            time_received_ns,
            sampler_address,
            header.sequence_number,
        )
    };
    let start = flows.len();
    let common = Some(options.common_properties.of_domain(domain, now));
    for set in data_sets(&packet.sets, common) {
        let sampling = Sampling::new(set, |sampler| {
            options.sampling_rate(domain, set.template_id, sampler, now)
        });
        let sections = set.may_have(is_section);
        for record in set.iter() {
            let flow = flows.push_mut(base.clone());
            // A PSAMP packet report carries the sampled packet's first
            // octets. Its headers go in first, so that the elements the
            // record states overwrite them, whatever their order in the
            // template.
            let section = sections.then(|| packet_section(record)).flatten();
            if let Some((protocol, mut octets)) = section {
                dissect(flow, protocol, &mut octets);
            }
            record_flow(flow, &export, record, &sampling);
            if section.is_some() {
                // A packet report is about one packet.
                flow.packets.get_or_insert(1);
            }
        }
    }
    add_extra(&mut flows[start..], data_sets(&packet.sets, common), extra);
}

fn uptime_at(export_time: u32, init_ms: u64) -> Option<u32> {
    let uptime_ms = (u64::from(export_time) * 1_000).checked_sub(init_ms)?;
    Some(uptime_ms as u32) // modulo 2^32, as the counter wraps
}

fn is_section(id: ElementId) -> bool {
    matches!(
        id,
        ElementId::DATA_LINK_FRAME_SECTION | ElementId::IP_HEADER_PACKET_SECTION
    )
}

fn packet_section<'a>(record: Record<'a>) -> Option<(Protocol, &'a [u8])> {
    let (mut frame, mut ip_header, mut frame_type) = (None, None, None);
    let mut from_start = true;
    record.visit_elements(|id, value| match id {
        ElementId::DATA_LINK_FRAME_SECTION => frame = octets(value),
        ElementId::IP_HEADER_PACKET_SECTION => ip_header = octets(value),
        ElementId::DATA_LINK_FRAME_TYPE => frame_type = value.as_u64(),
        ElementId::SECTION_OFFSET => from_start &= value.as_u64() == Some(0),
        _ => {}
    });
    if !from_start {
        return None;
    }
    if let Some(frame) = frame
        && frame_type.is_none_or(|frame_type| frame_type == DATA_LINK_FRAME_TYPE_ETHERNET)
    {
        return Some((Protocol::Ethernet, frame));
    }
    let ip_header = ip_header?;
    let protocol = match ip_header.first()? >> 4 {
        4 => Protocol::Ipv4,
        6 => Protocol::Ipv6,
        _ => return None,
    };
    Some((protocol, ip_header))
}

fn octets(value: &Value) -> Option<&[u8]> {
    match value {
        Value::OctetArray(octets) => Some(octets),
        _ => None,
    }
}
