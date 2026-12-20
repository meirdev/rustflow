use std::net::IpAddr;
use std::time::Instant;

use super::fields::{ExportTime, Sampling, record_flow};
use super::options::ExporterOptions;
use super::packet::dissect;
use super::sets::{data_sets, learn_options};
use super::{CommonFlow, FlowType};
use crate::information_element::ElementId;
use crate::ipfix::Packet;
use crate::net::Protocol;
use crate::template::FieldSpecifier;
use crate::value::Value;

/// IEEE 802.3 Ethernet, as `dataLinkFrameType` names it.
const DATA_LINK_FRAME_TYPE_ETHERNET: u64 = 0x0001;

/// Adds a flow to `flows` for each data record of `packet`.
pub fn from_ipfix(
    packet: &Packet,
    sampler_address: IpAddr,
    time_received_ns: i64,
    options: &mut ExporterOptions,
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
    for (template, fields, records) in data_sets(&packet.sets) {
        let sampling = Sampling::new(fields, |sampler| {
            options.sampling_rate(domain, template, sampler, now)
        });
        let sections = fields.iter().any(|field| is_section(field.element_id()));
        for record in records {
            let flow = flows.push_mut(base.clone());
            // A PSAMP packet report carries the sampled packet's first
            // octets. Its headers go in first, so that the elements the
            // record states overwrite them, whatever their order in the
            // template.
            let section = sections.then(|| packet_section(fields, record)).flatten();
            if let Some((protocol, mut octets)) = section {
                // The octets are clipped; what was read before the end
                // still counts.
                dissect(flow, protocol, &mut octets);
            }
            record_flow(flow, &export, fields, record, &sampling);
            if section.is_some() {
                // A packet report is about one packet.
                flow.packets.get_or_insert(1);
            }
        }
    }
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

fn packet_section<'a>(
    fields: &[FieldSpecifier],
    record: &'a [Value],
) -> Option<(Protocol, &'a [u8])> {
    let (mut frame, mut ip_header, mut frame_type) = (None, None, None);
    for (field, value) in fields.iter().zip(record) {
        match field.element_id() {
            ElementId::DATA_LINK_FRAME_SECTION => frame = octets(value),
            ElementId::IP_HEADER_PACKET_SECTION => ip_header = octets(value),
            ElementId::DATA_LINK_FRAME_TYPE => frame_type = value.as_u64(),
            ElementId::SECTION_OFFSET if value.as_u64() != Some(0) => return None,
            _ => {}
        }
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
