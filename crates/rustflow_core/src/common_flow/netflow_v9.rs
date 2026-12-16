use std::net::IpAddr;
use std::time::Instant;

use super::extra::{ExtraFields, extra_rows, with_extra};
use super::fields::{ExportTime, record_flow};
use super::options::ExporterOptions;
use super::sets::{Records, data_sets, learn_options};
use super::{CommonFlow, FlowType};
use crate::information_element::ElementId;
use crate::net::ETHER_TYPE_IPV4;
use crate::netflow_v9::Packet;

pub fn from_netflow_v9<'a>(
    packet: &'a Packet,
    sampler_address: IpAddr,
    time_received_ns: i64,
    options: &'a mut ExporterOptions,
    extra: &ExtraFields,
    now: Instant,
) -> impl Iterator<Item = CommonFlow> + 'a {
    let header = &packet.header;
    let domain = header.source_id;

    learn_options(&packet.flow_sets, domain, options, now);
    let options = &*options;

    let export = ExportTime::new(header.unix_time(), Some(header.sys_uptime));
    let flow = CommonFlow {
        observation_domain_id: Some(domain),
        ..CommonFlow::new(
            FlowType::NetflowV9,
            time_received_ns,
            sampler_address,
            header.sequence_number,
        )
    };
    let data_sets = || data_sets(&packet.flow_sets, None);
    let flows = data_sets().flat_map(Records::iter).map(move |record| {
        let mut flow = record_flow(flow.clone(), &export, record, |sampler| {
            options.sampling_rate(domain, record.set.template_id, sampler, now)
        });
        // "If not present in the template, then version 4 is assumed"
        // (RFC 3954 §8, IP_PROTOCOL_VERSION).
        if flow.etype.is_none()
            && !(record.set.fields.iter()).any(|f| f.element_id() == ElementId::IP_VERSION)
        {
            flow.etype = Some(ETHER_TYPE_IPV4);
        }
        flow
    });
    with_extra(flows, extra_rows(data_sets(), extra))
}
