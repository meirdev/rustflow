use super::extra::{ExtraFields, add_extra};
use super::fields::{ExportTime, Sampling, record_flow};
use super::options::ExporterOptions;
use super::sets::{data_sets, learn_options};
use super::{CommonFlow, FlowType};
use crate::information_element::ElementId;
use crate::net::ETHER_TYPE_IPV4;
use crate::netflow_v9::Packet;
use crate::reader::Datagram;

/// Adds a flow to `flows` for each data record of `packet`, the packet of
/// `datagram`, with the values of `extra` from the record.
pub fn from_netflow_v9(
    packet: &Packet,
    datagram: &Datagram<'_>,
    options: &mut ExporterOptions,
    extra: &ExtraFields,
    flows: &mut Vec<CommonFlow>,
) {
    let now = datagram.now;
    let header = &packet.header;
    let domain = header.source_id;

    learn_options(&packet.flow_sets, domain, options, now);
    let options = &*options;

    let export = ExportTime::new(header.unix_time(), Some(header.sys_uptime));
    let base = CommonFlow {
        observation_domain_id: Some(domain),
        ..CommonFlow::new(
            FlowType::NetflowV9,
            datagram.received_ns(),
            datagram.from.ip(),
            header.sequence_number,
        )
    };
    let start = flows.len();
    for set in data_sets(&packet.flow_sets, None) {
        let sampling = Sampling::new(set, |sampler| {
            options.sampling_rate(domain, set.template_id, sampler, now)
        });
        // "If not present in the template, then version 4 is assumed"
        // (RFC 3954 §8, IP_PROTOCOL_VERSION).
        let version_stated = set.may_have(|id| id == ElementId::IP_VERSION);
        for record in set.iter() {
            let flow = flows.push_mut(base.clone());
            record_flow(flow, &export, record, &sampling);
            if flow.etype.is_none() && !version_stated {
                flow.etype = Some(ETHER_TYPE_IPV4);
            }
        }
    }
    add_extra(
        &mut flows[start..],
        data_sets(&packet.flow_sets, None),
        extra,
    );
}
