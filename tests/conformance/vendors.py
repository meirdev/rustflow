"""Cases from exporters seen in the field: how a vendor or model departs
from the common reading of a specification, rebuilt with documentation
addresses.

What these exporters get wrong is mostly in the conversion, such as which
sampling rate applies to a record, so their flows matter as much as their
packets.
"""

import ipfix
from netflow_v9 import (
    SYSTEM,
    data,
    options_data,
    options_template,
    options_templates,
    packet,
    template,
    templates,
)
from values import IP, STR, U
from wire import Case, case

EXPORTER = "192.0.2.1"


def system_sampler_in_another_source_id() -> Case:
    flows = [(8, 4), (12, 4), (1, 8), (2, 8), (4, 1)]
    flow_names = [
        "sourceIPv4Address",
        "destinationIPv4Address",
        "octetDeltaCount",
        "packetDeltaCount",
        "protocolIdentifier",
    ]
    sampler = [(48, 4), (84, 40), (49, 1), (50, 2)]
    sampler_names = ["system", "samplerId", "samplerName", "samplerMode", "samplerRandomInterval"]

    def flow(src: str) -> list:
        return [IP(src), IP("198.51.100.10"), U(1500, 8), U(1, 8), U(6, 1)]

    first, second, options = 0x0100_0001, 0x0100_0002, 3
    return case(
        "system_sampler_in_another_source_id",
        "RFC 3954 sections 6.1 and 8",
        "The data comes under source IDs 0x01000001 and 0x01000002, with "
        "no sampler field; the sampling rate only in a System-scoped "
        "options record under source ID 3, every few seconds, naming "
        "sampler 2 in a 4-byte samplerId (1 byte in the registry) and its "
        "interval in 2 bytes, with a NUL-padded samplerName and no FlowSet "
        "padding; each source ID numbers its packets on its own. A System "
        "scope covers the whole exporter, so the rate applies to every "
        "source ID that states none of its own, from the options record on.",
        [
            packet(
                3,
                [templates(template(256, flows)), data(256, flow_names, [flow("192.0.2.10"), flow("192.0.2.11")])],
                sequence_number=5146,
                source_id=first,
                src=EXPORTER,
            ),
            packet(
                2,
                [
                    options_templates(options_template(257, [(SYSTEM, 4)], sampler)),
                    options_data(
                        257,
                        sampler_names,
                        [[U(0xC000_0201, 4), U(2, 4), STR("NETFLOW_SAMPLER", 40), U(2, 1), U(100, 2)]],
                    ),
                ],
                sequence_number=40402,
                source_id=options,
                src=EXPORTER,
            ),
            packet(
                2,
                [templates(template(256, flows)), data(256, flow_names, [flow("192.0.2.12")])],
                sequence_number=7299,
                source_id=second,
                src=EXPORTER,
            ),
            packet(1, [data(256, flow_names, [flow("192.0.2.13")])], sequence_number=5147, source_id=first, src=EXPORTER),
        ],
    )


def sampler_scoped_to_its_template() -> Case:
    flows = [(27, 16), (28, 16), (2, 8), (1, 8), (4, 1)]
    flow_names = [
        "sourceIPv6Address",
        "destinationIPv6Address",
        "packetDeltaCount",
        "octetDeltaCount",
        "protocolIdentifier",
    ]
    sampler = [(304, 2), (305, 4), (306, 4)]
    sampler_names = [
        "observationDomainId",
        "templateId",
        "selectorAlgorithm",
        "samplingPacketInterval",
        "samplingPacketSpace",
    ]

    def flow(src: str) -> list:
        return [IP(src), IP("2001:db8:2::1"), U(1, 8), U(8048, 8), U(17, 1)]

    def sampling(template_id: int, space: int) -> list:
        # Systematic count-based sampling (RFC 5475): 1 packet, then
        # `space` skipped.
        return [U(0, 4), U(template_id, 2), U(1, 2), U(1, 4), U(space, 4)]

    return case(
        "sampler_scoped_to_its_template",
        "RFC 7011 section 3.4.2.1, RFC 5477 sections 8.2.1 and 8.2.2",
        "Nokia states its sampling in an options record scoped by "
        "observationDomainId and templateId: systematic count-based "
        "sampling, samplingPacketInterval 1 and samplingPacketSpace 4999, "
        "1 packet in every 5000. The templateId names the data records "
        "the rate is for, those of template 1610; another options record "
        "gives template 1611 1 in 1000, and the records of template 1612, "
        "which no options record names, have no rate.",
        [
            ipfix.message(
                [
                    ipfix.templates(ipfix.template(1610, flows), ipfix.template(1611, flows), ipfix.template(1612, flows)),
                    ipfix.options_templates(ipfix.options_template(50210, [(149, 4), (145, 2)], sampler), padding=b"\0\0"),
                    ipfix.options_data(50210, sampler_names, [sampling(1610, 4999), sampling(1611, 999)]),
                    ipfix.data(1610, flow_names, [flow("2001:db8:1::1"), flow("2001:db8:1::2")]),
                    ipfix.data(1611, flow_names, [flow("2001:db8:1::3")]),
                    ipfix.data(1612, flow_names, [flow("2001:db8:1::4")]),
                ],
                sequence_number=33405,
                src=EXPORTER,
            ),
        ],
    )


def cases() -> list[Case]:
    return [system_sampler_in_another_source_id(), sampler_scoped_to_its_template()]
