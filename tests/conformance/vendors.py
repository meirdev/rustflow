"""Cases from exporters seen in the field: how a vendor or model departs
from the common reading of a specification, rebuilt with documentation
addresses.

What these exporters get wrong is mostly in the conversion, such as which
sampling rate applies to a record, so their flows matter as much as their
packets.
"""

from case import NS, Case, case

from packets import ipfix
from packets.netflow_v9 import (
    SYSTEM,
    data,
    options_data,
    options_template,
    options_templates,
    packet,
    template,
    templates,
)
from packets.values import IP, STR, U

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
    sampler_names = [
        "system",
        "samplerId",
        "samplerName",
        "samplerMode",
        "samplerRandomInterval",
    ]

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
                [
                    templates(template(256, flows)),
                    data(256, flow_names, [flow("192.0.2.10"), flow("192.0.2.11")]),
                ],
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
                        [
                            [
                                U(0xC000_0201, 4),
                                U(2, 4),
                                STR("NETFLOW_SAMPLER", 40),
                                U(2, 1),
                                U(100, 2),
                            ]
                        ],
                    ),
                ],
                sequence_number=40402,
                source_id=options,
                src=EXPORTER,
            ),
            packet(
                2,
                [
                    templates(template(256, flows)),
                    data(256, flow_names, [flow("192.0.2.12")]),
                ],
                sequence_number=7299,
                source_id=second,
                src=EXPORTER,
            ),
            packet(
                1,
                [data(256, flow_names, [flow("192.0.2.13")])],
                sequence_number=5147,
                source_id=first,
                src=EXPORTER,
            ),
        ],
        flows=[
            {"sampling_rate": None},
            {"sampling_rate": None},
            {"sampling_rate": 100},
            {"sampling_rate": 100},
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
                    ipfix.templates(
                        ipfix.template(1610, flows),
                        ipfix.template(1611, flows),
                        ipfix.template(1612, flows),
                    ),
                    ipfix.options_templates(
                        ipfix.options_template(50210, [(149, 4), (145, 2)], sampler),
                        padding=b"\0\0",
                    ),
                    ipfix.options_data(
                        50210,
                        sampler_names,
                        [sampling(1610, 4999), sampling(1611, 999)],
                    ),
                    ipfix.data(
                        1610, flow_names, [flow("2001:db8:1::1"), flow("2001:db8:1::2")]
                    ),
                    ipfix.data(1611, flow_names, [flow("2001:db8:1::3")]),
                    ipfix.data(1612, flow_names, [flow("2001:db8:1::4")]),
                ],
                sequence_number=33405,
                src=EXPORTER,
            ),
        ],
        flows=[
            {"sampling_rate": 5000},
            {"sampling_rate": 5000},
            {"sampling_rate": 1000},
            {"sampling_rate": None},
        ],
    )


def flow_stamped_after_the_export() -> Case:
    flows = [(8, 4), (12, 4), (1, 4), (2, 4), (22, 4), (21, 4)]
    names = [
        "sourceIPv4Address",
        "destinationIPv4Address",
        "octetDeltaCount",
        "packetDeltaCount",
        "flowStartSysUpTime",
        "flowEndSysUpTime",
    ]

    def flow(src: str, first: int, last: int) -> list:
        return [
            IP(src),
            IP("198.51.100.10"),
            U(1500, 4),
            U(1, 4),
            U(first, 4),
            U(last, 4),
        ]

    era = 1 << 32
    return case(
        "flow_stamped_after_the_export",
        "RFC 3954 sections 5.1 and 8, RFC 1982 section 3",
        "Juniper MX stamps some flows a little after the export: a "
        "LAST_SWITCHED of 66892160 against a sysUptime of 66892000, 160 "
        "ms later. The 32-bit uptime counter wraps every 2^32 ms, about "
        "49.7 days, so a flow's uptime is read as the one nearest the "
        "export: 160 ms after it, not 49.7 days before. A flow that "
        "ended 1 second before the counter wrapped, exported 1 second "
        "after, still ended 2 seconds before the export.",
        [
            packet(
                3,
                [
                    templates(template(256, flows)),
                    data(
                        256,
                        names,
                        [
                            flow("192.0.2.10", 66_880_000, 66_890_000),
                            flow("192.0.2.11", 66_891_000, 66_892_160),
                        ],
                    ),
                ],
                sys_uptime=66_892_000,
                unix_secs=1_664_488_348,
                src=EXPORTER,
            ),
            packet(
                1,
                [data(256, names, [flow("192.0.2.12", era - 5_000, era - 1_000)])],
                sys_uptime=1_000,
                unix_secs=1_664_488_349,
                sequence_number=1,
                src=EXPORTER,
            ),
        ],
        flows=[
            {
                "time_flow_start_ns": 1_664_488_336 * NS,
                "time_flow_end_ns": 1_664_488_346 * NS,
            },
            {
                "time_flow_start_ns": 1_664_488_347 * NS,
                "time_flow_end_ns": 1_664_488_348 * NS + 160_000_000,
            },
            {
                "time_flow_start_ns": 1_664_488_343 * NS,
                "time_flow_end_ns": 1_664_488_347 * NS,
            },
        ],
    )


def interfaces_only_physical() -> Case:
    addresses = [(8, 4), (12, 4), (1, 8), (2, 8)]
    logical = [(10, 4), (14, 4)]
    physical = [(252, 4), (253, 4)]
    address_names = [
        "sourceIPv4Address",
        "destinationIPv4Address",
        "octetDeltaCount",
        "packetDeltaCount",
    ]
    logical_names = ["ingressInterface", "egressInterface"]
    physical_names = ["ingressPhysicalInterface", "egressPhysicalInterface"]

    def addressed(src: str) -> list:
        return [IP(src), IP("198.51.100.10"), U(1500, 8), U(1, 8)]

    def ports(ingress: int, egress: int) -> list:
        return [U(ingress, 4), U(egress, 4)]

    port_in, port_out = 1342177292, 1342177293
    return case(
        "interfaces_only_physical",
        "IANA IPFIX elements 10, 14, 252 and 253",
        "Nokia SR OS sends the interfaces as ingressPhysicalInterface and "
        "egressPhysicalInterface, ifIndex values such as 1342177292, with "
        "ingressInterface and egressInterface 0 or left out. They stand "
        "in for an interface that is missing or 0, whichever comes first "
        "in the template; a logical interface that is known is kept.",
        [
            ipfix.message(
                [
                    ipfix.templates(
                        ipfix.template(256, addresses + logical + physical),
                        ipfix.template(257, addresses + physical + logical),
                        ipfix.template(258, addresses + physical),
                    ),
                    ipfix.data(
                        256,
                        address_names + logical_names + physical_names,
                        [
                            addressed("192.0.2.10")
                            + ports(0, 0)
                            + ports(port_in, port_out),
                            addressed("192.0.2.11")
                            + ports(7, 8)
                            + ports(port_in, port_out),
                        ],
                    ),
                    ipfix.data(
                        257,
                        address_names + physical_names + logical_names,
                        [
                            addressed("192.0.2.12")
                            + ports(port_in, port_out)
                            + ports(0, 0),
                            addressed("192.0.2.13")
                            + ports(port_in, port_out)
                            + ports(7, 8),
                        ],
                    ),
                    ipfix.data(
                        258,
                        address_names + physical_names,
                        [addressed("192.0.2.14") + ports(port_in, port_out)],
                    ),
                ],
                domain=16777216,
                src=EXPORTER,
            ),
        ],
        flows=[
            {"in_if": 1342177292, "out_if": 1342177293},
            {"in_if": 7, "out_if": 8},
            {"in_if": 1342177292, "out_if": 1342177293},
            {"in_if": 7, "out_if": 8},
            {"in_if": 1342177292, "out_if": 1342177293},
        ],
    )


def cases() -> list[Case]:
    return [
        system_sampler_in_another_source_id(),
        sampler_scoped_to_its_template(),
        flow_stamped_after_the_export(),
        interfaces_only_physical(),
    ]
