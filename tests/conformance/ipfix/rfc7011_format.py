"""IPFIX messages, Sets, templates and records: RFC 7011 sections 3 and
10, and the examples of appendix A."""

import dataclasses

from case import NS, Case, case

from packets import netflow_v5, netflow_v9
from packets.ipfix import (
    PEN,
    V4,
    VARIABLE,
    a_set,
    data,
    long,
    message,
    name,
    names,
    options_data,
    options_template,
    options_templates,
    options_withdrawal,
    short,
    template,
    templates,
    undecoded,
    v4_row,
)
from packets.values import HEX, IP, STR, U
from packets.wire import Datagram, Pair


def appendix_a() -> list[Case]:
    a21 = [(8, 4), (12, 4), (15, 4), (2, 4), (1, 4)]
    a22 = [(8, 4), (12, 4), (15, 4, PEN), (2, 4), (1, 4)]
    a41_scope, a41 = [(141, 4)], [(41, 2), (42, 2)]
    a42 = [(41, 2), (42, 4, PEN)]
    a43_scope = [(123, 4, PEN)]
    flows = [
        [
            IP("192.0.2.12"),
            IP("192.0.2.254"),
            IP("192.0.2.1"),
            U(5009, 4),
            U(5344385, 4),
        ],
        [IP("192.0.2.27"), IP("192.0.2.23"), IP("192.0.2.2"), U(748, 4), U(388934, 4)],
        [IP("192.0.2.56"), IP("192.0.2.65"), IP("192.0.2.3"), U(5, 4), U(6534, 4)],
    ]
    return [
        case(
            "appendix_a_examples",
            "RFC 7011 appendix A.1 to A.4",
            "The appendix's examples, value for value. The first message is "
            "the one A.1 describes, 152 octets: the Template Set of A.2.1, "
            "the Data Set of A.3, the Options Template Set of A.4.1 (two "
            "padding octets) and a Data Set of two options records. The "
            "second carries the enterprise-specific examples: the Template "
            "Set of A.2.2, the Options Template Sets of A.4.2 and A.4.3, "
            "the Data Set of A.4.4 and data of the other two templates. "
            "The enterprise-specific elements are unknown to the collector "
            "and keep their octets.",
            [
                message(
                    [
                        templates(template(256, a21)),
                        data(256, names(a21), flows),
                        options_templates(
                            options_template(258, a41_scope, a41), padding=b"\0\0"
                        ),
                        options_data(
                            258,
                            names(a41_scope + a41),
                            [
                                [U(1, 4), U(345, 2), U(10201, 2)],
                                [U(2, 4), U(690, 2), U(20402, 2)],
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, a22)),
                        options_templates(
                            options_template(259, a41_scope, a42), padding=b"\0\0"
                        ),
                        options_templates(
                            options_template(260, a43_scope, a41), padding=b"\0\0"
                        ),
                        options_data(
                            260,
                            names(a43_scope + a41),
                            [
                                [HEX("00000001"), U(345, 2), U(10201, 2)],
                                [HEX("00000002"), U(690, 2), U(20402, 2)],
                            ],
                        ),
                        data(
                            257,
                            names(a22),
                            [
                                [
                                    IP("192.0.2.12"),
                                    IP("192.0.2.254"),
                                    HEX("0000002a"),
                                    U(5009, 4),
                                    U(5344385, 4),
                                ]
                            ],
                        ),
                        options_data(
                            259,
                            names(a41_scope + a42),
                            [[U(1, 4), U(345, 2), HEX("000027d9")]],
                            padding=b"\0\0",
                        ),
                    ],
                    sequence_number=5,
                ),
            ],
            tshark={
                "cflow.len": ["152", "164"],
                "cflow.flowset_id": [
                    "2",
                    "256",
                    "3",
                    "258",
                    "2",
                    "3",
                    "3",
                    "260",
                    "257",
                    "259",
                ],
                "cflow.flowset_length": [
                    "28",
                    "64",
                    "24",
                    "20",
                    "32",
                    "28",
                    "28",
                    "20",
                    "24",
                    "16",
                ],
                "cflow.srcaddr": [
                    "192.0.2.12",
                    "192.0.2.27",
                    "192.0.2.56",
                    "192.0.2.12",
                ],
                "cflow.dstaddr": [
                    "192.0.2.254",
                    "192.0.2.23",
                    "192.0.2.65",
                    "192.0.2.254",
                ],
                "cflow.nexthop": ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                "cflow.packets": ["5009", "748", "5", "5009"],
                "cflow.octets": ["5344385", "388934", "6534", "5344385"],
            },
        ),
        case(
            "appendix_a_5_variable_length",
            "RFC 7011 appendix A.5",
            "A.5.1: a 5-octet value after a one-octet length. A.5.2: a "
            "1000-octet value after the three-octet length 255, 1000.",
            [
                message(
                    [
                        templates(template(256, [(83, VARIABLE)])),
                        data(
                            256,
                            [name((83,))],
                            [[short(STR("abcde"))], [long(STR("x" * 1000))]],
                        ),
                    ]
                )
            ],
            # Wireshark reports the 255 that announces the long form as a
            # short length too.
            tshark={
                "cflow.string_len_short": ["5", "255"],
                "cflow.string_len_long": ["1000"],
            },
        ),
    ]


def section_3() -> list[Case]:
    out = []

    out.append(
        case(
            "s3_1_message_header",
            "RFC 7011 section 3.1",
            "The message header, each field a different value: version, "
            "Length, Export Time, Sequence Number and Observation Domain "
            "ID. Then a message of every field at its highest, and one "
            "that is a header alone (Length 16).",
            [
                message(
                    [
                        templates(template(256, V4)),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                    ],
                    export_time=0x0102_0304,
                    sequence_number=0x0506_0708,
                    domain=0x090A_0B0C,
                ),
                message(
                    [
                        templates(template(256, V4)),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.2", "198.51.100.2", 2, 200)],
                        ),
                    ],
                    export_time=0xFFFF_FFFF,
                    sequence_number=0xFFFF_FFFF,
                    domain=0xFFFF_FFFF,
                ),
                message([], export_time=0, sequence_number=0, domain=0),
            ],
            tshark={
                "cflow.version": ["10", "10", "10"],
                "cflow.len": ["60", "60", "16"],
                "cflow.sequence": [str(0x0506_0708), str(0xFFFF_FFFF), "0"],
                "cflow.od_id": [str(0x090A_0B0C), str(0xFFFF_FFFF), "0"],
            },
        )
    )

    # An enterprise-specific element shares nothing with the IANA element
    # of the same number: (PEN, 8) is not sourceIPv4Address.
    specs = [
        (8, 4),
        (8, 4, PEN),
        (1, 2, 0xFFFF_FFFF),
        (32767, 2, 1),
        (32767, 1),
        (12, 4),
    ]
    out.append(
        case(
            "s3_2_field_specifier",
            "RFC 7011 section 3.2",
            "Field specifiers with and without the enterprise bit. With "
            "it, four more octets carry the enterprise number and the "
            "element belongs to that enterprise: element 8 of enterprise "
            "32473 is not IANA's sourceIPv4Address. Enterprise numbers 1 "
            "and 4294967295, and the highest element ID, 32767, in both "
            "spaces. The elements the collector has no definition of keep "
            "their octets, and the fields after them are read at the right "
            "offset.",
            [
                message(
                    [
                        templates(template(256, specs)),
                        data(
                            256,
                            names(specs),
                            [
                                [
                                    IP("192.0.2.1"),
                                    HEX("c6336401"),
                                    HEX("beef"),
                                    HEX("0102"),
                                    HEX("7f"),
                                    IP("198.51.100.1"),
                                ],
                                [
                                    IP("192.0.2.2"),
                                    HEX("00000000"),
                                    HEX("0000"),
                                    HEX("ffff"),
                                    HEX("00"),
                                    IP("198.51.100.2"),
                                ],
                            ],
                            padding=b"\0\0",
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.srcaddr": ["192.0.2.1", "192.0.2.2"],
                "cflow.dstaddr": ["198.51.100.1", "198.51.100.2"],
            },
        )
    )

    five = [(8, 4), (4, 1)]
    seven = [(12, 4), (7, 2), (5, 1)]
    nine = [(1, 8), (4, 1)]
    out.append(
        case(
            "s3_3_1_set_padding",
            "RFC 7011 sections 3.3.1 and 9",
            "Sets padded to 4-octet and 8-octet boundaries; the padding is "
            "shorter than any record of the Set and is not read as one. "
            "Data records of 5 octets with 3, 2 and 1 padding octets, of 7 "
            "with 1, of 9 with 7 (an 8-octet boundary), and an Options "
            "Template Set with 2. One Data Set is padded with non-zero "
            "octets, which does not make the message malformed (section "
            "9.1).",
            [
                message(
                    [
                        templates(
                            template(256, five),
                            template(257, seven),
                            template(258, nine),
                        ),
                        options_templates(
                            options_template(259, [(141, 4)], [(41, 2), (42, 2)]),
                            padding=b"\0\0",
                        ),
                    ]
                ),
                message(
                    [
                        data(
                            256,
                            names(five),
                            [[IP("192.0.2.1"), U(6, 1)]],
                            padding=b"\0\0\0",
                        ),
                        data(
                            256,
                            names(five),
                            [[IP("192.0.2.2"), U(17, 1)], [IP("192.0.2.3"), U(1, 1)]],
                            padding=b"\0\0",
                        ),
                        data(
                            256,
                            names(five),
                            [[IP(f"192.0.2.{i}"), U(i, 1)] for i in (4, 5, 6)],
                            padding=b"\0",
                        ),
                        data(
                            257,
                            names(seven),
                            [[IP("198.51.100.1"), U(443, 2), U(184, 1)]],
                            padding=b"\0",
                        ),
                        data(
                            258,
                            names(nine),
                            [[U(2**40, 8), U(47, 1)]],
                            padding=b"\0" * 7,
                        ),
                        options_data(
                            259,
                            ["lineCardId", name((41,)), name((42,))],
                            [[U(1, 4), U(345, 2), U(10201, 2)]],
                        ),
                    ],
                    sequence_number=0,
                ),
                message(
                    [
                        data(
                            256,
                            names(five),
                            [[IP("192.0.2.7"), U(7, 1)], [IP("192.0.2.8"), U(8, 1)]],
                            padding=b"\xaa\xbb",
                        )
                    ],
                    sequence_number=9,
                ),
            ],
            tshark={
                "cflow.flowset_length": [
                    "44",
                    "24",
                    "12",
                    "16",
                    "20",
                    "12",
                    "20",
                    "12",
                    "16",
                ],
                "cflow.srcaddr": [f"192.0.2.{i}" for i in range(1, 9)],
                "cflow.dstaddr": ["198.51.100.1"],
            },
        )
    )

    reserved = [
        Pair(
            a_set(i, bytes([i]) * 8),
            {"type": "unknown", "set_id": i, "body": f"{i:02x}" * 8},
        )
        for i in (0, 1, 4, 255)
    ]
    out.append(
        case(
            "s3_3_2_set_ids",
            "RFC 7011 section 3.3.2",
            "Set IDs: 2 is a Template Set, 3 an Options Template Set, 256 "
            "and above a Data Set. 0 and 1 are not used and 4 to 255 are "
            "reserved: a collector steps over such a Set by its Length and "
            "reads the Sets around it.",
            [
                message(
                    [
                        reserved[0],
                        templates(template(256, V4)),
                        reserved[1],
                        reserved[2],
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                        reserved[3],
                        options_templates(options_template(257, [(141, 4)], [(41, 4)])),
                        options_data(
                            257, ["lineCardId", name((41,))], [[U(3, 4), U(33, 4)]]
                        ),
                    ]
                )
            ],
            clean=False,
        )
    )

    one = [(4, 1)]
    twice = [(7, 2), (8, 4), (7, 2), (8, 4), (8, 4)]
    out.append(
        case(
            "s3_4_1_template_record",
            "RFC 7011 sections 3.4.1 and 8",
            "Template records: two in one Template Set, a second Template "
            "Set in the same message, the highest Template ID (65535), a "
            "template of a single one-octet field, and a template holding "
            "an element more than once, whose values are reported in "
            "template order.",
            [
                message(
                    [
                        templates(template(256, V4), template(65535, one)),
                        templates(template(257, twice)),
                        data(
                            65535,
                            names(one),
                            [[U(6, 1)], [U(17, 1)], [U(1, 1)], [U(58, 1)]],
                        ),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                        data(
                            257,
                            names(twice),
                            [
                                [
                                    U(1001, 2),
                                    IP("192.0.2.1"),
                                    U(1002, 2),
                                    IP("192.0.2.2"),
                                    IP("192.0.2.3"),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.template_id": ["256", "65535", "257"],
                "cflow.protocol": ["6", "17", "1", "58"],
                "cflow.srcport": ["1001", "1002"],
                "cflow.srcaddr": ["192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"],
            },
        )
    )

    two_scopes = options_template(300, [(141, 4), (10, 4)], [(41, 4), (42, 4)])
    all_scope = options_template(301, [(145, 2), (149, 4)], [])
    enterprise_scope = options_template(302, [(7, 2, PEN)], [(82, 4)])
    out.append(
        case(
            "s3_4_2_options_template_record",
            "RFC 7011 sections 3.4.2.1 and 3.4.2.2",
            "Options template records. Field Count counts the scope fields "
            "too, and the scope fields come first. One template with two "
            "scope fields, one whose fields are all scope fields, one "
            "scoped by an enterprise-specific element; two of them in one "
            "Set.",
            [
                message(
                    [
                        options_templates(two_scopes, all_scope),
                        options_templates(enterprise_scope, padding=b"\0\0"),
                    ]
                ),
                message(
                    [
                        options_data(
                            300,
                            [
                                "lineCardId",
                                "ingressInterface",
                                name((41,)),
                                name((42,)),
                            ],
                            [
                                [U(1, 4), U(7, 4), U(10, 4), U(20, 4)],
                                [U(2, 4), U(8, 4), U(30, 4), U(40, 4)],
                            ],
                        ),
                        options_data(
                            301,
                            ["templateId", "observationDomainId"],
                            [[U(256, 2), U(0, 4)]],
                            padding=b"\0\0",
                        ),
                        options_data(
                            302,
                            [name((7, 2, PEN)), "interfaceName"],
                            [[HEX("0001"), STR("eth0")]],
                            padding=b"\0\0",
                        ),
                    ]
                ),
            ],
            # The fourth is the templateId element of template 301's record.
            tshark={
                "cflow.template_id": ["300", "301", "302", "256"],
                "cflow.if_name": ["eth0"],
            },
        )
    )

    v6 = [(27, 16), (28, 16), (1, 8)]
    out.append(
        case(
            "s3_4_3_data_record",
            "RFC 7011 section 3.4.3",
            "Data records: field values one after another in template "
            "order, with no header of their own. A Data Set of twenty "
            "records, Data Sets of three templates in one message, and two "
            "Data Sets of one template side by side.",
            [
                message(
                    [
                        templates(template(256, V4), template(257, v6)),
                        options_templates(
                            options_template(258, [(141, 4)], [(41, 2), (42, 2)]),
                            padding=b"\0\0",
                        ),
                    ]
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [
                                v4_row(f"192.0.2.{i}", f"198.51.100.{i}", i, i * 1000)
                                for i in range(1, 21)
                            ],
                        ),
                        data(
                            257,
                            names(v6),
                            [
                                [
                                    IP("2001:db8:1::1"),
                                    IP("2001:db8:2::2"),
                                    U(2**40 + 1, 8),
                                ],
                                [
                                    IP("2001:db8:1::3"),
                                    IP("2001:db8:2::4"),
                                    U(2**64 - 1, 8),
                                ],
                            ],
                        ),
                        options_data(
                            258,
                            ["lineCardId", name((41,)), name((42,))],
                            [[U(1, 4), U(345, 2), U(10201, 2)]],
                        ),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.21", "198.51.100.21", 21, 21000)],
                        ),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.22", "198.51.100.22", 22, 22000)],
                        ),
                    ]
                ),
            ],
            tshark={
                "cflow.srcaddr": [f"192.0.2.{i}" for i in range(1, 23)],
                "cflow.packets": [str(i) for i in range(1, 23)],
                "cflow.srcaddrv6": ["2001:db8:1::1", "2001:db8:1::3"],
                "cflow.octets": [str(i * 1000) for i in range(1, 21)]
                + [str(2**40 + 1), str(2**64 - 1), "21000", "22000"],
            },
        )
    )

    flow = templates(template(256, V4))

    def a_row(i: int) -> list[Pair]:
        return v4_row(f"192.0.2.{i}", f"198.51.100.{i}", i, i * 100)

    def a_flow(i: int) -> Pair:
        return data(256, names(V4), [a_row(i)])

    first, first_text = message([flow, a_flow(1)])
    second, second_text = message([a_flow(2)], sequence_number=1)
    third, _ = message([a_flow(3)], sequence_number=2)
    out.append(
        case(
            "s3_1_octets_after_the_message",
            "RFC 7011 section 3.1 (robustness)",
            "Length is the length of the message, and the RFC does not say "
            "what a UDP datagram may hold after it. The message is read by "
            "its Length and the rest of the datagram is left alone: four "
            "octets that are no message, and in the second datagram a "
            "whole second message, whose record is not read.",
            [
                (
                    dataclasses.replace(
                        first, payload=first.payload + bytes.fromhex("deadbeef")
                    ),
                    first_text,
                ),
                (
                    dataclasses.replace(second, payload=second.payload + third.payload),
                    second_text,
                ),
            ],
            tshark={"cflow.len": ["60", "36"]},
        )
    )

    enterprise_0 = [(8, 4, 0), (12, 4)]
    out.append(
        case(
            "s3_2_enterprise_number_0",
            "RFC 7011 section 3.2 (robustness)",
            "The enterprise bit with Enterprise Number 0, a number IANA "
            "reserves and the RFC does not exclude. The bit says the "
            "element is enterprise-specific, so element 8 of enterprise 0 "
            "is not IANA's sourceIPv4Address: its value keeps its octets, "
            "and the field after it is read at the right offset.",
            [
                message(
                    [
                        templates(template(256, enterprise_0)),
                        data(
                            256,
                            names(enterprise_0),
                            [[HEX("c000020a"), IP("192.0.2.20")]],
                        ),
                    ]
                )
            ],
        )
    )

    no_octets = [(10, 4), (82, 0), (14, 4)]
    out.append(
        case(
            "s3_2_field_length_zero",
            "RFC 7011 sections 3.2 and 6.2",
            "A string may be sent in any length, and a Field Length of 0 "
            "is one: interfaceName takes no octets of the record and is "
            "the empty string, and the field after it starts where the "
            "field before it ends.",
            [
                message(
                    [
                        templates(template(256, no_octets)),
                        data(
                            256,
                            names(no_octets),
                            [
                                [U(1, 4), STR(""), U(2, 4)],
                                [U(3, 4), STR(""), U(4, 4)],
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "3"], "cflow.outputint": ["2", "4"]},
        )
    )

    out.append(
        case(
            "s3_3_empty_template_sets",
            "RFC 7011 sections 2 and 3.3 (robustness)",
            "A Template Set and an Options Template Set are one or more "
            "records, and the RFC does not say what one of Length 4, with "
            "no record, is. It defines nothing and loses nothing: each is "
            "reported with no template, and the Sets after them are read.",
            [message([templates(), options_templates(), flow, a_flow(1)])],
            tshark={"cflow.srcaddr": ["192.0.2.1"]},
        )
    )

    reserved_ids = [
        templates(template(255, V4)),
        templates(template(1, V4)),
        templates(template(2, V4)),
        templates(template(3, [])),
        options_templates(options_template(255, [(149, 4)], [(34, 4)])),
        options_templates(options_withdrawal(2)),
    ]
    out.append(
        case(
            "s3_4_1_reserved_template_ids",
            "RFC 7011 sections 3.3.2 and 3.4.1 (robustness)",
            "Template IDs 0 to 255 are reserved for Set IDs, and the RFC "
            "does not say what a collector does with a template record "
            "that has one. Such a record cannot be told from a mistake in "
            "the lengths before it, so its message is discarded whole: "
            "one with Template ID 255, 1 or 2 and fields, one with the "
            "Options Template Set's withdrawal ID 3 in a Template Set, an "
            "options template record with ID 255, and the Template Set's "
            "withdrawal ID 2 in an Options Template Set. Each message also "
            "holds template 256 and a record of it; neither is kept, so "
            "the Data Set of the next message has no template. A message "
            "with template 256 alone is then read.",
            [
                *[
                    (message([flow, bad, a_flow(1)], sequence_number=i)[0], None)
                    for i, bad in enumerate(reserved_ids)
                ],
                message(
                    [undecoded(256, b"".join(value.wire for value in a_row(2)))],
                    sequence_number=6,
                ),
                message([flow, a_flow(3)], sequence_number=7),
            ],
            clean=False,
        )
    )

    return out


def versions() -> list[Case]:
    v5_datagram, v5_text = netflow_v5.packet(
        netflow_v5.header(1, flow_sequence=1),
        [
            netflow_v5.record(
                srcaddr="192.0.2.5",
                dstaddr="198.51.100.5",
                d_pkts=5,
                d_octets=500,
                prot=6,
            )
        ],
    )
    v9_fields = [(12, 4), (8, 4)]
    v9_template = netflow_v9.packet(
        1, [netflow_v9.templates(netflow_v9.template(256, v9_fields))]
    )
    v9_data = netflow_v9.packet(
        1,
        [
            netflow_v9.data(
                256,
                ["destinationIPv4Address", "sourceIPv4Address"],
                [[IP("198.51.100.9"), IP("192.0.2.9")]],
            )
        ],
        sequence_number=1,
    )
    return [
        case(
            "s3_1_version_number",
            "RFC 7011 section 3.1; RFC 3954 section 5.1",
            "One exporter sends NetFlow v5, NetFlow v9 and IPFIX to one "
            "port; the Version field tells them apart. Template 256 of "
            "observation domain 0 is defined once in NetFlow v9 and once, "
            "differently, in IPFIX: the two protocols keep separate "
            "templates, and data of each is read by its own.",
            [
                v9_template,
                message([templates(template(256, V4))]),
                (v5_datagram, v5_text),
                v9_data,
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.10", "198.51.100.10", 10, 1000)],
                        )
                    ]
                ),
            ],
        )
    ]


def padding() -> list[Case]:
    """Section 3.3.1: padding after records, and what is too short to be one."""
    out = []

    domain_options = [(149, 4), (41, 4)]
    out.append(
        case(
            "s3_3_1_template_set_padding",
            "RFC 7011 sections 3.3.1 and 8.4",
            "Padding after the last record of a Template Set (4 zero octets) "
            "and of an Options Template Set (6): padding is shorter than "
            "any record the Set may hold, and over UDP, where withdrawals "
            "are not sent, a template record is at least 8 octets and an "
            "options template record 10. The templates are kept and the "
            "Data Sets after them read. Wireshark reads the padding as "
            "records of Template ID 0, and calls the capture malformed.",
            [
                message(
                    [
                        templates(template(256, [(8, 4)]), padding=b"\0" * 4),
                        options_templates(
                            options_template(
                                258, domain_options[:1], domain_options[1:]
                            ),
                            padding=b"\0" * 6,
                        ),
                        data(256, names([(8, 4)]), [[IP("192.0.2.1")]]),
                        options_data(258, names(domain_options), [[U(0, 4), U(5, 4)]]),
                    ]
                )
            ],
            tshark={"cflow.srcaddr": ["192.0.2.1"]},
            clean=False,
        )
    )

    only_variable = [(82, VARIABLE)]
    out.append(
        case(
            "s3_3_1_no_padding_after_variable_length_records",
            "RFC 7011 sections 3.3.1 and 7",
            "A template of a single variable-length field: its shortest "
            "record is one octet, the length octet of an empty value, so "
            "no padding is shorter. The three zero octets after the first "
            "record are three records of an empty interfaceName. Wireshark "
            "does not decode Data of such a template.",
            [
                message(
                    [
                        templates(template(256, only_variable)),
                        data(
                            256,
                            names(only_variable),
                            [
                                [short(STR("eth0"))],
                                [short(STR(""))],
                                [short(STR(""))],
                                [short(STR(""))],
                            ],
                        ),
                    ]
                )
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s3_4_3_set_shorter_than_a_record",
            "RFC 7011 sections 2 and 3.4.3 (robustness)",
            "A Data Set is one or more records, so 8 octets sent by a "
            "template of 16-octet records are not padding: the template is "
            "not the one they were sent by, and they are reported as they "
            "are. A Set of no octets at all loses nothing, and has no "
            "records.",
            [
                message([templates(template(256, V4))]),
                message([undecoded(256, bytes(range(1, 9)))]),
                message([data(256, names(V4), [])], sequence_number=1),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        )
                    ],
                    sequence_number=1,
                ),
            ],
            clean=False,
        )
    )

    return out


def flow_values() -> list[Case]:
    """What the common flow takes from elements that give the same thing,
    where RFC 7011 leaves it to the collector."""
    out = []

    v4 = [(8, 4), (12, 4), (9, 1), (13, 1), (15, 4), (18, 4), (32, 2)]
    v6 = [(27, 16), (28, 16), (29, 1), (30, 1), (62, 16), (63, 16), (139, 2)]
    v4_values = [
        IP("192.0.2.10"),
        IP("198.51.100.20"),
        U(24, 1),
        U(25, 1),
        IP("192.0.2.254"),
        IP("203.0.113.1"),
        U(0x0301, 2),
    ]
    v6_values = [
        IP("2001:db8:1::10"),
        IP("2001:db8:2::20"),
        U(48, 1),
        U(56, 1),
        IP("2001:db8:1::fe"),
        IP("2001:db8:3::1"),
        U(0x8000, 2),
    ]
    no_v4 = [IP("0.0.0.0") if length == 4 else U(0, length) for _, length in v4]
    no_v6 = [IP("::") if length == 16 else U(0, length) for _, length in v6]
    out.append(
        case(
            "s3_4_3_dual_stack_template",
            "RFC 7011 section 3.4.3",
            "Templates with the IPv4 and the IPv6 elements both, in either "
            "order, whose records have zeros in those the flow does not "
            "use: an IPv4 flow and an IPv6 one of each. RFC 7011 has no "
            "way to say a field is not used. The common flow has the "
            "addresses, prefix lengths, next hops and ICMP type of the "
            "version in use, whichever comes last.",
            [
                message(
                    [
                        templates(template(256, v4 + v6), template(257, v6 + v4)),
                        data(
                            256,
                            names(v4 + v6),
                            [v4_values + no_v6, no_v4 + v6_values],
                        ),
                        data(
                            257,
                            names(v6 + v4),
                            [no_v6 + v4_values, v6_values + no_v4],
                        ),
                    ]
                )
            ],
            flows=[
                {
                    "src_addr": "192.0.2.10",
                    "dst_addr": "198.51.100.20",
                    "src_net": 24,
                    "dst_net": 25,
                    "next_hop": "192.0.2.254",
                    "bgp_next_hop": "203.0.113.1",
                    "icmp_type": 3,
                    "icmp_code": 1,
                    "etype": 0x0800,
                },
                {
                    "src_addr": "2001:db8:1::10",
                    "dst_addr": "2001:db8:2::20",
                    "src_net": 48,
                    "dst_net": 56,
                    "next_hop": "2001:db8:1::fe",
                    "bgp_next_hop": "2001:db8:3::1",
                    "icmp_type": 128,
                    "icmp_code": 0,
                    "etype": 0x86DD,
                },
            ]
            * 2,
        )
    )

    type_first, version_first = [(256, 2), (60, 1)], [(60, 1), (256, 2)]
    out.append(
        case(
            "s3_4_3_ethernet_type_and_ip_version",
            "RFC 7011 section 3.4.3; IANA IPFIX elements 60 and 256",
            "Records of an MPLS frame with an IPv4 packet: ethernetType "
            "0x8847 and ipVersion 4, in either order. The common flow's "
            "EtherType is the one sent, and is derived from the version "
            "only in a record without it.",
            [
                message(
                    [
                        templates(
                            template(256, type_first),
                            template(257, version_first),
                            template(258, [(60, 1), (4, 1)]),
                        ),
                        data(
                            256,
                            names(type_first),
                            [[U(0x8847, 2), U(4, 1)]],
                            padding=b"\0",
                        ),
                        data(
                            257,
                            names(version_first),
                            [[U(4, 1), U(0x8847, 2)]],
                            padding=b"\0",
                        ),
                        data(
                            258,
                            names([(60, 1), (4, 1)]),
                            [[U(6, 1), U(17, 1)]],
                        ),
                    ]
                )
            ],
            flows=[{"etype": 0x8847}, {"etype": 0x8847}, {"etype": 0x86DD}],
        )
    )

    vlan, dot1q = [(58, 2), (59, 2)], [(243, 2), (254, 2)]
    vlan_values, dot1q_values = [U(10, 2), U(20, 2)], [U(100, 2), U(200, 2)]
    out.append(
        case(
            "s3_4_3_dot1q_vlan",
            "IANA IPFIX elements 58, 59, 243 and 254",
            "VLANs as dot1qVlanId and postDot1qVlanId, to which IANA's "
            "vlanId and postVlanId refer for 802.1Q: a record with only "
            "those, whose values the common flow has, and records with "
            "both pairs, in either order, where it has vlanId and "
            "postVlanId.",
            [
                message(
                    [
                        templates(
                            template(256, dot1q),
                            template(257, vlan + dot1q),
                            template(258, dot1q + vlan),
                        ),
                        data(256, names(dot1q), [dot1q_values]),
                        data(257, names(vlan + dot1q), [vlan_values + dot1q_values]),
                        data(258, names(dot1q + vlan), [dot1q_values + vlan_values]),
                    ]
                )
            ],
            flows=[
                {"src_vlan": 100, "dst_vlan": 200},
                {"src_vlan": 10, "dst_vlan": 20},
                {"src_vlan": 10, "dst_vlan": 20},
            ],
        )
    )

    sampling = [(305, 4), (306, 4)]
    about_domain = options_template(300, [(149, 4)], sampling)
    about_exporter = options_template(301, [(144, 4)], [*sampling, (160, 8)])
    flow = [*V4, (22, 4), (21, 4)]

    def flows(domain: int, sequence_number: int) -> tuple[Datagram, dict]:
        row = [*v4_row("192.0.2.1", "198.51.100.1", 1, 100), U(1000, 4), U(2000, 4)]
        return message(
            [templates(template(256, flow)), data(256, names(flow), [row])],
            domain=domain,
            sequence_number=sequence_number,
        )

    def domain_rate(sent_in: int, about: int, one_in: int, sequence_number: int):
        return message(
            [
                options_templates(about_domain),
                options_data(
                    300,
                    names([(149, 4), *sampling]),
                    [[U(about, 4), U(1, 4), U(one_in - 1, 4)]],
                ),
            ],
            domain=sent_in,
            sequence_number=sequence_number,
        )

    out.append(
        case(
            "s3_4_2_1_options_about_another_domain",
            "RFC 7011 sections 3.1 and 3.4.2.1",
            "Options records scoped by observationDomainId are about the "
            "domain they name, not the one they are sent in: a sampling "
            "rate for domain 5 sent in domain 0, which domain 6 does not "
            "get, and one for domain 6 sent in domain 5. Then one sent in "
            "domain 0 and scoped by exportingProcessId, so about the whole "
            "exporter, with the time its uptimes count from: domain 7, "
            "which has no rate of its own, gets both, and domain 5 keeps "
            "its rate.",
            [
                domain_rate(0, 5, 100, 0),
                flows(5, 0),
                flows(6, 0),
                domain_rate(5, 6, 200, 1),
                flows(5, 2),
                flows(6, 1),
                message(
                    [
                        options_templates(about_exporter),
                        options_data(
                            301,
                            names([(144, 4), *sampling, (160, 8)]),
                            [
                                [
                                    U(1, 4),
                                    U(1, 4),
                                    U(299, 4),
                                    Pair(
                                        (1_699_990_000_000).to_bytes(8, "big"),
                                        "2023-11-14T19:26:40.000",
                                    ),
                                ]
                            ],
                        ),
                    ],
                    sequence_number=1,
                ),
                flows(7, 0),
                flows(5, 3),
            ],
            flows=[
                {
                    "observation_domain_id": 5,
                    "sampling_rate": 100,
                    "time_flow_start_ns": None,
                },
                {
                    "observation_domain_id": 6,
                    "sampling_rate": None,
                    "time_flow_start_ns": None,
                },
                {
                    "observation_domain_id": 5,
                    "sampling_rate": 100,
                    "time_flow_start_ns": None,
                },
                {
                    "observation_domain_id": 6,
                    "sampling_rate": 200,
                    "time_flow_start_ns": None,
                },
                {
                    "observation_domain_id": 7,
                    "sampling_rate": 300,
                    "time_flow_start_ns": 1_699_990_001 * NS,
                },
                {
                    "observation_domain_id": 5,
                    "sampling_rate": 100,
                    "time_flow_start_ns": 1_699_990_001 * NS,
                },
            ],
        )
    )

    scopes = [
        ((149, 4), U(5, 4)),
        ((144, 4), U(6, 4)),
        ((143, 4), U(7, 4)),
        ((145, 2), U(256, 2)),
        ((141, 4), U(9, 4)),
        ((130, 4), IP("192.0.2.1")),
        ((131, 16), IP("2001:db8::1")),
        ((10, 4), U(3, 4)),
    ]

    def a_flow(template_id: int) -> Pair:
        row = v4_row("192.0.2.10", "198.51.100.20", 1, template_id)
        return data(template_id, names(V4), [row])

    def scoped(domain: int, elsewhere: int) -> list[tuple[Datagram, dict]]:
        """A sampling interval under each scope in turn, sent in `domain`
        with a flow of template 256 and one of 257, and after each a flow
        of domain 9, which has sent `elsewhere` flows before."""
        packets = [
            message([templates(template(256, V4), template(257, V4))], domain=domain)
        ]
        for i, (scope, value) in enumerate(scopes):
            packets.append(
                message(
                    [
                        options_templates(
                            options_template(300 + i, [scope], [(34, 4)]),
                            padding=b"\0\0",
                        ),
                        options_data(
                            300 + i,
                            names([scope, (34, 4)]),
                            [[value, U(100 + i, 4)]],
                        ),
                        a_flow(256),
                        a_flow(257),
                    ],
                    domain=domain,
                    sequence_number=3 * i,
                )
            )
            packets.append(
                message(
                    [templates(template(256, V4)), a_flow(256)],
                    domain=9,
                    sequence_number=elsewhere + i,
                )
            )
        return packets

    out.append(
        case(
            "s3_4_2_1_scope_elements",
            "RFC 7011 section 3.4.2.1",
            "The eight elements a collector should support as scope, each "
            "the scope of an options record that states a sampling "
            "interval, 100 under the first to 107 under the last. After "
            "each, a flow of template 256 and one of 257 in the same "
            "domain, and a flow in domain 9. Sent in domain 5: under "
            "observationDomainId (naming 5), exportingProcessId, "
            "meteringProcessId and the exporter's IPv4 and IPv6 address "
            "the rate is the domain's; under templateId (naming 256) it is "
            "that of the flows of template 256 alone; lineCardId and "
            "ingressInterface are part of a domain, so no flow takes "
            "theirs; domain 9 takes none. Then the same in domain 0, which "
            "stands for no domain in particular: the record naming domain "
            "5 is about domain 5, the exporting process and the "
            "exporter's addresses are the whole exporter, so domain 9 "
            "takes their rates, and a metering process is of the domain "
            "it is sent in.",
            [*scoped(5, 0), *scoped(0, len(scopes))],
            flows=[
                {"observation_domain_id": domain, "sampling_rate": rate}
                # The rates of a flow of template 256, of one of 257 and of one in
                # domain 9, after each of `scopes`.
                for sent_in, rates in [
                    (
                        5,
                        [
                            (100, 100, None),
                            (101, 101, None),
                            (102, 102, None),
                            (103, 102, None),
                            (103, 102, None),
                            (103, 105, None),
                            (103, 106, None),
                            (103, 106, None),
                        ],
                    ),
                    (
                        0,
                        [
                            (None, None, None),
                            (101, 101, 101),
                            (102, 102, 101),
                            (103, 102, 101),
                            (103, 102, 101),
                            (103, 105, 105),
                            (103, 106, 106),
                            (103, 106, 106),
                        ],
                    ),
                ]
                for of_256, of_257, elsewhere in rates
                for domain, rate in [
                    (sent_in, of_256),
                    (sent_in, of_257),
                    (9, elsewhere),
                ]
            ],
        )
    )

    return out


def section_10() -> list[Case]:
    out = []

    octets = [(1, VARIABLE, PEN)]
    largest = 65535 - 8
    value = bytes(i % 251 for i in range(largest - 16 - 4 - 3))
    out.append(
        case(
            "s10_largest_message",
            "RFC 7011 section 10",
            "A collector must handle messages of up to 65535 octets. The "
            "largest a UDP datagram can carry is 65527, over IPv6: a "
            "message of that Length holding one record, a "
            "variable-length value of 65504 octets, is read whole.",
            [
                message([templates(template(256, octets))], src="2001:db8::1"),
                message(
                    [data(256, names(octets), [[long(HEX(value))]])],
                    src="2001:db8::1",
                ),
            ],
        )
    )

    return out


def cases() -> list[Case]:
    return [
        *appendix_a(),
        *section_3(),
        *versions(),
        *padding(),
        *flow_values(),
        *section_10(),
    ]
