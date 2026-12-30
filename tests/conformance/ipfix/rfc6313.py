"""Structured data in IPFIX: RFC 6313."""

from case import Case, case

from packets.ipfix import (
    PEN,
    VARIABLE,
    after,
    basic_list,
    data,
    group,
    listed,
    long,
    message,
    multi_listed,
    names,
    ntp,
    options_data,
    options_template,
    options_templates,
    records_of,
    short,
    sub_listed,
    sub_template_list,
    sub_template_multi_list,
    template,
    templates,
)
from packets.values import HEX, IP, STR, U, record
from packets.wire import Pair, u8, u16, u32


def structured_data() -> list[Case]:
    """RFC 6313. A list is printed with its semantic: a basicList with its
    field specifier and its values, a subTemplateList with its Template
    ID and its records, each a map as a data record is, and a
    subTemplateMultiList with its groups, each the same."""
    out = []
    all_of, ordered = 3, 4

    ports = u8(all_of) + u16(11) + u16(2) + u16(80) + u16(443) + u16(8080)
    enterprise = u8(ordered) + u16(0x8000 | 5) + u16(4) + u32(PEN) + u32(1) + u32(2)
    names_list = (
        u8(ordered)
        + u16(82)
        + u16(VARIABLE)
        + short(STR("eth0")).wire
        + short(STR("")).wire
        + long(STR("eth10")).wire
    )
    with_list = [(10, 4), (291, VARIABLE), (14, 4)]
    fixed_list = [(10, 4), (291, len(ports)), (14, 4)]
    out.append(
        case(
            "rfc6313_4_5_1_basic_list",
            "RFC 6313 section 4.5.1",
            "basicList: a semantic octet, a field specifier (with an "
            "enterprise number when its top bit is set) and the values. "
            "Lists of a fixed-length IANA element, of an "
            "enterprise-specific element, of a variable-length element, "
            "and an empty list; in a variable-length field with the one- "
            "and the three-octet length, and in a field of fixed length. "
            "Each list is reported with its semantic, its field specifier "
            "and its values, and the fields before and after it are read.",
            [
                message(
                    [
                        templates(template(256, with_list), template(257, fixed_list)),
                        data(
                            256,
                            names(with_list),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        Pair(
                                            ports,
                                            listed(all_of, (11, 2), [80, 443, 8080]),
                                        )
                                    ),
                                    U(11, 4),
                                ],
                                [
                                    U(2, 4),
                                    long(
                                        Pair(
                                            enterprise,
                                            listed(
                                                ordered,
                                                (5, 4, PEN),
                                                ["00000001", "00000002"],
                                            ),
                                        )
                                    ),
                                    U(12, 4),
                                ],
                                [
                                    U(3, 4),
                                    short(
                                        Pair(
                                            names_list,
                                            listed(
                                                ordered,
                                                (82, VARIABLE),
                                                ["eth0", "", "eth10"],
                                            ),
                                        )
                                    ),
                                    U(13, 4),
                                ],
                                [
                                    U(4, 4),
                                    short(
                                        Pair(
                                            u8(all_of) + u16(11) + u16(2),
                                            listed(all_of, (11, 2), []),
                                        )
                                    ),
                                    U(14, 4),
                                ],
                            ],
                            padding=b"\0\0",
                        ),
                        data(
                            257,
                            names(fixed_list),
                            [
                                [
                                    U(5, 4),
                                    Pair(
                                        ports, listed(all_of, (11, 2), [80, 443, 8080])
                                    ),
                                    U(15, 4),
                                ]
                            ],
                            padding=b"\0",
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.inputint": ["1", "2", "3", "4", "5"],
                "cflow.outputint": ["11", "12", "13", "14", "15"],
            },
        )
    )

    inner = [(8, 4), (7, 2)]
    inner_records = [
        record(names(inner), [IP("192.0.2.1"), U(1001, 2)]),
        record(names(inner), [IP("192.0.2.2"), U(1002, 2)]),
    ]
    inner_rows = b"".join(r.wire for r in inner_records)
    inner_text = [r.text for r in inner_records]
    sub = u8(all_of) + u16(300) + inner_rows
    with_sub = [(10, 4), (292, VARIABLE), (14, 4)]
    out.append(
        case(
            "rfc6313_4_5_2_sub_template_list",
            "RFC 6313 section 4.5.2",
            "subTemplateList: a semantic octet, a Template ID and records "
            "of that template. A list of two records, an empty list, and a "
            "list of a template the collector does not have, which is "
            "reported with its Template ID and octets. The fields before "
            "and after each list are read.",
            [
                message(
                    [
                        templates(template(300, inner), template(256, with_sub)),
                        data(
                            256,
                            names(with_sub),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        Pair(sub, sub_listed(all_of, 300, inner_text))
                                    ),
                                    U(11, 4),
                                ],
                                [
                                    U(2, 4),
                                    short(
                                        Pair(
                                            u8(all_of) + u16(300),
                                            sub_listed(all_of, 300, []),
                                        )
                                    ),
                                    U(12, 4),
                                ],
                                [
                                    U(3, 4),
                                    long(
                                        Pair(
                                            u8(all_of) + u16(999) + inner_rows,
                                            sub_listed(all_of, 999, data=inner_rows),
                                        )
                                    ),
                                    U(13, 4),
                                ],
                            ],
                            padding=b"\0\0\0",
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.inputint": ["1", "2", "3"],
                "cflow.outputint": ["11", "12", "13"],
            },
            clean=False,
        )
    )

    other = [(4, 1)]
    group_a = u16(300) + u16(4 + len(inner_rows)) + inner_rows
    group_b = u16(301) + u16(4 + 3) + bytes([6, 17, 1])
    multi = u8(all_of) + group_a + group_b
    with_multi = [(10, 4), (293, VARIABLE), (14, 4)]
    out.append(
        case(
            "rfc6313_4_5_3_sub_template_multi_list",
            "RFC 6313 section 4.5.3",
            "subTemplateMultiList: a semantic octet, then groups, each a "
            "Template ID, a length covering those four octets and the "
            "records, and records of that template. A list of two groups "
            "of different templates, and a list with no group. The fields "
            "before and after each list are read.",
            [
                message(
                    [
                        templates(
                            template(300, inner),
                            template(301, other),
                            template(256, with_multi),
                        ),
                        data(
                            256,
                            names(with_multi),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        Pair(
                                            multi,
                                            multi_listed(
                                                all_of,
                                                [
                                                    group(300, inner_text),
                                                    group(
                                                        301,
                                                        [
                                                            {"protocolIdentifier": p}
                                                            for p in (6, 17, 1)
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        )
                                    ),
                                    U(11, 4),
                                ],
                                [
                                    U(2, 4),
                                    short(Pair(u8(all_of), multi_listed(all_of, []))),
                                    U(12, 4),
                                ],
                            ],
                            padding=b"\0\0",
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2"], "cflow.outputint": ["11", "12"]},
        )
    )

    return out


def more_structured_data() -> list[Case]:
    """RFC 6313: lists within lists, groups of a subTemplateMultiList, and
    lists in options records."""
    out = []
    all_of = 3

    ports = lambda *numbers: (
        u8(all_of) + u16(7) + u16(2) + b"".join(u16(n) for n in numbers)
    )
    of_lists = (
        u8(all_of)
        + u16(291)
        + u16(VARIABLE)
        + short(Pair(ports(80, 443), None)).wire
        + short(Pair(ports(53), None)).wire
    )
    inner = [(7, 2)]
    inner_list = u8(all_of) + u16(301) + u16(80) + u16(443)
    middle = [(292, VARIABLE)]
    middle_records = short(Pair(inner_list, None)).wire
    outer_list = u8(all_of) + u16(300) + middle_records
    nested = [(10, 4), (291, VARIABLE), (292, VARIABLE)]
    out.append(
        case(
            "rfc6313_5_2_nested_lists",
            "RFC 6313 sections 4.5.1, 4.5.2 and 5.2",
            "Lists inside lists: a basicList of basicLists of ports, and a "
            "subTemplateList whose template holds a subTemplateList. The "
            "outer basicList's values are the inner lists, each with its "
            "own semantic and field; the subTemplateList's records hold "
            "the inner one's.",
            [
                message(
                    [
                        templates(
                            template(301, inner),
                            template(300, middle),
                            template(256, nested),
                        ),
                        data(
                            256,
                            names(nested),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        Pair(
                                            of_lists,
                                            listed(
                                                all_of,
                                                (291, VARIABLE),
                                                [
                                                    listed(all_of, (7, 2), [80, 443]),
                                                    listed(all_of, (7, 2), [53]),
                                                ],
                                            ),
                                        )
                                    ),
                                    short(
                                        Pair(
                                            outer_list,
                                            sub_listed(
                                                all_of,
                                                300,
                                                [
                                                    {
                                                        "subTemplateList": sub_listed(
                                                            all_of,
                                                            301,
                                                            [
                                                                {
                                                                    "sourceTransportPort": 80
                                                                },
                                                                {
                                                                    "sourceTransportPort": 443
                                                                },
                                                            ],
                                                        )
                                                    }
                                                ],
                                            ),
                                        )
                                    ),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1"]},
            clean=False,
        )
    )

    rows = u16(80) + u16(443)
    groups = u8(all_of)
    groups += u16(301) + u16(4 + len(rows)) + rows
    groups += u16(302) + u16(4)
    groups += u16(999) + u16(4 + 2) + u16(53)
    groups += u16(301) + u16(4 + 2) + u16(8080)
    with_multi = [(10, 4), (293, VARIABLE)]
    out.append(
        case(
            "rfc6313_4_5_3_groups",
            "RFC 6313 section 4.5.3",
            "subTemplateMultiList groups: two records of template 301, a "
            "group of template 302 with no records (a length of 4, its "
            "header), a group of template 999, which the collector does not "
            "have, and one more record of template 301. Each group is "
            "reported in order with its Template ID: the records, none for "
            "the empty group, and the octets of the unknown one.",
            [
                message(
                    [
                        templates(
                            template(301, inner),
                            template(302, [(4, 1)]),
                            template(256, with_multi),
                        ),
                        data(
                            256,
                            names(with_multi),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        Pair(
                                            groups,
                                            multi_listed(
                                                all_of,
                                                [
                                                    group(
                                                        301,
                                                        [
                                                            {"sourceTransportPort": 80},
                                                            {
                                                                "sourceTransportPort": 443
                                                            },
                                                        ],
                                                    ),
                                                    group(302, []),
                                                    group(999, data=u16(53)),
                                                    group(
                                                        301,
                                                        [{"sourceTransportPort": 8080}],
                                                    ),
                                                ],
                                            ),
                                        )
                                    ),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1"]},
            clean=False,
        )
    )

    unassigned = [(10, 4), (291, VARIABLE), (292, VARIABLE), (293, VARIABLE)]
    port_list = lambda semantic: u8(semantic) + u16(7) + u16(2) + u16(80)
    record_list = lambda semantic: u8(semantic) + u16(301) + u16(443)
    group_list = lambda semantic: u8(semantic) + u16(301) + u16(4 + 2) + u16(8080)
    out.append(
        case(
            "rfc6313_4_4_unassigned_semantics",
            "RFC 6313 section 4.4",
            "List semantics IANA has not assigned (5 and 254) are reported "
            "as sent, next to the undefined semantic (255), in each kind of "
            "list.",
            [
                message(
                    [
                        templates(template(301, inner), template(256, unassigned)),
                        data(
                            256,
                            names(unassigned),
                            [
                                [
                                    U(semantic, 4),
                                    short(
                                        Pair(
                                            port_list(semantic),
                                            listed(semantic, (7, 2), [80]),
                                        )
                                    ),
                                    short(
                                        Pair(
                                            record_list(semantic),
                                            sub_listed(
                                                semantic,
                                                301,
                                                [{"sourceTransportPort": 443}],
                                            ),
                                        )
                                    ),
                                    short(
                                        Pair(
                                            group_list(semantic),
                                            multi_listed(
                                                semantic,
                                                [
                                                    group(
                                                        301,
                                                        [{"sourceTransportPort": 8080}],
                                                    )
                                                ],
                                            ),
                                        )
                                    ),
                                ]
                                for semantic in (5, 0xFE, 0xFF)
                            ],
                            padding=b"\0",
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["5", "254", "255"]},
        )
    )

    interfaces = u8(all_of) + u16(10) + u16(4) + u32(1) + u32(2)
    empty_elements = u8(all_of) + u16(10) + u16(0)
    scoped = [(291, VARIABLE)]
    counted = [(41, 4)]
    out.append(
        case(
            "rfc6313_5_3_lists_in_options_records",
            "RFC 6313 sections 4.5.1 and 5.3",
            "A basicList as the scope of an options template: the options "
            "records are reported with the list as their scope value. The "
            "second record's list has an element length of 0, which holds "
            "no values.",
            [
                message(
                    [
                        options_templates(options_template(256, scoped, counted)),
                        options_data(
                            256,
                            names(scoped + counted),
                            [
                                [
                                    short(
                                        Pair(
                                            interfaces, listed(all_of, (10, 4), [1, 2])
                                        )
                                    ),
                                    U(5, 4),
                                ],
                                [
                                    short(
                                        Pair(
                                            empty_elements, listed(all_of, (10, 0), [])
                                        )
                                    ),
                                    U(6, 4),
                                ],
                            ],
                        ),
                    ]
                )
            ],
            clean=False,
        )
    )

    return out


def structured_data_examples() -> list[Case]:
    """RFC 6313 section 9 and appendix B: the RFC's own examples. Every
    Set has the length its figure gives."""
    out = []
    exactly_one_of, all_of, undefined = 1, 3, 0xFF

    multicast = [(10, 4), (8, 4), (12, 4), (291, VARIABLE)]
    head = [U(9, 4), IP("192.0.2.201"), IP("233.252.0.1")]
    egress = lambda semantic: long(
        basic_list(semantic, (14, 4), [U(1, 4), U(4, 4), U(8, 4)])
    )
    interface_names = long(
        basic_list(
            all_of,
            (82, VARIABLE),
            [short(STR(text)) for text in ("FE0/0", "FE10/10", "FE2/2")],
        )
    )
    flow_with = lambda egress_list: data(256, names(multicast), [[*head, egress_list]])
    out.append(
        case(
            "rfc6313_9_1_9_2_examples",
            "RFC 6313 sections 9.1 and 9.2",
            "Figures 11 to 14, value for value: the template of a multicast "
            "flow (a Template Set of 24 octets), then the flow three times. "
            "Its basicList holds the egress interfaces 1, 4 and 8 with the "
            "semantic allOf (figure 12, a Data Set of 36 octets), their "
            "names as variable-length strings (figure 13, 44 octets), and "
            "the interfaces again with the semantic exactlyOneOf (figure "
            "14). Each list has the three-octet length the figures draw.",
            [
                message(
                    [templates(template(256, multicast)), flow_with(egress(all_of))]
                ),
                message([flow_with(interface_names)], sequence_number=1),
                message([flow_with(egress(exactly_one_of))], sequence_number=2),
            ],
            tshark={
                "cflow.flowset_length": ["24", "36", "44", "36"],
                "cflow.inputint": ["9", "9", "9"],
            },
        )
    )

    delay = [(324, 8), (326, 4)]
    one_way = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (292, VARIABLE)]
    digests = [0x91230613, 0x91230650, 0x91230725, 0x91230844, 0x91230978]
    metrics = [
        record(
            names(delay),
            [
                ntp(1_700_000_000 + n, 0x8000_0000, f"2023-11-14T22:13:2{n}.500000"),
                U(digest, 4),
            ],
        )
        for n, digest in enumerate(digests)
    ]
    out.append(
        case(
            "rfc6313_9_3_example",
            "RFC 6313 section 9.3",
            "Figures 15 to 17, value for value: the template of the one-way "
            "delay metrics (a Template Set of 16 octets), the template of "
            "the flow that lists them (32 octets) and the Data Set of 83 "
            "octets, whose subTemplateList of 63 octets holds five records "
            "of observationTimeMicroseconds and digestHashValue. The RFC "
            "names the times Time1 to Time5 without giving them; here they "
            "are half a second past each of five consecutive seconds.",
            [
                message(
                    [
                        templates(template(257, delay)),
                        templates(template(258, one_way)),
                        data(
                            258,
                            names(one_way),
                            [
                                [
                                    IP("192.0.2.1"),
                                    IP("192.0.2.105"),
                                    U(1025, 2),
                                    U(80, 2),
                                    U(6, 1),
                                    long(sub_template_list(all_of, 257, metrics)),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.flowset_length": ["16", "32", "83"],
                "cflow.srcport": ["1025"],
                "cflow.dstport": ["80"],
            },
        )
    )

    filtering = [(302, 4), (304, 1)]
    sampling = [(302, 4), (304, 1), (305, 1), (306, 1)]
    flow6 = [
        (27, 16),
        (28, 16),
        (7, 2),
        (11, 2),
        (4, 1),
        (85, 4),
        (86, 4),
        (293, VARIABLE),
    ]
    attributes = sub_template_multi_list(
        all_of,
        [
            records_of(259, [record(names(filtering), [U(100, 4), U(5, 1)])]),
            records_of(
                260,
                [record(names(sampling), [U(15, 4), U(1, 1), U(1, 1), U(99, 1)])],
            ),
        ],
    )
    out.append(
        case(
            "rfc6313_9_4_example",
            "RFC 6313 section 9.4",
            "Figures 18 to 21, value for value: the templates of the "
            "filtering attributes (a Template Set of 16 octets), of the "
            "sampling attributes (24 octets; selectorAlgorithm, "
            "samplingPacketInterval and samplingPacketSpace in one octet "
            "each) and of the IPv6 flow (40 octets), and the Data Set of 73 "
            "octets. Its subTemplateMultiList of 21 octets holds a group of "
            "template 259, 9 octets, and one of template 260, 11 octets.",
            [
                message(
                    [
                        templates(template(259, filtering)),
                        templates(template(260, sampling)),
                        templates(template(261, flow6)),
                        data(
                            261,
                            names(flow6),
                            [
                                [
                                    IP("2001:db8::1"),
                                    IP("2001:db8::2"),
                                    U(1025, 2),
                                    U(80, 2),
                                    U(6, 1),
                                    U(108000, 4),
                                    U(120, 4),
                                    long(attributes),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.flowset_length": ["16", "24", "40", "73"],
                "cflow.srcport": ["1025"],
                "cflow.dstport": ["80"],
            },
        )
    )

    sequence, report = [(301, 4)], [(293, VARIABLE), (302, 4), (302, 4)]
    by_interface = [(8, 4), (10, 4)]
    by_line_card = [(8, 4), (141, 4)]
    by_both = [(8, 4), (141, 4), (10, 4)]
    observation_points = sub_template_multi_list(
        all_of,
        [
            records_of(263, [record(names(by_interface), [IP("192.0.2.11"), U(1, 4)])]),
            records_of(
                264,
                [
                    record(names(by_line_card), [IP("192.0.2.12"), U(0xA, 4)]),
                    record(names(by_line_card), [IP("192.0.2.13"), U(0xB, 4)]),
                ],
            ),
            records_of(
                265,
                [record(names(by_both), [IP("192.0.2.14"), U(0xC, 4), U(2, 4)])],
            ),
        ],
    )
    out.append(
        case(
            "rfc6313_9_5_example",
            "RFC 6313 sections 5.3 and 9.5",
            "Figures 23 to 27, value for value: the options template of a "
            "Selection Sequence Report (an Options Template Set of 26 "
            "octets, scope selectionSequenceId), the templates of the three "
            "kinds of observation point (16, 16 and 20 octets) and the "
            "options record, a Data Set of 68 octets. Its "
            "subTemplateMultiList of 49 octets has a group of template 263 "
            "(12 octets), one of two records of template 264 (20 octets) "
            "and one of template 265 (16 octets); the two selectorId after "
            "it are 5 and 10. The figures give the routers' addresses in "
            "element 8, which they label exporterIPv4Address; 8 is "
            "sourceIPv4Address, sent here as drawn. Line cards A, B and C "
            "are sent as 10, 11 and 12.",
            [
                message(
                    [
                        options_templates(options_template(262, sequence, report)),
                        templates(template(263, by_interface)),
                        templates(template(264, by_line_card)),
                        templates(template(265, by_both)),
                        options_data(
                            262,
                            names(sequence + report),
                            [[U(7, 4), long(observation_points), U(5, 4), U(10, 4)]],
                        ),
                    ]
                )
            ],
            tshark={"cflow.flowset_length": ["26", "16", "16", "20", "68"]},
        )
    )

    target, attacker = [(12, 4), (95, 4)], [(8, 4), (95, 4)]
    participant = [(291, VARIABLE)]
    alert = [(1, 2, PEN), (4, 1), (2, 1, PEN), (292, VARIABLE)]
    attackers = [
        record(names(attacker), [IP(address), HEX(u32(application))])
        for address, application in (
            ("192.0.2.3", 103),
            ("192.0.2.4", 104),
            ("192.0.2.5", 105),
        )
    ]
    targets = [
        record(names(target), [IP(address), HEX(u32(application))])
        for address, application in (
            ("192.0.2.103", 3001),
            ("192.0.2.104", 4001),
            ("192.0.2.105", 5001),
        )
    ]

    def a_participant(attacking: Pair, attacked: Pair) -> Pair:
        both = basic_list(all_of, (292, VARIABLE), [long(attacking), long(attacked)])
        return record(names(participant), [long(both)])

    participants = sub_template_list(
        all_of,
        270,
        [
            a_participant(
                sub_template_list(exactly_one_of, 269, attackers[:2]),
                sub_template_list(undefined, 268, targets[:1]),
            ),
            a_participant(
                sub_template_list(undefined, 269, attackers[2:]),
                sub_template_list(all_of, 268, targets[1:]),
            ),
        ],
    )
    out.append(
        case(
            "rfc6313_appendix_b_example",
            "RFC 6313 section 5.6 and appendix B",
            "Figures 31 to 35, value for value: an alert of two "
            "participants, lists four deep. The alert's subTemplateList (91 "
            "octets, allOf) holds two records of template 270, each a "
            "basicList (41 octets, allOf) of two subTemplateLists: the "
            "attackers (19 octets, exactlyOneOf, in the first; 11 octets, "
            "undefined, in the second) and the targets (11 octets, "
            "undefined; 19 octets, allOf). The Data Set is 102 octets. The "
            "RFC gives signatureId and riskRating no number; they are sent "
            "as elements 1 and 2 of enterprise 32473, which makes the "
            "alert's Template Set 32 octets where figure 34 has 24, and "
            "they keep their octets, as applicationId, an octetArray, does.",
            [
                message(
                    [
                        templates(template(268, target)),
                        templates(template(269, attacker)),
                        templates(template(270, participant)),
                        templates(template(271, alert)),
                        data(
                            271,
                            names(alert),
                            [
                                [
                                    HEX(u16(1003)),
                                    U(17, 1),
                                    HEX(u8(10)),
                                    long(participants),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.flowset_length": ["16", "16", "12", "32", "102"]},
        )
    )

    return out


def structured_data_rules() -> list[Case]:
    """RFC 6313 sections 4 to 10: semantics, lengths, what a list may hold,
    and which template reads a list."""
    out = []
    all_of, ordered = 3, 4
    LIST, DEFAULT = 6, 0

    port_only = [(7, 2)]
    port = lambda number: record(names(port_only), [U(number, 2)])

    def unread(semantic: int, template_id: int, records: list[Pair]) -> Pair:
        """A subTemplateList of a template the collector may not use."""
        rows = b"".join(r.wire for r in records)
        wire = u8(semantic) + u16(template_id) + rows
        return Pair(wire, sub_listed(semantic, template_id, data=rows))

    of_each_kind = [(10, 4), (291, VARIABLE), (292, VARIABLE), (293, VARIABLE)]
    out.append(
        case(
            "rfc6313_4_4_semantics",
            "RFC 6313 sections 4.4 and 11.4",
            "The semantics noneOf (0), exactlyOneOf (1), oneOrMoreOf (2), "
            "allOf (3) and ordered (4), each as the semantic of a "
            "basicList, of a subTemplateList and of a subTemplateMultiList. "
            "Each list is reported under the name of its semantic.",
            [
                message(
                    [
                        templates(
                            template(301, port_only), template(256, of_each_kind)
                        ),
                        data(
                            256,
                            names(of_each_kind),
                            [
                                [
                                    U(semantic, 4),
                                    short(basic_list(semantic, (7, 2), [U(80, 2)])),
                                    short(
                                        sub_template_list(semantic, 301, [port(443)])
                                    ),
                                    short(
                                        sub_template_multi_list(
                                            semantic, [records_of(301, [port(8080)])]
                                        )
                                    ),
                                ]
                                for semantic in (0, 1, 2, 3, 4)
                            ],
                            padding=b"\0\0",
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["0", "1", "2", "3", "4"]},
        )
    )

    pair = [(8, 4), (7, 2)]
    fixed = [(10, 4), (292, 7), (293, 17), (14, 4)]
    with_list = [(10, 4), (291, VARIABLE), (14, 4)]
    out.append(
        case(
            "rfc6313_5_1_list_lengths",
            "RFC 6313 sections 4.5 and 5.1",
            "A subTemplateList and a subTemplateMultiList in fields whose "
            "length the template gives (7 and 17 octets), and a basicList "
            "of 150 ports, 305 octets, which a variable-length field has to "
            "carry after the three-octet length. Each list is read whole "
            "and the field after it is read.",
            [
                message(
                    [
                        templates(
                            template(301, port_only),
                            template(300, pair),
                            template(256, fixed),
                            template(257, with_list),
                        ),
                        data(
                            256,
                            names(fixed),
                            [
                                [
                                    U(1, 4),
                                    sub_template_list(
                                        all_of, 301, [port(80), port(443)]
                                    ),
                                    sub_template_multi_list(
                                        all_of,
                                        [
                                            records_of(301, [port(80)]),
                                            records_of(
                                                300,
                                                [
                                                    record(
                                                        names(pair),
                                                        [IP("192.0.2.1"), U(9, 2)],
                                                    )
                                                ],
                                            ),
                                        ],
                                    ),
                                    U(11, 4),
                                ]
                            ],
                        ),
                        data(
                            257,
                            names(with_list),
                            [
                                [
                                    U(2, 4),
                                    long(
                                        basic_list(
                                            all_of,
                                            (7, 2),
                                            [U(number, 2) for number in range(150)],
                                        )
                                    ),
                                    U(12, 4),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2"], "cflow.outputint": ["11", "12"]},
        )
    )

    named = [(82, VARIABLE), (10, 4)]
    padded = [(7, 2), (210, 2)]
    enterprise = [(5, 4, PEN), (7, 2)]
    holding = [(10, 4), (291, VARIABLE), (292, VARIABLE), (293, VARIABLE), (14, 4)]
    eth0 = record(names(named), [short(STR("eth0")), U(1, 4)])
    eth10 = record(names(named), [long(STR("eth10")), U(2, 4)])
    padded_port = lambda number: record(names(padded), [U(number, 2), HEX("0000")])
    of_enterprise = record(names(enterprise), [HEX("00000009"), U(80, 2)])
    out.append(
        case(
            "rfc6313_4_5_what_lists_hold",
            "RFC 6313 sections 4.5.1, 4.5.2, 4.5.3, 5.5 and 10.2; RFC 7011 section 6.2",
            "What the elements and records of a list may be: a basicList "
            "of ingressInterface in two octets, the reduced-size encoding; "
            "records of a sub template with a variable-length field, under "
            "the one- and the three-octet length; records of a sub "
            "template that ends in paddingOctets, which are reported like "
            "any field; and records of a sub template with an "
            "enterprise-specific element, which keeps its octets. Each sub "
            "template is used once by a subTemplateList and once by a "
            "subTemplateMultiList.",
            [
                message(
                    [
                        templates(
                            template(302, named),
                            template(310, padded),
                            template(303, enterprise),
                            template(256, holding),
                        ),
                        data(
                            256,
                            names(holding),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        basic_list(all_of, (10, 2), [U(1, 2), U(2, 2)])
                                    ),
                                    short(
                                        sub_template_list(all_of, 302, [eth0, eth10])
                                    ),
                                    short(
                                        sub_template_multi_list(
                                            all_of, [records_of(303, [of_enterprise])]
                                        )
                                    ),
                                    U(11, 4),
                                ],
                                [
                                    U(2, 4),
                                    short(basic_list(all_of, (10, 2), [])),
                                    short(
                                        sub_template_list(
                                            all_of,
                                            310,
                                            [padded_port(80), padded_port(443)],
                                        )
                                    ),
                                    short(
                                        sub_template_multi_list(
                                            all_of, [records_of(302, [eth0])]
                                        )
                                    ),
                                    U(12, 4),
                                ],
                                [
                                    U(3, 4),
                                    short(basic_list(all_of, (10, 2), [U(3, 2)])),
                                    short(
                                        sub_template_list(all_of, 303, [of_enterprise])
                                    ),
                                    short(
                                        sub_template_multi_list(
                                            all_of,
                                            [records_of(310, [padded_port(8080)])],
                                        )
                                    ),
                                    U(13, 4),
                                ],
                            ],
                        ),
                    ]
                )
            ],
            # Wireshark reads the records of a subTemplateList, so the two
            # interface records and the ports of the lists show too.
            tshark={
                "cflow.inputint": ["1", "1", "2", "2", "3"],
                "cflow.outputint": ["11", "12", "13"],
                "cflow.srcport": ["80", "443", "80"],
            },
        )
    )

    itself = [(10, 4), (292, VARIABLE), (14, 4)]
    inner = record(
        names(itself), [U(2, 4), short(sub_template_list(all_of, 256, [])), U(12, 4)]
    )
    out.append(
        case(
            "rfc6313_5_2_template_listing_itself",
            "RFC 6313 section 5.2",
            "A subTemplateList whose template is the one that holds it: "
            "the record of template 256 lists one record of template 256, "
            "whose own list is empty. Both are read.",
            [
                message(
                    [
                        templates(template(256, itself)),
                        data(
                            256,
                            names(itself),
                            [
                                [
                                    U(1, 4),
                                    short(sub_template_list(all_of, 256, [inner])),
                                    U(11, 4),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2"], "cflow.outputint": ["12", "11"]},
        )
    )

    outer = [(10, 4), (292, VARIABLE)]
    listing = lambda number, ports: data(256, names(outer), [[U(number, 4), ports]])
    two_ports = [port(80), port(443)]
    out.append(
        case(
            "rfc6313_6_sub_template_scope",
            "RFC 6313 section 6",
            "A Template ID is local to its Transport Session and "
            "Observation Domain, for a list as for a Set. Template 301 is "
            "defined in Observation Domain 1 and by another exporter in "
            "Observation Domain 2; a subTemplateList naming 301 then comes "
            "from the first exporter in domain 2, where no template 301 "
            "exists, and is reported with its Template ID and octets. Once "
            "template 301 is defined there, the same list is read.",
            [
                message([templates(template(301, port_only))], domain=1),
                message(
                    [templates(template(301, port_only))], domain=2, src="192.0.2.9"
                ),
                message(
                    [
                        templates(template(256, outer)),
                        listing(1, short(unread(all_of, 301, two_ports))),
                    ],
                    domain=2,
                ),
                message(
                    [
                        templates(template(301, port_only)),
                        listing(2, short(sub_template_list(all_of, 301, two_ports))),
                    ],
                    sequence_number=1,
                    domain=2,
                ),
            ],
            tshark={"cflow.inputint": ["1", "2"]},
            # Wireshark calls the list of a template it lacks malformed.
            clean=False,
        )
    )

    message_scope, message_count = [(149, 4)], [(41, 4)]
    domain_scope = [(149, 2)]
    out.append(
        case(
            "rfc6313_6_options_template_as_sub_template",
            "RFC 6313 section 6",
            "The Set that carries a template does not change whose "
            "Template ID it is: templates and options templates share one "
            "space of IDs. A subTemplateList naming options template 400 "
            "is read by it, the scope field and the option field side by "
            "side. Template 301 is then replaced by an options template "
            "301, and a list naming 301 is read by the options template.",
            [
                message(
                    [
                        options_templates(
                            options_template(400, message_scope, message_count)
                        ),
                        templates(template(301, port_only), template(256, outer)),
                        listing(
                            1,
                            short(
                                sub_template_list(
                                    all_of,
                                    400,
                                    [
                                        record(
                                            names(message_scope + message_count),
                                            [U(5, 4), U(77, 4)],
                                        )
                                    ],
                                )
                            ),
                        ),
                        listing(2, short(sub_template_list(all_of, 301, [port(80)]))),
                    ]
                ),
                message(
                    [
                        options_templates(options_template(301, domain_scope, [])),
                        listing(
                            3,
                            short(
                                sub_template_list(
                                    all_of,
                                    301,
                                    [record(names(domain_scope), [U(80, 2)])],
                                )
                            ),
                        ),
                    ],
                    sequence_number=2,
                ),
            ],
            tshark={"cflow.inputint": ["1", "2", "3"]},
        )
    )

    by_destination = [(11, 2)]
    destinations = [
        record(names(by_destination), [U(80, 2)]),
        record(names(by_destination), [U(443, 2)]),
    ]
    out.append(
        case(
            "rfc6313_6_sub_template_lifetime",
            "RFC 6313 section 6; RFC 7011 sections 8.1 and 8.4",
            "A sub template changes and ends as any template does. "
            "Template 301 is sent again with another element, and a list "
            "of it is read by the new definition. A withdrawal of 301 "
            "follows, which a collector ignores over UDP, so the list is "
            "still read. Template 256, which holds the list, is then sent "
            "again alone; 1811 seconds after template 301 was last sent "
            "(rustflow's template lifetime is 1800 seconds by default) the "
            "record of 256 is read, and its list is reported with its "
            "Template ID and octets.",
            [
                message(
                    [
                        templates(template(301, port_only), template(256, outer)),
                        listing(1, short(sub_template_list(all_of, 301, two_ports))),
                    ]
                ),
                message(
                    [
                        templates(template(301, by_destination)),
                        listing(2, short(sub_template_list(all_of, 301, destinations))),
                    ],
                    sequence_number=1,
                ),
                message(
                    [
                        templates(template(301, [])),
                        listing(3, short(sub_template_list(all_of, 301, destinations))),
                    ],
                    sequence_number=2,
                ),
                after(
                    1790, message([templates(template(256, outer))], sequence_number=3)
                ),
                after(
                    20,
                    message(
                        [listing(4, short(unread(all_of, 301, destinations)))],
                        sequence_number=3,
                    ),
                ),
            ],
            tshark={"cflow.inputint": ["1", "2", "3", "4"]},
        )
    )

    community = lambda number: U((65000 << 16) + number, 4)
    other_lists = [(10, 4), (484, VARIABLE), (443, VARIABLE)]
    out.append(
        case(
            "rfc6313_8_other_list_elements",
            "RFC 6313 section 8",
            "Elements of the list types other than basicList, "
            "subTemplateList and subTemplateMultiList themselves: "
            "bgpSourceCommunityList (484), which IANA registers as a "
            "basicList, holding two bgpCommunity (65000:100 and 65000:200), "
            "and mibObjectValueTable (443), a subTemplateList. Each is "
            "reported as a list of its type under its own name.",
            [
                message(
                    [
                        templates(template(301, port_only), template(256, other_lists)),
                        data(
                            256,
                            names(other_lists),
                            [
                                [
                                    U(1, 4),
                                    short(
                                        basic_list(
                                            ordered,
                                            (483, 4),
                                            [community(100), community(200)],
                                        )
                                    ),
                                    short(sub_template_list(all_of, 301, [port(80)])),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1"]},
        )
    )

    type_scope, type_options = [(303, 2), (346, 4)], [(339, 1), (344, 1)]
    BASIC_LIST, SUB_TEMPLATE_LIST, SUB_TEMPLATE_MULTI_LIST = 20, 21, 22
    described = [(9, VARIABLE, PEN), (10, VARIABLE, PEN), (11, VARIABLE, PEN)]
    out.append(
        case(
            "rfc6313_4_2_1_list_semantic_in_type_records",
            "RFC 6313 sections 4.1, 4.2.1 and 8; RFC 5610 section 3",
            "Enterprise-specific elements of the list types, described by "
            "type records: elements 9, 10 and 11 of enterprise 32473 as a "
            "basicList and a subTemplateList with the semantics list (6), "
            "and as a subTemplateMultiList with the default semantics (0). "
            "Their values are then read as lists of those types.",
            [
                message(
                    [
                        options_templates(
                            options_template(257, type_scope, type_options),
                            padding=b"\0\0",
                        ),
                        options_data(
                            257,
                            names(type_scope + type_options),
                            [
                                [U(9, 2), U(PEN, 4), U(BASIC_LIST, 1), U(LIST, 1)],
                                [
                                    U(10, 2),
                                    U(PEN, 4),
                                    U(SUB_TEMPLATE_LIST, 1),
                                    U(LIST, 1),
                                ],
                                [
                                    U(11, 2),
                                    U(PEN, 4),
                                    U(SUB_TEMPLATE_MULTI_LIST, 1),
                                    U(DEFAULT, 1),
                                ],
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(301, port_only), template(256, described)),
                        data(
                            256,
                            names(described),
                            [
                                [
                                    short(basic_list(all_of, (7, 2), [U(80, 2)])),
                                    short(sub_template_list(all_of, 301, [port(443)])),
                                    short(
                                        sub_template_multi_list(
                                            all_of, [records_of(301, [port(8080)])]
                                        )
                                    ),
                                ]
                            ],
                            padding=b"\0\0",
                        ),
                    ],
                    sequence_number=3,
                ),
            ],
        )
    )

    repeated = [
        (291, VARIABLE),
        (292, VARIABLE),
        (293, VARIABLE),
        (291, VARIABLE),
        (292, VARIABLE),
        (293, VARIABLE),
    ]
    out.append(
        case(
            "rfc6313_10_2_repeated_lists",
            "RFC 6313 section 10.2; RFC 5471 section 3.3.3",
            "Two basicLists, two subTemplateLists and two "
            "subTemplateMultiLists in one template. Each element is "
            "reported with its two lists, in the order of the template.",
            [
                message(
                    [
                        templates(template(301, port_only), template(256, repeated)),
                        data(
                            256,
                            names(repeated),
                            [
                                [
                                    short(basic_list(all_of, (7, 2), [U(80, 2)])),
                                    short(sub_template_list(all_of, 301, [port(81)])),
                                    short(
                                        sub_template_multi_list(
                                            all_of, [records_of(301, [port(82)])]
                                        )
                                    ),
                                    short(
                                        basic_list(
                                            ordered, (7, 2), [U(443, 2), U(8080, 2)]
                                        )
                                    ),
                                    short(
                                        sub_template_list(
                                            ordered, 301, [port(83), port(84)]
                                        )
                                    ),
                                    short(
                                        sub_template_multi_list(
                                            ordered,
                                            [
                                                records_of(301, [port(85)]),
                                                records_of(301, [port(86)]),
                                            ],
                                        )
                                    ),
                                ]
                            ],
                        ),
                    ]
                )
            ],
        )
    )

    only_basic, only_sub, only_multi = (
        [(291, VARIABLE)],
        [(292, VARIABLE)],
        [(293, VARIABLE)],
    )
    protocol = [(4, 1)]
    out.append(
        case(
            "rfc6313_5_5_set_padding_after_lists",
            "RFC 6313 sections 4.5.1 to 4.5.3; RFC 7011 section 3.3.1",
            "Set padding after records of a template that holds only a "
            "list. Padding is shorter than any record the Set may hold, "
            "and a record of one variable-length list is never shorter "
            "than its length octet and the list's own header: six octets "
            "for a basicList, four for a subTemplateList, two for a "
            "subTemplateMultiList. So the two zero octets after the "
            "basicList and after the subTemplateList, and the one after "
            "the subTemplateMultiList, are padding: each Data Set holds one "
            "record.",
            [
                message(
                    [
                        templates(
                            template(301, port_only),
                            template(302, protocol),
                            template(256, only_basic),
                            template(257, only_sub),
                            template(258, only_multi),
                        ),
                        data(
                            256,
                            names(only_basic),
                            [[short(basic_list(all_of, (8, 4), [IP("192.0.2.1")]))]],
                            padding=b"\0\0",
                        ),
                        data(
                            257,
                            names(only_sub),
                            [[short(sub_template_list(all_of, 301, [port(80)]))]],
                            padding=b"\0\0",
                        ),
                        data(
                            258,
                            names(only_multi),
                            [
                                [
                                    short(
                                        sub_template_multi_list(
                                            all_of,
                                            [
                                                records_of(
                                                    302,
                                                    [
                                                        record(
                                                            names(protocol), [U(6, 1)]
                                                        )
                                                    ],
                                                )
                                            ],
                                        )
                                    )
                                ]
                            ],
                            padding=b"\0",
                        ),
                    ]
                )
            ],
            tshark={"cflow.flowset_length": ["44", "16", "12", "12"]},
        )
    )

    return out


def malformed_structured_data() -> list[Case]:
    """RFC 6313 says what an exporter sends, not what a collector does
    with a list that breaks it. These cases state rustflow's behaviour."""
    out = []
    all_of = 3

    port_only = [(7, 2)]
    port = lambda number: record(names(port_only), [U(number, 2)])
    kept = lambda octets: short(HEX(octets))
    ports = short(basic_list(all_of, (7, 2), [U(80, 2)]))
    records = short(sub_template_list(all_of, 301, [port(443)]))
    groups = short(sub_template_multi_list(all_of, [records_of(301, [port(8080)])]))

    def not_decoded(template_id: int, rows: bytes) -> Pair:
        wire = u8(all_of) + u16(template_id) + rows
        return short(Pair(wire, sub_listed(all_of, template_id, data=rows)))

    lists = [
        # basicList: no octets at all; cut inside the Element Length; cut
        # inside the enterprise number; three octets of two-octet elements;
        # a variable-length element longer than the list; elements of no
        # octets with content after the header.
        [kept(""), records, groups],
        [kept("03000700"), records, groups],
        [kept("03800500040000"), records, groups],
        [kept("0300070002005001"), records, groups],
        [kept("030052ffff09616263"), records, groups],
        [kept("03000700000050"), records, groups],
        # subTemplateList: no octets at all; cut inside the Template ID;
        # three octets of two-octet records.
        [ports, kept(""), groups],
        [ports, kept("0301"), groups],
        [ports, kept("03012d005001"), groups],
        # subTemplateMultiList: no octets at all; a group longer than the
        # list; three octets after the last group; a group of three
        # octets of two-octet records, before a well-formed group.
        [ports, records, kept("")],
        [ports, records, kept("03012d00280050")],
        [ports, records, kept("03012d00060050012d00")],
        [ports, records, kept("03012d0007005001012d000601bb")],
        # A Template ID no template can have, and a template whose records
        # take no octets: not malformed, but not decoded.
        [ports, not_decoded(2, u16(80)), groups],
        [ports, not_decoded(303, b""), groups],
        [ports, records, groups],
    ]
    holding = [(10, 4), (291, VARIABLE), (292, VARIABLE), (293, VARIABLE), (14, 4)]
    count = len(lists)
    out.append(
        case(
            "rfc6313_malformed_lists",
            "RFC 6313 sections 4.5.1 to 4.5.3 and 12 (robustness)",
            "Lists an exporter must not send, each in a record with two "
            "well-formed lists: a basicList, a subTemplateList and a "
            "subTemplateMultiList of no octets, cut inside their header, "
            "or with content that does not end on an element, a record or "
            "a group. rustflow keeps the whole field as octets and reads "
            "the other fields of the record and the records after it. A "
            "subTemplateList naming Template ID 2, which no template can "
            "have, or a template whose records take no octets, is reported "
            "with its Template ID and octets. The last record holds three "
            "well-formed lists.",
            [
                message(
                    [
                        templates(
                            template(301, port_only),
                            template(303, [(210, 0)]),
                            template(256, holding),
                        ),
                        data(
                            256,
                            names(holding),
                            [
                                [U(number, 4), *fields, U(100 + number, 4)]
                                for number, fields in enumerate(lists, start=1)
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.inputint": [str(n) for n in range(1, count + 1)],
                "cflow.outputint": [str(n) for n in range(101, count + 101)],
            },
            clean=False,
        )
    )

    with_groups = [(10, 4), (293, VARIABLE), (14, 4)]
    one_port = records_of(301, [port(80)])

    def after_a_group_of(length: int) -> bytes:
        return u8(all_of) + u16(301) + u16(length) + one_port.wire

    read = multi_listed(all_of, [group(301, []), one_port.text])
    out.append(
        case(
            "rfc6313_4_5_3_data_records_length",
            "RFC 6313 section 4.5.3 and erratum 3232 (robustness)",
            "The Data Records Length of a group without records. The RFC "
            "as published sets it to zero; erratum 3232 corrects that to "
            "four, the length of the group's own header, and calls a "
            "length under four invalid. rustflow reads a length of zero as "
            "a group without records, like a length of four, and goes on "
            "to the next group, so that an exporter built from the "
            "published text is read; a list with a length of one, two or "
            "three is kept as octets.",
            [
                message(
                    [
                        templates(template(301, port_only), template(256, with_groups)),
                        data(
                            256,
                            names(with_groups),
                            [
                                [
                                    U(1, 4),
                                    short(Pair(after_a_group_of(0), read)),
                                    U(11, 4),
                                ],
                                [U(2, 4), kept(after_a_group_of(1)), U(12, 4)],
                                [U(3, 4), kept(after_a_group_of(2)), U(13, 4)],
                                [U(4, 4), kept(after_a_group_of(3)), U(14, 4)],
                                [
                                    U(5, 4),
                                    short(Pair(after_a_group_of(4), read)),
                                    U(15, 4),
                                ],
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.inputint": ["1", "2", "3", "4", "5"],
                "cflow.outputint": ["11", "12", "13", "14", "15"],
            },
        )
    )

    def nested(levels: int, innermost: Pair) -> Pair:
        """`innermost` inside `levels` basicLists, one in the other."""
        value = innermost
        for _ in range(levels):
            value = basic_list(all_of, (291, VARIABLE), [long(value)])
        return value

    innermost = basic_list(all_of, (7, 2), [U(80, 2)])
    deep = [(10, 4), (291, VARIABLE)]
    out.append(
        case(
            "rfc6313_5_2_nesting_limit",
            "RFC 6313 sections 5.2 and 12 (robustness)",
            "The RFC sets no limit on lists inside lists; rustflow reads "
            "them eight deep. A basicList of a port inside seven "
            "basicLists is read to the port. With one more list around "
            "it, the eight outer lists are read and the ninth, innermost "
            "one is kept as octets.",
            [
                message(
                    [
                        templates(template(256, deep)),
                        data(
                            256,
                            names(deep),
                            [
                                [U(1, 4), long(nested(7, innermost))],
                                [U(2, 4), long(nested(8, HEX(innermost.wire)))],
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2"]},
        )
    )

    return out


def cases() -> list[Case]:
    return [
        *structured_data(),
        *more_structured_data(),
        *structured_data_examples(),
        *structured_data_rules(),
        *malformed_structured_data(),
    ]
