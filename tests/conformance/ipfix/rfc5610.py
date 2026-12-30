"""The types of enterprise-specific elements: RFC 5610."""

from case import Case, case

from packets.ipfix import (
    PEN,
    VARIABLE,
    data,
    listed,
    long,
    message,
    names,
    ntp,
    options_data,
    options_template,
    options_templates,
    short,
    spec_wire,
    template,
    templates,
)
from packets.values import F32, F64, HEX, IP, MAC, STR, S, U
from packets.wire import Pair, u16, u32


def type_information() -> list[Case]:
    """RFC 5610: an exporter describes its enterprise-specific elements in
    options records, and the collector reads their values by the described
    type."""
    # informationElementDataType values, from IANA's registry of that name.
    UNSIGNED32, SIGNED8, SIGNED16, SIGNED64 = 3, 5, 6, 8
    FLOAT32, STRING, MILLISECONDS, IPV4 = 9, 13, 15, 18
    DEFAULT, QUANTITY, IDENTIFIER = 0, 1, 4

    scope = [(303, 2), (346, 4)]
    options = [(339, 1), (344, 1), (341, VARIABLE)]
    keys = names(scope + options)
    described = [
        (1, UNSIGNED32, IDENTIFIER, "exampleId"),
        (2, SIGNED8, QUANTITY, "exampleSigned8"),
        (3, SIGNED16, QUANTITY, "exampleSigned16"),
        (4, SIGNED64, QUANTITY, "exampleSigned64"),
        (5, FLOAT32, QUANTITY, "exampleFloat32"),
        (6, STRING, DEFAULT, "exampleString"),
        (7, MILLISECONDS, DEFAULT, "exampleTime"),
        (8, IPV4, DEFAULT, "exampleAddress"),
    ]
    type_rows = [
        [U(i, 2), U(PEN, 4), U(data_type, 1), U(semantics, 1), short(STR(label))]
        for i, data_type, semantics, label in described
    ]

    specs = [
        (1, 4, PEN),
        (2, 1, PEN),
        (3, 2, PEN),
        (4, 8, PEN),
        (5, 4, PEN),
        (6, VARIABLE, PEN),
        (7, 8, PEN),
        (8, 4, PEN),
        (9, 4, PEN),
    ]
    rows = [
        [
            U(7, 4),
            S(-128, 1),
            S(-2, 2),
            S(-(2**63), 8),
            F32(1.5),
            short(STR("first")),
            Pair((1_352_140_261_135).to_bytes(8, "big"), "2012-11-05T18:31:01.135"),
            IP("192.0.2.1"),
            HEX("00000001"),
        ],
        [
            U(2**32 - 1, 4),
            S(127, 1),
            S(32767, 2),
            S(2**63 - 1, 8),
            F32(-0.5),
            short(STR("")),
            Pair((0).to_bytes(8, "big"), "1970-01-01T00:00:00.000"),
            IP("198.51.100.1"),
            HEX("ffffffff"),
        ],
    ]
    return [
        case(
            "rfc5610_3_type_information",
            "RFC 5610 sections 3 and 3.9",
            "Type records: options records scoped by informationElementId "
            "and privateEnterpriseNumber that give an element's data type, "
            "semantics and name. Eight elements of enterprise 32473 are "
            "described, among them the types the IANA registry has no "
            "element of (signed8, signed16, signed64, float32); a ninth is "
            "not. Data of a template using all nine follows: the described "
            "elements are read by their described types, the ninth keeps "
            "its octets. The elements are printed under their numbers.",
            [
                message(
                    [
                        options_templates(
                            options_template(256, scope, options), padding=b"\0\0"
                        )
                    ]
                ),
                message([options_data(256, keys, type_rows, padding=b"\0")]),
                message(
                    [
                        templates(template(257, specs)),
                        data(257, names(specs), rows, padding=b"\0"),
                    ],
                    sequence_number=8,
                ),
            ],
        )
    ]


def more_type_information() -> list[Case]:
    """RFC 5610: what a type record may and may not change."""
    UNSIGNED32, STRING, IPV4 = 3, 13, 18
    DEFAULT, QUANTITY, IDENTIFIER = 0, 1, 4
    scope = [(303, 2), (346, 4)]
    options = [(339, 1), (344, 1)]
    keys = names(scope + options)
    type_template = options_templates(
        options_template(256, scope, options), padding=b"\0\0"
    )

    def described(
        element_id: int, enterprise: int, data_type: int, semantics: int
    ) -> list[Pair]:
        return [U(element_id, 2), U(enterprise, 4), U(data_type, 1), U(semantics, 1)]

    out = []
    enterprise_bit = [(1, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_8_enterprise_bit",
            "RFC 5610 section 3.8",
            "A type record whose informationElementId has the Enterprise "
            "bit set (0x8001): the bit is ignored, the enterprise being in "
            "privateEnterpriseNumber, so element 1 of enterprise 32473 is "
            "described and its value read as an unsigned32.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256, keys, [described(0x8001, PEN, UNSIGNED32, IDENTIFIER)]
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, enterprise_bit)),
                        data(257, names(enterprise_bit), [[U(7, 4)]]),
                    ]
                ),
            ],
        )
    )

    used = [(8, 4), (2, 4, PEN), (3, 4, PEN), (600, 4)]
    out.append(
        case(
            "rfc5610_3_9_what_a_type_record_may_change",
            "RFC 5610 sections 3.9 and 3.10",
            "Type records that must not take effect: one giving IANA's "
            "sourceIPv4Address (8) the type string, which may not override "
            "the collector's definition; two describing element 2 of "
            "enterprise 32473 differently, which conflict; and an "
            "ipv4Address with the semantics quantity, which is not a valid "
            "combination. Their values keep their octets, the IP address "
            "its type. A record for element 600, which IANA has not "
            "assigned, does take effect.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256,
                            keys,
                            [
                                described(8, 0, STRING, DEFAULT),
                                described(2, PEN, UNSIGNED32, QUANTITY),
                                described(2, PEN, STRING, DEFAULT),
                                described(3, PEN, IPV4, QUANTITY),
                                described(600, 0, UNSIGNED32, QUANTITY),
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, used)),
                        data(
                            257,
                            names(used),
                            [
                                [
                                    IP("192.0.2.1"),
                                    HEX("00000002"),
                                    HEX("c0000203"),
                                    U(42, 4),
                                ]
                            ],
                        ),
                    ]
                ),
            ],
        )
    )

    # Element, data type, semantics, its value, and whether the two go together.
    UNSIGNED8, UNSIGNED16, SIGNED32, FLOAT64, BASIC_LIST = 1, 2, 7, 10, 20
    COUNTER, FLAGS, LIST, SNMP_COUNTER, SNMP_GAUGE = 3, 5, 6, 7, 8
    combinations = [
        (10, UNSIGNED8, SNMP_COUNTER, U(200, 1), True),
        (11, UNSIGNED16, SNMP_GAUGE, U(300, 2), True),
        (12, UNSIGNED32, LIST, U(400, 4), True),
        (13, UNSIGNED32, FLAGS, U(5, 4), True),
        (14, SIGNED32, SNMP_GAUGE, S(-1, 4), True),
        (15, SIGNED32, FLAGS, S(-1, 4), False),
        (16, FLOAT64, COUNTER, F64(1.5), True),
        (17, FLOAT64, IDENTIFIER, F64(1.5), False),
        (18, STRING, IDENTIFIER, STR("text"), False),
    ]
    combined = [(e, len(value.wire), PEN) for e, _, _, value, _ in combinations]
    lists = [(19, VARIABLE, PEN), (20, VARIABLE, PEN)]
    combined += lists
    port = (7, 2)
    a_list = Pair(
        bytes([3]) + spec_wire(port) + u16(80) + u16(443),
        listed(3, port, [80, 443]),
    )
    out.append(
        case(
            "rfc5610_3_10_types_and_semantics",
            "RFC 5610 section 3.10",
            "Type records with every kind of data type and semantics. Any "
            "semantics is valid for an unsigned type, any but flags for a "
            "signed one, any but identifier and flags for a float, and only "
            "default for a string: records that keep to this take effect, "
            "and the others are ignored, their values keeping their octets. "
            "The RFC is older than lists; one described with the semantics "
            "list and one with default are both read.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256,
                            keys,
                            [
                                described(e, PEN, data_type, semantics)
                                for e, data_type, semantics, _, _ in combinations
                            ]
                            + [
                                described(19, PEN, BASIC_LIST, LIST),
                                described(20, PEN, BASIC_LIST, DEFAULT),
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, combined)),
                        data(
                            257,
                            names(combined),
                            [
                                [
                                    value if valid else HEX(value.wire)
                                    for *_, value, valid in combinations
                                ]
                                + [short(a_list), short(a_list)]
                            ],
                        ),
                    ],
                    sequence_number=11,
                ),
            ],
        )
    )

    labels = [(341, VARIABLE)]
    renamed = [(21, 4, PEN), (22, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_9_renamed_element",
            "RFC 5610 section 3.9",
            "Two type records for element 21 of enterprise 32473 that give "
            "it different names but the same type and semantics, and two "
            "for element 22 that differ in semantics only. An exporter must "
            "not do either, but only conflicting semantic or type "
            "information has to be ignored: element 21 is read as an "
            "unsigned32, and element 22 keeps its octets.",
            [
                message(
                    [
                        options_templates(
                            options_template(258, scope, options + labels)
                        ),
                        options_data(
                            258,
                            names(scope + options + labels),
                            [
                                [
                                    *described(e, PEN, UNSIGNED32, semantics),
                                    short(STR(label)),
                                ]
                                for e, semantics, label in [
                                    (21, QUANTITY, "before"),
                                    (21, QUANTITY, "after"),
                                    (22, QUANTITY, "same"),
                                    (22, IDENTIFIER, "same"),
                                ]
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, renamed)),
                        data(257, names(renamed), [[U(1, 4), HEX("00000002")]]),
                    ],
                    sequence_number=4,
                ),
            ],
        )
    )

    late = [(9, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_9_described_after_its_template",
            "RFC 5610 section 3.9",
            "One message: a template using element 9 of enterprise 32473, "
            "a record of it, the type record describing the element, and "
            "another record. The first record is read before the element "
            "is described and keeps its octets; the second is read as an "
            "unsigned32.",
            [
                message(
                    [
                        type_template,
                        templates(template(257, late)),
                        data(257, names(late), [[HEX("00000001")]]),
                        options_data(
                            256, keys, [described(9, PEN, UNSIGNED32, QUANTITY)]
                        ),
                        data(257, names(late), [[U(2, 4)]]),
                    ]
                )
            ],
        )
    )

    figure_1 = [
        (150, 4),
        (8, 4),
        (12, 4),
        (7, 2),
        (11, 2),
        (85, 4),
        (14, 1, PEN),
        (15, 1, PEN),
        (4, 1),
    ]
    figure_2_scope = [(346, 4), (303, 2)]
    figure_2 = [(339, 1), (344, 1), (341, VARIABLE)]
    out.append(
        case(
            "rfc5610_appendix_a_example",
            "RFC 5610 appendix A",
            "The appendix's example, with 32473 as the enterprise. The "
            "template of figure 1, 52 octets, has the enterprise-specific "
            "elements 14 and 15, of one octet each. The type options "
            "template of figure 2, 30 octets with the field count of "
            "erratum 4731, has privateEnterpriseNumber before "
            "informationElementId in its scope. The two type records of "
            "figure 3, 50 octets, say that both elements are an unsigned8 "
            "with the semantics flags, and have the Enterprise bit set in "
            "informationElementId. A flow record follows: its two flag "
            "elements are read as numbers and do not keep their octets.",
            [
                message(
                    [
                        templates(template(256, figure_1)),
                        options_templates(
                            options_template(257, figure_2_scope, figure_2)
                        ),
                        options_data(
                            257,
                            names(figure_2_scope + figure_2),
                            [
                                [
                                    U(PEN, 4),
                                    U(0x8000 | element, 2),
                                    U(UNSIGNED8, 1),
                                    U(FLAGS, 1),
                                    short(STR(label)),
                                ]
                                for element, label in [
                                    (14, "initialTCPFlags"),
                                    (15, "unionTCPFlags"),
                                ]
                            ],
                        ),
                        data(
                            256,
                            names(figure_1),
                            [
                                [
                                    Pair(u32(1_700_000_000), "2023-11-14T22:13:20"),
                                    IP("192.0.2.1"),
                                    IP("198.51.100.1"),
                                    U(49152, 2),
                                    U(443, 2),
                                    U(1500, 4),
                                    U(0x02, 1),
                                    U(0x1B, 1),
                                    U(6, 1),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.flowset_length": ["52", "30", "50", "27"]},
        )
    )

    # One element for each value of table 1, numbered 100 and the value.
    table_1 = [
        HEX("010203"),
        U(255, 1),
        U(65535, 2),
        U(2**32 - 1, 4),
        U(2**64 - 1, 8),
        S(-1, 1),
        S(-2, 2),
        S(-3, 4),
        S(-4, 8),
        F32(1.5),
        F64(-0.5),
        Pair(b"\x01", True),
        MAC("02:00:00:00:00:ab"),
        STR("hello"),
        Pair(u32(1_700_000_000), "2023-11-14T22:13:20"),
        Pair((1_700_000_000_123).to_bytes(8, "big"), "2023-11-14T22:13:20.123"),
        ntp(1_700_000_000, 0x8000_0000, "2023-11-14T22:13:20.500000"),
        ntp(1_700_000_000, 0x4000_0000, "2023-11-14T22:13:20.250000000"),
        IP("192.0.2.1"),
        IP("2001:db8::1"),
    ]
    typed = [(100 + t, len(value.wire), PEN) for t, value in enumerate(table_1)]
    out.append(
        case(
            "rfc5610_3_1_data_types",
            "RFC 5610 sections 3.1 and 3.10",
            "A type record for each of the twenty data types of table 1, "
            "octetArray (0) to ipv6Address (19), all with the semantics "
            "default, which is valid for every type. A record with one "
            "element of each follows: each value is read by the type its "
            "record gave.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256,
                            keys,
                            [
                                described(100 + t, PEN, t, DEFAULT)
                                for t in range(len(table_1))
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, typed)),
                        data(257, names(typed), [table_1]),
                    ],
                    sequence_number=20,
                ),
            ],
        )
    )

    table_4 = [
        (339, 1),
        (344, 1),
        (345, 2),
        (342, 8),
        (343, 8),
        (341, VARIABLE),
        (340, VARIABLE),
    ]
    PACKETS = 3
    without_semantics = [(339, 1)]
    counted = [(31, 4, PEN), (32, 4, PEN), (33, 4, PEN), (34, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_9_table_4",
            "RFC 5610 sections 3.2 to 3.7, 3.9 and 4",
            "A type options template with every element of table 4: data "
            "type, semantics, units, the range and its end, name and "
            "description. Its records are printed with all of them, and "
            "the data type is what counts: element 31 is an unsigned32 "
            "count of packets from 0 to 1000. So are element 32, whose "
            "name holds a null character, which must not be and leaves "
            "the rest of the record as it is, and element 33, whose name "
            "is 300 octets long. A second template has the data type and "
            "nothing else, which is allowed: element 34 is read by it too.",
            [
                message(
                    [
                        options_templates(
                            options_template(256, scope, table_4),
                            options_template(258, scope, without_semantics),
                        ),
                        options_data(
                            256,
                            names(scope + table_4),
                            [
                                [
                                    *described(element, PEN, UNSIGNED32, QUANTITY),
                                    U(PACKETS, 2),
                                    U(0, 8),
                                    U(1000, 8),
                                    label,
                                    short(STR("A count of packets.")),
                                ]
                                for element, label in [
                                    (31, short(STR("examplePackets"))),
                                    (32, short(STR("ab\0cd"))),
                                    (33, long(STR("n" * 300))),
                                ]
                            ],
                        ),
                        options_data(
                            258,
                            names(scope + without_semantics),
                            [[U(34, 2), U(PEN, 4), U(UNSIGNED32, 1)]],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, counted)),
                        data(
                            257,
                            names(counted),
                            [[U(7, 4), U(8, 4), U(9, 4), U(10, 4)]],
                        ),
                    ],
                    sequence_number=4,
                ),
            ],
        )
    )

    session = [(1, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_9_transport_session",
            "RFC 5610 section 3.9",
            "A type record counts for the transport session it is sent in. "
            "The exporter at 192.0.2.1 describes element 1 of enterprise "
            "32473 as an unsigned32. The exporter at 192.0.2.99 then sends "
            "the element, which keeps its octets, and the first exporter "
            "sends it, which is read as a number.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256, keys, [described(1, PEN, UNSIGNED32, QUANTITY)]
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, session)),
                        data(257, names(session), [[HEX("00000007")]]),
                    ],
                    src="192.0.2.99",
                ),
                message(
                    [
                        templates(template(257, session)),
                        data(257, names(session), [[U(7, 4)]]),
                    ],
                    sequence_number=1,
                ),
            ],
        )
    )

    in_domains = [(1, 4, PEN), (2, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_9_observation_domain",
            "RFC 5610 section 3.9",
            "A type record counts for the observation domain it is sent "
            "in. Domain 1 describes elements 1 and 2 of enterprise 32473 "
            "as unsigned32. Domain 2 describes element 2 as a string and "
            "does not describe element 1. A record of domain 2 keeps the "
            "octets of element 1 and has element 2 as a string; a record "
            "of domain 1 has both as numbers.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256,
                            keys,
                            [
                                described(1, PEN, UNSIGNED32, QUANTITY),
                                described(2, PEN, UNSIGNED32, QUANTITY),
                            ],
                        ),
                    ],
                    domain=1,
                ),
                message(
                    [
                        type_template,
                        options_data(256, keys, [described(2, PEN, STRING, DEFAULT)]),
                    ],
                    domain=2,
                ),
                message(
                    [
                        templates(template(257, in_domains)),
                        data(257, names(in_domains), [[HEX("00000007"), STR("abcd")]]),
                    ],
                    sequence_number=1,
                    domain=2,
                ),
                message(
                    [
                        templates(template(257, in_domains)),
                        data(257, names(in_domains), [[U(7, 4), U(0x61626364, 4)]]),
                    ],
                    sequence_number=2,
                    domain=1,
                ),
            ],
        )
    )

    ignored = [(51, 8, PEN), (52, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_10_ignored_records",
            "RFC 5610 sections 3.9 and 3.10",
            "A float64 described with the semantics flags is not a valid "
            "combination: the record is ignored and element 51 keeps its "
            "octets. An ignored record leaves nothing behind: element 52 "
            "is described as a string with the semantics quantity, which "
            "is ignored, and then as an unsigned32 quantity, which does "
            "not conflict with it and takes effect.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256,
                            keys,
                            [
                                described(51, PEN, FLOAT64, FLAGS),
                                described(52, PEN, STRING, QUANTITY),
                                described(52, PEN, UNSIGNED32, QUANTITY),
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, ignored)),
                        data(
                            257,
                            names(ignored),
                            [[HEX(F64(1.5).wire), U(6, 4)]],
                        ),
                    ],
                    sequence_number=3,
                ),
            ],
        )
    )

    UNASSIGNED = 99
    addresses = [(61, 4, PEN), (62, 4, PEN)]
    out.append(
        case(
            "rfc5610_3_10_unassigned_semantics",
            "RFC 5610 sections 3.6 and 3.10",
            "Only the semantics default is valid for an ipv4Address. "
            "Element 61 is described as one with the semantics 99, which "
            "is not default and not a value of table 2: the record is "
            "ignored and the element keeps its octets. Element 62, "
            "described with default, is read as an address.",
            [
                message(
                    [
                        type_template,
                        options_data(
                            256,
                            keys,
                            [
                                described(61, PEN, IPV4, UNASSIGNED),
                                described(62, PEN, IPV4, DEFAULT),
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, addresses)),
                        data(
                            257,
                            names(addresses),
                            [[HEX("c0000205"), IP("192.0.2.6")]],
                        ),
                    ],
                    sequence_number=2,
                ),
            ],
        )
    )

    by_process = [(144, 4)]
    name_only = [(341, VARIABLE)]
    unusable = [
        (41, 4, PEN),
        (42, 6, PEN),
        (43, 3, PEN),
        (44, 2, PEN),
        (45, 4, PEN),
        (46, 4, PEN),
    ]
    out.append(
        case(
            "rfc5610_3_9_type_records_without_effect",
            "RFC 5610 sections 3.1 and 3.9 (robustness)",
            "Type records the RFC does not say how to read; the results "
            "are rustflow's behaviour. Element 41 is described with the "
            "data type 99, which table 1 does not have. Element 42 is "
            "described as an ipv4Address and sent in 6 octets, and "
            "element 43 as a float64 and sent in 3. Element 45 is "
            "described by a record whose template has "
            "informationElementId and privateEnterpriseNumber outside "
            "the scope, and element 46 by one with a name and no data "
            "type. All five keep their octets. Element 44, an unsigned32 "
            "sent in 2 octets, is a reduced-size encoding and is read as "
            "a number.",
            [
                message(
                    [
                        type_template,
                        options_templates(
                            options_template(258, by_process, scope + options),
                            options_template(259, scope, name_only),
                        ),
                        options_data(
                            256,
                            keys,
                            [
                                described(41, PEN, UNASSIGNED, DEFAULT),
                                described(42, PEN, IPV4, DEFAULT),
                                described(43, PEN, FLOAT64, QUANTITY),
                                described(44, PEN, UNSIGNED32, QUANTITY),
                            ],
                        ),
                        options_data(
                            258,
                            names(by_process + scope + options),
                            [[U(1, 4), *described(45, PEN, UNSIGNED32, QUANTITY)]],
                        ),
                        options_data(
                            259,
                            names(scope + name_only),
                            [[U(46, 2), U(PEN, 4), short(STR("exampleName"))]],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, unusable)),
                        data(
                            257,
                            names(unusable),
                            [
                                [
                                    HEX("00000004"),
                                    HEX("c00002010000"),
                                    HEX("000007"),
                                    U(7, 2),
                                    HEX("00000005"),
                                    HEX("00000006"),
                                ]
                            ],
                        ),
                    ],
                    sequence_number=6,
                ),
            ],
        )
    )
    return out


def cases() -> list[Case]:
    return [
        *type_information(),
        *more_type_information(),
    ]
