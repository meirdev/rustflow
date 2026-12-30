"""RFC 5473, common properties: what several data records share, sent
once in an options record and named by a commonPropertiesId."""

from case import Case, case

from packets.ipfix import (
    V4,
    Spec,
    after,
    data,
    message,
    names,
    options_data,
    options_template,
    options_templates,
    template,
    templates,
    v4_row,
)
from packets.values import IP, U
from packets.wire import Pair


def cases() -> list[Case]:
    out = []
    ID = (137, 8)

    def define(
        template_id: int, properties: list[Spec], rows: list[list[Pair]]
    ) -> list[Pair]:
        """An options template scoped to a commonPropertiesId, and records
        of it."""
        return [
            options_templates(options_template(template_id, [ID], properties)),
            options_data(template_id, names([ID, *properties]), rows),
        ]

    common = [(28, 16), (11, 2)]
    specific = [ID, (2, 4), (1, 4)]
    a = IP("2001:db8:80ad:5800:58:800:2023:1d71")
    b = IP("2001:db8:80ad:5800:58:aa:b7:af2b")
    flows = [
        (101, 30, 6000),
        (101, 50, 9500),
        (102, 60, 8000),
        (101, 40, 6500),
        (101, 60, 9500),
        (102, 54, 7600),
    ]
    out.append(
        case(
            "rfc5473_a1_per_flow",
            "RFC 5473 sections 3.2 and 6, appendix A.1",
            "The example of appendix A.1: the destination address and port of "
            "two flows, sent once each as common properties 101 and 102, and "
            "the six flow records of figure 13 that name them. Each flow has "
            "the address and port of the set it names (figure 8).",
            [
                message(
                    [
                        *define(
                            257,
                            common,
                            [[U(101, 8), a, U(80, 2)], [U(102, 8), b, U(1932, 2)]],
                        ),
                        templates(template(258, specific)),
                        data(
                            258,
                            names(specific),
                            [[U(i, 8), U(p, 4), U(o, 4)] for i, p, o in flows],
                        ),
                    ]
                )
            ],
            flows=[
                {
                    "dst_addr": address,
                    "dst_port": port,
                    "packets": packets,
                    "bytes": octets,
                }
                for address, port, packets, octets in [
                    ("2001:db8:80ad:5800:58:800:2023:1d71", 80, 30, 6000),
                    ("2001:db8:80ad:5800:58:800:2023:1d71", 80, 50, 9500),
                    ("2001:db8:80ad:5800:58:aa:b7:af2b", 1932, 60, 8000),
                    ("2001:db8:80ad:5800:58:800:2023:1d71", 80, 40, 6500),
                    ("2001:db8:80ad:5800:58:800:2023:1d71", 80, 60, 9500),
                    ("2001:db8:80ad:5800:58:aa:b7:af2b", 1932, 54, 7600),
                ]
            ],
        )
    )

    tuple5 = [(8, 4), (12, 4), (5, 1), (4, 1), (7, 2), (11, 2)]
    packet = [(137, 4), (323, 8), (326, 8), (224, 8)]
    when = Pair((1_700_000_000_123).to_bytes(8), "2023-11-14T22:13:20.123")
    out.append(
        case(
            "rfc5473_a2_per_packet",
            "RFC 5473 section 8.2, appendix A.2",
            "The templates of figures 15 and 16, for packet reports: the "
            "addresses, class of service, protocol and ports as common "
            "properties, with the commonPropertiesId in a reduced size of 4 "
            "octets.",
            [
                message(
                    [
                        options_templates(options_template(256, [(137, 4)], tuple5)),
                        options_data(
                            256,
                            names([(137, 4), *tuple5]),
                            [
                                [
                                    U(7, 4),
                                    IP("192.0.2.1"),
                                    IP("198.51.100.1"),
                                    U(0xB8, 1),
                                    U(17, 1),
                                    U(5004, 2),
                                    U(5006, 2),
                                ]
                            ],
                        ),
                        templates(template(257, packet)),
                        data(
                            257,
                            names(packet),
                            [
                                [U(7, 4), when, U(0xDEAD_BEEF, 8), U(200, 8)],
                                [U(7, 4), when, U(0xCAFE_F00D, 8), U(220, 8)],
                            ],
                        ),
                    ]
                )
            ],
            flows=[
                {
                    "src_addr": "192.0.2.1",
                    "dst_addr": "198.51.100.1",
                    "ip_tos": 184,
                    "proto": 17,
                    "src_port": 5004,
                    "dst_port": 5006,
                }
            ]
            * 2,
        )
    )

    source, destination = [(8, 4), (7, 2)], [(12, 4), (11, 2)]
    pair = [ID, ID, (1, 4)]
    out.append(
        case(
            "rfc5473_7_1_multiple",
            "RFC 5473 section 7.1",
            "The sets of figure 6: A and D give a source, B and C a "
            "destination, and each of the four flow records names one of "
            "either kind.",
            [
                message(
                    [
                        *define(
                            256,
                            source,
                            [
                                [U(1, 8), IP("192.0.2.1"), U(1001, 2)],
                                [U(4, 8), IP("192.0.2.4"), U(1004, 2)],
                            ],
                        ),
                        *define(
                            257,
                            destination,
                            [
                                [U(2, 8), IP("198.51.100.2"), U(2002, 2)],
                                [U(3, 8), IP("198.51.100.3"), U(2003, 2)],
                            ],
                        ),
                        templates(template(258, pair)),
                        data(
                            258,
                            names(pair),
                            [
                                [U(1, 8), U(2, 8), U(100, 4)],
                                [U(1, 8), U(3, 8), U(200, 4)],
                                [U(4, 8), U(2, 8), U(300, 4)],
                                [U(4, 8), U(3, 8), U(400, 4)],
                            ],
                        ),
                    ]
                )
            ],
            flows=[
                {
                    "src_addr": "192.0.2.1",
                    "src_port": 1001,
                    "dst_addr": "198.51.100.2",
                    "dst_port": 2002,
                    "bytes": 100,
                },
                {
                    "src_addr": "192.0.2.1",
                    "src_port": 1001,
                    "dst_addr": "198.51.100.3",
                    "dst_port": 2003,
                    "bytes": 200,
                },
                {
                    "src_addr": "192.0.2.4",
                    "src_port": 1004,
                    "dst_addr": "198.51.100.2",
                    "dst_port": 2002,
                    "bytes": 300,
                },
                {
                    "src_addr": "192.0.2.4",
                    "src_port": 1004,
                    "dst_addr": "198.51.100.3",
                    "dst_port": 2003,
                    "bytes": 400,
                },
            ],
        )
    )

    cascading = [ID, (11, 2)]
    named = [ID, (1, 4)]
    out.append(
        case(
            "rfc5473_7_2_cascading",
            "RFC 5473 section 7.2",
            "Common properties that name others: set 2 is a destination port "
            "and set 1, the addresses. A flow that names set 2 has both. Set "
            "3 names itself, which must not be, and is read as what else it "
            "holds.",
            [
                message(
                    [
                        *define(
                            256,
                            [(8, 4), (12, 4)],
                            [[U(1, 8), IP("192.0.2.1"), IP("198.51.100.1")]],
                        ),
                        *define(
                            257,
                            cascading,
                            [
                                [U(2, 8), U(1, 8), U(443, 2)],
                                [U(3, 8), U(3, 8), U(53, 2)],
                            ],
                        ),
                        templates(template(258, named)),
                        data(
                            258,
                            names(named),
                            [[U(2, 8), U(100, 4)], [U(3, 8), U(200, 4)]],
                        ),
                    ]
                )
            ],
            flows=[
                {"src_addr": "192.0.2.1", "dst_addr": "198.51.100.1", "dst_port": 443},
                {"src_addr": None, "dst_addr": None, "dst_port": 53},
            ],
        )
    )

    addresses = [(8, 4), (12, 4)]
    out.append(
        case(
            "rfc5473_7_2_named_set_changes",
            "RFC 5473 sections 5 and 7.2",
            "A set that names another has what the other holds when a flow "
            "arrives, and not when the set was defined. Set 2 is a "
            "destination port and set 1, the addresses. Set 1 is then defined "
            "again with other addresses: a flow that names set 2 has the new "
            "ones. Set 1 is then withdrawn: a flow that names set 2 has the "
            "port alone.",
            [
                message(
                    [
                        *define(
                            256,
                            addresses,
                            [[U(1, 8), IP("192.0.2.1"), IP("198.51.100.1")]],
                        ),
                        *define(257, cascading, [[U(2, 8), U(1, 8), U(443, 2)]]),
                        templates(template(258, named)),
                        data(258, names(named), [[U(2, 8), U(100, 4)]]),
                    ]
                ),
                message(
                    [
                        options_data(
                            256,
                            names([ID, *addresses]),
                            [[U(1, 8), IP("203.0.113.9"), IP("203.0.113.10")]],
                        ),
                        data(258, names(named), [[U(2, 8), U(200, 4)]]),
                    ],
                    sequence_number=1,
                ),
                message(
                    [
                        *define(259, [], [[U(1, 8)]]),
                        data(258, names(named), [[U(2, 8), U(300, 4)]]),
                    ],
                    sequence_number=2,
                ),
            ],
            flows=[
                {"src_addr": "192.0.2.1", "dst_addr": "198.51.100.1", "dst_port": 443},
                {
                    "src_addr": "203.0.113.9",
                    "dst_addr": "203.0.113.10",
                    "dst_port": 443,
                },
                {"src_addr": None, "dst_addr": None, "dst_port": 443},
            ],
        )
    )

    ports = [(7, 2), (11, 2)]
    plain = [templates(template(257, named))]

    def naming(*ids: int) -> Pair:
        return data(257, names(named), [[U(i, 8), U(100 * i, 4)] for i in ids])

    out.append(
        case(
            "rfc5473_5_id_management",
            "RFC 5473 sections 5, 6 and 6.1",
            "How long a commonPropertiesId stands for what. A flow that names "
            "set 1 before it is defined is read without its ports. Defined "
            "after the flow but in the same message, the set counts for it. "
            "Defined again with other ports, the set is replaced. The same ID "
            "in another observation domain is another set. An options record "
            "with the ID and nothing else, figure 18, withdraws set 1 and "
            "leaves set 2.",
            [
                message([*plain, naming(1)]),
                message(
                    [
                        naming(1),
                        *define(
                            256,
                            ports,
                            [
                                [U(1, 8), U(1001, 2), U(80, 2)],
                                [U(2, 8), U(1002, 2), U(443, 2)],
                            ],
                        ),
                    ],
                    sequence_number=1,
                ),
                message(
                    [
                        options_data(
                            256,
                            names([ID, *ports]),
                            [[U(1, 8), U(1003, 2), U(8080, 2)]],
                        ),
                        naming(1, 2),
                    ],
                    sequence_number=4,
                ),
                message(
                    [
                        *plain,
                        *define(256, ports, [[U(1, 8), U(1004, 2), U(53, 2)]]),
                        naming(1, 2),
                    ],
                    domain=9,
                ),
                message(
                    [*define(259, [], [[U(1, 8)]]), naming(1, 2)], sequence_number=7
                ),
            ],
            flows=[
                {"src_port": None, "dst_port": None},
                {"src_port": 1001, "dst_port": 80},
                {"src_port": 1003, "dst_port": 8080},
                {"src_port": 1002, "dst_port": 443},
                {"observation_domain_id": 9, "src_port": 1004, "dst_port": 53},
                {"observation_domain_id": 9, "src_port": None, "dst_port": None},
                {"src_port": None, "dst_port": None},
                {"src_port": 1002, "dst_port": 443},
            ],
        )
    )

    out.append(
        case(
            "rfc5473_6_1_lifetime",
            "RFC 5473 section 6.1",
            "Over UDP common properties live until their lifetime passes "
            "without the exporter sending them again: rustflow's is that of "
            "templates, 1800 seconds by default. A flow 1799 seconds after them "
            "has them. Its template is then sent again and the common "
            "properties are not: 2 seconds later a flow that names them is "
            "read without them.",
            [
                message(
                    [
                        *plain,
                        *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]]),
                    ]
                ),
                after(1799, message([*plain, naming(1)], sequence_number=1)),
                after(2, message([naming(1)], sequence_number=2)),
            ],
            flows=[
                {"src_port": 1001, "dst_port": 80},
                {"src_port": None, "dst_port": None},
            ],
        )
    )

    sampled = [(34, 4)]
    out.append(
        case(
            "rfc5473_3_2_sampling_interval",
            "RFC 5473 section 3.2",
            "A samplingInterval among the common properties is the rate of "
            "the flows that name them, and not of the observation domain: the "
            "flow that names set 2, which has another rate, has that one, and "
            "the flow of template 258, which names no set, has none.",
            [
                message(
                    [
                        *plain,
                        templates(template(258, V4)),
                        *define(
                            256,
                            sampled,
                            [[U(1, 8), U(100, 4)], [U(2, 8), U(1000, 4)]],
                        ),
                        naming(1, 2),
                        data(
                            258,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                    ]
                )
            ],
            flows=[
                {"bytes": 100, "sampling_rate": 100},
                {"bytes": 200, "sampling_rate": 1000},
                {"bytes": 100, "sampling_rate": None},
            ],
        )
    )

    set_1 = define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]])
    out.append(
        case(
            "rfc5473_6_1_refresh",
            "RFC 5473 section 6.1",
            "Common properties that the exporter sends again within their "
            "lifetime are not expired: set 1 is sent, and sent again 1799 "
            "seconds later with its templates. A flow 1799 seconds after "
            "that, 3598 seconds after the set was first sent, has its ports.",
            [
                message([*plain, *set_1]),
                after(1799, message([*plain, *set_1], sequence_number=1)),
                after(1799, message([naming(1)], sequence_number=2)),
            ],
            flows=[{"src_port": 1001, "dst_port": 80}],
        )
    )

    out.append(
        case(
            "rfc5473_6_1_redefined_with_other_elements",
            "RFC 5473 section 6.1",
            "A set sent again with a definition that differs replaces the "
            "one before it: set 1 is a pair of ports, and is then sent as a "
            "source address alone. The flow that names it after that has "
            "the address and no port.",
            [
                message([*plain, *set_1, naming(1)]),
                message(
                    [
                        *define(258, [(8, 4)], [[U(1, 8), IP("192.0.2.7")]]),
                        naming(1),
                    ],
                    sequence_number=2,
                ),
            ],
            flows=[
                {"src_addr": None, "src_port": 1001, "dst_port": 80},
                {"src_addr": "192.0.2.7", "src_port": None, "dst_port": None},
            ],
        )
    )

    highest = 2**64 - 1
    reduced = [(137, 2), (1, 4)]
    out.append(
        case(
            "rfc5473_5_id_values",
            "RFC 5473 sections 5 and 8.2",
            "A commonPropertiesId is any number of 64 bits, and the same "
            "number in whatever length it is sent. A flow names set 2^64-1, "
            "the highest. Set 300 is defined with its ID in 8 octets and "
            "named by a flow whose template gives the ID 2 octets. Each "
            "flow has the ports of its set.",
            [
                message(
                    [
                        templates(template(257, named), template(258, reduced)),
                        *define(
                            256,
                            ports,
                            [
                                [U(highest, 8), U(1001, 2), U(80, 2)],
                                [U(300, 8), U(1002, 2), U(443, 2)],
                            ],
                        ),
                        data(257, names(named), [[U(highest, 8), U(100, 4)]]),
                        data(258, names(reduced), [[U(300, 2), U(200, 4)]]),
                    ]
                )
            ],
            flows=[
                {"src_port": 1001, "dst_port": 80},
                {"src_port": 1002, "dst_port": 443},
            ],
        )
    )

    out.append(
        case(
            "rfc5473_6_withdrawal_in_one_domain",
            "RFC 5473 sections 5 and 6",
            "A withdrawal counts for the observation domain it is sent in. "
            "Domains 0 and 9 each define a set 1, and domain 0 withdraws its "
            "own with the record of figure 18. A flow of domain 9 that names "
            "set 1 still has its ports.",
            [
                message([*plain, *set_1]),
                message(
                    [*plain, *define(256, ports, [[U(1, 8), U(1004, 2), U(53, 2)]])],
                    domain=9,
                ),
                message([*define(259, [], [[U(1, 8)]])], sequence_number=1),
                message([naming(1)], sequence_number=1, domain=9),
            ],
            flows=[{"observation_domain_id": 9, "src_port": 1004, "dst_port": 53}],
        )
    )

    source_port = [(7, 2)]
    before, behind = [(7, 2), ID, (1, 4)], [ID, (7, 2), (1, 4)]
    port_then_set, set_then_port = [(11, 2), ID], [ID, (11, 2)]
    out.append(
        case(
            "rfc5473_7_2_ordering",
            "RFC 5473 section 7.2 (robustness)",
            "The elements of a set take the place of the ID that names it, "
            "in their order. An element that is both beside the ID and in "
            "the set, which the RFC does not provide for, shows it: as with "
            "any element a record holds twice, rustflow gives the flow the "
            "later value. Set 1 is a source port, 2222. A record with the "
            "port 1111 and then the ID has 2222, and one with the ID and "
            "then the port has 1111. Likewise inside a set: set 10 is the "
            "destination port 80, set 20 is the port 443 and then set 10, "
            "set 30 is set 10 and then the port 443. A flow that names set "
            "20 has port 80, and one that names set 30 has 443.",
            [
                message(
                    [
                        *define(256, source_port, [[U(1, 8), U(2222, 2)]]),
                        templates(template(258, before), template(259, behind)),
                        data(258, names(before), [[U(1111, 2), U(1, 8), U(100, 4)]]),
                        data(259, names(behind), [[U(1, 8), U(1111, 2), U(200, 4)]]),
                    ]
                ),
                message(
                    [
                        *define(260, [(11, 2)], [[U(10, 8), U(80, 2)]]),
                        *define(261, port_then_set, [[U(20, 8), U(443, 2), U(10, 8)]]),
                        *define(262, set_then_port, [[U(30, 8), U(10, 8), U(443, 2)]]),
                        *plain,
                        data(
                            257,
                            names(named),
                            [[U(20, 8), U(300, 4)], [U(30, 8), U(400, 4)]],
                        ),
                    ],
                    sequence_number=3,
                ),
            ],
            flows=[
                {"src_port": 2222},
                {"src_port": 1111},
                {"dst_port": 80},
                {"dst_port": 443},
            ],
        )
    )

    out.append(
        case(
            "rfc5473_7_1_overlapping_sets",
            "RFC 5473 section 7.1 (robustness)",
            "The sets a record names must have no element in common. Sets 1 "
            "and 2 both hold a source port, 2222 and 3333: rustflow gives a "
            "flow the port of the set it names last. The record that names "
            "1 and then 2 has 3333, and the one that names 2 and then 1 has "
            "2222.",
            [
                message(
                    [
                        *define(
                            256,
                            source_port,
                            [[U(1, 8), U(2222, 2)], [U(2, 8), U(3333, 2)]],
                        ),
                        templates(template(258, pair)),
                        data(
                            258,
                            names(pair),
                            [
                                [U(1, 8), U(2, 8), U(300, 4)],
                                [U(2, 8), U(1, 8), U(400, 4)],
                            ],
                        ),
                    ]
                )
            ],
            flows=[{"src_port": 3333}, {"src_port": 2222}],
        )
    )
    return out
