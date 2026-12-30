"""The life of an IPFIX template: RFC 7011 section 8."""

from case import Case, case

from packets.ipfix import (
    V4,
    after,
    data,
    message,
    name,
    names,
    options_data,
    options_template,
    options_templates,
    options_withdrawal,
    template,
    templates,
    undecoded,
    v4_row,
)
from packets.values import IP, U, record


def cases() -> list[Case]:
    out = []
    wide = [(8, 4), (12, 4), (2, 8), (1, 8)]
    scope, options = [(141, 4)], [(41, 4)]
    option_keys = ["lineCardId", name((41,))]

    out.append(
        case(
            "s8_template_refresh",
            "RFC 7011 sections 8 and 8.4",
            "Over UDP an exporter sends its templates again and again. A "
            "template received again unchanged is not an error and changes "
            "nothing: data before and after it is read alike. The "
            "templates are sent alone, with data, and after data in the "
            "same message.",
            [
                message(
                    [
                        templates(template(256, V4)),
                        options_templates(options_template(257, scope, options)),
                    ]
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                        options_data(257, option_keys, [[U(1, 4), U(10, 4)]]),
                    ]
                ),
                message(
                    [
                        templates(template(256, V4)),
                        options_templates(options_template(257, scope, options)),
                    ],
                    sequence_number=2,
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.2", "198.51.100.2", 2, 200)],
                        ),
                        templates(template(256, V4)),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.3", "198.51.100.3", 3, 300)],
                        ),
                        options_data(257, option_keys, [[U(2, 4), U(20, 4)]]),
                    ],
                    sequence_number=2,
                ),
            ],
            tshark={
                "cflow.srcaddr": ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                "cflow.octets": ["100", "200", "300"],
            },
        )
    )

    out.append(
        case(
            "s8_1_template_withdrawal",
            "RFC 7011 sections 8.1 and 8.4",
            "Template withdrawals: of template 256, of options template "
            "257, of all templates (Template ID 2 in a Template Set) and "
            "of all options templates (Template ID 3 in an Options "
            "Template Set). Over UDP a collector must ignore them (section "
            "8.4), so the data after each withdrawal is still decoded by "
            "the templates sent before.",
            [
                message(
                    [
                        templates(template(256, V4)),
                        options_templates(options_template(257, scope, options)),
                    ]
                ),
                message([templates(template(256, []))]),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        )
                    ]
                ),
                message(
                    [options_templates(options_withdrawal(257))], sequence_number=1
                ),
                message(
                    [options_data(257, option_keys, [[U(1, 4), U(10, 4)]])],
                    sequence_number=1,
                ),
                message(
                    [
                        templates(template(2, [])),
                        options_templates(options_withdrawal(3)),
                    ],
                    sequence_number=2,
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.2", "198.51.100.2", 2, 200)],
                        ),
                        options_data(257, option_keys, [[U(2, 4), U(20, 4)]]),
                    ],
                    sequence_number=2,
                ),
            ],
            # Wireshark expects a scope field count in an options template
            # withdrawal, which has none (figure V), and calls it malformed.
            clean=False,
        )
    )

    out.append(
        case(
            "s8_4_template_id_reuse",
            "RFC 7011 sections 8.1 and 8.4",
            "Over UDP an exporter reuses a Template ID by exporting a new "
            "template for it. Template 256 is sent with a new definition, "
            "and later as an options template: data that follows is read "
            "by the latest definition.",
            [
                message(
                    [
                        templates(template(256, V4)),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(256, wide)),
                        data(
                            256,
                            names(wide),
                            [
                                [
                                    IP("192.0.2.2"),
                                    IP("198.51.100.2"),
                                    U(2**32 + 2, 8),
                                    U(2**40 + 200, 8),
                                ]
                            ],
                        ),
                    ],
                    sequence_number=1,
                ),
                message(
                    [
                        data(
                            256,
                            names(wide),
                            [[IP("192.0.2.3"), IP("198.51.100.3"), U(3, 8), U(300, 8)]],
                        )
                    ],
                    sequence_number=2,
                ),
                message(
                    [
                        options_templates(options_template(256, scope, options)),
                        options_data(256, option_keys, [[U(4, 4), U(40, 4)]]),
                    ],
                    sequence_number=3,
                ),
            ],
            # Wireshark keeps the first definition of a template it has
            # seen, so it cannot vouch for what follows the change.
            tshark={"cflow.srcaddr": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]},
        )
    )

    swapped = [(12, 4), (8, 4), (1, 4), (2, 4)]
    ports = [(4, 1), (7, 2), (11, 2)]
    out.append(
        case(
            "s8_template_id_scope",
            "RFC 7011 section 8",
            "Template IDs are unique per Transport Session and Observation "
            "Domain. Template 256 means one thing in domain 1 of exporter "
            "192.0.2.1, another in its domain 2, a third from exporter "
            "192.0.2.2 and a fourth from an exporter reached over IPv6; "
            "data of each is read by its own definition. Domain 3 never "
            "sent a template 256, so its data stays undecoded.",
            [
                message([templates(template(256, V4))], domain=1),
                message([templates(template(256, swapped))], domain=2),
                message([templates(template(256, ports))], domain=1, src="192.0.2.2"),
                message(
                    [templates(template(256, [(27, 16), (1, 4)]))],
                    domain=1,
                    src="2001:db8::2",
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.10", "198.51.100.10", 1, 2)],
                        )
                    ],
                    domain=1,
                ),
                message(
                    [
                        data(
                            256,
                            names(swapped),
                            [[IP("198.51.100.20"), IP("192.0.2.20"), U(3, 4), U(4, 4)]],
                        )
                    ],
                    domain=2,
                ),
                message(
                    [
                        data(
                            256,
                            names(ports),
                            [
                                [U(6, 1), U(1024, 2), U(443, 2)],
                                [U(17, 1), U(53, 2), U(5353, 2)],
                            ],
                            padding=b"\0\0",
                        )
                    ],
                    domain=1,
                    src="192.0.2.2",
                ),
                message(
                    [
                        data(
                            256,
                            ["sourceIPv6Address", "octetDeltaCount"],
                            [[IP("2001:db8:1::1"), U(600, 4)]],
                        )
                    ],
                    domain=1,
                    src="2001:db8::2",
                ),
                message([undecoded(256, bytes(range(16)))], domain=3),
            ],
            clean=False,
        )
    )

    row = record(names(V4), v4_row("192.0.2.1", "198.51.100.1", 1, 100)).wire
    out.append(
        case(
            "s8_data_before_template",
            "RFC 7011 sections 8 and 8.4",
            "Over UDP a template may be lost or arrive after its data. A "
            "message is printed as it was read, so the first two keep "
            "their Data Sets undecoded, as sent; once the templates "
            "arrive, data of the same templates is decoded.",
            [
                message([undecoded(256, row)]),
                message(
                    [undecoded(257, U(1, 4).wire + U(10, 4).wire)], sequence_number=1
                ),
                message(
                    [
                        templates(template(256, V4)),
                        options_templates(options_template(257, scope, options)),
                    ],
                    sequence_number=2,
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.2", "198.51.100.2", 2, 200)],
                        ),
                        options_data(257, option_keys, [[U(2, 4), U(20, 4)]]),
                    ],
                    sequence_number=2,
                ),
            ],
            clean=False,
        )
    )

    wide_row = [IP("192.0.2.2"), IP("198.51.100.2"), U(2**32 + 2, 8), U(2**40 + 200, 8)]
    swapped_row = [IP("198.51.100.3"), IP("192.0.2.3"), U(300, 4), U(3, 4)]
    out.append(
        case(
            "s8_1_withdrawals_in_one_set",
            "RFC 7011 sections 8.1 and 8.4",
            "Withdrawals in the shapes section 8.1 allows, each ignored "
            "over UDP (section 8.4). Two in one Template Set, padded with "
            "4 zero octets: the padding is not a record. Withdrawals of "
            "template 999 and options template 998, which were never "
            "sent. Then, in one Template Set, an All Templates Withdrawal, "
            "a withdrawal of template 256 and a new definition of it, and "
            "in one Options Template Set a withdrawal of 258, an All "
            "Options Templates Withdrawal and a new options template 259. "
            "Data after each is read by the templates sent before, and by "
            "the new ones.",
            [
                message(
                    [
                        templates(template(256, V4), template(257, swapped)),
                        options_templates(options_template(258, scope, options)),
                    ]
                ),
                message(
                    [templates(template(256, []), template(257, []), padding=b"\0" * 4)]
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                        data(257, names(swapped), [swapped_row]),
                    ]
                ),
                message(
                    [
                        templates(template(999, [])),
                        options_templates(options_withdrawal(998)),
                    ],
                    sequence_number=2,
                ),
                message(
                    [
                        templates(
                            template(2, []), template(256, []), template(256, wide)
                        ),
                        options_templates(
                            options_withdrawal(258),
                            options_withdrawal(3),
                            options_template(259, scope, options),
                        ),
                    ],
                    sequence_number=2,
                ),
                message(
                    [
                        data(256, names(wide), [wide_row]),
                        data(257, names(swapped), [swapped_row]),
                        options_data(258, option_keys, [[U(1, 4), U(10, 4)]]),
                        options_data(259, option_keys, [[U(2, 4), U(20, 4)]]),
                    ],
                    sequence_number=2,
                ),
            ],
            # Wireshark expects a scope field count in an options template
            # withdrawal, which has none (figure V), and calls it malformed.
            clean=False,
        )
    )

    out.append(
        case(
            "s8_1_actions_in_message_order",
            "RFC 7011 sections 8.1 and 8.2",
            "Templates take effect in the order they appear in a message. "
            "One message defines template 256, sends a Data Set of it, "
            "defines it anew and sends a Data Set of that: each Data Set "
            "is read by the definition before it. In another domain a "
            "Data Set comes before its template in the message, which an "
            "exporter must not send (section 8.2): it stays undecoded, "
            "and the Data Set after the template is read.",
            [
                message(
                    [
                        templates(template(256, V4)),
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                        ),
                        templates(template(256, wide)),
                        data(256, names(wide), [wide_row]),
                    ]
                ),
                message(
                    [
                        undecoded(300, row),
                        templates(template(300, V4)),
                        data(
                            300,
                            names(V4),
                            [v4_row("192.0.2.4", "198.51.100.4", 4, 400)],
                        ),
                    ],
                    domain=9,
                ),
            ],
            # Wireshark keeps the first definition of a template it has
            # seen, so it cannot vouch for the counters after the change,
            # and it has no template yet for the early Data Set.
            tshark={"cflow.srcaddr": ["192.0.2.1", "192.0.2.2", "192.0.2.4"]},
            clean=False,
        )
    )

    out.append(
        case(
            "s8_4_template_refresh_extends_lifetime",
            "RFC 7011 section 8.4",
            "A template the exporter sends again within its lifetime "
            "lives on from then; rustflow's lifetime is 1800 seconds by "
            "default. Template 256 is sent, and again 1200 seconds later: "
            "data 2400 seconds after the first is decoded. A new "
            "definition 1500 seconds after the refresh replaces it and "
            "starts a lifetime of its own: data 1500 seconds later is "
            "read by it, and data 600 seconds after that, 2100 after the "
            "template, is left undecoded.",
            [
                message([templates(template(256, V4))]),
                after(1200, message([templates(template(256, V4))])),
                after(
                    1200,
                    message(
                        [
                            data(
                                256,
                                names(V4),
                                [v4_row("192.0.2.1", "198.51.100.1", 1, 100)],
                            )
                        ]
                    ),
                ),
                after(
                    300, message([templates(template(256, wide))], sequence_number=1)
                ),
                after(
                    1500,
                    message([data(256, names(wide), [wide_row])], sequence_number=1),
                ),
                after(
                    600,
                    message(
                        [undecoded(256, record(names(wide), wide_row).wire)],
                        sequence_number=2,
                    ),
                ),
            ],
            # Wireshark keeps the first definition of a template it has
            # seen and never lets one expire, so it reads the last Data
            # Set too and cannot vouch for the counters after the change.
            tshark={"cflow.srcaddr": ["192.0.2.1", "192.0.2.2", "192.0.2.2"]},
        )
    )

    return out
