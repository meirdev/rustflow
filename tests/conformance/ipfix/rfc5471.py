"""RFC 5471, the guidelines for testing IPFIX: the Collecting Process
tests its other cases do not already cover."""

from case import Case, case

from packets.ipfix import (
    V4,
    VARIABLE,
    a_set,
    after,
    data,
    message,
    names,
    raw,
    short,
    template,
    templates,
    undecoded,
    v4_row,
)
from packets.values import HEX, IP, STR, U, record
from packets.wire import u16, u32


def cases() -> list[Case]:
    out = []

    four, three = [(195, 1), (210, 3)], [(195, 1), (210, 2)]
    aligned = [(82, VARIABLE), (210, VARIABLE), (10, 4)]
    out.append(
        case(
            "rfc5471_3_2_4_record_padding",
            "RFC 5471 section 3.2.4; RFC 7011 sections 3.3.1 and 7",
            "Padding inside records, with paddingOctets (210): records of "
            "the template of figure 2, a one-octet ipDiffServCodePoint "
            "padded to 4 octets; records padded to 3 octets, which the Set "
            "pads to a 4-octet boundary; and a variable-length "
            "paddingOctets that aligns the field after an interfaceName to "
            "4 octets. The padding is read as the field it is, not as "
            "another record.",
            [
                message(
                    [
                        templates(
                            template(256, four),
                            template(257, three),
                            template(258, aligned),
                        ),
                        data(
                            256,
                            names(four),
                            [[U(1, 1), HEX("000000")], [U(2, 1), HEX("000000")]],
                        ),
                        data(
                            257,
                            names(three),
                            [[U(3, 1), HEX("0000")], [U(4, 1), HEX("0000")]],
                            padding=b"\0\0",
                        ),
                        data(
                            258,
                            names(aligned),
                            [
                                [short(STR("eth0")), short(HEX("0000")), U(5, 4)],
                                [short(STR("eth10")), short(HEX("00")), U(6, 4)],
                            ],
                        ),
                    ]
                )
            ],
        )
    )

    good, good_text = message(
        [
            templates(template(300, V4)),
            data(300, names(V4), [v4_row("192.0.2.9", "198.51.100.9", 9, 900)]),
        ]
    )
    # Figure 6: an Options Template Set whose record has a Field Count of
    # 1 and a Scope Field Count of 0.
    unscoped = u16(10) + u16(30) + u32(1_700_000_000) + u32(0) + u32(0x3333_4444)
    unscoped += a_set(3, u16(257) + u16(1) + u16(0) + u16(8) + u16(4))
    out.append(
        case(
            "rfc5471_3_6_4_options_template_without_scope",
            "RFC 5471 sections 3.4.1 and 3.6.4; RFC 7011 sections 3.4.2.2 and 9.1",
            "The options template of figure 6: a Scope Field Count of 0, "
            "which must not be. The message is discarded, the template "
            "with it, so the Data Set of template 257 in the next message "
            "is not decoded; the well-formed message after them is read.",
            [
                raw(unscoped),
                message([undecoded(257, IP("192.0.2.1").wire)], domain=0x3333_4444),
                (good, good_text),
            ],
            clean=False,
        )
    )

    # 65535 octets of IPv4 less its header (20), the UDP header (8), the
    # message header (16), the Set header (4) and the template record
    # header (4) leave room for 16370 field specifiers of 4 octets.
    widest = [(143, 4)] * 16370
    out.append(
        case(
            "rfc5471_3_5_3_largest_template",
            "RFC 5471 section 3.5.3; RFC 7011 section 3.4.1",
            "The largest template a UDP datagram over IPv4 holds: 16370 "
            "fields, in a message of 65504 octets. The data record of it, "
            "65480 octets, comes in the next message, each field a "
            "different value, so a field read at the wrong offset shows.",
            [
                message([templates(template(256, widest))]),
                message(
                    [data(256, names(widest), [[U(n, 4) for n in range(1, 16371)]])]
                ),
            ],
            tshark={"cflow.template_field_count": ["16370"]},
            # Wireshark does not use a template of more fields than a
            # preference allows, and calls its data malformed.
            clean=False,
        )
    )

    row = v4_row("192.0.2.1", "198.51.100.1", 1, 100)
    out.append(
        case(
            "rfc5471_3_6_8_3_2_template_lifetime",
            "RFC 5471 section 3.6.8.3.2; RFC 7011 section 8.4",
            "Over UDP a template lives until its lifetime passes without the "
            "exporter sending it again; the lifetime is the collector's to "
            "configure, and rustflow's is 1800 seconds by default "
            "(`--template-timeout`). Data 1799 seconds after the template "
            "is decoded. Data does not refresh the template, so a minute "
            "later its data is left undecoded. The template sent again "
            "and its data are read.",
            [
                message([templates(template(256, V4)), data(256, names(V4), [row])]),
                after(1799, message([data(256, names(V4), [row])], sequence_number=1)),
                after(
                    61,
                    message(
                        [undecoded(256, record(names(V4), row).wire)], sequence_number=2
                    ),
                ),
                message(
                    [templates(template(256, V4)), data(256, names(V4), [row])],
                    sequence_number=3,
                ),
            ],
        )
    )

    return out
