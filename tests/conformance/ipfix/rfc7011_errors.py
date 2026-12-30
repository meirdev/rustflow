"""What an IPFIX collector does with what it cannot read: RFC 7011
section 9."""

import dataclasses

from case import Case, case

from packets.ipfix import (
    PEN,
    V4,
    VARIABLE,
    a_set,
    after,
    data,
    long,
    message,
    names,
    options_data,
    options_template,
    options_templates,
    options_withdrawal,
    raw,
    short,
    template,
    templates,
    undecoded,
    v4_row,
)
from packets.values import HEX, IP, STR, U, record
from packets.wire import Datagram, u8, u16, u32


def section_9() -> list[Case]:
    out = []

    unknown = [
        (8, 4),
        (30000, 4),
        (9, 2, PEN),
        (30001, VARIABLE),
        (10, VARIABLE, PEN),
        (12, 4),
    ]
    out.append(
        case(
            "s9_unknown_information_elements",
            "RFC 7011 section 9",
            "Elements the collector does not understand, IANA's and "
            "enterprise-specific, of fixed and of variable length. Their "
            "identifiers are noted (printed by number) with their octets, "
            "and the elements around them are read as usual.",
            [
                message(
                    [
                        templates(template(256, unknown)),
                        data(
                            256,
                            names(unknown),
                            [
                                [
                                    IP("192.0.2.1"),
                                    HEX("deadbeef"),
                                    HEX("cafe"),
                                    short(HEX("010203")),
                                    long(HEX("aa" * 300)),
                                    IP("198.51.100.1"),
                                ],
                                [
                                    IP("192.0.2.2"),
                                    HEX("00000000"),
                                    HEX("0000"),
                                    short(HEX("")),
                                    short(HEX("ff")),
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

    good, good_text = message(
        [
            templates(template(256, V4)),
            data(256, names(V4), [v4_row("192.0.2.9", "198.51.100.9", 9, 900)]),
        ],
        sequence_number=9,
    )
    payload = good.payload
    out.append(
        case(
            "s9_1_malformed_message_header",
            "RFC 7011 section 9.1",
            "Malformed messages, which a collector must discard: a Length "
            "(15) shorter than a message header, a Length (0), a datagram "
            "cut inside the header, a message cut short of its Length, and "
            "reserved Version values (0, 11 and 0x0a00). The well-formed "
            "message after them is read.",
            [
                raw(payload[:2] + u16(15) + payload[4:]),
                raw(payload[:2] + u16(0) + payload[4:]),
                raw(payload[:15]),
                raw(payload[:-1]),
                raw(u16(0) + payload[2:]),
                raw(u16(11) + payload[2:]),
                raw(u16(0x0A00) + payload[2:]),
                (good, good_text),
            ],
            clean=False,
        )
    )

    def broken(tail: bytes, head: bytes = b"") -> tuple[Datagram, None]:
        """A message of a valid Template Set and Data Set after `head` and
        followed by `tail`, with a Length that covers it all."""
        body = head + templates(template(256, V4)).wire
        body += data(256, names(V4), [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]).wire
        body += tail
        return raw(
            u16(10) + u16(16 + len(body)) + u32(1_700_000_000) + u32(0) + u32(0) + body
        )

    row = record(names(V4), v4_row("192.0.2.2", "198.51.100.2", 2, 200)).wire
    out.append(
        case(
            "s9_1_malformed_set_length",
            "RFC 7011 section 9.1",
            "Messages with a nonsensical Set Length: a Set longer than its "
            "enclosing message, and Sets whose Length (0 and 3) is shorter "
            "than a Set header. Each message also holds a valid Template "
            "Set and Data Set before the broken Set; the RFC has the "
            "collector discard the message, not just the broken Set, so "
            "nothing of them is reported. The well-formed message after "
            "them is read.",
            [
                broken(u16(256) + u16(4 + len(row) + 1) + row),
                broken(u16(256) + u16(0) + row),
                broken(u16(256) + u16(3) + row),
                (good, good_text),
            ],
            clean=False,
        )
    )

    var = [(10, 4), (82, VARIABLE)]
    var_template = templates(template(257, var))
    whole_record = record(names(var), [U(1, 4), short(STR("eth0"))]).wire

    def overlong(length_octets: bytes) -> tuple[Datagram, None]:
        """A message whose second record's variable-length value claims
        more octets than its Set has left."""
        records = whole_record + U(2, 4).wire + length_octets + b"eth1"
        body = var_template.wire + a_set(257, records)
        return raw(
            u16(10) + u16(16 + len(body)) + u32(1_700_000_000) + u32(0) + u32(0) + body
        )

    ok, ok_text = message(
        [var_template, data(257, names(var), [[U(3, 4), short(STR("eth3"))]])],
        sequence_number=3,
    )
    out.append(
        case(
            "s9_1_malformed_variable_length",
            "RFC 7011 section 9.1",
            "Messages holding a variable-length value longer than its "
            "enclosing Set: a one-octet length of 5 with 4 octets left, "
            "and a three-octet length of 1000. The Template Set and the "
            "first record of each message are valid; the RFC has the "
            "collector discard the message. The well-formed message after "
            "them is read.",
            [overlong(u8(5)), overlong(u8(255) + u16(1000)), (ok, ok_text)],
            clean=False,
            deviation="rustflow keeps both messages, reporting the Data Set as "
            "undecoded octets, where RFC 7011 section 9.1 "
            "has the collector discard a message with such a length.",
        )
    )

    out.append(
        case(
            "s9_1_octets_after_the_last_set",
            "RFC 7011 sections 3.1 and 9.1 (robustness)",
            "Messages whose Length covers 1, 2 and 3 octets after the "
            "last Set, too few for a Set header. The RFC does not name "
            "this among the malformed messages; rustflow discards the "
            "message, its valid Template Set and Data Set included, so "
            "the Data Set of the next message finds no template. The "
            "well-formed message after it is read.",
            [
                broken(b"\0"),
                broken(b"\0\0"),
                broken(b"\0\0\0"),
                message([undecoded(256, row)]),
                (good, good_text),
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s9_1_withdrawal_of_a_reserved_template_id",
            "RFC 7011 sections 3.4.1, 8.1 and 9.1 (robustness)",
            "Template records of no fields whose Template ID is one that "
            "no template may have: the All Options Templates ID (3) in a "
            "Template Set, the All Templates ID (2) in an Options "
            "Template Set, and ID 100 in each. The RFC does not say what "
            "a collector makes of them; rustflow discards the message, "
            "the valid Template Set and Data Set after the record "
            "included, so the Data Set of the next message finds no "
            "template. The well-formed message after it is read.",
            [
                broken(b"", a_set(2, template(3, []).wire)),
                broken(b"", a_set(3, options_withdrawal(2).wire)),
                broken(b"", a_set(2, template(100, []).wire)),
                broken(b"", a_set(3, options_withdrawal(100).wire)),
                message([undecoded(256, row)]),
                (good, good_text),
            ],
            clean=False,
        )
    )

    first, first_text = message([templates(template(256, V4))])
    second, _ = message(
        [data(256, names(V4), [v4_row("192.0.2.1", "198.51.100.1", 1, 100)])]
    )
    out.append(
        case(
            "s9_1_two_messages_in_one_datagram",
            "RFC 7011 sections 3.1 and 10.3 (robustness)",
            "A datagram holding two messages one after the other: a "
            "Template Set, then a Data Set of it. The RFC does not say "
            "whether a datagram may hold more than one message; rustflow "
            "reads the first by its Length and leaves the rest of the "
            "datagram unread, so the flow of the second message is not "
            "reported. The template of the first is kept: the next "
            "datagram's data is decoded.",
            [
                (
                    dataclasses.replace(first, payload=first.payload + second.payload),
                    first_text,
                ),
                message(
                    [
                        data(
                            256,
                            names(V4),
                            [v4_row("192.0.2.2", "198.51.100.2", 2, 200)],
                        )
                    ],
                    sequence_number=1,
                ),
            ],
            # Wireshark reads one message of the datagram too.
            tshark={"cflow.srcaddr": ["192.0.2.2"]},
        )
    )

    rate_scope, rate = [(149, 4)], [(34, 4)]
    flow = data(256, names(V4), [v4_row("192.0.2.1", "198.51.100.1", 1, 100)])
    out.append(
        case(
            "s9_3_state_of_an_idle_session",
            "RFC 7011 section 9.3 (robustness)",
            "A collector may discard what it holds of a UDP session that "
            "has been idle for a time it can configure; rustflow keeps "
            "what an exporter's options records stated for 1800 seconds "
            "by default (`--template-timeout`), like its templates. An "
            "exporter states a sampling rate of 100 for its domain, and "
            "its flow has that rate. After 1801 seconds of silence it "
            "sends its template again, not the rate, with a flow: the "
            "flow has no sampling rate.",
            [
                message(
                    [
                        templates(template(256, V4)),
                        options_templates(options_template(257, rate_scope, rate)),
                    ],
                    domain=1,
                ),
                message(
                    [
                        options_data(
                            257, names(rate_scope + rate), [[U(1, 4), U(100, 4)]]
                        )
                    ],
                    domain=1,
                ),
                message([flow], sequence_number=1, domain=1),
                after(
                    1801,
                    message(
                        [templates(template(256, V4)), flow],
                        sequence_number=2,
                        domain=1,
                    ),
                ),
            ],
            flows=[{"sampling_rate": 100}, {"sampling_rate": None}],
            tshark={"cflow.sampling_interval": ["100"]},
        )
    )

    return out


def malformed_templates() -> list[Case]:
    """Messages whose template records do not hold together."""
    out = []

    good, good_text = message(
        [
            templates(template(300, V4)),
            data(300, names(V4), [v4_row("192.0.2.9", "198.51.100.9", 9, 900)]),
        ]
    )
    row = record(names(V4), v4_row("192.0.2.1", "198.51.100.1", 1, 100)).wire

    def message_of(body: bytes) -> tuple[Datagram, None]:
        return raw(
            u16(10) + u16(16 + len(body)) + u32(1_700_000_000) + u32(0) + u32(0) + body
        )

    out.append(
        case(
            "s9_1_templates_of_a_discarded_message",
            "RFC 7011 section 9.1",
            "A message holding Template 300 and then a Set whose Length (2) "
            "is shorter than a Set header is discarded whole, the template "
            "with it: the Data Set of template 300 in the next message is "
            "not decoded. Once a well-formed message brings the template, "
            "its data is.",
            [
                message_of(templates(template(300, V4)).wire + u16(256) + u16(2)),
                message([undecoded(300, row)]),
                (good, good_text),
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s9_1_template_record_overruns_set",
            "RFC 7011 sections 3.4.1, 3.4.2.2 and 9.1",
            "Template records that do not fit their Set: a Field Count of 5 "
            "with one field specifier, and an options template whose Scope "
            "Field Count (2) is above its Field Count (1). Each message is "
            "malformed and discarded; the well-formed message after them "
            "is read.",
            [
                message_of(a_set(2, u16(300) + u16(5) + u16(8) + u16(4))),
                message_of(a_set(3, u16(301) + u16(1) + u16(2) + u16(149) + u16(4))),
                (good, good_text),
            ],
            clean=False,
        )
    )

    return out


def cases() -> list[Case]:
    return [
        *section_9(),
        *malformed_templates(),
    ]
