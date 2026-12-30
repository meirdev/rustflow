"""The text form of values: RFC 7373."""

import struct

from case import Case, case

from packets.ipfix import (
    PEN,
    VARIABLE,
    data,
    message,
    names,
    ntp,
    options_data,
    options_template,
    options_templates,
    short,
    template,
    templates,
)
from packets.values import F64, STR, U
from packets.wire import Pair


def cases() -> list[Case]:
    out = []

    probability = [(311, 8)]
    single = [(311, 4)]
    special = [
        (float("nan"), "NaN"),
        (float("inf"), "+inf"),
        (float("-inf"), "-inf"),
    ]
    out.append(
        case(
            "rfc7373_4_4_float_values",
            "RFC 7373 section 4.4; RFC 7011 sections 6.1.3 and 6.2",
            "Floats JSON has no number for are printed as RFC 7373 writes "
            'them: "NaN", "+inf" and "-inf", as float64 and as '
            "float64 sent in 4 octets. The extremes JSON can hold are "
            "numbers: -0, 1e300 and the smallest subnormal, 5e-324.",
            [
                message(
                    [
                        templates(template(256, probability), template(257, single)),
                        data(
                            256,
                            names(probability),
                            [
                                [Pair(struct.pack(">d", value), text)]
                                for value, text in special
                            ]
                            + [[F64(-0.0)], [F64(1e300)], [F64(5e-324)]],
                        ),
                        data(
                            257,
                            names(single),
                            [
                                [Pair(struct.pack(">f", value), text)]
                                for value, text in special
                            ],
                        ),
                    ]
                )
            ],
        )
    )

    FLOAT32 = 9
    QUANTITY = 1
    type_scope = [(303, 2), (346, 4)]
    type_options = [(339, 1), (344, 1)]
    measured = [(5, 4, PEN)]
    doubled = [(311, 8)]
    out.append(
        case(
            "rfc7373_4_4_float32_and_signed_nan",
            "RFC 7373 section 4.4; RFC 7011 section 6.1.3",
            'The special strings "NaN", "+inf" and "-inf" in a float32 '
            "element, which an RFC 5610 type record describes since the "
            'IANA registry has none. Every not-a-number is "NaN", '
            "whatever its sign bit and payload: ff c0 00 01 as float32 "
            "and ff f8 00 00 00 00 00 01 as float64.",
            [
                message(
                    [
                        options_templates(
                            options_template(256, type_scope, type_options),
                            padding=b"\0\0",
                        ),
                        options_data(
                            256,
                            names(type_scope + type_options),
                            [[U(5, 2), U(PEN, 4), U(FLOAT32, 1), U(QUANTITY, 1)]],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, measured), template(258, doubled)),
                        data(
                            257,
                            names(measured),
                            [
                                [Pair(bytes.fromhex("7fc00000"), "NaN")],
                                [Pair(bytes.fromhex("ffc00001"), "NaN")],
                                [Pair(bytes.fromhex("7f800000"), "+inf")],
                                [Pair(bytes.fromhex("ff800000"), "-inf")],
                            ],
                        ),
                        data(
                            258,
                            names(doubled),
                            [[Pair(bytes.fromhex("fff8000000000001"), "NaN")]],
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
        )
    )

    named = [(82, VARIABLE), (10, 4)]
    strings = [
        'quote " backslash \\ slash /',
        "tab\there",
        "line\nfeed and\rreturn",
        "nul\0inside",
        "\x01\x1f\x7f",
        "\u2028\U0001f600",
        'comma, "quotes" and\na line feed',
        "",
    ]
    out.append(
        case(
            "rfc7373_4_7_string_escaping",
            "RFC 7373 section 4.7",
            "A string holding characters the enclosing context reserves "
            "must be escaped by that context's rules: for JSON a quote, "
            "a backslash and the control characters, NUL among them. "
            "Each string must read back from the output as it was sent; "
            "DEL, a line separator and a character outside the basic "
            "plane need no escape, and the empty string is itself.",
            [
                message(
                    [
                        templates(template(256, named)),
                        data(
                            256,
                            names(named),
                            [
                                [short(STR(string)), U(i, 4)]
                                for i, string in enumerate(strings, 1)
                            ],
                            padding=b"\0\0",
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": [str(i) for i in range(1, 9)]},
        )
    )

    precise = [(154, 8), (156, 8), (10, 4)]
    out.append(
        case(
            "rfc7373_4_8_last_fraction_before_1970",
            "RFC 7373 section 4.8; RFC 7011 sections 6.1.9 and 6.1.10",
            "The second before 1970 with every bit of the NTP fraction "
            "set, as dateTimeMicroseconds and as dateTimeNanoseconds: "
            "the last microsecond and the last nanosecond of 1969, with "
            "six and nine fraction digits. The fraction is cut to the "
            "digits its type has and never carried into the next second.",
            [
                message(
                    [
                        templates(template(256, precise)),
                        data(
                            256,
                            names(precise),
                            [
                                [
                                    ntp(-1, 0xFFFF_FFFF, "1969-12-31T23:59:59.999999"),
                                    ntp(
                                        -1,
                                        0xFFFF_FFFF,
                                        "1969-12-31T23:59:59.999999999",
                                    ),
                                    U(1, 4),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1"]},
        )
    )

    def v6(fields: str, text: str) -> Pair:
        """An IPv6 address as its eight fields in full, and its text."""
        return Pair(bytes.fromhex(fields.replace(":", "")), text)

    source = [(27, 16), (10, 4)]
    shortened = [
        v6("2001:0db8:0000:0001:0001:0001:0001:0001", "2001:db8:0:1:1:1:1:1"),
        v6("2001:0000:0000:0001:0000:0000:0000:0001", "2001:0:0:1::1"),
        v6("2001:0db8:0000:0000:0001:0000:0000:0001", "2001:db8::1:0:0:1"),
        v6(
            "2001:0DB8:ABCD:EF01:2345:6789:ABCD:EF01",
            "2001:db8:abcd:ef01:2345:6789:abcd:ef01",
        ),
        v6("0000:0000:0000:0000:0000:0000:0000:0000", "::"),
        v6("0000:0000:0000:0000:0000:0000:0000:0001", "::1"),
        v6("0001:0000:0000:0000:0000:0000:0000:0000", "1::"),
        v6("0000:0000:0000:0000:0000:0000:0000:1000", "::1000"),
        v6("0000:0001:0000:0001:0000:0001:0000:0001", "0:1:0:1:0:1:0:1"),
        v6("fe80:0000:0000:0000:0000:0000:0a00:0001", "fe80::a00:1"),
    ]
    out.append(
        case(
            "rfc7373_4_10_ipv6_address_text",
            "RFC 7373 section 4.10; RFC 5952 section 4",
            "An IPv6 address is written as RFC 5952 section 4 has it: no "
            'leading zeros in a field, "::" for the longest run of zero '
            "fields and for the first of two runs of one length, never "
            "for a single zero field, and lower-case digits. Ten "
            "addresses, among them the unspecified address, a run at "
            "either end and one with no two zero fields together.",
            [
                message(
                    [
                        templates(template(256, source)),
                        data(
                            256,
                            names(source),
                            [
                                [address, U(i, 4)]
                                for i, address in enumerate(shortened, 1)
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.srcaddrv6": [address.text for address in shortened],
                "cflow.inputint": [str(i) for i in range(1, 11)],
            },
        )
    )

    embedded = [
        v6("0000:0000:0000:0000:0000:ffff:c000:0201", "::ffff:192.0.2.1"),
        v6("0000:0000:0000:0000:0000:0000:c000:0201", "::c000:201"),
        v6("0064:ff9b:0000:0000:0000:0000:c000:0221", "64:ff9b::c000:221"),
    ]
    out.append(
        case(
            "rfc7373_4_10_ipv4_in_ipv6_address",
            "RFC 7373 section 4.10; RFC 5952 section 5 (robustness)",
            "The last 32 bits of an IPv6 address may be written as an "
            "IPv4 address, which RFC 5952 recommends where a well-known "
            "prefix shows that they are one and RFC 7373 leaves open. "
            "rustflow writes them so for an IPv4-mapped address "
            "(::ffff:0:0/96) only: an IPv4-compatible address and one of "
            "the 64:ff9b::/96 prefix are in hexadecimal throughout.",
            [
                message(
                    [
                        templates(template(256, source)),
                        data(
                            256,
                            names(source),
                            [
                                [address, U(i, 4)]
                                for i, address in enumerate(embedded, 1)
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2", "3"]},
        )
    )

    return out
