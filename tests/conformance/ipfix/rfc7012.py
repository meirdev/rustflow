"""The IPFIX information model: RFC 7012."""

from case import Case, case

from packets.ipfix import (
    PEN,
    VARIABLE,
    data,
    message,
    names,
    short,
    template,
    templates,
)
from packets.values import HEX, IP, STR, U


def cases() -> list[Case]:
    out = []

    described = [(10, 4), (83, VARIABLE)]
    out.append(
        case(
            "rfc7012_3_1_14_string_characters",
            "RFC 7012 section 3.1.14; RFC 7011 section 6.1.6",
            "A string holds valid characters of the Unicode character "
            "set. A surrogate (U+D800, sent as ed a0 80) and a number "
            "past the last code point (U+110000, sent as f4 90 80 80) "
            "are not characters: such a value is reported as its octets. "
            "The record between them holds their nearest neighbours that "
            "are characters, U+D7FB and U+10FFFD, and is read as text.",
            [
                message(
                    [
                        templates(template(256, described)),
                        data(
                            256,
                            names(described),
                            [
                                [U(1, 4), short(HEX(b"\xed\xa0\x80"))],
                                [U(2, 4), short(STR("\ud7fb\U0010fffd"))],
                                [U(3, 4), short(HEX(b"\xf4\x90\x80\x80"))],
                            ],
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2", "3"]},
        )
    )

    reserved = [(0, 4), (8, 4)]
    out.append(
        case(
            "rfc7012_4_reserved_element_zero",
            "RFC 7012 section 4; RFC 7011 section 9",
            "Information Element 0 is reserved: the collector has no "
            "definition of it, so its value is reported as octets under "
            "its number, and the element after it is read.",
            [
                message(
                    [
                        templates(template(256, reserved)),
                        data(
                            256, names(reserved), [[HEX("01020304"), IP("192.0.2.1")]]
                        ),
                    ]
                )
            ],
            tshark={"cflow.srcaddr": ["192.0.2.1"]},
        )
    )

    enterprise_zero = [(0, 4, PEN), (8, 4)]
    out.append(
        case(
            "rfc7012_4_reserved_enterprise_element_zero",
            "RFC 7012 section 4; RFC 7011 section 9",
            "Identifier 0 is reserved among enterprise-specific elements "
            "too: element 0 of enterprise 32473 has no definition, so its "
            "value is reported as octets under its enterprise and number, "
            "and the element after it is read.",
            [
                message(
                    [
                        templates(template(256, enterprise_zero)),
                        data(
                            256,
                            names(enterprise_zero),
                            [[HEX("05060708"), IP("192.0.2.1")]],
                        ),
                    ]
                )
            ],
            tshark={"cflow.srcaddr": ["192.0.2.1"]},
        )
    )

    return out
