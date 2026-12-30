"""What IPFIX records say and how their values are encoded: RFC 7011
sections 4 to 7."""

from datetime import UTC, datetime

from case import NS, Case, case

from packets.ipfix import (
    PEN,
    VARIABLE,
    data,
    long,
    message,
    name,
    names,
    ntp,
    options_data,
    options_template,
    options_templates,
    short,
    template,
    templates,
)
from packets.values import F32, F64, HEX, IP, MAC, STR, S, U
from packets.wire import Pair, u32


def section_4_and_5() -> list[Case]:
    statistics = options_template(
        256, [(149, 4), (143, 4)], [(41, 8), (42, 8), (40, 8)]
    )
    reliability = options_template(
        257, [(149, 4), (143, 4)], [(164, 8), (165, 8), (322, 4), (322, 4)]
    )
    exporting = options_template(
        258, [(130, 4)], [(166, 8), (167, 8), (168, 8), (323, 8), (323, 8)]
    )
    flow_keys = options_template(259, [(145, 2)], [(173, 8)])
    delta = [(8, 4), (158, 4), (159, 4), (150, 4), (151, 4)]
    only_delta = delta[:3]
    return [
        case(
            "s4_reporting_options_templates",
            "RFC 7011 sections 4.1 to 4.4",
            "The four options templates the RFC specifies and a record of "
            "each: Metering Process Statistics (4.1), Metering Process "
            "Reliability Statistics (4.2), Exporting Process Reliability "
            "Statistics (4.3) and Flow Keys (4.4). Those of 4.2 and 4.3 "
            "hold the same timestamp element twice, for the first and the "
            "last time; both values are reported, in template order.",
            [
                message(
                    [options_templates(statistics, reliability, exporting, flow_keys)]
                ),
                message(
                    [
                        options_data(
                            256,
                            [
                                "observationDomainId",
                                "meteringProcessId",
                                name((41,)),
                                name((42,)),
                                name((40,)),
                            ],
                            [[U(0, 4), U(7, 4), U(1234, 8), U(567890, 8), U(2**33, 8)]],
                        ),
                        options_data(
                            257,
                            [
                                "observationDomainId",
                                "meteringProcessId",
                                name((164,)),
                                name((165,)),
                                name((322,)),
                                name((322,)),
                            ],
                            [
                                [
                                    U(0, 4),
                                    U(7, 4),
                                    U(12, 8),
                                    U(3456, 8),
                                    Pair(u32(1_700_000_000), "2023-11-14T22:13:20"),
                                    Pair(u32(1_700_000_060), "2023-11-14T22:14:20"),
                                ]
                            ],
                        ),
                        options_data(
                            258,
                            [
                                "exporterIPv4Address",
                                name((166,)),
                                name((167,)),
                                name((168,)),
                                name((323,)),
                                name((323,)),
                            ],
                            [
                                [
                                    IP("192.0.2.1"),
                                    U(3, 8),
                                    U(40, 8),
                                    U(5000, 8),
                                    Pair(
                                        (1_700_000_000_250).to_bytes(8, "big"),
                                        "2023-11-14T22:13:20.250",
                                    ),
                                    Pair(
                                        (1_700_000_001_750).to_bytes(8, "big"),
                                        "2023-11-14T22:13:21.750",
                                    ),
                                ]
                            ],
                        ),
                        # Fields 0, 1 and 3 of template 256 are flow keys.
                        options_data(
                            259,
                            ["templateId", name((173,))],
                            [[U(256, 2), U(0b1011, 8)]],
                            padding=b"\0\0",
                        ),
                    ]
                ),
            ],
            # The fifth is the templateId element of the flow keys record.
            tshark={"cflow.template_id": ["256", "257", "258", "259", "256"]},
        ),
        case(
            "s5_timing",
            "RFC 7011 sections 5.1 and 5.2",
            "Export Time is seconds since the UNIX epoch in 32 bits, as "
            "dateTimeSeconds values are. Flow times given as microsecond "
            "offsets from the Export Time (flowStartDeltaMicroseconds and "
            "flowEndDeltaMicroseconds) are unsigned 32-bit integers, up to "
            "about 71 minutes. dateTimeSeconds at the two ends of its "
            "range: the epoch, and one second before it wraps on 7 "
            "February 2106 at 06:28:16.",
            [
                message(
                    [
                        templates(template(256, delta)),
                        data(
                            256,
                            names(delta),
                            [
                                [
                                    IP("192.0.2.1"),
                                    U(5_000_000, 4),
                                    U(1, 4),
                                    Pair(u32(1_699_999_995), "2023-11-14T22:13:15"),
                                    Pair(u32(1_700_000_000), "2023-11-14T22:13:20"),
                                ],
                                [
                                    IP("192.0.2.2"),
                                    U(2**32 - 1, 4),
                                    U(0, 4),
                                    Pair(u32(0), "1970-01-01T00:00:00"),
                                    Pair(u32(2**32 - 1), "2106-02-07T06:28:15"),
                                ],
                            ],
                        ),
                    ],
                    export_time=1_700_000_000,
                ),
                message(
                    [
                        data(
                            256,
                            names(delta),
                            [
                                [
                                    IP("192.0.2.3"),
                                    U(0, 4),
                                    U(0, 4),
                                    Pair(u32(951_782_400), "2000-02-29T00:00:00"),
                                    Pair(u32(951_868_799), "2000-02-29T23:59:59"),
                                ]
                            ],
                        )
                    ],
                    export_time=2**32 - 1,
                    sequence_number=2,
                ),
            ],
            flows=[
                {
                    "time_flow_start_ns": (1_700_000_000 - 5) * NS,
                    "time_flow_end_ns": 1_700_000_000 * NS,
                },
                # The seconds come after the offsets in the record and so
                # replace them. The highest is nearest the export as the
                # second before the epoch.
                {"time_flow_start_ns": 0, "time_flow_end_ns": -1 * NS},
                {
                    "time_flow_start_ns": (2**32 + 951_782_400) * NS,
                    "time_flow_end_ns": (2**32 + 951_868_799) * NS,
                },
            ],
            tshark={"cflow.srcaddr": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]},
        ),
        case(
            "s5_1_delta_microseconds_only",
            "RFC 7011 section 5.1",
            "Flow times given only as flowStartDeltaMicroseconds and "
            "flowEndDeltaMicroseconds, negative offsets from the Export "
            "Time of their message, here 1700000000. A flow that started "
            "5 seconds and ended 1 microsecond before it, and one that "
            "started 4294967295 microseconds before it, the most the "
            "elements hold, and ended at it: the flow's times are the "
            "Export Time less the offsets.",
            [
                message(
                    [
                        templates(template(256, only_delta)),
                        data(
                            256,
                            names(only_delta),
                            [
                                [IP("192.0.2.1"), U(5_000_000, 4), U(1, 4)],
                                [IP("192.0.2.2"), U(2**32 - 1, 4), U(0, 4)],
                            ],
                        ),
                    ],
                    export_time=1_700_000_000,
                )
            ],
            flows=[
                {
                    "time_flow_start_ns": (1_700_000_000 - 5) * NS,
                    "time_flow_end_ns": 1_700_000_000 * NS - 1000,
                },
                {
                    "time_flow_start_ns": 1_700_000_000 * NS - (2**32 - 1) * 1000,
                    "time_flow_end_ns": 1_700_000_000 * NS,
                },
            ],
            tshark={"cflow.srcaddr": ["192.0.2.1", "192.0.2.2"]},
        ),
    ]


def section_6() -> list[Case]:
    out = []

    typed = [
        (4, 1),
        (7, 2),
        (10, 4),
        (1, 8),
        (434, 4),
        (56, 6),
        (8, 4),
        (27, 16),
        (311, 8),
        (276, 1),
        (82, 4),
        (90, 8),
        (150, 4),
        (152, 8),
        (154, 8),
        (156, 8),
    ]
    rows = [
        [
            U(6, 1),
            U(443, 2),
            U(70000, 4),
            U(2**40 + 5, 8),
            S(-5, 4),
            MAC("02:00:00:00:00:aa"),
            IP("192.0.2.1"),
            IP("2001:db8::1"),
            F64(0.5),
            Pair(b"\x01", True),
            STR("eth0"),
            HEX("0000fde800000064"),
            Pair(u32(1_700_000_000), "2023-11-14T22:13:20"),
            # RFC 7373 section 4.8's example.
            Pair((1_352_140_261_135).to_bytes(8, "big"), "2012-11-05T18:31:01.135"),
            ntp(1_700_000_000, 0x8000_0000, "2023-11-14T22:13:20.500000"),
            ntp(1_700_000_000, 0x4000_0000, "2023-11-14T22:13:20.250000000"),
        ],
        [
            U(255, 1),
            U(65535, 2),
            U(2**32 - 1, 4),
            U(2**64 - 1, 8),
            S(-(2**31), 4),
            MAC("ff:ff:ff:ff:ff:ff"),
            IP("255.255.255.255"),
            IP("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            F64(-2.5),
            Pair(b"\x02", False),
            STR("lo00"),
            HEX("ffffffffffffffff"),
            Pair(u32(0), "1970-01-01T00:00:00"),
            Pair((0).to_bytes(8, "big"), "1970-01-01T00:00:00.000"),
            # The bottom 11 bits of a microsecond fraction are ignored.
            ntp(1_700_000_000, 0x8000_07FF, "2023-11-14T22:13:20.500000"),
            ntp(1_700_000_000, 0, "2023-11-14T22:13:20.000000000"),
        ],
        [
            U(0, 1),
            U(0, 2),
            U(0, 4),
            U(0, 8),
            S(2**31 - 1, 4),
            MAC("00:00:00:00:00:00"),
            IP("0.0.0.0"),
            IP("::"),
            F64(0.0),
            Pair(b"\x01", True),
            STR("éab"),
            HEX("0000000000000000"),
            Pair(u32(951_782_400), "2000-02-29T00:00:00"),
            Pair((951_782_400_999).to_bytes(8, "big"), "2000-02-29T00:00:00.999"),
            ntp(951_782_400, 0xC000_0000, "2000-02-29T00:00:00.750000"),
            ntp(951_782_400, 0x2000_0000, "2000-02-29T00:00:00.125000000"),
        ],
    ]
    out.append(
        case(
            "s6_1_data_type_encodings",
            "RFC 7011 sections 6.1.1 to 6.1.10",
            "A value of every abstract data type the IANA registry uses, at "
            "its full size: unsigned8, 16, 32 and 64, signed32 (two's "
            "complement), macAddress, ipv4Address, ipv6Address, float64 "
            "(IEEE binary64), boolean (1 true, 2 false), string (UTF-8, "
            "one with a two-octet character), octetArray, and the four "
            "dateTime types: seconds and milliseconds since the UNIX "
            "epoch, and NTP timestamps for micro- and nanoseconds. Three "
            "records: ordinary values, the highest values, and the lowest.",
            [message([templates(template(256, typed)), data(256, names(typed), rows)])],
            tshark={
                "cflow.protocol": ["6", "255", "0"],
                "cflow.srcport": ["443", "65535", "0"],
                "cflow.octets": [str(2**40 + 5), str(2**64 - 1), "0"],
                "cflow.srcmac": [
                    "02:00:00:00:00:aa",
                    "ff:ff:ff:ff:ff:ff",
                    "00:00:00:00:00:00",
                ],
                "cflow.srcaddr": ["192.0.2.1", "255.255.255.255", "0.0.0.0"],
                "cflow.srcaddrv6": [
                    "2001:db8::1",
                    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                    "::",
                ],
                "cflow.sampling_probability": ["0.5", "-2.5", "0"],
            },
        )
    )

    def micros(micro: int, fraction: int) -> Pair:
        return ntp(1_700_000_000, fraction, f"2023-11-14T22:13:20.{micro:06}")

    span = [(154, 8), (155, 8)]
    exact = 123_456 * 2**32 // 10**6
    out.append(
        case(
            "s6_1_9_microsecond_fraction",
            "RFC 7011 section 6.1.9",
            "A dateTimeMicroseconds is an NTP timestamp whose fraction "
            "counts 2^-32 seconds, and the bottom 11 bits of the fraction "
            "must be ignored. Each record holds one microsecond written "
            "two ways, which must read the same: with the ignored bits "
            "clear and set, with the fraction cut and rounded up to a "
            "whole unit, and with the ignored bits cut off a fraction "
            "that used them. The last record is the highest fraction, "
            "which is the last microsecond of its second.",
            [
                message(
                    [
                        templates(template(256, span)),
                        data(
                            256,
                            names(span),
                            [
                                [micros(1, 0x1000), micros(1, 0x17FF)],
                                [micros(123_456, exact), micros(123_456, exact + 1)],
                                [
                                    micros(123_456, exact),
                                    micros(123_456, exact & ~0x7FF),
                                ],
                                [
                                    micros(500_000, 0x8000_07FF),
                                    micros(999_999, 0xFFFF_FFFF),
                                ],
                            ],
                        ),
                    ]
                )
            ],
        )
    )

    text = [(10, 4), (82, 4), (83, VARIABLE), (14, 4)]
    out.append(
        case(
            "s6_1_6_ill_formed_utf8",
            "RFC 7011 section 6.1.6",
            "String values that are not well-formed UTF-8 (a lone "
            "continuation octet, an overlong encoding, a truncated "
            "sequence): the collector should detect such values. They are "
            "not read as text but reported as their octets, in "
            "hexadecimal, and the record's other fields are kept; the "
            "record between them, with well-formed strings, is whole.",
            [
                message(
                    [
                        templates(template(256, text)),
                        data(
                            256,
                            names(text),
                            [
                                [
                                    U(1, 4),
                                    HEX(b"ab\x80c"),
                                    short(HEX(b"\xc0\xaf")),
                                    U(11, 4),
                                ],
                                [
                                    U(2, 4),
                                    STR("eth1"),
                                    short(STR("café → 東京")),
                                    U(12, 4),
                                ],
                                [
                                    U(3, 4),
                                    STR("eth2"),
                                    short(HEX(b"abc\xe6\x9d")),
                                    U(13, 4),
                                ],
                            ],
                            padding=b"\0",
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.inputint": ["1", "2", "3"],
                "cflow.outputint": ["11", "12", "13"],
            },
        )
    )

    reduced = [
        (1, 1),
        (2, 2),
        (3, 3),
        (85, 4),
        (86, 5),
        (40, 6),
        (41, 7),
        (42, 8),
        (10, 1),
        (14, 2),
        (16, 3),
        (7, 1),
        (434, 1),
        (434, 2),
        (434, 3),
        (311, 4),
    ]
    out.append(
        case(
            "s6_2_reduced_size_encoding",
            "RFC 7011 section 6.2",
            "Integers and floats sent in fewer octets than their type "
            "implies. unsigned64 elements in 1, 2, 3, 4, 5, 6, 7 and 8 "
            "octets; unsigned32 in 1, 2 and 3; unsigned16 in 1; signed32 "
            "in 1, 2 and 3, where the sign must be preserved; float64 as "
            "float32. Three records: the highest value of each size (the "
            "lowest for the signed ones), the highest positive signed "
            "values, and ordinary values.",
            [
                message(
                    [
                        templates(template(256, reduced)),
                        data(
                            256,
                            names(reduced),
                            [
                                [
                                    U(2**8 - 1, 1),
                                    U(2**16 - 1, 2),
                                    U(2**24 - 1, 3),
                                    U(2**32 - 1, 4),
                                    U(2**40 - 1, 5),
                                    U(2**48 - 1, 6),
                                    U(2**56 - 1, 7),
                                    U(2**64 - 1, 8),
                                    U(255, 1),
                                    U(65535, 2),
                                    U(2**24 - 1, 3),
                                    U(255, 1),
                                    S(-128, 1),
                                    S(-32768, 2),
                                    S(-(2**23), 3),
                                    F32(1.5),
                                ],
                                [
                                    U(1, 1),
                                    U(1, 2),
                                    U(1, 3),
                                    U(1, 4),
                                    U(1, 5),
                                    U(1, 6),
                                    U(1, 7),
                                    U(1, 8),
                                    U(1, 1),
                                    U(1, 2),
                                    U(1, 3),
                                    U(1, 1),
                                    S(127, 1),
                                    S(32767, 2),
                                    S(2**23 - 1, 3),
                                    F32(-0.25),
                                ],
                                [
                                    U(200, 1),
                                    U(0x0102, 2),
                                    U(0x010203, 3),
                                    U(0x01020304, 4),
                                    U(0x0102030405, 5),
                                    U(0x010203040506, 6),
                                    U(0x01020304050607, 7),
                                    U(0x0102030405060708, 8),
                                    U(128, 1),
                                    U(0x8001, 2),
                                    U(0x800001, 3),
                                    U(53, 1),
                                    S(-1, 1),
                                    S(-2, 2),
                                    S(-3, 3),
                                    F32(1024.0),
                                ],
                            ],
                            padding=b"\0",
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.octets": [str(2**8 - 1), "1", "200"],
                "cflow.packets": [str(2**16 - 1), "1", str(0x0102)],
                "cflow.inputint": ["255", "1", "128"],
                "cflow.outputint": ["65535", "1", str(0x8001)],
            },
        )
    )

    described = [(10, 4), (83, VARIABLE), (14, 4)]
    ill_formed = [
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
        b"\xf8\x88\x80\x80\x80",
        b"a\xffb",
        b"\xc1\xbf",
    ]
    out.append(
        case(
            "s6_1_6_more_ill_formed_utf8",
            "RFC 7011 section 6.1.6",
            "More octets that are not UTF-8: a surrogate (U+D800) encoded "
            "in three octets, a code point past U+10FFFF, the five-octet "
            "form that UTF-8 no longer has, an octet 0xFF between two "
            "letters, and an overlong encoding of U+007F. Each is reported "
            "as its octets. The last record's string is well formed and is "
            "text: the highest code point, U+10FFFF, and U+0000.",
            [
                message(
                    [
                        templates(template(256, described)),
                        data(
                            256,
                            names(described),
                            [
                                *[
                                    [U(i, 4), short(HEX(octets)), U(10 + i, 4)]
                                    for i, octets in enumerate(ill_formed, 1)
                                ],
                                [U(6, 4), short(STR("\U0010ffff\0 end")), U(16, 4)],
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "cflow.inputint": ["1", "2", "3", "4", "5", "6"],
                "cflow.outputint": ["11", "12", "13", "14", "15", "16"],
            },
        )
    )

    return out


def encoding_limits() -> list[Case]:
    """Values at the edges of their encodings."""
    out = []

    def ntp_seconds(seconds: int, text: str) -> Pair:
        return Pair(u32(seconds) + u32(0), text)

    def rfc3339(unix_seconds: int) -> str:
        moment = datetime.fromtimestamp(unix_seconds, UTC)
        return moment.strftime("%Y-%m-%dT%H:%M:%S") + ".000000"

    ntp_unix = 2_208_988_800
    started = [(154, 8), (10, 4)]
    out.append(
        case(
            "s5_2_ntp_era",
            "RFC 7011 sections 5.2 and 6.1.9",
            "An NTP timestamp's 32-bit seconds wrap in 2036; the era is "
            "implicit. In the packet a value with its top bit clear is "
            "after 2036 and one with it set before (the RFC 4330 pivot): "
            "seconds 5 is 2036-02-07. A flow takes the era nearest the "
            "message's Export Time: seconds 2^31 is 1968-01-20 in the "
            "packet, and 2104-02-26 in a flow exported in 2103.",
            [
                message(
                    [
                        templates(template(256, started)),
                        data(
                            256,
                            names(started),
                            [[ntp_seconds(5, rfc3339(2**32 - ntp_unix + 5)), U(1, 4)]],
                        ),
                    ],
                    export_time=2_100_000_000,
                ),
                message(
                    [
                        data(
                            256,
                            names(started),
                            [[ntp_seconds(2**31, rfc3339(2**31 - ntp_unix)), U(2, 4)]],
                        )
                    ],
                    export_time=4_200_000_000,
                    sequence_number=1,
                ),
            ],
            flows=[
                {"time_flow_start_ns": (2**32 + 5 - ntp_unix) * NS},
                {"time_flow_start_ns": (2**32 + 2**31 - ntp_unix) * NS},
            ],
            tshark={"cflow.inputint": ["1", "2"]},
        )
    )

    flag = [(276, 1), (10, 4)]
    out.append(
        case(
            "s6_1_5_boolean_values",
            "RFC 7011 section 6.1.5",
            "A boolean is 1 (true) or 2 (false); 0, 3 and 255 are not "
            "booleans, and are reported as their octets.",
            [
                message(
                    [
                        templates(template(256, flag)),
                        data(
                            256,
                            names(flag),
                            [
                                [HEX("00"), U(1, 4)],
                                [HEX("03"), U(2, 4)],
                                [HEX("ff"), U(3, 4)],
                            ],
                            padding=b"\0",
                        ),
                    ]
                )
            ],
            tshark={"cflow.inputint": ["1", "2", "3"]},
        )
    )

    times = [(152, 8), (153, 8)]
    out.append(
        case(
            "s6_1_8_milliseconds_past_the_year_9999",
            "RFC 7011 section 6.1.8; RFC 7373 section 4.8",
            "dateTimeMilliseconds counts milliseconds for some 500 million "
            "years, while its text form has a year of four digits. A time "
            "past the year 9999, such as microseconds sent for "
            "milliseconds, has no text: the packet shows the number as "
            "sent and the flow has no such time. The record after it is "
            "read.",
            [
                message(
                    [
                        templates(template(256, times)),
                        data(
                            256,
                            names(times),
                            [
                                [U(1_700_000_000_000_000, 8), U(2**64 - 1, 8)],
                                [
                                    Pair(
                                        (1_700_000_000_000).to_bytes(8, "big"),
                                        "2023-11-14T22:13:20.000",
                                    ),
                                    Pair(
                                        (1_700_000_000_500).to_bytes(8, "big"),
                                        "2023-11-14T22:13:20.500",
                                    ),
                                ],
                            ],
                        ),
                    ]
                )
            ],
            flows=[
                {"time_flow_start_ns": None, "time_flow_end_ns": None},
                {
                    "time_flow_start_ns": 1_700_000_000 * NS,
                    "time_flow_end_ns": 1_700_000_000 * NS + NS // 2,
                },
            ],
        )
    )

    not_reducible = [(8, 2), (56, 4), (152, 4), (150, 8), (311, 2), (10, 4)]
    out.append(
        case(
            "s6_2_reduced_size_only_for_integers",
            "RFC 7011 section 6.2",
            "Reduced-size encoding applies to integers and to float64 as "
            "float32 only. An ipv4Address in 2 octets, a macAddress in 4, "
            "a dateTimeMilliseconds in 4, a dateTimeSeconds in 8 and a "
            "float64 in 2 are not values of their type: each is reported "
            "as its octets, and the field after them is read. Wireshark "
            "stops at the first of them.",
            [
                message(
                    [
                        templates(template(256, not_reducible)),
                        data(
                            256,
                            names(not_reducible),
                            [
                                [
                                    HEX("c000"),
                                    HEX("02000000"),
                                    HEX("00000001"),
                                    HEX("0000000065536f00"),
                                    HEX("3ff0"),
                                    U(7, 4),
                                ]
                            ],
                        ),
                    ]
                )
            ],
            clean=False,
        )
    )

    # informationElementDataType and informationElementSemantics values,
    # from IANA's registries of those names.
    SIGNED16, SIGNED64, QUANTITY = 6, 8, 1
    type_scope = [(303, 2), (346, 4)]
    type_options = [(339, 1), (344, 1)]
    signed64 = [(10 + octets, octets, PEN) for octets in range(1, 9)]
    signed16 = [(21, 1, PEN), (22, 2, PEN)]
    signed = signed64 + signed16
    out.append(
        case(
            "s6_2_reduced_size_signed",
            "RFC 7011 section 6.2; RFC 5610 section 3",
            "Reduced-size encoding of signed64 and signed16, the two "
            "integer types IANA has no element of: an exporter describes "
            "its own in type records, a signed64 for each length from 1 "
            "to 8 octets and a signed16 in 1 and in 2. Three records: the "
            "lowest value each length holds, -1 and the highest. Only "
            "leading octets of the sign are dropped, so each value is "
            "read with its sign.",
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
                            [
                                [
                                    U(element, 2),
                                    U(PEN, 4),
                                    U(data_type, 1),
                                    U(QUANTITY, 1),
                                ]
                                for specs, data_type in (
                                    (signed64, SIGNED64),
                                    (signed16, SIGNED16),
                                )
                                for element, _, _ in specs
                            ],
                        ),
                    ]
                ),
                message(
                    [
                        templates(template(257, signed)),
                        data(
                            257,
                            names(signed),
                            [
                                [
                                    S(-(2 ** (8 * octets - 1)), octets)
                                    for _, octets, _ in signed
                                ],
                                [S(-1, octets) for _, octets, _ in signed],
                                [
                                    S(2 ** (8 * octets - 1) - 1, octets)
                                    for _, octets, _ in signed
                                ],
                            ],
                        ),
                    ],
                    sequence_number=len(signed),
                ),
            ],
        )
    )

    return out


def section_7() -> list[Case]:
    specs = [(10, 4), (82, VARIABLE), (83, VARIABLE), (95, VARIABLE), (14, 4)]
    keys = [
        "ingressInterface",
        "interfaceName",
        "interfaceDescription",
        "applicationId",
        "egressInterface",
    ]
    return [
        case(
            "s7_variable_length",
            "RFC 7011 section 7",
            "Variable-length elements (field length 65535), each value "
            "carrying its own length: in one octet when below 255, or in "
            "three (255, then two octets) for any length. Three "
            "variable-length fields between two fixed ones, with values "
            "of 0, 1, 254, 255, 256 and 1100 octets, the three-octet form "
            "used for short and for empty values as well, and records of "
            "different sizes following one another in a Set.",
            [
                message(
                    [
                        templates(template(256, specs)),
                        data(
                            256,
                            keys,
                            [
                                [
                                    U(1, 4),
                                    short(STR("")),
                                    short(STR("a")),
                                    short(HEX("")),
                                    U(11, 4),
                                ],
                                [
                                    U(2, 4),
                                    short(STR("b" * 254)),
                                    long(STR("c" * 255)),
                                    long(HEX("0d" * 256)),
                                    U(12, 4),
                                ],
                                [
                                    U(3, 4),
                                    long(STR("")),
                                    long(STR("short, in the long form")),
                                    long(HEX("0102030405")),
                                    U(13, 4),
                                ],
                                [
                                    U(4, 4),
                                    short(STR("eth0")),
                                    short(STR("uplink")),
                                    short(HEX("0d000050")),
                                    U(14, 4),
                                ],
                            ],
                            padding=b"\0",
                        ),
                    ]
                ),
                message(
                    [
                        data(
                            256,
                            keys,
                            [
                                [
                                    U(5, 4),
                                    long(STR("d" * 1100)),
                                    short(STR("after a long one")),
                                    short(HEX("ff")),
                                    U(15, 4),
                                ]
                            ],
                        )
                    ],
                    sequence_number=4,
                ),
            ],
            tshark={
                "cflow.inputint": ["1", "2", "3", "4", "5"],
                "cflow.outputint": ["11", "12", "13", "14", "15"],
            },
        )
    ]


def cases() -> list[Case]:
    return [
        *section_4_and_5(),
        *section_6(),
        *encoding_limits(),
        *section_7(),
    ]
