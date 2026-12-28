"""NetFlow v9 cases, by section of RFC 3954."""

import dataclasses

from values import HEX, IP, MAC, STR, U, record
from wire import Case, Datagram, Pair, case, u16, u32, uint

SYSTEM, INTERFACE, LINE_CARD, CACHE, TEMPLATE = 1, 2, 3, 4, 5
# Scope field types (section 6.1) by the name they print as, in a template
# and as the key of a scope value.
SCOPE_NAMES = {
    SYSTEM: "system",
    INTERFACE: "interface",
    LINE_CARD: "lineCard",
    CACHE: "cache",
    TEMPLATE: "template",
}

# Field types (section 8) by the IANA element name they are printed as.
NAMES = {
    1: "octetDeltaCount",
    2: "packetDeltaCount",
    3: "deltaFlowCount",
    4: "protocolIdentifier",
    5: "ipClassOfService",
    6: "tcpControlBits",
    7: "sourceTransportPort",
    8: "sourceIPv4Address",
    9: "sourceIPv4PrefixLength",
    10: "ingressInterface",
    11: "destinationTransportPort",
    12: "destinationIPv4Address",
    13: "destinationIPv4PrefixLength",
    14: "egressInterface",
    15: "ipNextHopIPv4Address",
    16: "bgpSourceAsNumber",
    17: "bgpDestinationAsNumber",
    18: "bgpNextHopIPv4Address",
    19: "postMCastPacketDeltaCount",
    20: "postMCastOctetDeltaCount",
    21: "flowEndSysUpTime",
    22: "flowStartSysUpTime",
    23: "postOctetDeltaCount",
    24: "postPacketDeltaCount",
    25: "minimumIpTotalLength",
    26: "maximumIpTotalLength",
    27: "sourceIPv6Address",
    28: "destinationIPv6Address",
    29: "sourceIPv6PrefixLength",
    30: "destinationIPv6PrefixLength",
    31: "flowLabelIPv6",
    32: "icmpTypeCodeIPv4",
    33: "igmpType",
    34: "samplingInterval",
    35: "samplingAlgorithm",
    36: "flowActiveTimeout",
    37: "flowIdleTimeout",
    38: "engineType",
    39: "engineId",
    40: "exportedOctetTotalCount",
    41: "exportedMessageTotalCount",
    42: "exportedFlowRecordTotalCount",
    43: "ipv4RouterSc",
    44: "sourceIPv4Prefix",
    45: "destinationIPv4Prefix",
    46: "mplsTopLabelType",
    47: "mplsTopLabelIPv4Address",
    48: "samplerId",
    49: "samplerMode",
    50: "samplerRandomInterval",
    51: "classId",
    52: "minimumTTL",
    53: "maximumTTL",
    54: "fragmentIdentification",
    55: "postIpClassOfService",
    56: "sourceMacAddress",
    57: "postDestinationMacAddress",
    58: "vlanId",
    59: "postVlanId",
    60: "ipVersion",
    61: "flowDirection",
    62: "ipNextHopIPv6Address",
    63: "bgpNextHopIPv6Address",
    64: "ipv6ExtensionHeaders",
    70: "mplsTopLabelStackSection",
    **{70 + i: f"mplsLabelStackSection{i + 1}" for i in range(1, 10)},
    80: "destinationMacAddress",
    81: "postSourceMacAddress",
    82: "interfaceName",
    83: "interfaceDescription",
}


def name(field_type: int) -> str:
    # A field type the registry does not name is printed by number.
    return NAMES.get(field_type, str(field_type))


def fields_wire(fields: list[tuple[int, int]]) -> bytes:
    return b"".join(u16(field_type) + u16(length) for field_type, length in fields)


def fields_text(fields: list[tuple[int, int]]) -> list[dict]:
    return [
        {"information_element_id": t, "field_length": length} for t, length in fields
    ]


def scopes_text(scopes: list[tuple[int, int]]) -> list[dict]:
    """A scope type section 6.1 does not define prints as `unassigned`."""
    return [
        {"field_type": SCOPE_NAMES.get(t, {"unassigned": t}), "length": length}
        for t, length in scopes
    ]


def scope_name(scope_type: int) -> str:
    return SCOPE_NAMES.get(scope_type, str(scope_type))


def flow_set(flow_set_id: int, body: bytes, padding: bytes = b"") -> bytes:
    """FlowSet ID, Length (header and padding included), body, padding."""
    return u16(flow_set_id) + u16(4 + len(body) + len(padding)) + body + padding


def template(template_id: int, fields: list[tuple[int, int]]) -> Pair:
    wire = u16(template_id) + u16(len(fields)) + fields_wire(fields)
    return Pair(wire, {"template_id": template_id, "fields": fields_text(fields)})


def templates(*records: Pair, padding: bytes = b"") -> Pair:
    """A Template FlowSet (section 5.2)."""
    wire = flow_set(0, b"".join(r.wire for r in records), padding)
    return Pair(wire, {"type": "templates", "templates": [r.text for r in records]})


def options_template(
    template_id: int, scopes: list[tuple[int, int]], options: list[tuple[int, int]]
) -> Pair:
    """An options template record (section 6.1): the two lengths count the
    bytes of the field definitions, not the fields."""
    wire = u16(template_id) + u16(4 * len(scopes)) + u16(4 * len(options))
    wire += fields_wire(scopes) + fields_wire(options)
    text = {
        "template_id": template_id,
        "scope_fields": scopes_text(scopes),
        "option_fields": fields_text(options),
    }
    return Pair(wire, text)


def options_templates(*records: Pair, padding: bytes = b"") -> Pair:
    """An Options Template FlowSet (section 6.1)."""
    wire = flow_set(1, b"".join(r.wire for r in records), padding)
    text = {"type": "options_templates", "templates": [r.text for r in records]}
    return Pair(wire, text)


def data(
    template_id: int,
    names: list[str],
    rows: list[list[Pair]],
    padding: bytes = b"",
    kind: str = "data",
) -> Pair:
    """A Data FlowSet (sections 5.3 and 6.2) of a template the collector
    has."""
    records = [record(names, row) for row in rows]
    wire = flow_set(template_id, b"".join(r.wire for r in records), padding)
    text = {
        "type": kind,
        "template_id": template_id,
        "records": [r.text for r in records],
    }
    return Pair(wire, text)


def options_data(
    template_id: int, names: list[str], rows: list[list[Pair]], padding: bytes = b""
) -> Pair:
    """A Data FlowSet of options records (section 6.2)."""
    return data(template_id, names, rows, padding, kind="options_data")


def undecoded(template_id: int, body: bytes) -> Pair:
    """A Data FlowSet of a template the collector lacks: kept as sent."""
    return Pair(
        flow_set(template_id, body),
        {"type": "undecoded", "set_id": template_id, "body": body.hex()},
    )


def packet(
    count: int,
    flow_sets: list[Pair],
    sys_uptime: int = 3_600_000,
    unix_secs: int = 1_700_000_000,
    sequence_number: int = 0,
    source_id: int = 0,
    src: str = "192.0.2.1",
) -> tuple[Datagram, dict]:
    """An export packet (section 5.1). `count` is the number of records of
    every kind in the packet."""
    wire = u16(9) + u16(count) + u32(sys_uptime) + u32(unix_secs)
    wire += u32(sequence_number) + u32(source_id)
    wire += b"".join(flow_set.wire for flow_set in flow_sets)
    text = {
        "protocol": "netflow_v9",
        "packet": {
            "version": 9,
            "count": count,
            "sys_uptime": sys_uptime,
            "unix_secs": unix_secs,
            "sequence_number": sequence_number,
            "source_id": source_id,
            "flow_sets": [flow_set.text for flow_set in flow_sets],
        },
    }
    return Datagram(wire, src=src), text


def after(seconds: int, packet: tuple[Datagram, dict]) -> tuple[Datagram, dict]:
    """The packet, received `seconds` after the one before it."""
    datagram, text = packet
    return dataclasses.replace(datagram, after=seconds), text


def discarded(packet: tuple[Datagram, dict]) -> tuple[Datagram, None]:
    """A packet the collector must discard."""
    return packet[0], None


V4 = [(8, 4), (12, 4), (2, 4), (1, 4)]
V4_NAMES = [name(t) for t, _ in V4]


def v4_row(src: str, dst: str, packets: int, octets: int) -> list[Pair]:
    return [IP(src), IP(dst), U(packets, 4), U(octets, 4)]


def more_cases() -> list[Case]:
    out = []

    # Section 8: field types no other case uses, in records without
    # addresses.
    icmp = [(32, 2), (23, 4), (24, 4), (34, 4), (57, 6), (81, 6), (10, 2)]
    both_macs = [(8, 4), (80, 6), (57, 6), (56, 6), (81, 6)]
    version_6 = [(60, 1), (1, 4)]
    out.append(
        case(
            "s8_more_field_types",
            "RFC 3954 section 8",
            "ICMP_TYPE (type in the high byte, code in the low), OUT_BYTES "
            "and OUT_PKTS (used for the flow's counts when IN_BYTES and "
            "IN_PKTS are absent), SAMPLING_INTERVAL in a data record (the "
            "record's own rate), and DST_MAC and OUT_SRC_MAC, the outgoing "
            "frame's (used when IN_DST_MAC and SRC_MAC are absent). A "
            "record with no IP_PROTOCOL_VERSION is IPv4, which section 8 "
            "assumes; one with version 6 is IPv6.",
            [
                packet(
                    3,
                    [
                        templates(
                            template(256, icmp),
                            template(257, both_macs),
                            template(258, version_6),
                        )
                    ],
                ),
                packet(
                    3,
                    [
                        data(
                            256,
                            [name(t) for t, _ in icmp],
                            [
                                [
                                    U(0x0303, 2),
                                    U(1500, 4),
                                    U(3, 4),
                                    U(100, 4),
                                    MAC("02:00:00:00:00:bb"),
                                    MAC("02:00:00:00:00:aa"),
                                    U(5, 2),
                                ]
                            ],
                        ),
                        data(
                            257,
                            [name(t) for t, _ in both_macs],
                            [
                                [
                                    IP("192.0.2.1"),
                                    MAC("02:00:00:00:00:01"),
                                    MAC("02:00:00:00:00:02"),
                                    MAC("02:00:00:00:00:03"),
                                    MAC("02:00:00:00:00:04"),
                                ]
                            ],
                            padding=b"\0\0",
                        ),
                        data(
                            258,
                            [name(t) for t, _ in version_6],
                            [[U(6, 1), U(80, 4)]],
                            padding=b"\0\0\0",
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
            tshark={"cflow.icmp_type_code_ipv4": ["0x0303"]},
        )
    )

    flows = data(256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)])
    counted, counted_text = packet(99, [templates(template(256, V4)), flows])
    trailing, trailing_text = packet(1, [flows], sequence_number=1)
    out.append(
        case(
            "s5_1_count_and_trailing_bytes",
            "RFC 3954 sections 5 and 5.1",
            "Count is the exporter's tally of records, not a length: a "
            "packet whose Count is 99 holds a template and one record, both "
            "read, and the Count is reported as sent. A packet with 2 "
            "bytes after its last FlowSet, fewer than a FlowSet header, is "
            "read whole.",
            [
                (counted, counted_text),
                (Datagram(trailing.payload + b"\0\0", src=trailing.src), trailing_text),
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s5_2_template_without_fields",
            "RFC 3954 section 5.2",
            "A template with a Field Count of 0 defines records of no "
            "bytes; the Data FlowSet of that template is reported as its "
            "octets.",
            [
                packet(1, [templates(template(256, []))]),
                packet(1, [undecoded(256, bytes(range(8)))], sequence_number=1),
            ],
            clean=False,
        )
    )

    rate = [(34, 4)]
    out.append(
        case(
            "s6_1_options_of_part_of_the_exporter",
            "RFC 3954 section 6.1",
            "Options records whose scope is a Template (5) and a scope "
            "type section 6.1 does not define (7): the record applies to "
            "something the collector cannot place, so the sampling rate it "
            "states (100) is not the source ID's. The unknown scope is "
            "printed under its number. The flow after them has no "
            "sampling rate.",
            [
                packet(
                    3,
                    [
                        options_templates(
                            options_template(300, [(TEMPLATE, 2)], rate),
                            options_template(301, [(7, 4)], rate),
                            padding=b"\0\0",
                        ),
                        templates(template(256, V4)),
                    ],
                ),
                packet(
                    3,
                    [
                        options_data(
                            300,
                            [scope_name(TEMPLATE), name(34)],
                            [[U(256, 2), U(100, 4)]],
                            padding=b"\0\0",
                        ),
                        options_data(
                            301, [scope_name(7), name(34)], [[U(1, 4), U(100, 4)]]
                        ),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
            clean=False,
        )
    )

    wide = [(1, 16), (10, 2)]
    system_scope = options_template(302, [(SYSTEM, 16)], [(41, 4)])
    out.append(
        case(
            "s8_fields_wider_than_8_bytes",
            "RFC 3954 sections 6.1 and 8",
            "A System scope of 16 bytes and an IN_BYTES of 16: no integer "
            "is that wide, so each is reported as its octets, and the "
            "fields after them are read.",
            [
                packet(
                    2,
                    [
                        templates(template(256, wide)),
                        options_templates(system_scope, padding=b"\0\0"),
                    ],
                ),
                packet(
                    2,
                    [
                        data(
                            256,
                            [name(t) for t, _ in wide],
                            [[HEX("00" * 15 + "05"), U(3, 2)]],
                            padding=b"\0\0",
                        ),
                        options_data(
                            302,
                            [scope_name(SYSTEM), name(41)],
                            [[HEX("00" * 15 + "01"), U(7, 4)]],
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
            clean=False,
        )
    )

    return out


def more_field_types() -> list[Case]:
    out = []

    rest = [
        (19, 4),
        (20, 4),
        (33, 1),
        (38, 1),
        (39, 1),
        (40, 4),
        (46, 1),
        (47, 4),
        (48, 1),
        (49, 1),
        (50, 4),
        (55, 1),
        (59, 2),
        (63, 16),
        (64, 4),
        *[(t, 3) for t in range(71, 80)],
    ]
    # Labels 101 to 109, the last with the bottom-of-stack bit.
    labels = [HEX(uint(label << 4 | (label == 109), 3)) for label in range(101, 110)]
    rest_row = [
        U(7, 4),
        U(700, 4),
        U(0x11, 1),
        U(1, 1),
        U(2, 1),
        U(123456, 4),
        U(5, 1),
        IP("192.0.2.77"),
        U(3, 1),
        U(2, 1),
        U(512, 4),
        U(0x28, 1),
        U(200, 2),
        IP("2001:db8::99"),
        U(0x140, 4),
        *labels,
    ]
    out.append(
        case(
            "s8_rest_of_the_field_types",
            "RFC 3954 section 8",
            "The field types of section 8 that no other case sends, each at "
            "the length the RFC gives it (4 where the length is N): "
            "MUL_DST_PKTS and MUL_DST_BYTES, MUL_IGMP_TYPE, ENGINE_TYPE and "
            "ENGINE_ID, TOTAL_BYTES_EXP, MPLS_TOP_LABEL_TYPE and "
            "MPLS_TOP_LABEL_IP_ADDR, FLOW_SAMPLER_ID, FLOW_SAMPLER_MODE and "
            "FLOW_SAMPLER_RANDOM_INTERVAL in a data record (the interval is "
            "the record's own sampling rate), DST_TOS, DST_VLAN, "
            "BGP_IPV6_NEXT_HOP, IPV6_OPTION_HEADERS and MPLS_LABEL_2 to "
            "MPLS_LABEL_10, which keep their three octets.",
            [
                packet(1, [templates(template(256, rest))]),
                packet(
                    1,
                    [data(256, [name(t) for t, _ in rest], [rest_row])],
                    sequence_number=1,
                ),
            ],
            tshark={
                "cflow.mulpackets": ["7"],
                "cflow.muloctets": ["700"],
                "cflow.igmp_type": ["17"],
                "cflow.engine_type": ["1"],
                "cflow.engine_id": ["2"],
                "cflow.octetsexp": ["123456"],
                "cflow.toplabeltype": ["5"],
                "cflow.toplabeladdr": ["192.0.2.77"],
                "cflow.sampler_id": ["3"],
                "cflow.sampler_mode": ["2"],
                "cflow.sampler_random_interval": ["512"],
                "cflow.post_tos": ["0x28"],
                "cflow.post_vlanid": ["200"],
                "cflow.bgpnexthopv6": ["2001:db8::99"],
            },
        )
    )

    # A one-octet pair is sent twice: two octets of padding after one
    # would be a record themselves.
    counters = {256 + i: n for i, n in enumerate((1, 3, 5, 6, 7))}
    out.append(
        case(
            "s8_counter_widths",
            "RFC 3954 section 8",
            '"All counters and counter-like objects are unsigned integers '
            'of size N * 8 bits": IN_BYTES and IN_PKTS of 1, 3, 5, 6 and 7 '
            "octets, the widths no other case sends. IN_BYTES is two less "
            "than the width holds and IN_PKTS has its top bit set, so "
            "neither may be read as signed or cut short.",
            [
                packet(
                    5,
                    [
                        templates(
                            *(
                                template(t, [(1, n), (2, n)])
                                for t, n in counters.items()
                            )
                        )
                    ],
                ),
                packet(
                    6,
                    [
                        data(
                            t,
                            [name(1), name(2)],
                            [[U(2 ** (8 * n) - 2, n), U(2 ** (8 * n - 1) + 1, n)]]
                            * (2 if n == 1 else 1),
                            padding=b"\0" * (-2 * n % 4 if n > 1 else 0),
                        )
                        for t, n in counters.items()
                    ],
                    sequence_number=1,
                ),
            ],
        )
    )

    sampled = [(8, 4), (48, 1), (1, 4)]
    sampled_names = [name(t) for t, _ in sampled]
    sampler = [
        templates(template(256, sampled)),
        options_templates(
            options_template(300, [(SYSTEM, 4)], [(48, 1), (49, 1), (50, 4)]),
            padding=b"\0\0",
        ),
    ]
    sampler_names = [scope_name(SYSTEM), name(48), name(49), name(50)]
    out.append(
        case(
            "s8_flow_sampler",
            "RFC 3954 sections 6.1 and 8",
            "FLOW_SAMPLER_ID, FLOW_SAMPLER_MODE (2, random) and "
            "FLOW_SAMPLER_RANDOM_INTERVAL in options records scoped to the "
            "System: source ID 1 announces sampler 1 at 1 in 100 and "
            "sampler 2 at 1 in 1000, source ID 2 its own sampler 1 at 1 in "
            "500. A flow record names its sampler by FLOW_SAMPLER_ID and "
            "takes that sampler's rate, of its own source ID.",
            [
                packet(2, sampler, source_id=1),
                packet(
                    2,
                    [
                        options_data(
                            300,
                            sampler_names,
                            [
                                [U(0, 4), U(1, 1), U(2, 1), U(100, 4)],
                                [U(0, 4), U(2, 1), U(2, 1), U(1000, 4)],
                            ],
                        )
                    ],
                    sequence_number=1,
                    source_id=1,
                ),
                packet(2, sampler, source_id=2),
                packet(
                    1,
                    [
                        options_data(
                            300,
                            sampler_names,
                            [[U(0, 4), U(1, 1), U(2, 1), U(500, 4)]],
                            padding=b"\0\0",
                        )
                    ],
                    sequence_number=1,
                    source_id=2,
                ),
                packet(
                    2,
                    [
                        data(
                            256,
                            sampled_names,
                            [
                                [IP("192.0.2.1"), U(1, 1), U(10, 4)],
                                [IP("192.0.2.2"), U(2, 1), U(20, 4)],
                            ],
                            padding=b"\0\0",
                        )
                    ],
                    sequence_number=2,
                    source_id=1,
                ),
                packet(
                    1,
                    [
                        data(
                            256,
                            sampled_names,
                            [[IP("192.0.2.3"), U(1, 1), U(30, 4)]],
                            padding=b"\0\0\0",
                        )
                    ],
                    sequence_number=2,
                    source_id=2,
                ),
            ],
            tshark={
                "cflow.sampler_id": ["1", "2", "1", "1", "2", "1"],
                "cflow.sampler_random_interval": ["100", "1000", "500"],
            },
        )
    )

    unsampled = [(8, 4), (1, 4)]
    out.append(
        case(
            "s8_flow_samplers_that_disagree",
            "RFC 3954 sections 6.1 and 8 (robustness)",
            "Source ID 1 announces sampler 1 at 1 in 100 and sampler 2 at 1 "
            "in 1000 in System-scoped records. The RFC does not say what "
            "rate a flow has that names no sampler or one that was not "
            "announced: rustflow gives it the rate the announced samplers "
            "agree on, and none when they differ. The flows naming samplers "
            "1 and 2 take their rates; those naming sampler 0 and sampler 9, "
            "and the one of a template without FLOW_SAMPLER_ID, have none. "
            "Source ID 2 announces nothing: its flow naming sampler 2 takes "
            "that sampler's rate from source ID 1, and its flow naming "
            "sampler 9 has none.",
            [
                packet(
                    3,
                    [
                        templates(template(256, sampled), template(257, unsampled)),
                        sampler[1],
                    ],
                    source_id=1,
                ),
                packet(
                    2,
                    [
                        options_data(
                            300,
                            sampler_names,
                            [
                                [U(0, 4), U(1, 1), U(2, 1), U(100, 4)],
                                [U(0, 4), U(2, 1), U(2, 1), U(1000, 4)],
                            ],
                        )
                    ],
                    sequence_number=1,
                    source_id=1,
                ),
                packet(
                    5,
                    [
                        data(
                            256,
                            sampled_names,
                            [
                                [IP("192.0.2.1"), U(1, 1), U(10, 4)],
                                [IP("192.0.2.2"), U(2, 1), U(20, 4)],
                                [IP("192.0.2.3"), U(0, 1), U(30, 4)],
                                [IP("192.0.2.4"), U(9, 1), U(40, 4)],
                            ],
                        ),
                        data(
                            257,
                            [name(t) for t, _ in unsampled],
                            [[IP("192.0.2.5"), U(50, 4)]],
                        ),
                    ],
                    sequence_number=2,
                    source_id=1,
                ),
                packet(1, [templates(template(256, sampled))], source_id=2),
                packet(
                    2,
                    [
                        data(
                            256,
                            sampled_names,
                            [
                                [IP("192.0.2.6"), U(2, 1), U(60, 4)],
                                [IP("192.0.2.7"), U(9, 1), U(70, 4)],
                            ],
                            padding=b"\0\0",
                        )
                    ],
                    sequence_number=1,
                    source_id=2,
                ),
            ],
            tshark={
                "cflow.sampler_id": ["1", "2", "1", "2", "0", "9", "2", "9"],
                "cflow.sampler_random_interval": ["100", "1000"],
            },
        )
    )

    reserved = [
        (8, 4),
        (25, 2),
        (26, 2),
        (43, 4),
        (44, 4),
        (45, 4),
        (51, 1),
        (52, 1),
        (53, 1),
        (54, 4),
        (65, 4),
        (69, 2),
        (1, 4),
    ]
    out.append(
        case(
            "s8_reserved_field_types",
            "RFC 3954 section 8 (robustness)",
            'Section 8 reserves 25, 26, 43 to 45, 51 to 54 and 65 to 69 "for '
            'proprietary field types" and gives them no meaning. IANA has '
            "since registered Cisco's use of all but 65 to 69, and rustflow "
            "reads them as those elements: the lowest TTL (52) and the "
            "fragment ID (54) reach the flow. 65 and 69 keep their octets "
            "under their number.",
            [
                packet(1, [templates(template(256, reserved))]),
                packet(
                    1,
                    [
                        data(
                            256,
                            [name(t) for t, _ in reserved],
                            [
                                [
                                    IP("192.0.2.1"),
                                    U(40, 2),
                                    U(1500, 2),
                                    IP("203.0.113.1"),
                                    IP("192.0.2.0"),
                                    IP("198.51.100.0"),
                                    U(3, 1),
                                    U(57, 1),
                                    U(64, 1),
                                    U(0xBEEF, 4),
                                    HEX("01020304"),
                                    HEX("0506"),
                                    U(100, 4),
                                ]
                            ],
                            padding=b"\0",
                        )
                    ],
                    sequence_number=1,
                ),
            ],
            tshark={
                "cflow.length_min": ["40"],
                "cflow.length_max": ["1500"],
                "cflow.ttl_min": ["57"],
                "cflow.ttl_max": ["64"],
            },
        )
    )

    return out


def collector_side() -> list[Case]:
    out = []

    # Section 9: the life of a template.
    row = v4_row("192.0.2.1", "198.51.100.1", 1, 100)
    row_wire = record(V4_NAMES, row).wire
    flows = data(256, V4_NAMES, [row])
    sampled = options_template(257, [(SYSTEM, 4)], [(34, 4)])
    both = [templates(template(256, V4)), options_templates(sampled, padding=b"\0\0")]
    rate = options_data(257, [scope_name(SYSTEM), name(34)], [[U(1, 4), U(100, 4)]])
    out.append(
        case(
            "s9_template_lifetime",
            "RFC 3954 section 9",
            '"Templates not refreshed from the Exporter within the timeout '
            "are expired at the Collector. The Collector MUST NOT attempt "
            "to decode the Flow or Options Data Records with an expired "
            "Template.\" The timeout is the collector's, and rustflow's is "
            "600 seconds by default (`--template-timeout`). Data and "
            "options data 599 seconds after their templates are decoded; a "
            "minute later both are left undecoded; the templates sent again "
            "and the data after them are read.",
            [
                packet(2, both),
                after(599, packet(2, [flows, rate], sequence_number=1)),
                after(
                    61,
                    packet(
                        2,
                        [
                            undecoded(256, row_wire),
                            undecoded(257, U(1, 4).wire + U(100, 4).wire),
                        ],
                        sequence_number=2,
                    ),
                ),
                packet(2, both, sequence_number=3),
                packet(2, [flows, rate], sequence_number=4),
            ],
        )
    )

    out.append(
        case(
            "s9_template_refresh_restarts_lifetime",
            "RFC 3954 sections 7 and 9",
            "A template lives for the timeout after it was last received "
            "(600 seconds in rustflow by default), and only the template "
            "itself refreshes it. Templates 256 and 257 are sent together "
            "and 256 again 400 seconds later. Both decode data at 599 "
            "seconds. At 601 seconds 256 still does, and 257 does not, "
            "although data of it arrived two seconds before. 256 decodes "
            "data 599 seconds after its refresh and not 601 seconds after "
            "it.",
            [
                packet(2, [templates(template(256, V4), template(257, V4))]),
                after(
                    400, packet(1, [templates(template(256, V4))], sequence_number=1)
                ),
                after(
                    199,
                    packet(2, [flows, data(257, V4_NAMES, [row])], sequence_number=2),
                ),
                after(
                    2, packet(2, [flows, undecoded(257, row_wire)], sequence_number=3)
                ),
                after(398, packet(1, [flows], sequence_number=4)),
                after(2, packet(1, [undecoded(256, row_wire)], sequence_number=5)),
            ],
        )
    )

    # Section 6.1: scopes.
    both_scopes = options_template(257, [(SYSTEM, 4), (INTERFACE, 4)], [(34, 4)])
    out.append(
        case(
            "s6_1_scopes_that_must_all_match",
            "RFC 3954 section 6.1",
            '"The Scope can be limited further by listing multiple scopes '
            'that all must match at the same time." A sampling rate scoped '
            "to the System and an Interface is that interface's, not the "
            "source ID's: the flow after it, which names no interface, has "
            "no sampling rate.",
            [
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        options_templates(both_scopes, padding=b"\0\0"),
                    ],
                ),
                packet(
                    2,
                    [
                        options_data(
                            257,
                            [scope_name(SYSTEM), scope_name(INTERFACE), name(34)],
                            [[U(1, 4), U(7, 4), U(100, 4)]],
                        ),
                        flows,
                    ],
                    sequence_number=1,
                ),
            ],
        )
    )

    out.append(
        case(
            "s6_1_options_template_without_scope",
            "RFC 3954 section 6.1 (robustness)",
            "The format of section 6.1 gives every options template at "
            "least one scope field. One with an Option Scope Length of 0 is "
            "read as it stands: its records have no scope, so what they "
            "state is about the whole source ID, and the flow after the "
            "record takes its sampling rate.",
            [
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        options_templates(
                            options_template(257, [], [(34, 4)]), padding=b"\0\0"
                        ),
                    ],
                ),
                packet(
                    2,
                    [options_data(257, [name(34)], [[U(250, 4)]]), flows],
                    sequence_number=1,
                ),
            ],
            clean=False,
        )
    )

    # Robustness: RFC 3954 does not say what to do with these.
    second = v4_row("192.0.2.2", "198.51.100.2", 2, 200)
    out.append(
        case(
            "s5_2_reserved_template_ids",
            "RFC 3954 sections 5.2 and 6.1 (robustness)",
            '"Template IDs 0-255 are reserved", and the ID of an options '
            'template "is greater than 255". RFC 3954 does not say what a '
            "collector does with a record that has such an ID; rustflow "
            "discards the whole packet: one holding template 255 between a "
            "good Template FlowSet and data, and one holding options "
            "template 100 before data. The packet after them is read.",
            [
                packet(1, [templates(template(256, V4))]),
                discarded(
                    packet(
                        3,
                        [
                            templates(template(256, V4)),
                            templates(template(255, [(4, 1)])),
                            flows,
                        ],
                        sequence_number=1,
                    )
                ),
                discarded(
                    packet(
                        2,
                        [
                            options_templates(
                                options_template(100, [(SYSTEM, 4)], [(34, 4)]),
                                padding=b"\0\0",
                            ),
                            flows,
                        ],
                        sequence_number=2,
                    )
                ),
                packet(1, [data(256, V4_NAMES, [second])], sequence_number=3),
            ],
            clean=False,
        )
    )

    ports = [(4, 1), (7, 2), (5, 1)]
    new, _ = packet(2, [templates(template(300, ports))])
    overrun = u16(256) + u16(4 + 64) + bytes(16)
    out.append(
        case(
            "templates_before_a_broken_flowset",
            "RFC 3954 sections 5.2 and 5.3 (robustness)",
            "A packet whose second FlowSet runs past the end of the "
            "datagram is discarded and not printed (`truncated_flowset`). "
            "RFC 3954 has no rule that the templates read before the broken "
            "FlowSet go with it, as RFC 7011 section 9.1 has, and rustflow "
            "keeps them: template 300, first sent in the broken packet, "
            "decodes the data of the next one.",
            [
                (Datagram(new.payload + overrun), None),
                packet(
                    1,
                    [
                        data(
                            300,
                            [name(t) for t, _ in ports],
                            [[U(6, 1), U(443, 2), U(0, 1)]],
                        )
                    ],
                    sequence_number=1,
                ),
            ],
            clean=False,
        )
    )

    five = [(8, 4), (4, 1)]
    out.append(
        case(
            "s5_3_padding_that_is_not_zero",
            "RFC 3954 sections 5.3 and 6.1 (robustness)",
            '"Padding SHOULD be using zeros." A collector has no use for '
            "the padding octets, so an Options Template FlowSet padded with "
            "`01 02` and a Data FlowSet padded with `aa bb cc` are read as "
            "if the padding were zeros.",
            [
                packet(
                    2,
                    [
                        templates(template(256, five)),
                        options_templates(sampled, padding=b"\x01\x02"),
                    ],
                ),
                packet(
                    2,
                    [
                        rate,
                        data(
                            256,
                            [name(t) for t, _ in five],
                            [[IP("192.0.2.1"), U(6, 1)]],
                            padding=b"\xaa\xbb\xcc",
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
        )
    )

    out.append(
        case(
            "s4_packets_without_records",
            "RFC 3954 sections 4 and 5.1 (robustness)",
            'An Export Packet is a header "followed by one or more '
            'FlowSets", each of one or more records. RFC 3954 does not say '
            "what a collector does with less: a packet of the header alone "
            "is a packet without FlowSets, and a Template FlowSet and an "
            "Options Template FlowSet of Length 4 hold no template. The "
            "packet after them is read.",
            [
                packet(0, []),
                packet(0, [templates()], sequence_number=1),
                packet(0, [options_templates()], sequence_number=2),
                packet(2, [templates(template(256, V4)), flows], sequence_number=3),
            ],
            clean=False,
        )
    )

    good, good_text = packet(2, [templates(template(256, V4)), flows])
    out.append(
        case(
            "s5_1_other_versions",
            "RFC 3954 section 5.1 (robustness)",
            '"The value of this field is 9 for the current version." The '
            "same packet with a Version of 8, and with the 9 in the wrong "
            "octet (0x0900), is not NetFlow version 9, nor a version "
            "rustflow reads: both are discarded, and the packet after them "
            "is read.",
            [
                (Datagram(u16(8) + good.payload[2:]), None),
                (Datagram(u16(0x0900) + good.payload[2:]), None),
                (good, good_text),
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s7_data_before_its_template_in_one_packet",
            "RFC 3954 section 7 (robustness)",
            'Section 7 lets an exporter send a template "in the same '
            'Export Packet" as the data it describes, and does not say '
            "that it must come first. rustflow reads a packet in order, so "
            "a Data FlowSet placed before the Template FlowSet of its "
            "template is left undecoded; the data of the next packet is "
            "decoded.",
            [
                packet(2, [undecoded(256, row_wire), templates(template(256, V4))]),
                packet(1, [data(256, V4_NAMES, [second])], sequence_number=1),
            ],
            clean=False,
        )
    )

    return out


def cases() -> list[Case]:
    out = []

    # Section 11: the RFC's own example, value for value.
    example = [(8, 4), (12, 4), (15, 4), (2, 4), (1, 4)]
    example_names = [name(t) for t, _ in example]
    line_card = options_template(257, [(LINE_CARD, 2)], [(41, 2), (42, 2)])
    out.append(
        case(
            "s11_examples",
            "RFC 3954 section 11 (11.1 to 11.5)",
            "The export packet of the RFC's examples: a Template FlowSet "
            "(template 256), a Data FlowSet of three flow records, an Options "
            "Template FlowSet (template 257, scoped by line card, with two "
            "padding bytes) and a Data FlowSet of two options records. "
            "Count is 7.",
            [
                packet(
                    7,
                    [
                        templates(template(256, example)),
                        data(
                            256,
                            example_names,
                            [
                                # "198.168.1.12" is the RFC's own spelling.
                                [
                                    IP("198.168.1.12"),
                                    IP("10.5.12.254"),
                                    IP("192.168.1.1"),
                                    U(5009, 4),
                                    U(5344385, 4),
                                ],
                                [
                                    IP("192.168.1.27"),
                                    IP("10.5.12.23"),
                                    IP("192.168.1.1"),
                                    U(748, 4),
                                    U(388934, 4),
                                ],
                                [
                                    IP("192.168.1.56"),
                                    IP("10.5.12.65"),
                                    IP("192.168.1.1"),
                                    U(5, 4),
                                    U(6534, 4),
                                ],
                            ],
                        ),
                        options_templates(line_card, padding=b"\0\0"),
                        options_data(
                            257,
                            ["lineCard", name(41), name(42)],
                            [
                                [U(1, 2), U(345, 2), U(10201, 2)],
                                [U(2, 2), U(690, 2), U(20402, 2)],
                            ],
                        ),
                    ],
                )
            ],
            tshark={
                "cflow.count": ["7"],
                "cflow.flowset_id": ["0", "256", "1", "257"],
                "cflow.flowset_length": ["28", "64", "24", "16"],
                "cflow.srcaddr": ["198.168.1.12", "192.168.1.27", "192.168.1.56"],
                "cflow.dstaddr": ["10.5.12.254", "10.5.12.23", "10.5.12.65"],
                "cflow.nexthop": ["192.168.1.1"] * 3,
                "cflow.packets": ["5009", "748", "5"],
                "cflow.octets": ["5344385", "388934", "6534"],
            },
        )
    )

    # Section 5.1: every header field its own value.
    out.append(
        case(
            "s5_1_header",
            "RFC 3954 section 5.1",
            "The packet header, each field a different value: version, "
            "count, sysUpTime, UNIX secs, sequence number and source ID. "
            "Three packets from two source IDs, with sequence numbers that "
            "are not consecutive: the header is reported as sent.",
            [
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]
                        ),
                    ],
                    sys_uptime=0x0102_0304,
                    unix_secs=0x0506_0708,
                    sequence_number=0x090A_0B0C,
                    source_id=0x0D0E_0F10,
                ),
                packet(
                    1,
                    [
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.2", "198.51.100.2", 2, 200)]
                        )
                    ],
                    sys_uptime=0xFFFF_FFFF,
                    unix_secs=0xFFFF_FFFF,
                    sequence_number=0xFFFF_FFFF,
                    source_id=0x0D0E_0F10,
                ),
                packet(
                    1,
                    [templates(template(256, V4))],
                    sys_uptime=0,
                    unix_secs=0,
                    sequence_number=0,
                    source_id=0xFFFF_FFFF,
                ),
            ],
            tshark={
                "cflow.count": ["2", "1", "1"],
                "cflow.sequence": [str(0x090A_0B0C), str(0xFFFF_FFFF), "0"],
                "cflow.source_id": [
                    str(0x0D0E_0F10),
                    str(0x0D0E_0F10),
                    str(0xFFFF_FFFF),
                ],
            },
        )
    )

    # Section 5.2: Template FlowSets.
    v6 = [(27, 16), (28, 16), (2, 8)]
    one = [(4, 1)]
    out.append(
        case(
            "s5_2_template_flowset",
            "RFC 3954 section 5.2",
            "Template FlowSets: one holding two template records (256 and "
            "257), a second in the same packet holding a third with the "
            "highest template ID (65535) and a single one-byte field. Data "
            "of each template follows, in the same packet and in the next.",
            [
                packet(
                    5,
                    [
                        templates(template(256, V4), template(257, v6)),
                        templates(template(65535, one)),
                        data(
                            257,
                            [name(t) for t, _ in v6],
                            [
                                [
                                    IP("2001:db8:1::1"),
                                    IP("2001:db8:2::2"),
                                    U(2**40 + 7, 8),
                                ]
                            ],
                        ),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 3, 300)]
                        ),
                    ],
                ),
                packet(
                    4,
                    [
                        data(
                            65535,
                            ["protocolIdentifier"],
                            [[U(6, 1)], [U(17, 1)], [U(1, 1)], [U(58, 1)]],
                        )
                    ],
                    sequence_number=1,
                ),
            ],
            tshark={
                "cflow.template_id": ["256", "257", "65535"],
                "cflow.srcaddrv6": ["2001:db8:1::1"],
                "cflow.srcaddr": ["192.0.2.1"],
                "cflow.protocol": ["6", "17", "1", "58"],
            },
        )
    )

    # Section 5.3: Data FlowSets and their padding.
    five = [(8, 4), (4, 1)]
    five_names = [name(t) for t, _ in five]
    seven = [(12, 4), (7, 2), (5, 1)]
    seven_names = [name(t) for t, _ in seven]
    out.append(
        case(
            "s5_3_data_flowset_padding",
            "RFC 3954 section 5.3",
            "Data FlowSets padded to a 4-byte boundary. Records of 5 bytes: "
            "one record and 3 padding bytes, two and 2, three and 1, four "
            "and none. Records of 7 bytes: one record and 1 padding byte. "
            "The Length covers the padding, the padding is shorter than a "
            "record, and it must not be read as one. Two Data FlowSets of "
            "one template in a packet are two sets.",
            [
                packet(2, [templates(template(256, five), template(257, seven))]),
                packet(
                    4,
                    [
                        data(
                            256,
                            five_names,
                            [[IP("192.0.2.1"), U(6, 1)]],
                            padding=b"\0\0\0",
                        ),
                        data(
                            256,
                            five_names,
                            [[IP("192.0.2.2"), U(17, 1)], [IP("192.0.2.3"), U(1, 1)]],
                            padding=b"\0\0",
                        ),
                        data(
                            257,
                            seven_names,
                            [[IP("198.51.100.1"), U(443, 2), U(184, 1)]],
                            padding=b"\0",
                        ),
                    ],
                    sequence_number=1,
                ),
                packet(
                    7,
                    [
                        data(
                            256,
                            five_names,
                            [[IP(f"192.0.2.{i}"), U(i, 1)] for i in (4, 5, 6)],
                            padding=b"\0",
                        ),
                        data(
                            256,
                            five_names,
                            [[IP(f"192.0.2.{i}"), U(i, 1)] for i in (7, 8, 9, 10)],
                        ),
                    ],
                    sequence_number=2,
                ),
            ],
            tshark={
                "cflow.flowset_length": ["32", "12", "16", "12", "20", "24"],
                "cflow.srcaddr": [f"192.0.2.{i}" for i in range(1, 11)],
                "cflow.dstaddr": ["198.51.100.1"],
            },
        )
    )

    # Section 6.1: Options Template FlowSets.
    every_scope = options_template(
        300,
        [(SYSTEM, 4), (INTERFACE, 4), (LINE_CARD, 4), (CACHE, 4), (TEMPLATE, 2)],
        [(34, 4)],
    )
    sampler = options_template(301, [(SYSTEM, 4)], [(34, 4), (35, 1)])
    interface = options_template(302, [(INTERFACE, 4)], [(82, 8), (83, 16)])
    out.append(
        case(
            "s6_1_options_template_flowset",
            "RFC 3954 section 6.1",
            "Options Template FlowSets. Option Scope Length and Option "
            "Length are in bytes, not fields. One template scoped by all "
            "five scope types (System, Interface, Line Card, Cache, "
            "Template), in a FlowSet with two padding bytes; two more "
            "templates in one FlowSet, the second with strings.",
            [
                packet(
                    3,
                    [
                        options_templates(every_scope, padding=b"\0\0"),
                        options_templates(sampler, interface),
                    ],
                ),
                packet(
                    4,
                    [
                        options_data(
                            300,
                            [
                                SCOPE_NAMES[s]
                                for s in (SYSTEM, INTERFACE, LINE_CARD, CACHE, TEMPLATE)
                            ]
                            + [name(34)],
                            [
                                [
                                    U(0x0A00_0001, 4),
                                    U(7, 4),
                                    U(2, 4),
                                    U(3, 4),
                                    U(256, 2),
                                    U(1000, 4),
                                ]
                            ],
                        ),
                        options_data(
                            301,
                            [SCOPE_NAMES[SYSTEM], name(34), name(35)],
                            [[U(1, 4), U(100, 4), U(2, 1)]],
                            padding=b"\0\0\0",
                        ),
                        options_data(
                            302,
                            [SCOPE_NAMES[INTERFACE], name(82), name(83)],
                            [
                                [U(1, 4), STR("Gi0/0/1", 8), STR("uplink to core", 16)],
                                [
                                    U(2, 4),
                                    STR("Te0/1/10", 8),
                                    STR("0123456789abcdef", 16),
                                ],
                            ],
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
            tshark={
                "cflow.template_id": ["300", "301", "302"],
                "cflow.if_name": ["Gi0/0/1", "Te0/1/10"],
            },
        )
    )

    # Section 6.2: Options Data Records.
    out.append(
        case(
            "s6_2_options_data_record",
            "RFC 3954 section 6.2",
            "Options data records: scope values first, then the option "
            "values, in template order. Scope fields of 1, 2 and 4 bytes; "
            "a FlowSet of three records, and one of a single record with "
            "padding.",
            [
                packet(
                    2,
                    [
                        options_templates(
                            options_template(
                                400,
                                [(LINE_CARD, 1), (INTERFACE, 2)],
                                [(41, 4), (42, 8)],
                            ),
                            options_template(
                                401, [(SYSTEM, 4)], [(36, 2), (37, 2), (34, 2)]
                            ),
                            padding=b"\0\0",
                        )
                    ],
                ),
                packet(
                    4,
                    [
                        options_data(
                            400,
                            ["lineCard", "interface", name(41), name(42)],
                            [
                                [U(1, 1), U(101, 2), U(11, 4), U(2**33, 8)],
                                [U(2, 1), U(102, 2), U(22, 4), U(2**34, 8)],
                                [
                                    U(255, 1),
                                    U(65535, 2),
                                    U(2**32 - 1, 4),
                                    U(2**64 - 1, 8),
                                ],
                            ],
                            padding=b"\0\0\0",
                        ),
                        options_data(
                            401,
                            ["system", name(36), name(37), name(34)],
                            [[U(42, 4), U(60, 2), U(15, 2), U(1024, 2)]],
                            padding=b"\0\0",
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
        )
    )

    # Section 7: template management.
    wide = [(8, 4), (12, 4), (2, 8), (1, 8)]
    wide_names = [name(t) for t, _ in wide]
    out.append(
        case(
            "s7_template_refresh_and_redefinition",
            "RFC 3954 sections 7 and 9",
            "Template 256 is sent, used, sent again unchanged (a refresh) "
            "and used again; then it is sent with a new definition, which "
            "must override the old one at once (section 9): the data that "
            "follows, in the same packet and the next, is read by the new "
            "definition.",
            [
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]
                        ),
                    ],
                ),
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.2", "198.51.100.2", 2, 200)]
                        ),
                    ],
                    sequence_number=1,
                ),
                packet(
                    2,
                    [
                        templates(template(256, wide)),
                        data(
                            256,
                            wide_names,
                            [
                                [
                                    IP("192.0.2.3"),
                                    IP("198.51.100.3"),
                                    U(2**32 + 3, 8),
                                    U(2**40 + 300, 8),
                                ]
                            ],
                        ),
                    ],
                    sequence_number=2,
                ),
                packet(
                    1,
                    [
                        data(
                            256,
                            wide_names,
                            [[IP("192.0.2.4"), IP("198.51.100.4"), U(4, 8), U(400, 8)]],
                        )
                    ],
                    sequence_number=3,
                ),
            ],
            # Wireshark keeps the first definition of a template it has
            # seen, so it cannot vouch for the counters after the change.
            tshark={"cflow.srcaddr": [f"192.0.2.{i}" for i in (1, 2, 3, 4)]},
        )
    )

    swapped = [(12, 4), (8, 4), (1, 4), (2, 4)]
    swapped_names = [name(t) for t, _ in swapped]
    out.append(
        case(
            "s7_template_id_scope",
            "RFC 3954 sections 7 and 9",
            "Template IDs are unique per exporter and per observation "
            "domain (source ID). Template 256 means one thing in source ID "
            "1 of exporter 192.0.2.1, another in its source ID 2, and a "
            "third from exporter 192.0.2.2; data of each is read by its own "
            "definition. Source ID 3 never sent a template 256, so its data "
            "stays undecoded.",
            [
                packet(1, [templates(template(256, V4))], source_id=1),
                packet(1, [templates(template(256, swapped))], source_id=2),
                packet(
                    1,
                    [
                        templates(
                            template(256, [(4, 1), (7, 2), (11, 2), (5, 1), (10, 2)])
                        )
                    ],
                    source_id=1,
                    src="192.0.2.2",
                ),
                packet(
                    1,
                    [
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.10", "198.51.100.10", 1, 2)]
                        )
                    ],
                    source_id=1,
                    sequence_number=1,
                ),
                packet(
                    1,
                    [
                        data(
                            256,
                            swapped_names,
                            [[IP("198.51.100.20"), IP("192.0.2.20"), U(3, 4), U(4, 4)]],
                        )
                    ],
                    source_id=2,
                    sequence_number=1,
                ),
                packet(
                    2,
                    [
                        data(
                            256,
                            [name(t) for t in (4, 7, 11, 5, 10)],
                            [
                                [U(6, 1), U(1024, 2), U(443, 2), U(0, 1), U(5, 2)],
                                [U(17, 1), U(53, 2), U(5353, 2), U(184, 1), U(6, 2)],
                            ],
                        )
                    ],
                    source_id=1,
                    sequence_number=1,
                    src="192.0.2.2",
                ),
                packet(1, [undecoded(256, bytes(range(16)))], source_id=3),
            ],
            clean=False,
        )
    )

    # Section 8: field types.
    typed = [
        (1, 4),
        (2, 4),
        (3, 4),
        (4, 1),
        (5, 1),
        (6, 1),
        (7, 2),
        (8, 4),
        (9, 1),
        (10, 2),
        (11, 2),
        (12, 4),
        (13, 1),
        (14, 2),
        (15, 4),
        (16, 2),
        (17, 2),
        (18, 4),
        (21, 4),
        (22, 4),
        (56, 6),
        (58, 2),
        (60, 1),
        (61, 1),
        (70, 3),
        (80, 6),
    ]
    typed_row = [
        U(123456, 4),
        U(789, 4),
        U(1, 4),
        U(6, 1),
        U(0xB8, 1),
        U(0x1B, 1),
        U(51000, 2),
        IP("192.0.2.1"),
        U(24, 1),
        U(11, 2),
        U(443, 2),
        IP("198.51.100.1"),
        U(22, 1),
        U(21, 2),
        IP("203.0.113.1"),
        U(64496, 2),
        U(64511, 2),
        IP("203.0.113.254"),
        U(3_599_000, 4),
        U(3_590_000, 4),
        MAC("02:00:00:00:00:aa"),
        U(100, 2),
        U(4, 1),
        U(1, 1),
        HEX("000641"),
        MAC("02:00:00:00:00:bb"),
    ]
    wide_typed = [
        (1, 8),
        (2, 8),
        (3, 8),
        (10, 4),
        (14, 4),
        (16, 4),
        (17, 4),
        (27, 16),
        (28, 16),
        (29, 1),
        (30, 1),
        (31, 3),
        (62, 16),
        (82, 5),
        (83, 12),
    ]
    wide_row = [
        U(2**40, 8),
        U(2**33, 8),
        U(2**32, 8),
        U(2**24 + 1, 4),
        U(2**24 + 2, 4),
        U(4_200_000_001, 4),
        U(4_200_000_002, 4),
        IP("2001:db8:a::1"),
        IP("2001:db8:b::2"),
        U(48, 1),
        U(64, 1),
        U(0xABCDE, 3),
        IP("fe80::1"),
        STR("xe-0", 5),
        STR("to peer", 12),
    ]
    out.append(
        case(
            "s8_field_types",
            "RFC 3954 section 8",
            "Field types at the lengths section 8 gives them, and at the "
            "other lengths it allows where the length is N: counters "
            "(IN_BYTES, IN_PKTS, FLOWS) of 4 and of 8 bytes, interfaces of 2 "
            "and of 4, AS numbers of 2 and of 4, a 3-byte IPv6 flow label, "
            "a 3-byte MPLS label, MAC addresses, IPv4 and IPv6 addresses, "
            "and names padded with NULs to the field's length.",
            [
                packet(2, [templates(template(256, typed), template(257, wide_typed))]),
                packet(
                    2,
                    [
                        data(
                            256, [name(t) for t, _ in typed], [typed_row], padding=b"\0"
                        ),
                        data(
                            257,
                            [name(t) for t, _ in wide_typed],
                            [wide_row],
                            padding=b"\0",
                        ),
                    ],
                    sequence_number=1,
                ),
            ],
            tshark={
                "cflow.octets": ["123456", str(2**40)],
                "cflow.srcmac": ["02:00:00:00:00:aa"],
                "cflow.srcaddrv6": ["2001:db8:a::1"],
                "cflow.if_name": ["xe-0"],
                "cflow.if_descr": ["to peer"],
            },
        )
    )

    # 32769 has bit 15 set, which IPFIX reads as "an enterprise number
    # follows". NetFlow v9 has no such bit: the field is four bytes.
    vendor = [(8, 4), (32769, 4), (40001, 2), (1, 4)]
    out.append(
        case(
            "s8_unknown_field_types",
            "RFC 3954 section 8",
            "Field types the collector has no definition for (40001, and "
            "32769, whose top bit means nothing in v9) keep their bytes and "
            "their length, so the fields after them are still read at the "
            "right offset.",
            [
                packet(
                    3,
                    [
                        templates(template(256, vendor)),
                        data(
                            256,
                            [name(t) for t, _ in vendor],
                            [
                                [
                                    IP("192.0.2.1"),
                                    HEX("deadbeef"),
                                    HEX("cafe"),
                                    U(1000, 4),
                                ],
                                [
                                    IP("192.0.2.2"),
                                    HEX("00000001"),
                                    HEX("0002"),
                                    U(2000, 4),
                                ],
                            ],
                            padding=b"\0\0",
                        ),
                    ],
                )
            ],
            tshark={
                "cflow.srcaddr": ["192.0.2.1", "192.0.2.2"],
                "cflow.octets": ["1000", "2000"],
            },
        )
    )

    # Section 9: the collector side.
    row = record(V4_NAMES, v4_row("192.0.2.1", "198.51.100.1", 1, 100)).wire
    options_row = U(1, 4).wire + U(100, 4).wire
    out.append(
        case(
            "s9_data_before_template",
            "RFC 3954 section 9 (robustness)",
            "Data and options data arrive before their templates, which the "
            "collector must not assume to be in the same packet. A packet is "
            "printed as it was read, so the first two keep their FlowSets "
            "undecoded, as sent; once the templates arrive, data of the same "
            "templates is decoded. Section 9 has a collector that can store "
            "the early records and decode them later (SHOULD); rustflow does "
            "not store them, and their flows are not written.",
            [
                packet(1, [undecoded(256, row)]),
                packet(1, [undecoded(257, options_row)], sequence_number=1),
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        options_templates(
                            options_template(257, [(SYSTEM, 4)], [(34, 4)])
                        ),
                    ],
                    sequence_number=2,
                ),
                packet(
                    2,
                    [
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.2", "198.51.100.2", 2, 200)]
                        ),
                        options_data(257, ["system", name(34)], [[U(1, 4), U(100, 4)]]),
                    ],
                    sequence_number=3,
                ),
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s9_template_kinds_share_ids",
            "RFC 3954 sections 6.1 and 9",
            "Templates and options templates share one ID space: an options "
            "template sent with the ID of a template overrides it, and the "
            "other way around.",
            [
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]
                        ),
                    ],
                ),
                packet(
                    2,
                    [
                        options_templates(
                            options_template(256, [(INTERFACE, 4)], [(34, 4)])
                        ),
                        options_data(
                            256, ["interface", name(34)], [[U(7, 4), U(500, 4)]]
                        ),
                    ],
                    sequence_number=1,
                ),
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.2", "198.51.100.2", 2, 200)]
                        ),
                    ],
                    sequence_number=2,
                ),
            ],
        )
    )

    # Section 4: FlowSet IDs below 256 other than 0 and 1 are reserved.
    reserved = [
        Pair(
            flow_set(i, bytes([i]) * 8),
            {"type": "unknown", "set_id": i, "body": f"{i:02x}" * 8},
        )
        for i in (2, 3, 255)
    ]
    out.append(
        case(
            "s4_reserved_flowset_ids",
            "RFC 3954 sections 4 and 5.2",
            "FlowSet IDs 2 to 255 are reserved for FlowSets yet to be "
            "defined. A collector steps over them by their Length and reads "
            "the FlowSets around them.",
            [
                packet(
                    2,
                    [
                        templates(template(256, V4)),
                        reserved[0],
                        reserved[1],
                        data(
                            256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]
                        ),
                        reserved[2],
                    ],
                )
            ],
            clean=False,
        )
    )

    # Robustness: RFC 3954 does not say what to do with these.
    good, good_text = packet(
        2,
        [
            templates(template(256, V4)),
            data(256, V4_NAMES, [v4_row("192.0.2.9", "198.51.100.9", 9, 900)]),
        ],
        sequence_number=9,
    )
    out.append(
        case(
            "truncated_header",
            "RFC 3954 section 5.1 (robustness)",
            "Datagrams cut inside the 20-byte header (19, 10 and 2 bytes) "
            "are discarded; the whole packet after them is read.",
            [(Datagram(good.payload[:n]), None) for n in (19, 10, 2)]
            + [(good, good_text)],
            clean=False,
        )
    )

    first = packet(1, [templates(template(256, V4))])
    head, _ = packet(
        3,
        [
            templates(template(256, V4)),
            data(256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]),
        ],
        sequence_number=1,
    )
    overrun = u16(256) + u16(4 + 32) + row
    short = u16(256) + u16(3) + row
    after, after_text = packet(
        1,
        [data(256, V4_NAMES, [v4_row("192.0.2.3", "198.51.100.3", 3, 300)])],
        sequence_number=2,
    )
    out.append(
        case(
            "truncated_flowset",
            "RFC 3954 sections 5.2 and 5.3 (robustness)",
            "A FlowSet whose Length runs past the end of the datagram, and "
            "one whose Length (3) is shorter than its own header. RFC 3954 "
            "does not say what a collector does; rustflow discards the whole "
            "packet, the FlowSets before the broken one included, and reads "
            "the packets around it.",
            [
                first,
                (Datagram(head.payload + overrun), None),
                (Datagram(head.payload + short), None),
                (after, after_text),
            ],
            clean=False,
        )
    )

    sampled = [(SYSTEM, 4)], [(34, 4)]
    flows = data(256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)])
    out.append(
        case(
            "s5_2_template_flowset_padding",
            "RFC 3954 sections 5.2 and 6.1 (robustness)",
            "Zero octets after the last record of a Template FlowSet (4) "
            "and of an Options Template FlowSet (8), enough to hold the "
            "start of another record. RFC 3954 has no use for so many, and "
            "does not say what a collector does; no record starts with "
            "Template ID 0, so rustflow reads them as padding, and the "
            "records after them by the templates before them.",
            [
                packet(
                    4,
                    [
                        templates(template(256, V4), padding=b"\0" * 4),
                        options_templates(
                            options_template(257, *sampled), padding=b"\0" * 8
                        ),
                        flows,
                        options_data(
                            257,
                            [scope_name(SYSTEM), name(34)],
                            [[U(0, 4), U(1000, 4)]],
                        ),
                    ],
                )
            ],
            clean=False,
        )
    )

    out.append(
        case(
            "s5_3_flowset_shorter_than_a_record",
            "RFC 3954 sections 2 and 5.3 (robustness)",
            "A Data FlowSet is one or more records, so 8 octets sent by a "
            "template of 16-octet records are not padding: the template is "
            "not the one they were sent by, and they are reported as they "
            "are. So is data of a template with a field of 65535 octets, "
            "which is a variable length in IPFIX and has no meaning here. "
            "A FlowSet of no octets at all loses nothing, and has no "
            "records.",
            [
                packet(
                    2,
                    [
                        templates(
                            template(256, V4), template(257, [(8, 4), (82, 65535)])
                        )
                    ],
                ),
                packet(1, [undecoded(256, bytes(range(1, 9)))], sequence_number=1),
                packet(
                    1,
                    [undecoded(257, IP("192.0.2.1").wire + b"\x04eth0")],
                    sequence_number=2,
                ),
                packet(0, [data(256, V4_NAMES, [])], sequence_number=3),
                packet(1, [flows], sequence_number=4),
            ],
            clean=False,
        )
    )

    return out + more_cases() + more_field_types() + collector_side()
