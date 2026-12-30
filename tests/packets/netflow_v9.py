"""NetFlow v9 export packets (RFC 3954)."""

import dataclasses

from packets.values import IP, U, record
from packets.wire import Datagram, Pair, u16, u32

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
