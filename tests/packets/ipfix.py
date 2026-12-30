"""IPFIX messages (RFC 7011), with the lists of RFC 6313."""

import dataclasses

from packets.values import IP, U, record
from packets.wire import Datagram, Pair, u8, u16, u32

VARIABLE = 65535
# The private enterprise number reserved for documentation (RFC 5612).
PEN = 32473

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
    18: "bgpNextHopIPv4Address",
    21: "flowEndSysUpTime",
    22: "flowStartSysUpTime",
    27: "sourceIPv6Address",
    28: "destinationIPv6Address",
    29: "sourceIPv6PrefixLength",
    30: "destinationIPv6PrefixLength",
    32: "icmpTypeCodeIPv4",
    34: "samplingInterval",
    40: "exportedOctetTotalCount",
    41: "exportedMessageTotalCount",
    42: "exportedFlowRecordTotalCount",
    56: "sourceMacAddress",
    58: "vlanId",
    59: "postVlanId",
    60: "ipVersion",
    62: "ipNextHopIPv6Address",
    63: "bgpNextHopIPv6Address",
    82: "interfaceName",
    83: "interfaceDescription",
    85: "octetTotalCount",
    86: "packetTotalCount",
    90: "mplsVpnRouteDistinguisher",
    95: "applicationId",
    130: "exporterIPv4Address",
    131: "exporterIPv6Address",
    137: "commonPropertiesId",
    139: "icmpTypeCodeIPv6",
    141: "lineCardId",
    143: "meteringProcessId",
    144: "exportingProcessId",
    145: "templateId",
    149: "observationDomainId",
    150: "flowStartSeconds",
    151: "flowEndSeconds",
    152: "flowStartMilliseconds",
    153: "flowEndMilliseconds",
    154: "flowStartMicroseconds",
    155: "flowEndMicroseconds",
    156: "flowStartNanoseconds",
    158: "flowStartDeltaMicroseconds",
    159: "flowEndDeltaMicroseconds",
    160: "systemInitTimeMilliseconds",
    164: "ignoredPacketTotalCount",
    165: "ignoredOctetTotalCount",
    166: "notSentFlowTotalCount",
    167: "notSentPacketTotalCount",
    168: "notSentOctetTotalCount",
    173: "flowKeyIndicator",
    195: "ipDiffServCodePoint",
    210: "paddingOctets",
    224: "ipTotalLength",
    243: "dot1qVlanId",
    254: "postDot1qVlanId",
    256: "ethernetType",
    276: "dataRecordsReliability",
    291: "basicList",
    292: "subTemplateList",
    293: "subTemplateMultiList",
    301: "selectionSequenceId",
    302: "selectorId",
    303: "informationElementId",
    304: "selectorAlgorithm",
    305: "samplingPacketInterval",
    306: "samplingPacketSpace",
    311: "samplingProbability",
    322: "observationTimeSeconds",
    323: "observationTimeMilliseconds",
    324: "observationTimeMicroseconds",
    326: "digestHashValue",
    339: "informationElementDataType",
    340: "informationElementDescription",
    341: "informationElementName",
    342: "informationElementRangeBegin",
    343: "informationElementRangeEnd",
    344: "informationElementSemantics",
    345: "informationElementUnits",
    346: "privateEnterpriseNumber",
    434: "mibObjectValueInteger",
    443: "mibObjectValueTable",
    483: "bgpCommunity",
    484: "bgpSourceCommunityList",
}

# A field specifier is (element ID, length) or, for an enterprise-specific
# element, (element ID, length, enterprise number).
Spec = tuple


def name(spec: Spec) -> str:
    """The key an element is printed under: IANA's name, or for an element
    the collector has no definition of, its number as `(id)` or
    `(pen/id)`."""
    if len(spec) == 3:
        return f"{spec[2]}/{spec[0]}"
    return NAMES.get(spec[0], str(spec[0]))


def names(specs: list[Spec]) -> list[str]:
    return [name(spec) for spec in specs]


def spec_wire(spec: Spec) -> bytes:
    """Section 3.2: the top bit of the element ID says an enterprise number
    follows."""
    if len(spec) == 3:
        return u16(0x8000 | spec[0]) + u16(spec[1]) + u32(spec[2])
    return u16(spec[0]) + u16(spec[1])


def spec_text(spec: Spec) -> dict:
    text = {"information_element_id": spec[0], "field_length": spec[1]}
    if len(spec) == 3:
        text["enterprise_number"] = spec[2]
    return text


# List semantics (RFC 6313 section 4.4), by the name IANA's registry gives.
SEMANTICS = {
    0: "noneOf",
    1: "exactlyOneOf",
    2: "oneOrMoreOf",
    3: "allOf",
    4: "ordered",
    0xFF: "undefined",
}


def semantic_text(semantic: int):
    """A semantic IANA has not assigned prints as `unassigned`."""
    return SEMANTICS.get(semantic, {"unassigned": semantic})


def listed(semantic: int, spec: Spec, values: list) -> dict:
    """A basicList as printed: its semantic, its field specifier and its
    values (RFC 6313 section 4.5.1)."""
    return {
        "semantic": semantic_text(semantic),
        "field": spec_text(spec),
        "values": values,
    }


def group(
    template_id: int, records: list | None = None, data: bytes | None = None
) -> dict:
    """Records of a template as a list prints them, or for a template the
    collector does not have, the octets (RFC 6313 sections 4.5.2 and
    4.5.3)."""
    if data is not None:
        return {"template_id": template_id, "data": data.hex()}
    return {"template_id": template_id, "records": records}


def sub_listed(
    semantic: int,
    template_id: int,
    records: list | None = None,
    data: bytes | None = None,
) -> dict:
    """A subTemplateList as printed: its semantic and its records."""
    return {"semantic": semantic_text(semantic), **group(template_id, records, data)}


def multi_listed(semantic: int, groups: list[dict]) -> dict:
    """A subTemplateMultiList as printed: its semantic and its groups."""
    return {"semantic": semantic_text(semantic), "groups": groups}


def a_set(set_id: int, body: bytes, padding: bytes = b"") -> bytes:
    """Section 3.3: Set ID, Length (header and padding included), records,
    padding."""
    return u16(set_id) + u16(4 + len(body) + len(padding)) + body + padding


def template(template_id: int, specs: list[Spec]) -> Pair:
    """Section 3.4.1. With no fields, a withdrawal (section 8.1)."""
    wire = u16(template_id) + u16(len(specs)) + b"".join(map(spec_wire, specs))
    text = {"template_id": template_id, "fields": [spec_text(s) for s in specs]}
    return Pair(wire, text)


def templates(*records: Pair, padding: bytes = b"") -> Pair:
    wire = a_set(2, b"".join(r.wire for r in records), padding)
    return Pair(wire, {"type": "templates", "templates": [r.text for r in records]})


def options_template(template_id: int, scopes: list[Spec], options: list[Spec]) -> Pair:
    """Section 3.4.2.2: Field Count counts the scope fields too."""
    wire = u16(template_id) + u16(len(scopes) + len(options)) + u16(len(scopes))
    wire += b"".join(map(spec_wire, scopes + options))
    text = {
        "template_id": template_id,
        "scope_fields": [spec_text(s) for s in scopes],
        "option_fields": [spec_text(s) for s in options],
    }
    return Pair(wire, text)


def options_withdrawal(template_id: int) -> Pair:
    """Section 8.1: an options template withdrawal has no scope field
    count."""
    text = {"template_id": template_id, "scope_fields": [], "option_fields": []}
    return Pair(u16(template_id) + u16(0), text)


def options_templates(*records: Pair, padding: bytes = b"") -> Pair:
    wire = a_set(3, b"".join(r.wire for r in records), padding)
    return Pair(
        wire, {"type": "options_templates", "templates": [r.text for r in records]}
    )


def data(
    template_id: int,
    keys: list[str],
    rows: list[list[Pair]],
    padding: bytes = b"",
    kind: str = "data",
) -> Pair:
    """Section 3.4.3: a Data Set of a template the collector has."""
    records = [record(keys, row) for row in rows]
    wire = a_set(template_id, b"".join(r.wire for r in records), padding)
    text = {
        "type": kind,
        "template_id": template_id,
        "records": [r.text for r in records],
    }
    return Pair(wire, text)


def options_data(
    template_id: int, keys: list[str], rows: list[list[Pair]], padding: bytes = b""
) -> Pair:
    """A Data Set of options records."""
    return data(template_id, keys, rows, padding, kind="options_data")


def undecoded(template_id: int, body: bytes) -> Pair:
    """A Data Set of a template the collector lacks: kept as sent."""
    text = {"type": "undecoded", "set_id": template_id, "body": body.hex()}
    return Pair(a_set(template_id, body), text)


def short(value: Pair) -> Pair:
    """Section 7, figure R: a variable-length value after one length
    octet."""
    assert len(value.wire) < 255
    return Pair(u8(len(value.wire)) + value.wire, value.text)


def long(value: Pair) -> Pair:
    """Section 7, figure S: a variable-length value after 255 and two
    length octets."""
    return Pair(u8(255) + u16(len(value.wire)) + value.wire, value.text)


def message(
    sets: list[Pair],
    export_time: int = 1_700_000_000,
    sequence_number: int = 0,
    domain: int = 0,
    src: str = "192.0.2.1",
) -> tuple[Datagram, dict]:
    """Section 3.1. `sequence_number` counts the data records sent before
    this message."""
    body = b"".join(s.wire for s in sets)
    length = 16 + len(body)
    wire = u16(10) + u16(length) + u32(export_time) + u32(sequence_number)
    wire += u32(domain) + body
    text = {
        "protocol": "ipfix",
        "packet": {
            "version": 10,
            "length": length,
            "export_time": export_time,
            "sequence_number": sequence_number,
            "observation_domain_id": domain,
            "sets": [s.text for s in sets],
        },
    }
    return Datagram(wire, src=src, dst_port=4739), text


def raw(payload: bytes) -> tuple[Datagram, None]:
    """A datagram the collector must discard."""
    return Datagram(payload, dst_port=4739), None


def after(seconds: int, packet: tuple[Datagram, dict]) -> tuple[Datagram, dict]:
    """The message, received `seconds` after the one before it."""
    datagram, text = packet
    return dataclasses.replace(datagram, after=seconds), text


V4 = [(8, 4), (12, 4), (2, 4), (1, 4)]


def v4_row(src: str, dst: str, packets: int, octets: int) -> list[Pair]:
    return [IP(src), IP(dst), U(packets, 4), U(octets, 4)]


def ntp(unix_seconds: int, fraction: int, text: str) -> Pair:
    """An NTP timestamp (sections 6.1.9 and 6.1.10): seconds since 1900 and
    a fraction in units of 2^-32 seconds."""
    return Pair(u32(unix_seconds + 2_208_988_800) + u32(fraction), text)


def basic_list(semantic: int, spec: Spec, values: list[Pair]) -> Pair:
    """RFC 6313 section 4.5.1: the semantic, the field specifier and the
    values, without the length a variable-length field puts before them."""
    wire = u8(semantic) + spec_wire(spec) + b"".join(v.wire for v in values)
    return Pair(wire, listed(semantic, spec, [v.text for v in values]))


def sub_template_list(semantic: int, template_id: int, records: list[Pair]) -> Pair:
    """RFC 6313 section 4.5.2: the semantic, the Template ID and the
    records."""
    wire = u8(semantic) + u16(template_id) + b"".join(r.wire for r in records)
    return Pair(wire, sub_listed(semantic, template_id, [r.text for r in records]))


def records_of(template_id: int, records: list[Pair]) -> Pair:
    """RFC 6313 section 4.5.3: a group of a subTemplateMultiList, whose
    length counts its own four octets."""
    rows = b"".join(r.wire for r in records)
    wire = u16(template_id) + u16(4 + len(rows)) + rows
    return Pair(wire, group(template_id, [r.text for r in records]))


def sub_template_multi_list(semantic: int, groups: list[Pair]) -> Pair:
    wire = u8(semantic) + b"".join(g.wire for g in groups)
    return Pair(wire, multi_listed(semantic, [g.text for g in groups]))
