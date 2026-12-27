"""sFlow version 5 cases.

sFlow has no RFC. The reference is "sFlow Version 5" (sflow.org, July
2004), whose section 5, "sFlow Datagram Format", defines every structure
in XDR (RFC 4506): all integers are 32 or 64 bits, big-endian, and
variable-length data is padded with zeros to a multiple of four bytes.
Dropped-packet notifications are from "sFlow Dropped Packet Notification
Structures" (sflow.org, October 2020).
"""

import ipaddress
import re

from wire import Case, Datagram, Pair, case, frame, ip, mac, u32, u64

SPEC = "sFlow Version 5 section 5"
DROPS = "sFlow Dropped Packet Notification Structures section 2"

HEADER_PROTOCOLS = {
    1: "ethernet_iso88023",
    2: "iso88024_token_bus",
    3: "iso88025_token_ring",
    4: "fddi",
    5: "frame_relay",
    6: "x25",
    7: "ppp",
    8: "smds",
    9: "aal5",
    10: "aal5_ip",
    11: "ipv4",
    12: "ipv6",
    13: "mpls",
    14: "pos",
}


def opaque(data: bytes) -> bytes:
    """XDR variable-length opaque data (RFC 4506 section 4.10)."""
    return u32(len(data)) + data + b"\0" * (-len(data) % 4)


def address(value: str | None) -> Pair:
    """`union address`: a type, then 0, 4 or 16 bytes."""
    if value is None:
        return Pair(u32(0), None)
    parsed = ipaddress.ip_address(value)
    return Pair(u32(1 if parsed.version == 4 else 2) + parsed.packed, str(parsed))


def data_format(enterprise: int, number: int) -> bytes:
    """`data_format`: 20 bits of enterprise, 12 of format number."""
    return u32(enterprise << 12 | number)


def tagged(variant: str, fields: dict) -> dict:
    """A sample or record as rustflow prints it: its kind, in snake case,
    as `type`, beside its fields."""
    kind = re.sub(r"(?<!^)(?=[A-Z])", "_", variant).lower()
    assert "type" not in fields, variant
    return {"type": kind, **fields}


def structure(
    variant: str, number: int, fields: list[tuple[str, bytes, object]]
) -> Pair:
    """A standard record: its format, its length, its fields; printed as
    the variant holding the fields by name."""
    body = b"".join(wire for _, wire, _ in fields)
    # A field without a value, such as an unknown address, is left out.
    text = tagged(
        variant, {key: value for key, _, value in fields if value is not None}
    )
    return Pair(data_format(0, number) + opaque(body), text)


def unknown(enterprise: int, number: int, body: bytes) -> Pair:
    """A sample or record of a format the collector does not know, kept as
    sent."""
    text = tagged(
        "Unknown",
        {"format": {"enterprise": enterprise, "format": number}, "data": body.hex()},
    )
    return Pair(data_format(enterprise, number) + opaque(body), text)


def n32(key: str, value: int) -> tuple[str, bytes, object]:
    return key, u32(value), value


def n64(key: str, value: int) -> tuple[str, bytes, object]:
    return key, u64(value), value


def signed32(key: str, value: int) -> tuple[str, bytes, object]:
    return key, value.to_bytes(4, "big", signed=True), value


def addr(key: str, value: str | None) -> tuple[str, bytes, object]:
    pair = address(value)
    return key, pair.wire, pair.text


def fixed_ip(key: str, value: str) -> tuple[str, bytes, object]:
    """`ip_v4` or `ip_v6`: fixed-length opaque, without a type."""
    return key, ip(value), str(ipaddress.ip_address(value))


def mac_field(key: str, value: str) -> tuple[str, bytes, object]:
    """`mac`: six bytes of fixed-length opaque, padded to eight."""
    return key, mac(value) + b"\0\0", value


def text_field(key: str, value: str) -> tuple[str, bytes, object]:
    return key, opaque(value.encode()), value


def bytes_field(key: str, value: bytes) -> tuple[str, bytes, object]:
    return key, opaque(value), value.hex()


def array(items: list[bytes]) -> bytes:
    """An XDR variable-length array: a count, then the elements."""
    return u32(len(items)) + b"".join(items)


# Flow records.


def sampled_header(
    protocol: int, frame_length: int, stripped: int, header: bytes
) -> Pair:
    name = HEADER_PROTOCOLS.get(protocol, {"unassigned": protocol})
    return structure(
        "SampledHeader",
        1,
        [
            ("protocol", u32(protocol), name),
            n32("frame_length", frame_length),
            n32("stripped", stripped),
            bytes_field("header", header),
        ],
    )


def sampled_ethernet(length: int, src: str, dst: str, ether_type: int) -> Pair:
    return structure(
        "SampledEthernet",
        2,
        [
            n32("length", length),
            mac_field("src_mac", src),
            mac_field("dst_mac", dst),
            n32("ether_type", ether_type),
        ],
    )


def sampled_ip(
    variant,
    number,
    last,
    length,
    protocol,
    src,
    dst,
    src_port,
    dst_port,
    tcp_flags,
    value,
) -> Pair:
    return structure(
        variant,
        number,
        [
            n32("length", length),
            n32("protocol", protocol),
            fixed_ip("src_ip", src),
            fixed_ip("dst_ip", dst),
            n32("src_port", src_port),
            n32("dst_port", dst_port),
            n32("tcp_flags", tcp_flags),
            n32(last, value),
        ],
    )


def sampled_ipv4(*fields) -> Pair:
    return sampled_ip("SampledIpv4", 3, "tos", *fields)


def sampled_ipv6(*fields) -> Pair:
    return sampled_ip("SampledIpv6", 4, "priority", *fields)


def extended_switch(
    src_vlan: int, src_priority: int, dst_vlan: int, dst_priority: int
) -> Pair:
    return structure(
        "ExtendedSwitch",
        1001,
        [
            n32("src_vlan", src_vlan),
            n32("src_priority", src_priority),
            n32("dst_vlan", dst_vlan),
            n32("dst_priority", dst_priority),
        ],
    )


def extended_router(nexthop: str | None, src_mask_len: int, dst_mask_len: int) -> Pair:
    return structure(
        "ExtendedRouter",
        1002,
        [
            addr("nexthop", nexthop),
            n32("src_mask_len", src_mask_len),
            n32("dst_mask_len", dst_mask_len),
        ],
    )


def extended_gateway(
    nexthop, router_as, src_as, src_peer_as, path, communities, localpref
) -> Pair:
    """`path` is a list of ("as_set" or "as_sequence", [AS numbers])."""
    kinds = {"as_set": 1, "as_sequence": 2}
    segments = [
        u32(kinds[kind]) + array([u32(n) for n in numbers]) for kind, numbers in path
    ]
    return structure(
        "ExtendedGateway",
        1003,
        [
            addr("nexthop", nexthop),
            n32("as", router_as),
            n32("src_as", src_as),
            n32("src_peer_as", src_peer_as),
            (
                "dst_as_path",
                array(segments),
                [{kind: numbers} for kind, numbers in path],
            ),
            ("communities", array([u32(c) for c in communities]), communities),
            n32("localpref", localpref),
        ],
    )


def extended_user(
    src_charset: int, src_user: bytes, dst_charset: int, dst_user: bytes
) -> Pair:
    return structure(
        "ExtendedUser",
        1004,
        [
            n32("src_charset", src_charset),
            bytes_field("src_user", src_user),
            n32("dst_charset", dst_charset),
            bytes_field("dst_user", dst_user),
        ],
    )


def extended_url(direction: int, url: str, host: str) -> Pair:
    name = {1: "src", 2: "dst"}[direction]
    return structure(
        "ExtendedUrl",
        1005,
        [
            ("direction", u32(direction), name),
            text_field("url", url),
            text_field("host", host),
        ],
    )


def u32s(key: str, values: list[int]) -> tuple[str, bytes, object]:
    return key, array([u32(v) for v in values]), values


def label_entry(label: int, exp: int, bottom: bool, ttl: int) -> int:
    """An MPLS label stack entry (RFC 3032 section 2.1)."""
    return label << 12 | exp << 9 | bottom << 8 | ttl


def extended_mpls(
    nexthop: str | None, in_stack: list[int], out_stack: list[int]
) -> Pair:
    return structure(
        "ExtendedMpls",
        1006,
        [
            addr("nexthop", nexthop),
            u32s("in_stack", in_stack),
            u32s("out_stack", out_stack),
        ],
    )


def extended_nat(src: str | None, dst: str | None) -> Pair:
    return structure(
        "ExtendedNat", 1007, [addr("src_address", src), addr("dst_address", dst)]
    )


def extended_mpls_tunnel(name: str, tunnel_id: int, cos: int) -> Pair:
    return structure(
        "ExtendedMplsTunnel",
        1008,
        [
            text_field("tunnel_lsp_name", name),
            n32("tunnel_id", tunnel_id),
            n32("tunnel_cos", cos),
        ],
    )


def extended_mpls_vc(name: str, vc_id: int, cos: int) -> Pair:
    return structure(
        "ExtendedMplsVc",
        1009,
        [
            text_field("vc_instance_name", name),
            n32("vll_vc_id", vc_id),
            n32("vc_label_cos", cos),
        ],
    )


def extended_mpls_ftn(description: str, mask: int) -> Pair:
    return structure(
        "ExtendedMplsFtn",
        1010,
        [text_field("mpls_ftn_descr", description), n32("mpls_ftn_mask", mask)],
    )


def extended_mpls_ldp_fec(prefix_length: int) -> Pair:
    return structure(
        "ExtendedMplsLdpFec", 1011, [n32("mpls_fec_addr_prefix_length", prefix_length)]
    )


def extended_vlantunnel(stack: list[int]) -> Pair:
    # The specification's name, without an underscore before "tunnel".
    return structure("ExtendedVlantunnel", 1012, [u32s("stack", stack)])


def extended_egress_queue(queue: int) -> Pair:
    return structure("ExtendedEgressQueue", 1036, [n32("queue", queue)])


def extended_acl(number: int, name: str, direction: int) -> Pair:
    direction_name = {0: "unknown", 1: "ingress", 2: "egress"}[direction]
    return structure(
        "ExtendedAcl",
        1037,
        [
            n32("number", number),
            text_field("name", name),
            ("direction", u32(direction), direction_name),
        ],
    )


def extended_function(symbol: str) -> Pair:
    return structure("ExtendedFunction", 1038, [text_field("symbol", symbol)])


# Counter records. Each list is the structure's fields in order, 64-bit
# ones marked.

IF_COUNTERS = [
    "if_index",
    "if_type",
    ("if_speed", 64),
    "if_direction",
    "if_status",
    ("if_in_octets", 64),
    "if_in_ucast_pkts",
    "if_in_multicast_pkts",
    "if_in_broadcast_pkts",
    "if_in_discards",
    "if_in_errors",
    "if_in_unknown_protos",
    ("if_out_octets", 64),
    "if_out_ucast_pkts",
    "if_out_multicast_pkts",
    "if_out_broadcast_pkts",
    "if_out_discards",
    "if_out_errors",
    "if_promiscuous_mode",
]
ETHERNET_COUNTERS = [
    "dot3_stats_alignment_errors",
    "dot3_stats_fcs_errors",
    "dot3_stats_single_collision_frames",
    "dot3_stats_multiple_collision_frames",
    "dot3_stats_sqe_test_errors",
    "dot3_stats_deferred_transmissions",
    "dot3_stats_late_collisions",
    "dot3_stats_excessive_collisions",
    "dot3_stats_internal_mac_transmit_errors",
    "dot3_stats_carrier_sense_errors",
    "dot3_stats_frame_too_longs",
    "dot3_stats_internal_mac_receive_errors",
    "dot3_stats_symbol_errors",
]
TOKENRING_COUNTERS = [
    "dot5_stats_line_errors",
    "dot5_stats_burst_errors",
    "dot5_stats_ac_errors",
    "dot5_stats_abort_trans_errors",
    "dot5_stats_internal_errors",
    "dot5_stats_lost_frame_errors",
    "dot5_stats_receive_congestions",
    "dot5_stats_frame_copied_errors",
    "dot5_stats_token_errors",
    "dot5_stats_soft_errors",
    "dot5_stats_hard_errors",
    "dot5_stats_signal_loss",
    "dot5_stats_transmit_beacons",
    "dot5_stats_recoverys",
    "dot5_stats_lobe_wires",
    "dot5_stats_removes",
    "dot5_stats_singles",
    "dot5_stats_freq_errors",
]
VG_COUNTERS = [
    "dot12_in_high_priority_frames",
    ("dot12_in_high_priority_octets", 64),
    "dot12_in_norm_priority_frames",
    ("dot12_in_norm_priority_octets", 64),
    "dot12_in_ipm_errors",
    "dot12_in_oversize_frame_errors",
    "dot12_in_data_errors",
    "dot12_in_null_addressed_frames",
    "dot12_out_high_priority_frames",
    ("dot12_out_high_priority_octets", 64),
    "dot12_transition_into_trainings",
    ("dot12_hc_in_high_priority_octets", 64),
    ("dot12_hc_in_norm_priority_octets", 64),
    ("dot12_hc_out_high_priority_octets", 64),
]
VLAN_COUNTERS = [
    "vlan_id",
    ("octets", 64),
    "ucast_pkts",
    "multicast_pkts",
    "broadcast_pkts",
    "discards",
]


def counters(variant: str, number: int, layout: list, values: list[int]) -> Pair:
    assert len(layout) == len(values), variant
    fields = [
        n64(field[0], value) if isinstance(field, tuple) else n32(field, value)
        for field, value in zip(layout, values)
    ]
    return structure(variant, number, fields)


def numbered(layout: list, start: int) -> list[int]:
    """A different value for every field, past 32 bits for the 64-bit
    ones, so that no two fields can be confused."""
    return [
        (1 << 40) + start + i if isinstance(field, tuple) else start + i
        for i, field in enumerate(layout)
    ]


def processor(
    cpu_5s: int, cpu_1m: int, cpu_5m: int, total_memory: int, free_memory: int
) -> Pair:
    return structure(
        "Processor",
        1001,
        [
            signed32("cpu_5s", cpu_5s),
            signed32("cpu_1m", cpu_1m),
            signed32("cpu_5m", cpu_5m),
            n64("total_memory", total_memory),
            n64("free_memory", free_memory),
        ],
    )


# Samples.


def source(source_type: int, index: int, expanded: bool) -> tuple[bytes, dict]:
    wire = u32(source_type) + u32(index) if expanded else u32(source_type << 24 | index)
    return wire, {"source_id_type": source_type, "source_id_index": index}


def interface(form: int, value: int, expanded: bool) -> tuple[bytes, dict]:
    wire = u32(form) + u32(value) if expanded else u32(form << 30 | value)
    return wire, {"format": form, "value": value}


def flow_sample(
    sequence_number: int,
    source_id: tuple[int, int],
    sampling_rate: int,
    sample_pool: int,
    drops: int,
    input: tuple[int, int],
    output: tuple[int, int],
    records: list[Pair],
    expanded: bool = False,
) -> Pair:
    source_wire, source_text = source(*source_id, expanded)
    input_wire, input_text = interface(*input, expanded)
    output_wire, output_text = interface(*output, expanded)
    body = u32(sequence_number) + source_wire + u32(sampling_rate) + u32(sample_pool)
    body += u32(drops) + input_wire + output_wire + array([r.wire for r in records])
    text = {
        "sequence_number": sequence_number,
        "source_id": source_text,
        "sampling_rate": sampling_rate,
        "sample_pool": sample_pool,
        "drops": drops,
        "input": input_text,
        "output": output_text,
        "records": [r.text for r in records],
    }
    variant, number = ("ExpandedFlow", 3) if expanded else ("Flow", 1)
    return Pair(data_format(0, number) + opaque(body), tagged(variant, text))


def counters_sample(
    sequence_number: int,
    source_id: tuple[int, int],
    records: list[Pair],
    expanded: bool = False,
) -> Pair:
    source_wire, source_text = source(*source_id, expanded)
    body = u32(sequence_number) + source_wire + array([r.wire for r in records])
    text = {
        "sequence_number": sequence_number,
        "source_id": source_text,
        "records": [r.text for r in records],
    }
    variant, number = ("ExpandedCounters", 4) if expanded else ("Counters", 2)
    return Pair(data_format(0, number) + opaque(body), tagged(variant, text))


def discarded_packet(
    sequence_number,
    source_id,
    drops,
    input_if_index,
    output_if_index,
    reason: tuple[int, object],
    records,
) -> Pair:
    """`reason` is the code and the name it is printed as."""
    source_wire, source_text = source(*source_id, True)
    body = u32(sequence_number) + source_wire + u32(drops) + u32(input_if_index)
    body += u32(output_if_index) + u32(reason[0]) + array([r.wire for r in records])
    text = {
        "sequence_number": sequence_number,
        "source_id": source_text,
        "drops": drops,
        "input_if_index": input_if_index,
        "output_if_index": output_if_index,
        "reason": reason[1],
        "records": [r.text for r in records],
    }
    return Pair(data_format(0, 5) + opaque(body), tagged("Discarded", text))


def datagram(
    samples: list[Pair],
    agent: str | None = "192.0.2.1",
    sub_agent_id: int = 0,
    sequence_number: int = 1,
    uptime: int = 3_600_000,
    src: str = "192.0.2.1",
) -> tuple[Datagram, dict]:
    """`sample_datagram_v5`, after the version."""
    agent_address = address(agent)
    wire = u32(5) + agent_address.wire + u32(sub_agent_id) + u32(sequence_number)
    wire += u32(uptime) + array([s.wire for s in samples])
    text = {
        "protocol": "sflow_v5",
        "packet": {
            "version": 5,
            "sub_agent_id": sub_agent_id,
            "sequence_number": sequence_number,
            "uptime": uptime,
            "samples": [s.text for s in samples],
        },
    }
    if agent_address.text is not None:
        text["packet"]["agent_address"] = agent_address.text
    return Datagram(wire, src=src, dst_port=6343), text


def raw(payload: bytes) -> tuple[Datagram, None]:
    return Datagram(payload, dst_port=6343), None


def sampled_frame(payload: bytes, src: str = "192.0.2.50") -> bytes:
    """A whole Ethernet frame to sample: UDP between high ports, which
    Wireshark dissects no further."""
    return frame(Datagram(payload, src=src, src_port=40000, dst_port=50000))


def simple_flow(sequence_number: int, records: list[Pair] | None = None) -> Pair:
    header = sampled_frame(bytes([sequence_number]) * 4)
    records = records or [sampled_header(1, len(header) + 4, 4, header)]
    return flow_sample(
        sequence_number,
        (0, 3),
        1000,
        sequence_number * 1000,
        0,
        (0, 3),
        (0, 4),
        records,
    )


def cases() -> list[Case]:
    out = []

    out.append(
        case(
            "s5_sample_datagram",
            f"{SPEC}, sample_datagram_v5 and address",
            "The datagram header, each field a different value: agent "
            "address, sub-agent ID, sequence number and uptime. An agent "
            "address of each type: IPv4, IPv6 and unknown, which carries "
            "no bytes. A datagram of no samples, and one with every "
            "integer at its highest.",
            [
                datagram(
                    [simple_flow(1)],
                    agent="192.0.2.10",
                    sub_agent_id=0x0102_0304,
                    sequence_number=0x0506_0708,
                    uptime=0x090A_0B0C,
                ),
                datagram(
                    [simple_flow(2)],
                    agent="2001:db8::10",
                    sub_agent_id=1,
                    sequence_number=2,
                    uptime=3,
                ),
                datagram(
                    [simple_flow(3)],
                    agent=None,
                    sub_agent_id=4,
                    sequence_number=5,
                    uptime=6,
                ),
                datagram(
                    [], agent="192.0.2.10", sub_agent_id=7, sequence_number=8, uptime=9
                ),
                datagram(
                    [simple_flow(4)],
                    agent="255.255.255.255",
                    sub_agent_id=2**32 - 1,
                    sequence_number=2**32 - 1,
                    uptime=2**32 - 1,
                ),
            ],
            tshark={
                "sflow_245.version": ["5"] * 5,
                "sflow_245.agent": ["192.0.2.10", "192.0.2.10", "255.255.255.255"],
                "sflow_245.agent.v6": ["2001:db8::10"],
                "sflow_245.sub_agent_id": [
                    str(0x0102_0304),
                    "1",
                    "4",
                    "7",
                    str(2**32 - 1),
                ],
                "sflow_245.sequence_number": [
                    str(0x0506_0708),
                    "2",
                    "5",
                    "8",
                    str(2**32 - 1),
                ],
                "sflow_245.sysuptime": [
                    str(0x090A_0B0C),
                    "3",
                    "6",
                    "9",
                    str(2**32 - 1),
                ],
                "sflow_245.numsamples": ["1", "1", "1", "0", "1"],
            },
        )
    )

    header = sampled_frame(b"flow")
    out.append(
        case(
            "s5_flow_sample",
            f"{SPEC}, flow_sample (format 1)",
            "A compact flow sample, each field a different value: sequence "
            "number, source ID, sampling rate, sample pool, drops, input "
            "and output. The source ID's top byte is its type and the rest "
            "its index; an interface's top two bits are its format and the "
            "rest its value. A second sample with every field at its "
            "highest, and one of no records.",
            [
                datagram(
                    [
                        flow_sample(
                            0x0102_0304,
                            (0, 0x05_0607),
                            0x0809_0A0B,
                            0x0C0D_0E0F,
                            0x1011_1213,
                            (0, 0x0415_1617),
                            (0, 0x0819_1A1B),
                            [sampled_header(1, len(header) + 4, 4, header)],
                        ),
                        flow_sample(
                            2**32 - 1,
                            (255, 2**24 - 1),
                            2**32 - 1,
                            2**32 - 1,
                            2**32 - 1,
                            (3, 2**30 - 1),
                            (3, 2**30 - 1),
                            [extended_switch(1, 2, 3, 4)],
                        ),
                        flow_sample(7, (0, 1), 1, 7, 0, (0, 1), (0, 2), []),
                    ]
                )
            ],
            tshark={
                "sflow_245.numsamples": ["3"],
                "sflow.flow_sample.sequence_number": [
                    str(0x0102_0304),
                    str(2**32 - 1),
                    "7",
                ],
                "sflow.flow_sample.sampling_rate": [
                    str(0x0809_0A0B),
                    str(2**32 - 1),
                    "1",
                ],
                "sflow.flow_sample.sample_pool": [
                    str(0x0C0D_0E0F),
                    str(2**32 - 1),
                    "7",
                ],
                "sflow.flow_sample.dropped_packets": [
                    str(0x1011_1213),
                    str(2**32 - 1),
                    "0",
                ],
            },
        )
    )

    def encoded(sequence_number: int, source_id, input, output) -> Pair:
        return flow_sample(
            sequence_number,
            source_id,
            100,
            sequence_number * 100,
            0,
            input,
            output,
            [extended_switch(10, 0, 20, 0)],
        )

    out.append(
        case(
            "s5_data_source_and_interface",
            f"{SPEC}, sflow_data_source and interface",
            "Source IDs of each type (0 an ifIndex, 1 a VLAN, 2 a physical "
            "entity) and the interface encodings the specification lists: "
            "0x00000002 (ifIndex 2), 0x00000000 (unknown), 0x40000001 "
            "(discarded, reason 1), 0x40000102 (discarded, reason 258), "
            "0x80000007 (sent to 7 interfaces), 0x80000000 (sent to an "
            "unknown number) and 0x3FFFFFFF (no interface: the device "
            "itself).",
            [
                datagram(
                    [
                        encoded(1, (0, 2), (0, 2), (0, 0)),
                        encoded(2, (1, 100), (0, 3), (1, 1)),
                        encoded(3, (2, 5000), (0, 4), (1, 258)),
                        encoded(4, (0, 5), (0, 5), (2, 7)),
                        encoded(5, (0, 6), (0, 6), (2, 0)),
                        encoded(6, (0, 7), (0, 0x3FFF_FFFF), (0, 7)),
                        encoded(7, (0, 8), (0, 8), (0, 0x3FFF_FFFF)),
                    ]
                )
            ],
            tshark={
                "sflow.flow_sample.source_id_class": [
                    "0",
                    "1",
                    "2",
                    "0",
                    "0",
                    "0",
                    "0",
                ],
                "sflow.flow_sample.index": ["2", "100", "5000", "5", "6", "7", "8"],
            },
        )
    )

    out.append(
        case(
            "s5_flow_sample_expanded",
            f"{SPEC}, flow_sample_expanded (format 3)",
            "Expanded flow samples, whose source ID and interfaces each "
            "take two 32-bit integers: a type and an index, a format and a "
            "value. Indexes past what the compact form holds (2^24 and "
            "2^30), and every field at its highest.",
            [
                datagram(
                    [
                        flow_sample(
                            1,
                            (0, 2**24),
                            2000,
                            2000,
                            0,
                            (0, 2**30),
                            (0, 2**30 + 1),
                            [sampled_header(1, len(header) + 4, 4, header)],
                            expanded=True,
                        ),
                        flow_sample(
                            2,
                            (1, 4094),
                            2000,
                            4000,
                            5,
                            (0, 9),
                            (2, 3),
                            [extended_switch(4094, 7, 4094, 7)],
                            expanded=True,
                        ),
                        flow_sample(
                            2**32 - 1,
                            (2**32 - 1, 2**32 - 1),
                            2**32 - 1,
                            2**32 - 1,
                            2**32 - 1,
                            (2**32 - 1, 2**32 - 1),
                            (2**32 - 1, 2**32 - 1),
                            [],
                            expanded=True,
                        ),
                    ]
                )
            ],
            tshark={
                "sflow.flow_sample.sequence_number": ["1", "2", str(2**32 - 1)],
                "sflow.flow_sample.source_id_type": ["0", "1", str(2**32 - 1)],
                "sflow.flow_sample.source_id_index": [
                    str(2**24),
                    "4094",
                    str(2**32 - 1),
                ],
                "sflow.flow_sample.sampling_rate": ["2000", "2000", str(2**32 - 1)],
            },
        )
    )

    out.append(
        case(
            "s5_flow_sample_expanded_internal_interface",
            f"{SPEC}, interface and interface_expanded",
            "Expanded flow samples to and from the device itself, whose "
            "interface is 0x3FFFFFFF, as Host sFlow sends them. The "
            "specification gives the value that meaning in the compact "
            "form only; it is not an ifIndex here either.",
            [
                datagram(
                    [
                        flow_sample(
                            number,
                            (0, 3),
                            1000,
                            number * 1000,
                            0,
                            input,
                            output,
                            [sampled_header(1, len(header) + 4, 4, header)],
                            expanded=True,
                        )
                        for number, input, output in [
                            (1, (0, 0x3FFF_FFFF), (0, 3)),
                            (2, (0, 3), (0, 0x3FFF_FFFF)),
                        ]
                    ]
                )
            ],
            tshark={"sflow.flow_sample.sequence_number": ["1", "2"]},
        )
    )

    if_values = numbered(IF_COUNTERS, 100)
    out.append(
        case(
            "s5_counters_sample",
            f"{SPEC}, counters_sample (format 2) and counters_sample_expanded (format 4)",
            "Counters samples, compact and expanded, with a record of each "
            "standard counter structure: if_counters, ethernet_counters, "
            "tokenring_counters, vg_counters, vlan_counters and processor. "
            "Every counter holds a different value, the 64-bit ones past "
            "32 bits. The processor's CPU percentages are signed: -1 means "
            "unknown.",
            [
                datagram(
                    [
                        counters_sample(
                            0x0102_0304,
                            (0, 0x05_0607),
                            [
                                counters("IfCounters", 1, IF_COUNTERS, if_values),
                                counters(
                                    "EthernetCounters",
                                    2,
                                    ETHERNET_COUNTERS,
                                    numbered(ETHERNET_COUNTERS, 200),
                                ),
                            ],
                        ),
                        counters_sample(
                            2,
                            (0, 2**24 + 9),
                            [
                                counters(
                                    "TokenringCounters",
                                    3,
                                    TOKENRING_COUNTERS,
                                    numbered(TOKENRING_COUNTERS, 300),
                                ),
                                counters(
                                    "VgCounters",
                                    4,
                                    VG_COUNTERS,
                                    numbered(VG_COUNTERS, 400),
                                ),
                                counters(
                                    "VlanCounters",
                                    5,
                                    VLAN_COUNTERS,
                                    numbered(VLAN_COUNTERS, 500),
                                ),
                            ],
                            expanded=True,
                        ),
                        counters_sample(
                            3,
                            (2, 1),
                            [
                                processor(1234, 5678, 9999, 2**34, 2**33),
                                processor(-1, -1, -1, 2**64 - 1, 0),
                            ],
                        ),
                        counters_sample(
                            4,
                            (0, 1),
                            [
                                counters(
                                    "IfCounters",
                                    1,
                                    IF_COUNTERS,
                                    [
                                        (2**64 - 1)
                                        if isinstance(f, tuple)
                                        else 2**32 - 1
                                        for f in IF_COUNTERS
                                    ],
                                )
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "sflow.counters_sample.sequence_number": [
                    str(0x0102_0304),
                    "2",
                    "3",
                    "4",
                ],
                "sflow_245.ifindex": [str(if_values[0]), str(2**32 - 1)],
                "sflow_245.ifspeed": [str(if_values[2]), str(2**64 - 1)],
                "sflow_245.ifinoct": [str(if_values[5]), str(2**64 - 1)],
                "sflow_245.ifoutoct": [str(if_values[12]), str(2**64 - 1)],
                "sflow_245.ifpromisc": [str(if_values[18]), str(2**32 - 1)],
                "sflow_245.dot3StatsAlignmentErrors": ["200"],
                "sflow_245.dot3StatsSymbolErrors": ["212"],
                "sflow_245.dot5StatsLineErrors": ["300"],
                "sflow_245.dot5StatsFreqErrors": ["317"],
                "sflow_245.dot12InHighPriorityFrames": ["400"],
                "sflow_245.dot12HCOutHighPriorityOctets": [str(2**40 + 413)],
                "sflow_245.vlan_id": ["500"],
                "sflow_245.octets": [str(2**40 + 501)],
                "sflow_245.discards": ["505"],
                "sflow_5.total_memory": [str(2**34), str(2**64 - 1)],
                "sflow_5.free_memory": [str(2**33), "0"],
            },
        )
    )

    frames = [sampled_frame(b"x" * n) for n in (2, 3, 4, 5)]
    ip_packet = frames[0][14:]
    out.append(
        case(
            "s5_sampled_header",
            f"{SPEC}, sampled_header (format 1) and header_protocol",
            "Sampled headers of 44, 45, 46 and 47 bytes, which XDR pads "
            "with 0, 3, 2 and 1 bytes: the header is its length, without "
            "the padding, and the record after it is read. Frame length "
            "and stripped bytes are reported as sent. Header protocols "
            "other than Ethernet: IPv4 (11), and a number the "
            "specification does not assign (99).",
            [
                datagram(
                    [
                        simple_flow(
                            1,
                            [
                                sampled_header(1, 1518, 4, frames[0]),
                                extended_switch(1, 0, 2, 0),
                            ],
                        ),
                        simple_flow(
                            2,
                            [
                                sampled_header(1, 64, 8, frames[1]),
                                extended_switch(3, 0, 4, 0),
                            ],
                        ),
                        simple_flow(
                            3,
                            [
                                sampled_header(1, 9018, 4, frames[2]),
                                extended_switch(5, 0, 6, 0),
                            ],
                        ),
                        simple_flow(
                            4,
                            [
                                sampled_header(1, 2**32 - 1, 2**32 - 1, frames[3]),
                                extended_switch(7, 0, 8, 0),
                            ],
                        ),
                        simple_flow(
                            5, [sampled_header(11, len(ip_packet), 0, ip_packet)]
                        ),
                        simple_flow(
                            6, [sampled_header(99, 100, 0, b"\x01\x02\x03\x04\x05")]
                        ),
                        simple_flow(7, [sampled_header(1, 60, 4, b"")]),
                    ]
                )
            ],
            tshark={
                "sflow_245.header_protocol": ["1", "1", "1", "1", "11", "99", "1"],
                "sflow_245.header.frame_length": [
                    "1518",
                    "64",
                    "9018",
                    str(2**32 - 1),
                    str(len(ip_packet)),
                    "100",
                    "60",
                ],
                "sflow_245.header.payload_stripped": [
                    "4",
                    "8",
                    "4",
                    str(2**32 - 1),
                    "0",
                    "0",
                    "4",
                ],
                "sflow_245.header.sampled_header_length": [
                    "44",
                    "45",
                    "46",
                    "47",
                    str(len(ip_packet)),
                    "5",
                    "0",
                ],
                "sflow_245.vlan.in": ["1", "3", "5", "7"],
            },
        )
    )

    out.append(
        case(
            "s5_sampled_ethernet_ipv4_ipv6",
            f"{SPEC}, sampled_ethernet (format 2), sampled_ipv4 (3) and sampled_ipv6 (4)",
            "The parsed packet records: Ethernet frame data, whose MAC "
            "addresses are six bytes padded to eight, and IPv4 and IPv6 "
            "data, whose addresses are fixed-length and carry no type. "
            "Every field holds a different value.",
            [
                datagram(
                    [
                        simple_flow(
                            1,
                            [
                                sampled_ethernet(
                                    1518,
                                    "02:00:00:00:00:aa",
                                    "02:00:00:00:00:bb",
                                    0x0800,
                                ),
                                sampled_ipv4(
                                    1500,
                                    6,
                                    "192.0.2.1",
                                    "198.51.100.1",
                                    51000,
                                    443,
                                    0x1B,
                                    0xB8,
                                ),
                            ],
                        ),
                        simple_flow(
                            2,
                            [
                                sampled_ethernet(
                                    86, "02:11:22:33:44:55", "ff:ff:ff:ff:ff:ff", 0x86DD
                                ),
                                sampled_ipv6(
                                    72,
                                    17,
                                    "2001:db8:1::1",
                                    "2001:db8:2::2",
                                    53,
                                    5353,
                                    0,
                                    0x2E,
                                ),
                            ],
                        ),
                        simple_flow(
                            3,
                            [
                                sampled_ipv4(
                                    2**32 - 1,
                                    255,
                                    "255.255.255.255",
                                    "0.0.0.0",
                                    65535,
                                    0,
                                    0xFF,
                                    0xFF,
                                )
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "sflow_245.ethernet.length": ["1518", "86"],
                "sflow_245.ethernet.packet_type": ["0x00000800", "0x000086dd"],
                "sflow_245.ip.length": ["1500", "72", str(2**32 - 1)],
                "sflow_245.ipv4_src": ["192.0.2.1", "255.255.255.255"],
                "sflow_245.ipv4_dst": ["198.51.100.1", "0.0.0.0"],
                "sflow_245.ipv6_src": ["2001:db8:1::1"],
                "sflow_245.ipv6_dst": ["2001:db8:2::2"],
            },
        )
    )

    out.append(
        case(
            "s5_extended_switch_router_gateway",
            f"{SPEC}, extended_switch (format 1001), extended_router (1002) and extended_gateway (1003)",
            "Switch, router and gateway data. A next hop of each address "
            "type: IPv4, IPv6 and unknown. Gateway data with an AS path of "
            "a sequence, a set and another sequence, with communities; one "
            "with an empty path and no communities; and one whose path "
            "holds an empty segment.",
            [
                datagram(
                    [
                        simple_flow(
                            1,
                            [
                                extended_switch(100, 3, 200, 5),
                                extended_router("203.0.113.1", 24, 16),
                                extended_gateway(
                                    "203.0.113.254",
                                    64496,
                                    64497,
                                    64498,
                                    [
                                        ("as_sequence", [64499, 64500]),
                                        ("as_set", [64501, 64502, 64503]),
                                        ("as_sequence", [4_200_000_000]),
                                    ],
                                    [0xFDE8_0064, 0xFFFF_FF01],
                                    150,
                                ),
                            ],
                        ),
                        simple_flow(
                            2,
                            [
                                extended_router("2001:db8:ffff::1", 48, 64),
                                extended_gateway(
                                    "2001:db8:ffff::fe", 64496, 0, 0, [], [], 100
                                ),
                            ],
                        ),
                        simple_flow(
                            3,
                            [
                                extended_router(None, 0, 0),
                                extended_gateway(
                                    None,
                                    1,
                                    2,
                                    3,
                                    [("as_set", []), ("as_sequence", [64510])],
                                    [1],
                                    2**32 - 1,
                                ),
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "sflow_245.vlan.in": ["100"],
                "sflow_245.vlan.out": ["200"],
                "sflow_245.pri.in": ["3"],
                "sflow_245.pri.out": ["5"],
                "sflow_245.nexthop": ["203.0.113.1", "203.0.113.254"],
                "sflow_245.nexthop.v6": ["2001:db8:ffff::1", "2001:db8:ffff::fe"],
                "sflow_245.nexthop.src_mask": ["24", "48", "0"],
                "sflow_245.nexthop.dst_mask": ["16", "64", "0"],
                "sflow_245.as": ["64496", "64496", "1"],
                "sflow_245.srcAS": ["64497", "0", "2"],
                "sflow_245.peerAS": ["64498", "0", "3"],
                # Wireshark lists the communities under the same field.
                "sflow_245.dstAS": [
                    "64499",
                    "64500",
                    "64501",
                    "64502",
                    "64503",
                    "4200000000",
                    str(0xFDE8_0064),
                    str(0xFFFF_FF01),
                    "64510",
                    "1",
                ],
                "sflow_245.localpref": ["150", "100", str(2**32 - 1)],
            },
        )
    )

    out.append(
        case(
            "s5_extended_user_url",
            f"{SPEC}, extended_user (format 1004) and extended_url (1005)",
            "User and URL data, whose strings are XDR variable-length: "
            "lengths of 0 to 9 bytes cover every amount of padding, and "
            "the field after each string is read. Users are opaque bytes "
            "with a character set (106 is UTF-8, 3 is ASCII); URLs name "
            "which end is the server.",
            [
                datagram(
                    [
                        simple_flow(
                            1,
                            [
                                extended_user(106, "josé".encode(), 3, b"bob"),
                                extended_url(1, "/", "a.example"),
                            ],
                        ),
                        simple_flow(
                            2, [extended_user(0, b"", 0, b""), extended_url(2, "", "")]
                        ),
                        simple_flow(
                            3,
                            [
                                extended_user(3, b"a", 3, b"ab"),
                                extended_url(1, "/ab", "abcd"),
                            ],
                        ),
                        simple_flow(
                            4,
                            [
                                extended_user(3, b"abcdefg", 3, b"abcdefgh"),
                                extended_url(2, "/index.html?q=1", "www.example.com"),
                                extended_switch(1, 2, 3, 4),
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "sflow_5.extended_user.source_character_set": ["106", "0", "3", "3"],
                "sflow_5.extended_url.url": ["/", "/ab", "/index.html?q=1"],
                "sflow_245.vlan.in": ["1"],
            },
        )
    )

    pe = label_entry(299_776, 0, False, 255)
    vpn = label_entry(16, 5, True, 64)
    out.append(
        case(
            "s5_extended_mpls_nat_vlantunnel",
            f"{SPEC}, extended_mpls (format 1006) to extended_vlantunnel (1012)",
            "MPLS data: label stacks of two entries, of one, and empty, "
            "with a next hop of each address type, and an entry with "
            "every bit set; NAT data with addresses of each type; MPLS "
            "tunnel, VC, FTN and LDP FEC data, whose names are XDR "
            "strings of 0 to 6 bytes; and VLAN tunnel data with two "
            "stripped tags, one, and none.",
            [
                datagram(
                    [
                        simple_flow(
                            1,
                            [
                                extended_mpls("203.0.113.1", [pe, vpn], [vpn]),
                                extended_nat("192.0.2.10", "198.51.100.20"),
                            ],
                        ),
                        simple_flow(
                            2,
                            [
                                extended_mpls("2001:db8::1", [vpn], []),
                                extended_nat(None, "2001:db8::2"),
                            ],
                        ),
                        simple_flow(
                            3,
                            [
                                extended_mpls(None, [], [2**32 - 1]),
                                extended_nat(None, None),
                            ],
                        ),
                        simple_flow(
                            4,
                            [
                                extended_mpls_tunnel("lsp-pe2", 7, 5),
                                extended_mpls_vc("vc-100", 100, 3),
                                extended_mpls_ftn("ftn", 1),
                                extended_mpls_ldp_fec(24),
                                extended_vlantunnel([0x88A8_0064, 0x8100_00C8]),
                            ],
                        ),
                        simple_flow(
                            5,
                            [
                                extended_mpls_tunnel("", 0, 0),
                                extended_mpls_vc("a", 2**32 - 1, 2**32 - 1),
                                extended_mpls_ftn("abcdef", 0),
                                extended_mpls_ldp_fec(128),
                                extended_vlantunnel([0x8100_0001]),
                                extended_vlantunnel([]),
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "sflow_245.nexthop": ["203.0.113.1"],
                "sflow_245.nexthop.v6": ["2001:db8::1"],
                "sflow_245.ipv4_src": ["192.0.2.10"],
                "sflow_245.ipv4_dst": ["198.51.100.20"],
                "sflow_245.ipv6_dst": ["2001:db8::2"],
                "sflow_245.extended_mpls.in_label": [str(pe), str(vpn), str(vpn)],
                "sflow_245.extended_mpls.out_label": [str(vpn), str(2**32 - 1)],
                "sflow_5.extended_mpls_tunnel.tunnel_name": ["lsp-pe2"],
                "sflow_5.extended_mpls_tunnel.id": ["7", "0"],
                "sflow_5.extended_mpls_vc.vc_instance_name": ["vc-100", "a"],
                "sflow_5.extended_mpls_vc.id": ["100", str(2**32 - 1)],
                "sflow_5.extended_mpls.ftn_description": ["ftn", "abcdef"],
                "sflow_5.extended_mpls.ftn_mask": ["1", "0"],
                "sflow_5.extended_mpls.fec_address_prefix_length": ["24", "128"],
                "sflow_5.extended_vlan_tunnel.number_of_layers": ["2", "1", "0"],
                "sflow_5.extended_vlan_tunnel.tpid_tci_pair": [
                    str(0x88A8_0064),
                    str(0x8100_00C8),
                    str(0x8100_0001),
                ],
            },
        )
    )

    vendor_sample = unknown(4413, 1, bytes(range(12)))
    out.append(
        case(
            "s5_unknown_formats",
            f"{SPEC}, data_format, sample_record, flow_record and counter_record",
            "Every sample and record names its format, an enterprise and a "
            "number, and carries its length, so that a receiver can step "
            "over those it does not know. A sample of an enterprise's own "
            "format, flow and counter records of an enterprise's and of "
            "unknown standard formats, and one of no bytes: each is kept "
            "as sent, under its enterprise and format, and what surrounds "
            "it is read. The highest enterprise (2^20 - 1) and format "
            "(4095) numbers.",
            [
                datagram(
                    [
                        vendor_sample,
                        simple_flow(
                            1,
                            [
                                unknown(4413, 7, b"\x01\x02\x03\x04\x05\x06\x07\x08"),
                                extended_switch(1, 0, 2, 0),
                                unknown(0, 4000, b"\xaa\xbb\xcc"),
                            ],
                        ),
                        counters_sample(
                            2,
                            (0, 3),
                            [
                                unknown(2**20 - 1, 4095, b"\xff" * 5),
                                counters(
                                    "VlanCounters",
                                    5,
                                    VLAN_COUNTERS,
                                    numbered(VLAN_COUNTERS, 1),
                                ),
                                unknown(0, 3000, b""),
                            ],
                        ),
                        unknown(0, 4000, b"\x00\x00\x00\x01"),
                        simple_flow(3),
                    ]
                )
            ],
            # Wireshark does not step over a sample of an enterprise's
            # format, and calls the datagram malformed.
            tshark={"sflow_245.numsamples": ["5"]},
            clean=False,
        )
    )

    out.append(
        case(
            "s5_several_samples_and_agents",
            f"{SPEC}, sample_datagram_v5",
            "Datagrams of flow and counters samples together, compact and "
            "expanded, from two agents and two sub-agents of one, one "
            "agent reached over IPv6: each datagram is read on its own, "
            "its samples in order.",
            [
                datagram(
                    [
                        simple_flow(1),
                        counters_sample(
                            1,
                            (0, 3),
                            [
                                counters(
                                    "VlanCounters",
                                    5,
                                    VLAN_COUNTERS,
                                    numbered(VLAN_COUNTERS, 10),
                                )
                            ],
                        ),
                        simple_flow(2),
                    ],
                    sub_agent_id=1,
                ),
                datagram(
                    [simple_flow(1), simple_flow(2), simple_flow(3)],
                    sub_agent_id=2,
                    sequence_number=1,
                ),
                datagram(
                    [
                        flow_sample(
                            1,
                            (0, 2**24),
                            500,
                            500,
                            0,
                            (0, 2**24),
                            (0, 2**24 + 1),
                            [extended_switch(1, 0, 1, 0)],
                            expanded=True,
                        ),
                        counters_sample(
                            1,
                            (0, 2**24),
                            [processor(100, 200, 300, 1000, 500)],
                            expanded=True,
                        ),
                    ],
                    agent="2001:db8::2",
                    src="2001:db8::2",
                ),
            ],
            tshark={
                "sflow_245.numsamples": ["3", "3", "2"],
                "sflow_245.sub_agent_id": ["1", "2", "0"],
            },
        )
    )

    discarded = sampled_frame(b"drop")
    out.append(
        case(
            "drops_discarded_packet",
            f"{DROPS}, discarded_packet (format 5), extended_egress_queue (1036), extended_acl (1037) and extended_function (1038)",
            "Dropped-packet notifications: a sample with an expanded "
            "source ID, drops, input and output ifIndex, a reason and the "
            "records describing the packet. Reasons from the ICMP "
            "unreachable codes (0), from the sFlow codes (257 TTL "
            "exceeded, 258 ACL), and one the specification does not "
            "assign (9999), which is reported by number. The records "
            "added for drops: egress queue, ACL and function.",
            [
                datagram(
                    [
                        discarded_packet(
                            0x0102_0304,
                            (0, 0x0506_0708),
                            0x090A_0B0C,
                            0x0D0E_0F10,
                            0x1112_1314,
                            (258, "acl"),
                            [
                                sampled_header(1, len(discarded) + 4, 4, discarded),
                                extended_acl(101, "edge-in", 1),
                                extended_egress_queue(3),
                            ],
                        ),
                        discarded_packet(
                            2,
                            (0, 7),
                            0,
                            7,
                            0,
                            (257, "ttl_exceeded"),
                            [
                                sampled_header(1, len(discarded) + 4, 4, discarded),
                                extended_function("ip_forward"),
                            ],
                        ),
                        discarded_packet(
                            3,
                            (0, 8),
                            0,
                            0,
                            8,
                            (0, "net_unreachable"),
                            [extended_acl(0, "", 0), extended_acl(2, "out", 2)],
                        ),
                        discarded_packet(
                            4, (0, 9), 1, 9, 0, (9999, {"unassigned": 9999}), []
                        ),
                    ]
                )
            ],
            clean=False,
        )
    )

    good, good_text = datagram([simple_flow(9)], sequence_number=9)
    payload = good.payload
    two, _ = datagram([simple_flow(1), simple_flow(2)])
    out.append(
        case(
            "truncated_and_other_versions",
            f"{SPEC} (robustness)",
            "Datagrams a collector cannot read are discarded whole: cut "
            "inside the header, cut inside the second sample, announcing "
            "more samples than it holds, of another version (2, 4, 6), and "
            "with an agent address of a type the specification does not "
            "define (3). The whole datagram after them is read.",
            [
                raw(payload[:20]),
                raw(two.payload[:-10]),
                raw(payload[:24] + u32(3) + payload[28:]),
                raw(u32(2) + payload[4:]),
                raw(u32(4) + payload[4:]),
                raw(u32(6) + payload[4:]),
                raw(u32(5) + u32(3) + payload[8:]),
                (good, good_text),
            ],
            clean=False,
        )
    )

    def extended(pair: Pair, extra: bytes) -> Pair:
        """A sample or record with `extra` bytes at the end of its
        structure, as an enterprise may extend it."""
        length = int.from_bytes(pair.wire[4:8], "big")
        return Pair(
            pair.wire[:4] + opaque(pair.wire[8 : 8 + length] + extra), pair.text
        )

    ipv4 = sampled_ipv4(1500, 6, "192.0.2.1", "198.51.100.1", 51000, 443, 0x1B, 0xB8)
    switch = extended_switch(10, 0, 20, 0)
    out.append(
        case(
            "s5_extended_structures",
            "sFlow Version 5, section 5 (data_format)",
            "An enterprise may extend a structure at its end, the standard "
            "ones included, and a receiver must use the opaque length so "
            "that this causes no decoding error: a sampled_ipv4 record "
            "with 4 bytes past its fields, and a flow sample with 8 bytes "
            "past its records. Each is read as defined, the extra bytes "
            "skipped, and what follows it is read.",
            [
                datagram([simple_flow(1, [extended(ipv4, u32(7)), switch])]),
                datagram(
                    [
                        extended(simple_flow(2), u32(0xDEAD) + u32(0xBEEF)),
                        simple_flow(3),
                    ],
                    sequence_number=2,
                ),
            ],
            clean=False,
        )
    )

    def without_padding(pair: Pair) -> Pair:
        """A sample or record that ends in 3 octets of padding, with a
        length that leaves them out."""
        length = int.from_bytes(pair.wire[4:8], "big")
        return Pair(pair.wire[:4] + u32(length - 3) + pair.wire[8:], pair.text)

    header_45 = sampled_frame(bytes(3))
    unpadded = without_padding(sampled_header(1, 49, 4, header_45))
    last, last_text = datagram(
        [simple_flow(4), without_padding(simple_flow(5, [unpadded]))],
        sequence_number=3,
    )
    out.append(
        case(
            "s5_lengths_without_padding",
            f"{SPEC} (robustness)",
            "A sampled_header of 45 bytes, padded with 3, whose record's "
            "length leaves the padding out; the same with the sample's "
            "length leaving it out too; and that sample at the end of a "
            "datagram cut before the padding. Nothing but padding is "
            "missing, so each is read, as is what follows it.",
            [
                datagram([simple_flow(1, [unpadded, extended_switch(1, 0, 2, 0)])]),
                datagram(
                    [without_padding(simple_flow(2, [unpadded])), simple_flow(3)],
                    sequence_number=2,
                ),
                (
                    Datagram(last.payload[:-3], src=last.src, dst_port=last.dst_port),
                    last_text,
                ),
            ],
            clean=False,
        )
    )

    padded = sampled_header(1, 64, 4, header_45)
    padded = Pair(padded.wire[:-3] + b"\xff\xff\xff", padded.text)
    bad_router = unknown(0, 1002, u32(3) + u32(0) + u32(24) + u32(24))
    good, good_text = datagram(
        [simple_flow(4, [bad_router, ipv4, padded])], sequence_number=4
    )
    out.append(
        case(
            "s5_records_that_do_not_parse",
            "sFlow Version 5, section 5",
            "An extended_router record whose next hop has an address type "
            "the specification does not define (3) is kept as sent, as an "
            "unknown record, and the records after it are read. A "
            "sampled_header of 45 bytes whose 3 padding bytes are not zero "
            "is read, the padding skipped. 8 bytes after the last sample "
            "of a datagram are left alone.",
            [
                (
                    Datagram(
                        good.payload + bytes(8), src=good.src, dst_port=good.dst_port
                    ),
                    good_text,
                )
            ],
            clean=False,
        )
    )

    def ipv4_header(protocol: int, src: str, dst: str) -> bytes:
        header = bytes([0x45, 0, 0, 200, 0, 1, 0, 0, 64, protocol, 0, 0])
        return header + ip(src) + ip(dst)

    ethernet = mac("02:00:00:00:00:02") + mac("02:00:00:00:00:01") + b"\x08\x00"
    inner = ipv4_header(6, "10.0.0.1", "10.0.0.2") + bytes([0x9C, 0x40, 0x01, 0xBB])
    ip_in_ip = ethernet + ipv4_header(4, "192.0.2.1", "198.51.100.1") + inner
    vxlan = ethernet + ipv4_header(17, "192.0.2.1", "198.51.100.1")
    vxlan += bytes([0xC0, 0, 0x12, 0xB5, 0, 180, 0, 0])  # Port 4789.
    vxlan += bytes([8, 0, 0, 0, 0, 0, 100, 0]) + ethernet + inner
    outer = 14 + 20
    # Whole; in the inner destination address; nothing of the inner packet.
    cuts = [
        ip_in_ip,
        ip_in_ip[: outer + 18],
        ip_in_ip[:outer],
        vxlan,
        vxlan[: outer + 16 + 14 + 18],
        vxlan[: outer + 8],
    ]
    out.append(
        case(
            "s5_sampled_header_cut_inside_a_tunnel",
            f"{SPEC}, sampled_header (format 1)",
            "Sampled headers of an IP-in-IP packet and of a VXLAN one, "
            "each whole to the inner ports, cut inside the inner IP "
            "header's destination address, and cut before the inner "
            "packet. The common flow is of the innermost packet whose "
            "addresses are there: the inner one, then twice the outer one, "
            "with its own protocol and, for VXLAN, its UDP ports.",
            [
                datagram(
                    [
                        simple_flow(n, [sampled_header(1, 218, 4, header)])
                        for n, header in enumerate(cuts, 1)
                    ]
                )
            ],
            clean=False,
        )
    )

    v4_packet = sampled_frame(b"mpls")[14:]
    v6_packet = sampled_frame(b"mpls", src="2001:db8::50")[14:]
    top, bottom = label_entry(100, 0, False, 64), label_entry(200, 0, True, 64)
    ethernet_v4 = ethernet + v4_packet
    stacks = [
        u32(bottom) + v4_packet,
        u32(top) + u32(bottom) + v6_packet,
        # A pseudowire, with a control word (RFC 4385).
        u32(top) + u32(bottom) + u32(0) + ethernet_v4,
        u32(top),
    ]
    out.append(
        case(
            "s5_sampled_header_mpls",
            f"{SPEC}, header_protocol MPLS (13); RFC 3032 section 2.1",
            "Sampled headers that start at an MPLS label stack: one label "
            "and an IPv4 packet; two and an IPv6 packet; two and a "
            "pseudowire's Ethernet frame after its control word; and a "
            "stack cut before its bottom, whose packet is unknown. Then "
            "the first in an Ethernet frame. The common flow is of the "
            "packet the labels carry, and has MAC addresses only for the "
            "Ethernet frame that was itself sampled.",
            [
                datagram(
                    [
                        *(
                            simple_flow(n, [sampled_header(13, 100, 0, stack)])
                            for n, stack in enumerate(stacks, 1)
                        ),
                        simple_flow(
                            5,
                            [
                                sampled_header(
                                    1, 118, 4, ethernet[:12] + b"\x88\x47" + stacks[0]
                                )
                            ],
                        ),
                    ]
                )
            ],
            tshark={
                "sflow_245.header_protocol": ["13", "13", "13", "13", "1"],
                "mpls.label": ["200", "100", "200", "100", "200", "100", "200"],
            },
            clean=False,
        )
    )

    # A UDP datagram in two fragments: the first has the UDP header, the
    # second starts in the middle of the payload.
    ports = bytes([0x9C, 0x40, 0xC3, 0x50]) + bytes([0x0B, 0xB8, 0, 0])
    v4_fragment = bytes([0x45, 0, 0x05, 0xDC, 0, 7])
    v4_addresses = bytes([64, 17, 0, 0]) + ip("192.0.2.50") + ip("198.51.100.60")
    v6_header = bytes([0x60, 0, 0, 0, 0x05, 0xB0, 44, 64])
    v6_header += ip("2001:db8::50") + ip("2001:db8::60")
    ethernet_v6 = ethernet[:12] + b"\x86\xdd"
    fragments = [
        ethernet + v4_fragment + bytes([0x20, 0]) + v4_addresses + ports,
        ethernet + v4_fragment + bytes([0, 185]) + v4_addresses + b"payload.",
        # Next header UDP, offset in 8-octet units and the M flag, identification.
        ethernet_v6 + v6_header + bytes([17, 0, 0, 1, 0, 0, 0, 7]) + ports,
        ethernet_v6 + v6_header + bytes([17, 0, 0x05, 0xA8, 0, 0, 0, 7]) + b"payload.",
    ]
    out.append(
        case(
            "s5_sampled_header_fragments",
            f"{SPEC}, sampled_header (format 1); RFC 791 section 3.1; "
            "RFC 8200 section 4.5",
            "Sampled headers of the first and of a later fragment of a UDP "
            "datagram, over IPv4 and over IPv6. Every fragment names UDP, "
            "in the IPv4 header or in the IPv6 fragment header, so the "
            "common flow of each has that protocol. Only the first has "
            "the UDP header and so the ports: what follows the headers of "
            "a later one is the middle of the payload.",
            [
                datagram(
                    [
                        simple_flow(n, [sampled_header(1, 1518, 4, header)])
                        for n, header in enumerate(fragments, 1)
                    ]
                )
            ],
            tshark={
                "ipv6.fraghdr.nxt": ["17", "17"],
                "ipv6.fraghdr.offset": ["0", "181"],
            },
            clean=False,
        )
    )

    return out
