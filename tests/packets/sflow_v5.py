"""sFlow version 5 datagrams ("sFlow Version 5" section 5, and "sFlow
Dropped Packet Notification Structures")."""

import ipaddress
import re

from packets.wire import Datagram, Pair, frame, ip, mac, u32, u64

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
