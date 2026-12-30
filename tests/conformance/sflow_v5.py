"""sFlow version 5 cases.

sFlow has no RFC. The reference is "sFlow Version 5" (sflow.org, July
2004), whose section 5, "sFlow Datagram Format", defines every structure
in XDR (RFC 4506): all integers are 32 or 64 bits, big-endian, and
variable-length data is padded with zeros to a multiple of four bytes.
Dropped-packet notifications are from "sFlow Dropped Packet Notification
Structures" (sflow.org, October 2020).
"""

from case import Case, case

from packets.sflow_v5 import (
    ETHERNET_COUNTERS,
    IF_COUNTERS,
    TOKENRING_COUNTERS,
    VG_COUNTERS,
    VLAN_COUNTERS,
    counters,
    counters_sample,
    datagram,
    discarded_packet,
    extended_acl,
    extended_egress_queue,
    extended_function,
    extended_gateway,
    extended_mpls,
    extended_mpls_ftn,
    extended_mpls_ldp_fec,
    extended_mpls_tunnel,
    extended_mpls_vc,
    extended_nat,
    extended_router,
    extended_switch,
    extended_url,
    extended_user,
    extended_vlantunnel,
    flow_sample,
    label_entry,
    opaque,
    processor,
    raw,
    sampled_ethernet,
    sampled_frame,
    sampled_header,
    sampled_ipv4,
    sampled_ipv6,
    unknown,
)
from packets.wire import Datagram, Pair, ip, mac, u32

SPEC = "sFlow Version 5 section 5"
DROPS = "sFlow Dropped Packet Notification Structures section 2"


def numbered(layout: list, start: int) -> list[int]:
    """A different value for every field, past 32 bits for the 64-bit
    ones, so that no two fields can be confused."""
    return [
        (1 << 40) + start + i if isinstance(field, tuple) else start + i
        for i, field in enumerate(layout)
    ]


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
            flows=[
                {"sampler_address": "192.0.2.10"},
                {"sampler_address": "2001:db8::10"},
                {"sampler_address": "0.0.0.0"},
                {"sampler_address": "255.255.255.255"},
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
            flows=[
                {"in_if": 2, "out_if": None},
                {"in_if": 3, "out_if": None},
                {"in_if": 4, "out_if": None},
                {"in_if": 5, "out_if": None},
                {"in_if": 6, "out_if": None},
                {"in_if": None, "out_if": 7},
                {"in_if": 8, "out_if": None},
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
            flows=[{"in_if": None, "out_if": 3}, {"in_if": 3, "out_if": None}],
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
            flows=[
                *[
                    {
                        "bytes": octets,
                        "src_mac": "02:00:00:00:00:01",
                        "src_addr": "192.0.2.50",
                        "src_port": 40000,
                    }
                    for octets in (1518, 64, 9018, 2**32 - 1)
                ],
                {
                    "bytes": 30,
                    "src_mac": None,
                    "src_addr": "192.0.2.50",
                    "src_port": 40000,
                },
                {"bytes": 100, "src_addr": None},
                {"bytes": 60, "src_addr": None},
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
            flows=[
                {
                    "bytes": 1518,
                    "src_mac": "02:00:00:00:00:aa",
                    "dst_mac": "02:00:00:00:00:bb",
                    "etype": 0x0800,
                    "src_addr": "192.0.2.1",
                    "dst_addr": "198.51.100.1",
                    "proto": 6,
                    "src_port": 51000,
                    "dst_port": 443,
                    "tcp_flags": 27,
                    "ip_tos": 184,
                },
                {
                    "bytes": 86,
                    "src_mac": "02:11:22:33:44:55",
                    "dst_mac": "ff:ff:ff:ff:ff:ff",
                    "etype": 0x86DD,
                    "src_addr": "2001:db8:1::1",
                    "dst_addr": "2001:db8:2::2",
                    "proto": 17,
                    "src_port": 53,
                    "dst_port": 5353,
                },
                {
                    "bytes": 2**32 - 1,
                    "src_mac": None,
                    "etype": 0x0800,
                    "src_addr": "255.255.255.255",
                    "dst_addr": "0.0.0.0",
                },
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
            flows=[
                {
                    "src_vlan": 100,
                    "dst_vlan": 200,
                    "next_hop": "203.0.113.1",
                    "src_net": 24,
                    "dst_net": 16,
                    "bgp_next_hop": "203.0.113.254",
                    "src_as": 64497,
                    "dst_as": 4200000000,
                },
                {
                    "next_hop": "2001:db8:ffff::1",
                    "src_net": 48,
                    "dst_net": 64,
                    "bgp_next_hop": "2001:db8:ffff::fe",
                    "dst_as": None,
                },
                {"next_hop": None, "bgp_next_hop": None, "dst_as": 64510},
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
            flows=[
                {
                    "src_addr": "10.0.0.1",
                    "dst_addr": "10.0.0.2",
                    "proto": 6,
                    "src_port": 40000,
                    "dst_port": 443,
                },
                {
                    "src_addr": "192.0.2.1",
                    "dst_addr": "198.51.100.1",
                    "proto": 4,
                    "src_port": None,
                },
                {
                    "src_addr": "192.0.2.1",
                    "dst_addr": "198.51.100.1",
                    "proto": 4,
                    "src_port": None,
                },
                {
                    "src_addr": "10.0.0.1",
                    "dst_addr": "10.0.0.2",
                    "proto": 6,
                    "src_port": 40000,
                    "dst_port": 443,
                },
                {
                    "src_addr": "192.0.2.1",
                    "dst_addr": "198.51.100.1",
                    "proto": 17,
                    "src_port": 49152,
                    "dst_port": 4789,
                },
                {
                    "src_addr": "192.0.2.1",
                    "dst_addr": "198.51.100.1",
                    "proto": 17,
                    "src_port": 49152,
                    "dst_port": 4789,
                },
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
            flows=[
                {
                    "src_mac": None,
                    "etype": 0x0800,
                    "src_addr": "192.0.2.50",
                    "src_port": 40000,
                },
                {
                    "src_mac": None,
                    "etype": 0x86DD,
                    "src_addr": "2001:db8::50",
                    "src_port": 40000,
                },
                {
                    "src_mac": None,
                    "etype": 0x0800,
                    "src_addr": "192.0.2.50",
                    "src_port": 40000,
                },
                {"src_mac": None, "etype": None, "src_addr": None, "src_port": None},
                {
                    "src_mac": "02:00:00:00:00:01",
                    "etype": 0x0800,
                    "src_addr": "192.0.2.50",
                    "src_port": 40000,
                },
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
            flows=[
                {
                    "proto": 17,
                    "src_port": 40000,
                    "dst_port": 50000,
                    "fragment_offset": 0,
                },
                {
                    "proto": 17,
                    "src_port": None,
                    "dst_port": None,
                    "fragment_offset": 185,
                },
                {"proto": 17, "src_port": 40000, "dst_port": 50000},
                {"proto": 17, "src_port": None, "dst_port": None},
            ],
            tshark={
                "ipv6.fraghdr.nxt": ["17", "17"],
                "ipv6.fraghdr.offset": ["0", "181"],
            },
            clean=False,
        )
    )

    return out
