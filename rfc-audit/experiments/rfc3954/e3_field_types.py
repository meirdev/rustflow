"""RFC 3954 section 8: the field types no case of the suite sends, each at
the length the RFC gives it (errata included), and counters of odd widths."""
import struct
from harness import run
from wire import Datagram, u16, u32
from netflow_v9 import flow_set

def pkt(sets, seq=0, count=1, sys_uptime=3_600_000, unix_secs=1_700_000_000):
    wire = u16(9) + u16(count) + u32(sys_uptime) + u32(unix_secs) + u32(seq) + u32(0)
    return Datagram(wire + b"".join(sets))

def tpl(tid, fields):
    return flow_set(0, u16(tid) + u16(len(fields)) + b"".join(u16(t) + u16(l) for t, l in fields))

def rec(tid, values, fields):
    body = b"".join(v.to_bytes(l, "big") if isinstance(v, int) else v for v, (_, l) in zip(values, fields))
    pad = b"\0" * (-len(body) % 4)
    return flow_set(tid, body, pad)

import ipaddress
ip = lambda a: ipaddress.ip_address(a).packed

rest = [
    (19, 4), (20, 4),          # MUL_DST_PKTS, MUL_DST_BYTES
    (33, 1),                   # MUL_IGMP_TYPE
    (35, 1),                   # SAMPLING_ALGORITHM
    (36, 2), (37, 2),          # FLOW_ACTIVE_TIMEOUT, FLOW_INACTIVE_TIMEOUT
    (38, 1), (39, 1),          # ENGINE_TYPE, ENGINE_ID
    (40, 4), (41, 4), (42, 4), # TOTAL_BYTES_EXP, TOTAL_PKTS_EXP, TOTAL_FLOWS_EXP
    (46, 1), (47, 4),          # MPLS_TOP_LABEL_TYPE, MPLS_TOP_LABEL_IP_ADDR
    (48, 1), (49, 1), (50, 4), # FLOW_SAMPLER_ID, _MODE, _RANDOM_INTERVAL
    (55, 1),                   # DST_TOS
    (57, 6),                   # DST_MAC
    (59, 2),                   # DST_VLAN
    (61, 1),                   # DIRECTION
    (63, 16),                  # BGP_IPV6_NEXT_HOP
    (64, 4),                   # IPV6_OPTION_HEADERS
] + [(t, 3) for t in range(71, 80)]  # MPLS_LABEL_2..10
values = [
    7, 700, 0x11, 2, 1800, 15, 1, 2, 123456, 789, 4242, 5, ip("192.0.2.77"),
    3, 2, 512, 0x28, bytes.fromhex("0200000000dd"), 200, 1, ip("2001:db8::99"), 0x00000140,
] + [bytes([0, 0x10 + i, 1]) for i in range(9)]

run("e3a_rest_of_section_8", [
    pkt([tpl(256, rest)]),
    pkt([rec(256, values, rest)], seq=1),
])

# Counters "of size N * 8 bits": N from 1 to 8 for IN_BYTES and IN_PKTS.
for n in range(1, 9):
    f = [(1, n), (2, n), (4, 1)]
    run(f"e3b_counter_width_{n}", [
        pkt([tpl(256, f)]),
        pkt([rec(256, [(1 << (8 * n)) - 2, (1 << (8 * n - 1)) + 1, 6], f)], seq=1),
    ], show_common=False)

# Erratum 2168: FLOW_SAMPLER_ID of 4 and of 2 octets in a data record.
for n in (1, 2, 4):
    f = [(8, 4), (48, n), (1, 4)]
    run(f"e3c_sampler_id_width_{n}", [
        pkt([tpl(256, f)]),
        pkt([rec(256, [ip("192.0.2.1"), 3, 100], f)], seq=1),
    ], show_common=False)
