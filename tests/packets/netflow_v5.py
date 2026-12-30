"""NetFlow v5 datagrams (Cisco's "NetFlow Export Datagram Format")."""

from packets.wire import Datagram, ip, u8, u16, u32


def header(
    count: int,
    sys_uptime: int = 3_600_000,
    unix_secs: int = 1_700_000_000,
    unix_nsecs: int = 0,
    flow_sequence: int = 0,
    engine_type: int = 0,
    engine_id: int = 0,
    sampling: int = 0,
    version: int = 5,
) -> tuple[bytes, dict]:
    wire = (
        u16(version)
        + u16(count)
        + u32(sys_uptime)
        + u32(unix_secs)
        + u32(unix_nsecs)
        + u32(flow_sequence)
        + u8(engine_type)
        + u8(engine_id)
        + u16(sampling)
    )
    text = {
        "version": version,
        "count": count,
        "sys_uptime": sys_uptime,
        "unix_secs": unix_secs,
        "unix_nsecs": unix_nsecs,
        "flow_sequence": flow_sequence,
        "engine_type": engine_type,
        "engine_id": engine_id,
        # The first two bits are the mode, the other 14 the interval.
        "sampling_interval": {"mode": sampling >> 14, "interval": sampling & 0x3FFF},
    }
    return wire, text


def record(
    srcaddr: str = "0.0.0.0",
    dstaddr: str = "0.0.0.0",
    nexthop: str = "0.0.0.0",
    input: int = 0,
    output: int = 0,
    d_pkts: int = 0,
    d_octets: int = 0,
    first: int = 0,
    last: int = 0,
    srcport: int = 0,
    dstport: int = 0,
    tcp_flags: int = 0,
    prot: int = 0,
    tos: int = 0,
    src_as: int = 0,
    dst_as: int = 0,
    src_mask: int = 0,
    dst_mask: int = 0,
    pad1: int = 0,
    pad2: int = 0,
) -> tuple[bytes, dict]:
    wire = (
        ip(srcaddr)
        + ip(dstaddr)
        + ip(nexthop)
        + u16(input)
        + u16(output)
        + u32(d_pkts)
        + u32(d_octets)
        + u32(first)
        + u32(last)
        + u16(srcport)
        + u16(dstport)
        + u8(pad1)
        + u8(tcp_flags)
        + u8(prot)
        + u8(tos)
        + u16(src_as)
        + u16(dst_as)
        + u8(src_mask)
        + u8(dst_mask)
        + u16(pad2)
    )
    assert len(wire) == 48
    text = {
        "srcaddr": srcaddr,
        "dstaddr": dstaddr,
        "nexthop": nexthop,
        "input": input,
        "output": output,
        "d_pkts": d_pkts,
        "d_octets": d_octets,
        "first": first,
        "last": last,
        "srcport": srcport,
        "dstport": dstport,
        "tcp_flags": tcp_flags,
        "prot": prot,
        "tos": tos,
        "src_as": src_as,
        "dst_as": dst_as,
        "src_mask": src_mask,
        "dst_mask": dst_mask,
    }
    return wire, text


def packet(head: tuple[bytes, dict], records: list[tuple[bytes, dict]]):
    wire = head[0] + b"".join(r[0] for r in records)
    text = {
        "protocol": "netflow_v5",
        "packet": {**head[1], "flow_records": [r[1] for r in records]},
    }
    return Datagram(wire), text
