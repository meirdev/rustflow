"""NetFlow v5 cases.

NetFlow v5 has no RFC. The reference is Cisco's "NetFlow Export Datagram
Format", version 5: a 24-byte header (table "Version 5 Header Format")
followed by `count` 48-byte flow records (table "Version 5 Flow Record
Format").
"""

from case import NS, Case, case

from packets.netflow_v5 import header, packet, record
from packets.wire import Datagram

HEADER = 'Cisco NetFlow Export Datagram Format, "Version 5 Header Format"'
RECORD = 'Cisco NetFlow Export Datagram Format, "Version 5 Flow Record Format"'


# Every field a different value, so that two fields swapped or read at the
# wrong width cannot go unnoticed.
DISTINCT = dict(
    srcaddr="192.0.2.17",
    dstaddr="198.51.100.34",
    nexthop="203.0.113.51",
    input=0x0102,
    output=0x0304,
    d_pkts=0x0506_0708,
    d_octets=0x090A_0B0C,
    first=0x0D0E_0F10,
    last=0x1112_1314,
    srcport=0x1516,
    dstport=0x1718,
    tcp_flags=0x19,
    prot=0x1A,
    tos=0x1B,
    src_as=0x1C1D,
    dst_as=0x1E1F,
    src_mask=0x20,
    dst_mask=0x21,
)


def cases() -> list[Case]:
    out = []

    datagram, text = packet(
        header(
            1,
            sys_uptime=0x2223_2425,
            unix_secs=0x2627_2829,
            unix_nsecs=0x2A2B_2C2D,
            flow_sequence=0x2E2F_3031,
            engine_type=0x32,
            engine_id=0x33,
            sampling=0x4064,
        ),
        [record(**DISTINCT)],
    )
    out.append(
        case(
            "header_and_record_layout",
            f"{HEADER}; {RECORD}",
            "One datagram with one record. Every header and record field "
            "holds a different value, so each must be read from its own "
            "offset and width.",
            [(datagram, text)],
            flows=[
                {
                    "sampler_address": "192.0.2.1",
                    "sequence_num": 0x2E2F_3031,
                    "sampling_rate": 0x64,
                    "time_flow_start_ns": 0x2627_2829 * NS
                    + 0x2A2B_2C2D
                    - (0x2223_2425 - 0x0D0E_0F10) * 1_000_000,
                    "time_flow_end_ns": 0x2627_2829 * NS
                    + 0x2A2B_2C2D
                    - (0x2223_2425 - 0x1112_1314) * 1_000_000,
                    "bytes": 0x090A_0B0C,
                    "packets": 0x0506_0708,
                    "src_addr": "192.0.2.17",
                    "dst_addr": "198.51.100.34",
                    "etype": 0x0800,
                    "proto": 0x1A,
                    "src_port": 0x1516,
                    "dst_port": 0x1718,
                    "in_if": 0x0102,
                    "out_if": 0x0304,
                    "ip_tos": 0x1B,
                    "tcp_flags": 0x19,
                    "src_as": 0x1C1D,
                    "dst_as": 0x1E1F,
                    "next_hop": "203.0.113.51",
                    "src_net": 0x20,
                    "dst_net": 0x21,
                }
            ],
            tshark={
                "cflow.version": ["5"],
                "cflow.count": ["1"],
                "cflow.sequence": [str(0x2E2F_3031)],
                "cflow.engine_type": [str(0x32)],
                "cflow.engine_id": [str(0x33)],
                "cflow.samplingmode": ["1"],
                "cflow.samplerate": ["100"],
                "cflow.srcaddr": ["192.0.2.17"],
                "cflow.dstaddr": ["198.51.100.34"],
                "cflow.nexthop": ["203.0.113.51"],
                "cflow.inputint": [str(0x0102)],
                "cflow.outputint": [str(0x0304)],
                "cflow.packets": [str(0x0506_0708)],
                "cflow.octets": [str(0x090A_0B0C)],
                "cflow.srcport": [str(0x1516)],
                "cflow.dstport": [str(0x1718)],
                "cflow.protocol": [str(0x1A)],
                "cflow.srcas": [str(0x1C1D)],
                "cflow.dstas": [str(0x1E1F)],
                "cflow.srcmask": [str(0x20)],
                "cflow.dstmask": [str(0x21)],
            },
        )
    )

    records = [
        record(
            srcaddr=f"192.0.2.{i}",
            dstaddr=f"198.51.100.{i}",
            nexthop="203.0.113.1",
            input=1,
            output=2,
            d_pkts=i,
            d_octets=i * 100,
            first=1000 + i,
            last=2000 + i,
            srcport=10000 + i,
            dstport=443,
            tcp_flags=0x18,
            prot=6,
        )
        for i in range(1, 31)
    ]
    datagram, text = packet(header(30, flow_sequence=1000), records)
    out.append(
        case(
            "count_30_records",
            f'{HEADER}, "count" (1-30)',
            "The largest datagram the format allows: 30 records, 1464 bytes.",
            [(datagram, text)],
            tshark={
                "cflow.count": ["30"],
                "cflow.srcaddr": [f"192.0.2.{i}" for i in range(1, 31)],
                "cflow.packets": [str(i) for i in range(1, 31)],
            },
        )
    )

    datagram, text = packet(header(0, flow_sequence=7), [])
    out.append(
        case(
            "count_zero",
            f'{HEADER}, "count"',
            "A header announcing no records is a packet without flows. The format documents a count of 1 to 30, so Wireshark calls this one malformed.",
            [(datagram, text)],
            clean=False,
        )
    )

    highest = record(
        srcaddr="255.255.255.255",
        dstaddr="255.255.255.255",
        nexthop="255.255.255.255",
        input=0xFFFF,
        output=0xFFFF,
        d_pkts=0xFFFF_FFFF,
        d_octets=0xFFFF_FFFF,
        first=0xFFFF_FFFF,
        last=0xFFFF_FFFF,
        srcport=0xFFFF,
        dstport=0xFFFF,
        tcp_flags=0xFF,
        prot=0xFF,
        tos=0xFF,
        src_as=0xFFFF,
        dst_as=0xFFFF,
        src_mask=0xFF,
        dst_mask=0xFF,
        pad1=0xFF,
        pad2=0xFFFF,
    )
    datagram, text = packet(
        header(
            2,
            sys_uptime=0xFFFF_FFFF,
            unix_secs=0xFFFF_FFFF,
            unix_nsecs=999_999_999,
            flow_sequence=0xFFFF_FFFF,
            engine_type=0xFF,
            engine_id=0xFF,
            sampling=0xFFFF,
        ),
        [highest, record()],
    )
    out.append(
        case(
            "field_ranges",
            f"{HEADER}; {RECORD}",
            "One record with every field at its highest value and one with "
            "every field zero: all integers are unsigned and none is "
            "truncated. The pad bytes of the first record are non-zero and "
            "must not leak into a field.",
            [(datagram, text)],
            tshark={
                "cflow.packets": [str(0xFFFF_FFFF), "0"],
                "cflow.octets": [str(0xFFFF_FFFF), "0"],
                "cflow.srcport": ["65535", "0"],
                "cflow.srcas": ["65535", "0"],
            },
        )
    )

    datagrams, texts = [], []
    for sequence, sampling in enumerate([0x0000, 0x4001, 0x8400, 0xC000 | 0x3FFF]):
        datagram, text = packet(
            header(1, flow_sequence=sequence, sampling=sampling),
            [record(srcaddr="192.0.2.1", dstaddr="198.51.100.1", d_pkts=1)],
        )
        datagrams.append(datagram)
        texts.append(text)
    out.append(
        case(
            "sampling_interval",
            f'{HEADER}, "sampling_interval"',
            "The 16-bit sampling field: the first two bits are the mode, the "
            "remaining 14 the interval. Four datagrams: 0/0, 1/1, 2/1024 and "
            "3/16383.",
            list(zip(datagrams, texts)),
            flows=[
                {"sampling_rate": None},
                {"sampling_rate": 1},
                {"sampling_rate": 1024},
                {"sampling_rate": 16383},
            ],
            tshark={
                "cflow.samplingmode": ["0", "1", "2", "3"],
                "cflow.samplerate": ["0", "1", "1024", "16383"],
            },
        )
    )

    datagrams, texts = [], []
    for sequence, (src, engine_id) in enumerate(
        [("192.0.2.1", 1), ("192.0.2.2", 1), ("192.0.2.1", 2), ("2001:db8::1", 3)]
    ):
        datagram, text = packet(
            header(2, flow_sequence=sequence * 2, engine_id=engine_id),
            [
                record(srcaddr="192.0.2.100", dstaddr="198.51.100.100", d_pkts=1),
                record(srcaddr="192.0.2.101", dstaddr="198.51.100.101", d_pkts=2),
            ],
        )
        datagrams.append(Datagram(datagram.payload, src=src))
        texts.append(text)
    out.append(
        case(
            "several_exporters",
            HEADER,
            "Datagrams from three exporters, one of them over IPv6, and two "
            "engines of one exporter: v5 is stateless, so each datagram is "
            "read on its own, in capture order.",
            list(zip(datagrams, texts)),
            tshark={"cflow.engine_id": ["1", "1", "2", "3"]},
        )
    )

    whole, text = packet(
        header(1, flow_sequence=1),
        [record(srcaddr="192.0.2.1", dstaddr="198.51.100.1", d_pkts=1)],
    )
    cut, _ = packet(
        header(2, flow_sequence=2),
        [record(srcaddr="192.0.2.2"), record(srcaddr="192.0.2.3")],
    )
    out.append(
        case(
            "truncated",
            f"{HEADER}; {RECORD} (robustness)",
            "A datagram shorter than its header, one whose second record is "
            "cut short, and one of exactly 23 bytes are discarded; the "
            "whole datagram between them is read.",
            [
                (Datagram(whole.payload[:12]), None),
                (Datagram(cut.payload[:-1]), None),
                (whole, text),
                (Datagram(whole.payload[:23]), None),
            ],
            clean=False,
        )
    )

    good, text = packet(
        header(1, flow_sequence=9),
        [record(srcaddr="192.0.2.9", dstaddr="198.51.100.9", d_pkts=9)],
    )
    others = [
        packet(header(1, version=version), [record(srcaddr="192.0.2.1")])[0]
        for version in (0, 1, 4, 6, 7, 8, 11, 0x0500)
    ]
    out.append(
        case(
            "other_versions",
            f'{HEADER}, "version"',
            "Datagrams laid out as v5 but announcing versions 0, 1, 4, 6, 7, "
            "8, 11 and 0x0500 are not v5 and are discarded; the v5 datagram "
            "after them is read.",
            [*((other, None) for other in others), (good, text)],
            clean=False,
        )
    )

    head, text = packet(
        header(1, flow_sequence=1),
        [record(srcaddr="192.0.2.1", dstaddr="198.51.100.1", d_pkts=1)],
    )
    extra = record(srcaddr="192.0.2.2", dstaddr="198.51.100.2", d_pkts=2)[0]
    out.append(
        case(
            "records_after_count",
            f'{HEADER}, "count"',
            "A datagram whose count is 1 but which holds a second record: "
            "count says how many records there are, so one flow is read and "
            "the bytes after it are left alone.",
            [(Datagram(head.payload + extra), text)],
            clean=False,
        )
    )

    return out
