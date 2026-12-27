"""RFC 3954 sections 4 and 5.1: a packet with no FlowSet, empty FlowSets,
and the erratum 2096 limit of padding against one-octet records."""
from harness import run
from wire import Datagram, u16, u32
from values import U, IP
from netflow_v9 import V4, V4_NAMES, data, flow_set, name, packet, template, templates, v4_row

def raw(sets, seq=0, count=0, version=9):
    wire = u16(version) + u16(count) + u32(3_600_000) + u32(1_700_000_000) + u32(seq) + u32(0)
    return Datagram(wire + b"".join(sets))

tpl = templates(template(256, V4))
run("e30a_header_only_and_empty_flowsets", [
    raw([]),                                   # header only
    raw([flow_set(0, b"")], seq=1),            # empty Template FlowSet
    raw([flow_set(1, b"")], seq=2),            # empty Options Template FlowSet
    raw([tpl.wire, data(256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]).wire], seq=3, count=2),
])
run("e30b_other_versions", [
    raw([tpl.wire], version=8),
    raw([tpl.wire], version=0x0900),
    raw([tpl.wire, data(256, V4_NAMES, [v4_row("192.0.2.1", "198.51.100.1", 1, 100)]).wire], seq=1, count=2),
])
# Erratum 2096: records of one octet; 5 records and 3 padding octets cannot
# be told from 8 records.  What does the collector report?
one = [(4, 1)]
run("e30c_one_octet_records_with_padding", [
    packet(1, [templates(template(256, one))])[0],
    raw([flow_set(256, bytes([6, 17, 1, 58, 47]), b"\0\0\0")], seq=1, count=5),
])
