"""RFC 3954 sections 5.2, 5.3, 6.1, 7 and 9: what the collector does at the
edges the suite's cases do not reach."""
from dataclasses import replace
from harness import run
from wire import Datagram, u16, u32
from values import U, IP, record
from netflow_v9 import (V4, V4_NAMES, SYSTEM, INTERFACE, CACHE, LINE_CARD, data, flow_set, name, options_data,
                        options_template, options_templates, packet, template, templates, v4_row)

def d(p, after=1):
    return replace(p[0], after=after)

def raw(sets, seq=0, count=1, source_id=0, sys_uptime=3_600_000, unix_secs=1_700_000_000):
    wire = u16(9) + u16(count) + u32(sys_uptime) + u32(unix_secs) + u32(seq) + u32(source_id)
    return Datagram(wire + b"".join(sets))

row = lambda i: v4_row(f"192.0.2.{i}", "198.51.100.1", i, 100 * i)
flows = lambda i: data(256, V4_NAMES, [row(i)])
tpl = templates(template(256, V4))

# E5: section 9, "SHOULD store the Flow Data Records ... and decode them
# after the Template Records are received": data before its template, in
# the same packet and in an earlier one.
run("e5_data_before_template_same_packet", [
    d(packet(2, [flows(1), tpl])),
    d(packet(1, [flows(2)], sequence_number=1)),
])

# E4: template IDs below 256 in a Template FlowSet and an Options Template
# FlowSet (section 5.2: "Template IDs 0-255 are reserved").
low = flow_set(0, u16(255) + u16(1) + u16(4) + u16(1))
low_opt = flow_set(1, u16(100) + u16(4) + u16(4) + u16(1) + u16(4) + u16(34) + u16(4), b"\0\0")
run("e4_template_id_below_256", [
    d(packet(1, [tpl])),
    raw([tpl.wire, low, flows(1).wire], seq=1, count=3),
    raw([low_opt, flows(2).wire], seq=2, count=2),
    d(packet(1, [flows(3)], sequence_number=3)),
])

# E7: section 9, "In the event of a clock configuration change on the
# Exporter, the Collector SHOULD discard all Template Records": UNIX secs
# jump back a day and sysUpTime restarts; is the template still used?
run("e7_clock_change", [
    d(packet(1, [tpl], unix_secs=1_700_000_000, sys_uptime=3_600_000)),
    d(packet(1, [flows(1)], sequence_number=1, unix_secs=1_699_913_600, sys_uptime=5_000)),
])

# E12: templates before a malformed FlowSet in the same packet.
new = templates(template(300, [(4, 1), (7, 2), (5, 1)]))
overrun = u16(256) + u16(4 + 64) + bytes(16)
run("e12_templates_before_a_broken_flowset", [
    raw([new.wire, overrun], count=2),
    raw([flow_set(300, bytes([6]) + u16(443) + bytes([0]))], seq=1),
])

# E13: padding that is not zeros ("Padding SHOULD be using zeros").
five = [(8, 4), (4, 1)]
five_names = [name(t) for t, _ in five]
run("e13_nonzero_padding", [
    d(packet(1, [templates(template(256, five), padding=b"\xff\xff")])),
    d(packet(1, [data(256, five_names, [[IP("192.0.2.1"), U(6, 1)]], padding=b"\xaa\xbb\xcc")], sequence_number=1)),
    d(packet(1, [options_templates(options_template(257, [(SYSTEM, 4)], [(34, 4)]), padding=b"\x01\x02")], sequence_number=2)),
    d(packet(1, [options_data(257, ["system", name(34)], [[U(1, 4), U(100, 4)]])], sequence_number=3)),
])

# E16: a template record whose Field Count runs past its FlowSet.
cut = flow_set(0, u16(256) + u16(9) + u16(8) + u16(4) + u16(12) + u16(4))
run("e16_template_record_past_its_flowset", [
    d(packet(1, [tpl])),
    raw([cut], seq=1),
    d(packet(1, [flows(1)], sequence_number=2)),
])

# E10: a sampling rate scoped to a Cache, and E11 to an Interface and to a
# Line Card: which of them the flows after it take.
for label, scope in (("system", SYSTEM), ("cache", CACHE), ("interface", INTERFACE), ("line_card", LINE_CARD)):
    run(f"e10_rate_scoped_to_{label}", [
        d(packet(2, [tpl, options_templates(options_template(257, [(scope, 4)], [(34, 4)]))])),
        d(packet(2, [options_data(257, [label if label != "line_card" else "lineCard", name(34)], [[U(1, 4), U(64, 4)]]), flows(1)], sequence_number=1)),
        d(packet(1, [flows(2)], sequence_number=2)),
    ], show_raw=False)

# E17: Option Scope Length that is not a multiple of 4 (robustness).
odd = flow_set(1, u16(257) + u16(3) + u16(4) + u16(1) + u16(4) + u16(34) + u16(4), b"\0\0")
run("e17_scope_length_not_multiple_of_4", [raw([odd, tpl.wire, flows(1).wire], count=3)])

# E18: an options template with no scope at all (Option Scope Length 0).
noscope = options_templates(options_template(257, [], [(34, 4)]), padding=b"\0\0")
run("e18_options_template_without_scope", [
    d(packet(2, [tpl, noscope])),
    d(packet(2, [options_data(257, [name(34)], [[U(250, 4)]]), flows(1)], sequence_number=1)),
])
