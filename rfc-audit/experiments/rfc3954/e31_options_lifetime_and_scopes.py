"""RFC 3954 sections 6.1, 6.2 and 8: how long what an options record
stated is kept, a record limited by two scopes at once, and the field
types section 8 reserves for proprietary use."""
from dataclasses import replace
from harness import run
from values import U, IP, HEX
from netflow_v9 import (V4, V4_NAMES, SYSTEM, INTERFACE, data, name, options_data, options_template,
                        options_templates, packet, template, templates, v4_row)

def at(after, p):
    return replace(p[0], after=after)

tpl = templates(template(256, V4))
opt = options_templates(options_template(257, [(SYSTEM, 4)], [(34, 4)]))
orow = options_data(257, ["system", name(34)], [[U(1, 4), U(100, 4)]])
flow = lambda i: data(256, V4_NAMES, [v4_row(f"192.0.2.{i}", "198.51.100.1", i, 100 * i)])

# The rate is stated at t0 only; the templates are refreshed at t=590; flows
# at t=599 and t=601.
run("e31a_rate_lifetime", [
    at(1, packet(3, [tpl, opt, orow])),
    at(590, packet(2, [tpl, opt], sequence_number=1)),
    at(9, packet(1, [flow(1)], sequence_number=2)),
    at(2, packet(1, [flow(2)], sequence_number=3)),
], show_raw=False)

# A record limited by two scopes at once, System and Interface.
both = options_templates(options_template(257, [(SYSTEM, 4), (INTERFACE, 4)], [(34, 4)]))
run("e31b_system_and_interface_scope", [
    at(1, packet(2, [tpl, both])),
    at(1, packet(2, [options_data(257, ["system", "interface", name(34)], [[U(1, 4), U(7, 4), U(100, 4)]]), flow(1)], sequence_number=1)),
], show_raw=False)

# Section 8: "reserved for proprietary field types: 25, 26, 43 to 45, 51 to
# 54, and 65 to 69".
reserved = [(8, 4), (25, 2), (26, 2), (43, 4), (44, 4), (45, 4), (51, 1), (52, 1), (53, 1), (54, 4), (65, 4), (69, 2), (1, 4)]
row = [IP("192.0.2.1"), U(40, 2), U(1500, 2), IP("203.0.113.1"), IP("192.0.2.0"), IP("198.51.100.0"),
       U(3, 1), U(57, 1), U(64, 1), U(0xBEEF, 4), HEX("01020304"), HEX("0506"), U(100, 4)]
names = [name(t) if t not in (25, 26, 43, 44, 45, 51, 52, 53, 54) else "?" for t, _ in reserved]
from wire import Datagram, u16, u32
from netflow_v9 import flow_set
body = b"".join(v.wire for v in row)
run("e32_reserved_field_types", [
    at(1, packet(1, [templates(template(256, reserved))])),
    Datagram(u16(9) + u16(1) + u32(3_600_000) + u32(1_700_000_000) + u32(1) + u32(0) + flow_set(256, body, b"\0" * (-len(body) % 4))),
])
