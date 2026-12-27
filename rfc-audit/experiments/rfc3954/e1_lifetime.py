"""RFC 3954 section 9: the life of a template is limited to a refresh
timeout; an expired template must not decode data; a refresh restarts it."""
from dataclasses import replace
from harness import run
from netflow_v9 import V4, V4_NAMES, data, packet, template, templates, v4_row, options_template, options_templates, options_data, SYSTEM, name
from values import U

def at(after, p):
    datagram, text = p
    return replace(datagram, after=after)

tpl = templates(template(256, V4))
opt = options_templates(options_template(257, [(SYSTEM, 4)], [(34, 4)]))
row = lambda i: data(256, V4_NAMES, [v4_row(f"192.0.2.{i}", "198.51.100.1", i, 100 * i)])
orow = options_data(257, ["system", name(34)], [[U(1, 4), U(100, 4)]])

# A: template and options template at t0; data at +599 decoded; +61 (t=660) not.
run("e1a_expiry", [
    at(1, packet(2, [tpl, opt])),
    at(599, packet(2, [row(1), orow], sequence_number=1)),
    at(61, packet(2, [row(2), orow], sequence_number=2)),
    at(1, packet(2, [tpl, opt], sequence_number=3)),
    at(1, packet(2, [row(3), orow], sequence_number=4)),
])

# B: a refresh at t=400 restarts the lifetime: data at t=900 is decoded,
# 900 s after the first definition but 500 s after the refresh.
run("e1b_refresh_extends", [
    at(1, packet(1, [tpl])),
    at(400, packet(1, [tpl], sequence_number=1)),
    at(500, packet(1, [row(1)], sequence_number=2)),
    at(101, packet(1, [row(2)], sequence_number=3)),
])

# C: data does not refresh a template: data every 300 s, three times.
run("e1c_data_does_not_refresh", [
    at(1, packet(1, [tpl])),
    at(300, packet(1, [row(1)], sequence_number=1)),
    at(299, packet(1, [row(2)], sequence_number=2)),
    at(2, packet(1, [row(3)], sequence_number=3)),
])

# D: --template-timeout 60
run("e1d_timeout_option", [
    at(1, packet(1, [tpl])),
    at(59, packet(1, [row(1)], sequence_number=1)),
    at(2, packet(1, [row(2)], sequence_number=2)),
], "--template-timeout", "60")
