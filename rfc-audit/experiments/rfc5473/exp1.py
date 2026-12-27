"""RFC 5473 experiments. python3 -B exp1.py"""
from harness import run, show, from_port, brief
import ipfix
from ipfix import (message, templates, template, options_templates, options_template,
                   options_data, data, names, after, V4, v4_row)
from values import IP, U

ID = (137, 8)
ports = [(7, 2), (11, 2)]
named = [ID, (1, 4)]
plain = [templates(template(257, named))]

def define(tid, props, rows, scope=(ID,)):
    scope = list(scope)
    return [options_templates(options_template(tid, scope, props)),
            options_data(tid, names([*scope, *props]), rows)]

def naming(*ids, size=8):
    spec = [(137, size), (1, 4)]
    return data(257, names(spec), [[U(i, size), U(100, 4)] for i in ids])

H = __file__

# E1/E15: lifetime, and what is logged when a set expired or is unknown.
pk = [message([*plain, *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]])]),
      after(599, message([*plain, naming(1)], sequence_number=0)),
      after(2, message([naming(1), naming(77)], sequence_number=1))]
rows, err = run(H, "e1_lifetime", pk, log=True)
show("E1 lifetime 600 s: flow at 599 s has ports, flow at 601 s and unknown ID 77 do not; stderr lines follow", rows, err)
print("    all stderr:", [l[:160] for l in err.splitlines()])

# E2: sending the set again extends its life.
pk = [message([*plain, *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]])]),
      after(599, message([*plain, *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]])])),
      after(599, message([naming(1)]))]
rows, err = run(H, "e2_refresh", pk)
show("E2 refresh at 599 s, flow at 1198 s", rows, err)

# E2b: --template-timeout sets the lifetime.
pk = [message([*plain, *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]])]),
      after(1799, message([naming(1)])),
      after(2, message([naming(1)], sequence_number=1))]
rows, err = run(H, "e2b_timeout", pk, args=["--template-timeout", "1800"])
show("E2b --template-timeout 1800: flow at 1799 s, flow at 1801 s", rows, err)

# E3: transport session scope.
a = message([*plain, *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]])])
b = from_port(message([*plain, *define(256, ports, [[U(1, 8), U(2002, 2), U(443, 2)]])]), 50000)
fa = message([naming(1)], sequence_number=0)
fb = from_port(message([naming(1)], sequence_number=0), 50000)
for q in ("", "?per_port=true"):
    rows, err = run(H, "e3_ports", [a, b, fa, fb], query=q)
    show(f"E3 same ID 1 from source ports 49152 (1001/80) and 50000 (2002/443) {q or '(default)'}", rows, err)
c = from_port(message([*plain, *define(256, ports, [[U(1, 8), U(3003, 2), U(53, 2)]])]), 49152, src="192.0.2.99")
fc = from_port(message([naming(1)]), 49152, src="192.0.2.99")
rows, err = run(H, "e3_addresses", [a, c, fa, fc])
show("E3 same ID 1 from two exporter addresses", rows, err, extra=["sampler_address"])

# E4: figure 7, properties scoped to two IDs at once.
pair = [ID, ID, (1, 4)]
pk = [message([
    *define(256, [(11, 2)], [[U(1, 8), U(2, 8), U(443, 2)]], scope=(ID, ID)),
    templates(template(258, pair)),
    data(258, ["commonPropertiesId", "commonPropertiesId", "octetDeltaCount"], [[U(1, 8), U(2, 8), U(100, 4)]]),
])]
try:
    rows, err = run(H, "e4_figure7", pk, log=True)
    show("E4 figure 7: scope (ID 1, ID 2) -> dst port 443; flow names 1 and 2", rows, err)
except Exception as e:
    print("E4 failed to build:", e)

# E5: order and overlap.
spec_before = [(7, 2), ID, (1, 4)]
spec_after = [ID, (7, 2), (1, 4)]
two = [ID, ID, (1, 4)]
pk = [message([
    *define(256, [(7, 2)], [[U(1, 8), U(2222, 2)], [U(2, 8), U(3333, 2)]]),
    templates(template(258, spec_before), template(259, spec_after), template(260, two)),
    data(258, names(spec_before), [[U(1111, 2), U(1, 8), U(100, 4)]]),
    data(259, names(spec_after), [[U(1, 8), U(1111, 2), U(200, 4)]]),
])]
rows, err = run(H, "e5_order", pk)
show("E5 src port 1111 in the record, 2222 in set 1: record port before the ID, then after it", rows, err)
pk = [message([
    *define(256, [(7, 2)], [[U(1, 8), U(2222, 2)], [U(2, 8), U(3333, 2)]]),
    templates(template(260, two)),
    data(260, ["commonPropertiesId", "commonPropertiesId", "octetDeltaCount"], [[U(1, 8), U(2, 8), U(300, 4)], [U(2, 8), U(1, 8), U(400, 4)]]),
])]
rows, err = run(H, "e5_overlap", pk)
show("E5 two sets that both hold a source port (not disjoint): names 1 then 2; names 2 then 1", rows, err)

# E6: a 64-bit ID; an ID of 8 octets in the options record and 2 in the data record.
big = 2**64 - 1
pk = [message([
    *define(256, ports, [[U(big, 8), U(1001, 2), U(80, 2)], [U(300, 8), U(1002, 2), U(443, 2)]]),
    templates(template(257, named), template(258, [(137, 2), (1, 4)])),
    data(257, names(named), [[U(big, 8), U(100, 4)]]),
    data(258, names([(137, 2), (1, 4)]), [[U(300, 2), U(200, 4)]]),
])]
rows, err = run(H, "e6_ids", pk)
show("E6 ID 2^64-1; ID 300 sent in 8 octets, named in 2", rows, err)

# E7: defined again later in the same message.
pk = [message([
    *plain,
    *define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]]),
    naming(1),
    options_data(256, names([ID, *ports]), [[U(1, 8), U(1002, 2), U(443, 2)]]),
])]
rows, err = run(H, "e7_same_message", pk)
show("E7 one message: set 1 = 1001/80, flow, set 1 = 1002/443", rows, err)

# E8: withdrawal of an ID never defined; a flow naming a withdrawn set.
pk = [message([*plain, *define(259, [], [[U(5, 8)]])]),
      message([*define(256, ports, [[U(1, 8), U(1001, 2), U(80, 2)]]), naming(1)]),
      message([options_data(259, names([ID]), [[U(1, 8)]])], sequence_number=1),
      message([naming(1)], sequence_number=1)]
rows, err = run(H, "e8_withdraw", pk, log=True)
show("E8 withdraw unknown 5; define 1 + flow; withdraw 1; flow", rows, err)
print("    all stderr:", [l[:160] for l in err.splitlines()])
