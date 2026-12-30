"""Candidate conformance cases, with hand-written expected results, checked
against rustflow and against the suite's flow model."""
from harness import *
from ipfix import *
from values import IP, U

NAMES[131] = "exporterIPv6Address"

# ---- s3_4_2_1_scope_elements: the eight scopes a collector SHOULD support
scopes = [
    ((149, 4), U(5, 4)), ((144, 4), U(6, 4)), ((143, 4), U(7, 4)), ((145, 2), U(256, 2)),
    ((141, 4), U(9, 4)), ((130, 4), IP("192.0.2.1")), ((131, 16), IP("2001:db8::1")), ((10, 4), U(3, 4)),
]
flow_t = templates(template(256, V4))
other_t = templates(template(257, V4))
def flow(tid, n):
    return data(tid, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100 + n)])
# one message per scope, each followed by a flow of template 256 and of 257, in domain 5
packets = [message([flow_t, other_t], domain=5)]
seq = 0
for i, (spec, value) in enumerate(scopes):
    tid = 300 + i
    packets.append(message([
        options_templates(options_template(tid, [spec], [(34, 4)]), padding=b"\0\0"),
        options_data(tid, names([spec, (34, 4)]), [[value, U(100 + i, 4)]]),
        flow(256, i), flow(257, i),
    ], domain=5, sequence_number=seq))
    seq += 3
c, raw, common = check("c1_scope_elements_domain_5", packets)
print("  sampling rates of the flows, in order:", [f.get("sampling_rate") for f in common])
print("  model:                                ", [f.get("sampling_rate") for f in c.flows])

# the same in domain 0
packets0 = [message([flow_t, other_t], domain=0)]
seq = 0
for i, (spec, value) in enumerate(scopes):
    tid = 300 + i
    packets0.append(message([
        options_templates(options_template(tid, [spec], [(34, 4)]), padding=b"\0\0"),
        options_data(tid, names([spec, (34, 4)]), [[value, U(100 + i, 4)]]),
        flow(256, i), flow(257, i),
    ], domain=0, sequence_number=seq))
    seq += 3
c, raw, common = check("c1_scope_elements_domain_0", packets0)
print("  sampling rates of the flows, in order:", [f.get("sampling_rate") for f in common])
print("  model:                                ", [f.get("sampling_rate") for f in c.flows])

# ---- s3_4_1_reserved_template_ids: template records with a Template ID below 256
good = templates(template(256, V4))
row = data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100)])
packets = []
for tid in (255, 1, 2):
    packets.append((message([good, templates(template(tid, V4)), row])[0], None))
packets.append((message([good, options_templates(options_template(255, [(149, 4)], [(34, 4)])), row])[0], None))
packets.append(message([row], sequence_number=0))   # nothing of the discarded messages was kept
packets.append(message([good, row], sequence_number=1))
check("c1_reserved_template_ids", packets)

# ---- empty Template Set / Options Template Set
empty_t = Pair(a_set(2, b""), {"type": "templates", "templates": []})
empty_o = Pair(a_set(3, b""), {"type": "options_templates", "templates": []})
check("c1_empty_template_sets", [message([empty_t, empty_o, good, row])])
