"""3.4.2.1: the scope elements a Collecting Process SHOULD support:
observationDomainId(149), exportingProcessId(144), meteringProcessId(143),
templateId(145), lineCardId(141), exporterIPv4Address(130),
exporterIPv6Address(131), ingressInterface(10). Each alone as the scope of an
options template carrying samplingInterval, then all eight together."""
from harness import *
from ipfix import *
from values import IP, U

NAMES[131] = "exporterIPv6Address"
scopes = [
    ((149, 4), U(5, 4)),
    ((144, 4), U(6, 4)),
    ((143, 4), U(7, 4)),
    ((145, 2), U(256, 2)),
    ((141, 4), U(9, 4)),
    ((130, 4), IP("192.0.2.1")),
    ((131, 16), IP("2001:db8::1")),
    ((10, 4), U(3, 4)),
]
sets = []
for i, (spec, value) in enumerate(scopes):
    tid = 300 + i
    sets.append(options_templates(options_template(tid, [spec], [(34, 4)])))
    sets.append(options_data(tid, names([spec, (34, 4)]), [[value, U(100 + i, 4)]]))
all_specs = [s for s, _ in scopes]
sets.append(options_templates(options_template(320, all_specs, [(34, 4)])))
sets.append(options_data(320, names(all_specs + [(34, 4)]), [[v for _, v in scopes] + [U(999, 4)]]))
flow_t = templates(template(256, V4))
flow = data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100)])
pk = message(sets + [flow_t, flow], domain=5)
out = show("e4_scopes", [pk])
import json
got = json.loads(out.splitlines()[0])
print("MATCHES EXPECTED RAW:", got == pk[1])
show("e4_scopes", [pk], fmt="common")
