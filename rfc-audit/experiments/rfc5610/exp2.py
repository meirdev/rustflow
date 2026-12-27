"""RFC 5610: a type record against --ie-mapping; the appendix A example; PEN-first scope order."""
import sys, json
sys.path.insert(0, "rfc-audit/experiments/rfc5473")
from harness import run
from ipfix import (message, templates, template, options_templates, options_template,
                   options_data, data, names, short, PEN, VARIABLE)
from values import IP, U, STR, HEX
H = __file__
scope = [(303, 2), (346, 4)]
options = [(339, 1), (344, 1)]
keys = names(scope + options)
tt = options_templates(options_template(256, scope, options))
used = [(1, 4, PEN)]
use = [templates(template(257, used)), data(257, names(used), [[HEX("c0000201")]])]
rows, err = run(H, "m1_mapping", [message([tt, options_data(256, keys, [[U(1, 2), U(PEN, 4), U(3, 1), U(1, 1)]])]), message(use)],
                fmt="raw", args=["--ie-mapping", "rfc-audit/experiments/rfc5610/mapping.csv"])
print("--- M1 --ie-mapping says 32473/1 is ipv4Address 'exampleMapped'; a type record says unsigned32")
print("   ", json.dumps(rows[-1]["packet"]["sets"][-1]["records"]), err[:200])

# Appendix A, figures 1 to 3 (with erratum 4731: field count 5, length 30).
fig1 = [(150, 4), (8, 4), (12, 4), (7, 2), (11, 2), (85, 4), (14, 1, PEN), (15, 1, PEN), (4, 1)]
fig2_scope = [(346, 4), (303, 2)]
fig2_opts = [(339, 1), (344, 1), (341, VARIABLE)]
fig3 = [[U(PEN, 4), U(0x8000 | 14, 2), U(1, 1), U(5, 1), short(STR("initialTCPFlags"))],
        [U(PEN, 4), U(0x8000 | 15, 2), U(1, 1), U(5, 1), short(STR("unionTCPFlags"))]]
from wire import Pair
start = Pair((1_700_000_000).to_bytes(4, "big"), "2023-11-14T22:13:20")
row = [start, IP("192.0.2.1"), IP("198.51.100.1"), U(49152, 2), U(443, 2), U(1500, 4), U(0x02, 1), U(0x1B, 1), U(6, 1)]
pk = [message([templates(template(256, fig1)), options_templates(options_template(257, fig2_scope, fig2_opts)),
               options_data(257, names(fig2_scope + fig2_opts), fig3),
               data(256, names(fig1), [row])])]
rows, err = run(H, "a_appendix", pk, fmt="raw")
print("--- Appendix A: figure 1 template, figure 2 type template (PEN first), figure 3 type records, one flow")
for s in rows[0]["packet"]["sets"]:
    if s["type"] in ("data", "options_data"):
        print("   ", json.dumps(s["records"])[:400])
print("    lengths: template set", len(templates(template(256, fig1)).wire), "options template set", len(options_templates(options_template(257, fig2_scope, fig2_opts)).wire), "type record set", len(options_data(257, names(fig2_scope + fig2_opts), fig3).wire))
