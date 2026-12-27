"""RFC 5610: a type record for every data type value of table 1 (and 20 to 23), and a long name."""
import sys, json
sys.path.insert(0, "rfc-audit/experiments/rfc5473")
from harness import run
from ipfix import (message, templates, template, options_templates, options_template,
                   options_data, data, names, short, long, PEN, VARIABLE)
from values import U, STR, HEX
H = __file__
scope = [(303, 2), (346, 4)]
options = [(339, 1), (344, 1)]
keys = names(scope + options)
tt = options_templates(options_template(256, scope, options))
# element = 100 + data type value; (length, octets)
wire = {
    0: (3, "010203"), 1: (1, "ff"), 2: (2, "ffff"), 3: (4, "ffffffff"), 4: (8, "ffffffffffffffff"),
    5: (1, "ff"), 6: (2, "fffe"), 7: (4, "fffffffd"), 8: (8, "fffffffffffffffc"),
    9: (4, "3fc00000"), 10: (8, "3ff8000000000000"), 11: (1, "01"), 12: (6, "0200000000ab"),
    13: (5, "68656c6c6f"), 14: (4, "6553f100"), 15: (8, "0000018bcfe56800"),
    16: (8, "e8fd4a8080000000"), 17: (8, "e8fd4a8080000000"), 18: (4, "c0000201"),
    19: (16, "20010db8000000000000000000000001"), 23: (32, "00" * 31 + "07"),
}
specs = [(100 + t, n, PEN) for t, (n, _) in wire.items()]
rows, err = run(H, "g18_every_type", [
    message([tt, options_data(256, keys, [[U(100 + t, 2), U(PEN, 4), U(t, 1), U(0, 1)] for t in wire])]),
    message([templates(template(257, specs)), data(257, names(specs), [[HEX(h) for _, h in wire.values()]])]),
], fmt="raw")
print("--- G18 one element per data type value, semantics default")
rec = rows[-1]["packet"]["sets"][-1]["records"][0]
for t in wire:
    print(f"    type {t:2}: {wire[t][1][:34]:34} -> {json.dumps(rec[f'{PEN}/{100 + t}'])}")

used = [(1, 4, PEN)]
t3 = options_templates(options_template(256, scope, options + [(341, VARIABLE), (340, VARIABLE)]))
row = [U(1, 2), U(PEN, 4), U(3, 1), U(1, 1), long(STR("n" * 300)), long(STR("d" * 5000))]
rows, err = run(H, "g19_long_strings", [
    message([t3, options_data(256, names(scope + options + [(341, VARIABLE), (340, VARIABLE)]), [row])]),
    message([templates(template(257, used)), data(257, names(used), [[HEX("00000007")]])]),
], fmt="raw")
print("--- G19 name of 300 octets and description of 5000 octets (3-octet lengths)")
print("   ", json.dumps(rows[-1]["packet"]["sets"][-1]["records"]), "name length read:", len(rows[0]["packet"]["sets"][1]["records"][0]["informationElementName"]))
