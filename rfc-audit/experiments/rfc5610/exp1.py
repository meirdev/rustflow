"""RFC 5610 experiments. python3 -B exp1.py"""
import sys
sys.path.insert(0, "rfc-audit/experiments/rfc5473")
from harness import run, from_port
import json
from ipfix import (message, templates, template, options_templates, options_template,
                   options_data, data, names, after, short, long, PEN, VARIABLE, spec_wire)
from values import IP, U, STR, HEX, S
from wire import Pair, u8, u16

H = __file__
OCTETS, U8, U32, STRING, IPV4 = 0, 1, 3, 13, 18
DEFAULT, QUANTITY, IDENTIFIER, FLAGS = 0, 1, 4, 5
scope = [(303, 2), (346, 4)]
options = [(339, 1), (344, 1)]
keys = names(scope + options)
type_template = options_templates(options_template(256, scope, options))

def described(e, pen, dt, sem):
    return [U(e, 2), U(pen, 4), U(dt, 1), U(sem, 1)]

def values(rows, template_id=257):
    """The records of the data sets of `template_id`, as --format raw prints them."""
    out = []
    for row in rows:
        for s in row["packet"]["sets"]:
            if s.get("template_id") == template_id and s["type"] in ("data", "undecoded"):
                out += s.get("records", [s])
            if s["type"] == "undecoded":
                out.append({"undecoded": s["set_id"]})
    return out

def show(title, packets, **kw):
    rows, err = run(H, kw.pop("name"), packets, fmt="raw", **kw)
    print(f"--- {title}")
    for v in values(rows):
        print("   ", json.dumps(v))
    for line in err.splitlines():
        print("    stderr:", line[:200])

used = [(1, 4, PEN)]
use = [templates(template(257, used)), data(257, names(used), [[HEX("00000007")]])]
def use_el(e, pen=None, size=4, wire="00000007"):
    spec = [(e, size, pen)] if pen else [(e, size)]
    return [templates(template(257, spec)), data(257, names(spec), [[HEX(wire)]])]

# G1: a type record without privateEnterpriseNumber, for an IANA element the collector lacks.
t = options_templates(options_template(256, [(303, 2)], options))
show("G1 template scoped by informationElementId alone describes IANA element 600 as unsigned32 (RFC 3.8 allows leaving the PEN out)",
     [message([t, options_data(256, names([(303, 2)] + options), [[U(600, 2), U(U32, 1), U(QUANTITY, 1)]])]),
      message(use_el(600))], name="g1_no_pen")

# G2: scope per observation domain.
show("G2 described in domain 1, used in domain 2 of the same exporter",
     [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])], domain=1),
      message(use, domain=2)], name="g2_other_domain")
show("G2b described as unsigned32 in domain 1 and as string in domain 2; used in both",
     [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])], domain=1),
      message([type_template, options_data(256, keys, [described(1, PEN, STRING, DEFAULT)])], domain=2),
      message(use, domain=1), message(use, domain=2)], name="g2b_domains_differ")

# G3: scope per transport session.
other = lambda m: from_port(m, 49152, src="192.0.2.99")
show("G3 described by exporter 192.0.2.1, used by 192.0.2.99 (then by 192.0.2.1)",
     [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]),
      other(message(use)), message(use)], name="g3_other_exporter")
for q in ("", "?per_port=true"):
    show(f"G3b described from source port 49152, used from port 50000 {q or '(default)'}",
         [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]),
          from_port(message(use), 50000)], name="g3b_other_port", query=q)

# G4: lifetime.
show("G4 described at 0 s; template and record at 599 s; template and record at 601 s",
     [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]),
      after(599, message(use)), after(2, message(use))], name="g4_lifetime")
show("G4b described at 0 s as unsigned32, at 601 s as string (after expiry): used at 602 s",
     [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]),
      after(601, message([type_template, options_data(256, keys, [described(1, PEN, STRING, DEFAULT)])])),
      message(use)], name="g4b_redefined_after_expiry")

# G5: values outside the tables.
show("G5 data type 99 (unassigned)", [message([type_template, options_data(256, keys, [described(1, PEN, 99, DEFAULT)])]), message(use)], name="g5_type99")
show("G5b semantics 99 (unassigned) with unsigned32", [message([type_template, options_data(256, keys, [described(1, PEN, U32, 99)])]), message(use)], name="g5b_sem99")
show("G5c semantics 99 with ipv4Address (only default is valid)", [message([type_template, options_data(256, keys, [described(1, PEN, IPV4, 99)])]), message(use)], name="g5c_sem99_ipv4")

# G6: template without semantics; without data type.
t = options_templates(options_template(256, scope, [(339, 1)]))
show("G6 type template without informationElementSemantics", [message([t, options_data(256, names(scope + [(339, 1)]), [[U(1, 2), U(PEN, 4), U(U32, 1)]])]), message(use)], name="g6_no_semantics")
t = options_templates(options_template(256, scope, [(341, VARIABLE)]))
show("G6b type template with a name only", [message([t, options_data(256, names(scope + [(341, VARIABLE)]), [[U(1, 2), U(PEN, 4), short(STR("x"))]])]), message(use)], name="g6b_name_only")

# G7: no semantics, then semantics default.
t2 = options_templates(options_template(258, scope, [(339, 1)]))
show("G7 one record without semantics, one with semantics 0 (default), same type",
     [message([type_template, t2,
               options_data(258, names(scope + [(339, 1)]), [[U(1, 2), U(PEN, 4), U(U32, 1)]]),
               options_data(256, keys, [described(1, PEN, U32, DEFAULT)])]),
      message(use)], name="g7_none_vs_default")

# G8: a name with a null character.
t = options_templates(options_template(256, scope, options + [(341, VARIABLE)]))
nul = Pair(b"ab\0cd", "ab\0cd")
show("G8 name 'ab<NUL>cd'", [message([t, options_data(256, names(scope + options + [(341, VARIABLE)]), [[*described(1, PEN, U32, QUANTITY), short(nul)]])]), message(use)], name="g8_nul")

# G9: described type and field length that do not go together.
show("G9 unsigned32 sent in 8 octets", [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]), message(use_el(1, PEN, 8, "0000000000000007"))], name="g9_u32_in_8")
show("G9b unsigned32 sent in 2 octets (reduced size)", [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]), message(use_el(1, PEN, 2, "0007"))], name="g9b_u32_in_2")
show("G9c ipv4Address sent in 6 octets", [message([type_template, options_data(256, keys, [described(1, PEN, IPV4, DEFAULT)])]), message(use_el(1, PEN, 6, "c00002010000"))], name="g9c_ipv4_in_6")
show("G9d float64 (10) sent in 3 octets", [message([type_template, options_data(256, keys, [described(1, PEN, 10, QUANTITY)])]), message(use_el(1, PEN, 3, "000007"))], name="g9d_f64_in_3")

# G11: the two identifying fields not in the scope.
t = options_templates(options_template(256, [(144, 4)], scope + options))
show("G11 informationElementId and privateEnterpriseNumber as option fields, scope exportingProcessId",
     [message([t, options_data(256, names([(144, 4)] + scope + options), [[U(1, 4), *described(1, PEN, U32, QUANTITY)]])]), message(use)], name="g11_not_scope")

# G13: the whole of table 4.
full = [(339, 1), (344, 1), (345, 2), (342, 8), (343, 8), (341, VARIABLE), (340, VARIABLE)]
t = options_templates(options_template(256, scope, full))
row = [U(1, 2), U(PEN, 4), U(U32, 1), U(QUANTITY, 1), U(3, 2), U(0, 8), U(1000, 8), short(STR("examplePackets")), short(STR("A count of packets."))]
show("G13 every element of table 4", [message([t, options_data(256, names(scope + full), [row])]), message(use)], name="g13_table4")

# G3.10: octetArray with identifier, then unsigned32 with identifier.
show("G15 octetArray+identifier (invalid by 3.10), then unsigned32+identifier",
     [message([type_template, options_data(256, keys, [described(1, PEN, OCTETS, IDENTIFIER), described(1, PEN, U32, IDENTIFIER)])]), message(use)], name="g15_octets_identifier")
show("G15b string+quantity (invalid), then unsigned32+quantity",
     [message([type_template, options_data(256, keys, [described(1, PEN, STRING, QUANTITY), described(1, PEN, U32, QUANTITY)])]), message(use)], name="g15b_invalid_then_valid")

# G16: same record twice (duplicate, identical).
show("G16 the same type record twice", [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)] * 2)]), message(use)], name="g16_duplicate")

# G17: a described element inside a basicList.
blist = [(291, VARIABLE)]
content = bytes([3]) + spec_wire((1, 4, PEN)) + bytes.fromhex("00000007") + bytes.fromhex("00000008")
rows, err = run(H, "g17_list", [message([type_template, options_data(256, keys, [described(1, PEN, U32, QUANTITY)])]),
                                 message([templates(template(257, blist)), a := Pair(u16(257) + u16(4 + 1 + len(content)) + u8(len(content)) + content, None)])] , fmt="raw")
print("--- G17 described element as the content of a basicList")
print("   ", json.dumps(rows[-1]["packet"]["sets"][-1])[:300])
