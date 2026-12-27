"""Template scope, order, lifetime and depth of sub templates."""
import json, dataclasses
from harness import *

ALL_OF = 3
SUB = [(7, 2)]
OUTER = [(10, 4), (292, VARIABLE)]
sub_content = u8(ALL_OF) + u16(301) + u16(80) + u16(443)
outer_row = u32(1) + ipfix.short(Pair(sub_content, None)).wire


def show(name, packets, pick=-1, args=()):
    pcap = HERE / f"scope_{name}.pcap"
    write_pcap(pcap, [d for d, _ in packets])
    r = collect(pcap, "raw", *args)
    lines = [json.loads(l) for l in r.stdout.splitlines()]
    for i, line in enumerate(lines):
        for s in line["packet"]["sets"]:
            if s["type"] in ("data", "options_data", "undecoded"):
                print(f"{name:34} msg {i}: {json.dumps(s.get('records', s))[:300]}")
    if r.stderr.strip(): print("    stderr:", r.stderr.decode()[-300:])
    return lines


def msg(sets, **kw):
    return message(sets, **kw)

t_sub, t_outer = template(301, SUB), template(256, OUTER)
d_outer = undecoded(256, outer_row)

print("# the sub template is of another observation domain")
show("other_domain", [msg([templates(t_sub)], domain=1), msg([templates(t_outer)], domain=2), msg([d_outer], domain=2)])
print("# the sub template is of another exporter")
show("other_exporter", [msg([templates(t_sub)], src="192.0.2.9"), msg([templates(t_outer)]), msg([d_outer])])
print("# the sub template arrives after the record, in the same message and in a later one")
show("defined_after", [msg([templates(t_outer), d_outer, templates(t_sub)]), msg([d_outer])])
print("# the sub template is redefined")
show("redefined", [msg([templates(t_sub, t_outer), d_outer]), msg([templates(template(301, [(11, 2)])), d_outer])])
print("# the sub template is withdrawn (over UDP)")
show("withdrawn", [msg([templates(t_sub, t_outer), d_outer]), msg([templates(template(301, [])), d_outer])])
print("# the sub template expires while the outer one is refreshed (--template-timeout 30m)")
late = lambda p, s: (dataclasses.replace(p[0], after=s), p[1])
show("expired", [msg([templates(t_sub, t_outer), d_outer]), late(msg([templates(t_outer)]), 1700), late(msg([d_outer]), 200)], args=("--template-timeout", "30m"))
print("# an options template as the sub template")
opt = options_template(400, [(149, 4)], [(41, 4)])
show("options_sub_template", [msg([options_templates(opt), templates(t_outer),
                                    undecoded(256, u32(1) + ipfix.short(Pair(u8(ALL_OF) + u16(400) + u32(5) + u32(77), None)).wire)])])
print("# a template ID given to a template, then to an options template (one ID space)")
show("id_reused_by_options", [msg([templates(t_sub, t_outer), d_outer]),
                              msg([options_templates(options_template(301, [(149, 2)], [])), d_outer])])
print("# sub template records with variable-length fields")
names_t = template(302, [(82, VARIABLE), (10, 4)])
rows = ipfix.short(STR("eth0")).wire + u32(1) + ipfix.long(STR("eth10")).wire + u32(2)
show("variable_length_sub_records", [msg([templates(names_t, t_outer), undecoded(256, u32(1) + ipfix.short(Pair(u8(ALL_OF) + u16(302) + rows, None)).wire)])])
print("# a sub template of no octets per record")
show("empty_sub_template", [msg([templates(template(303, [(210, 0)]), t_outer), undecoded(256, u32(1) + ipfix.short(Pair(u8(ALL_OF) + u16(303), None)).wire)])])


def nest_basic(depth):
    """`depth` basicLists, one inside the other, the innermost of one port."""
    content = u8(ALL_OF) + u16(7) + u16(2) + u16(80)
    for _ in range(depth - 1):
        content = u8(ALL_OF) + u16(291) + u16(VARIABLE) + ipfix.long(Pair(content, None)).wire
    return content

def depth_of(value):
    d = 0
    while isinstance(value, dict):
        d += 1
        [value] = value["values"]
    return d, value

print("# basicLists nested 8 and 9 deep")
for depth in (8, 9):
    lines = show(f"nested_basic_{depth}", [msg([templates(template(256, [(291, VARIABLE)])), undecoded(256, ipfix.long(Pair(nest_basic(depth), None)).wire)])])
    print("   decoded levels and innermost:", depth_of(lines[-1]["packet"]["sets"][-1]["records"][0]["basicList"]))

def nest_self(depth):
    """Template 256 = (ingressInterface, subTemplateList) holding itself."""
    content = u8(ALL_OF) + u16(256)
    for i in range(depth - 1):
        content = u8(ALL_OF) + u16(256) + u32(i) + ipfix.long(Pair(content, None)).wire
    return content

print("# a template holding a subTemplateList of itself, 8 and 9 deep")
for depth in (8, 9):
    lines = show(f"nested_self_{depth}", [msg([templates(t_outer), undecoded(256, u32(99) + ipfix.long(Pair(nest_self(depth), None)).wire)])])
