"""Set padding after records whose only fields are lists (RFC 7011 3.3.1 with
the list headers RFC 6313 4.5 makes mandatory), and enterprise elements in a
sub template."""
import json
from harness import *

ALL_OF = 3
ports = ipfix.short(Pair(u8(ALL_OF) + u16(7) + u16(2) + u16(80), None)).wire      # 8 octets
sub = ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(80), None)).wire               # 6 octets
multi = ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(6) + u16(80), None)).wire    # 8 octets

def sets_of(name, packets):
    pcap = HERE / f"pad_{name}.pcap"
    write_pcap(pcap, [d for d, _ in packets])
    r = collect(pcap)
    lines = [json.loads(l) for l in r.stdout.splitlines()]
    for s in lines[-1]["packet"]["sets"]:
        if s["type"] != "templates":
            print(f"{name:36} {len(s.get('records', [])) if 'records' in s else '-'} records: {json.dumps(s.get('records', s))[:420]}")
    c = collect(pcap, "common")
    print(f"{'':36} common flows: {len(c.stdout.splitlines())}")

def padded(body, padding):
    return Pair(ipfix.a_set(256, body, padding), None)

t = lambda field: templates(template(301, [(7, 2)]), template(256, [field]))
print("# one record of one list field, then set padding (a list is never shorter than its header,")
print("# so 1 to 3 zero octets are shorter than any allowable record and are legal padding)")
for n in (0, 1, 2, 3):
    sets_of(f"basic_list_pad_{n}", [message([t((291, VARIABLE)), padded(ports, b"\0" * n)])])
sets_of("sub_template_list_pad_2", [message([t((292, VARIABLE)), padded(sub, b"\0\0")])])
sets_of("sub_template_multi_list_pad_1", [message([t((293, VARIABLE)), padded(multi, b"\0")])])
print("# the same with a 4-octet field before the list: padding is shorter than rustflow's own minimum")
sets_of("with_fixed_field_pad_3", [message([templates(template(301, [(7, 2)]), template(256, [(10, 4), (291, VARIABLE)])), padded(u32(1) + ports, b"\0\0\0")])])

print("# a sub template with an enterprise-specific element (RFC 6313 10.2 on RFC 5471 3.3.1)")
ent = [(5, 4, PEN), (7, 2)]
rows = u32(9) + u16(80)
sets_of("enterprise_in_sub_template", [message([templates(template(301, ent), template(256, [(292, VARIABLE), (293, VARIABLE)])),
    padded(ipfix.short(Pair(u8(ALL_OF) + u16(301) + rows, None)).wire + ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(4 + len(rows)) + rows, None)).wire, b"")])])
