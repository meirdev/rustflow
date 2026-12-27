"""RFC 6313 4.2.1 with RFC 5610: a type record that describes an enterprise
element as a list, with the semantics list (6), default (0) and quantity (1)."""
import json
from harness import *

ALL_OF = 3
scope, options = [(303, 2), (346, 4)], [(339, 1), (344, 1)]
ports = ipfix.short(Pair(u8(ALL_OF) + u16(7) + u16(2) + u16(80), None)).wire
sub = ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(80), None)).wire
for data_type, name, content in ((20, "basicList", ports), (21, "subTemplateList", sub),
                                 (22, "subTemplateMultiList", ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(6) + u16(80), None)).wire)):
    for semantics in (6, 0, 1):
        row = u16(9) + u32(PEN) + u8(data_type) + u8(semantics)
        packets = [message([options_templates(options_template(257, scope, options)), undecoded(257, row)]),
                   message([templates(template(301, [(7, 2)]), template(256, [(9, VARIABLE, PEN)])), undecoded(256, content)])]
        pcap = HERE / f"type_{name}_{semantics}.pcap"
        write_pcap(pcap, [d for d, _ in packets])
        lines = [json.loads(l) for l in collect(pcap).stdout.splitlines()]
        print(f"{name:22} semantics {semantics}: {json.dumps(lines[-1]['packet']['sets'][-1]['records'][0])[:200]}")
