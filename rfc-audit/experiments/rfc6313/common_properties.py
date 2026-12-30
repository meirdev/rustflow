"""RFC 6313 section 10.1: lists and common properties (RFC 5473)."""
import json
from harness import *

ALL_OF = 3
cp_t = options_templates(options_template(260, [(137, 8)], [(12, 4), (11, 2)]))
cp_d = options_data(260, names([(137, 8), (12, 4), (11, 2)]), [[U(1, 8), IP("198.51.100.1"), U(443, 2)]])
plain = [(8, 4), (137, 8), (2, 4)]
listed_ids = [(8, 4), (291, VARIABLE), (2, 4)]
ids = u8(ALL_OF) + u16(137) + u16(8) + (1).to_bytes(8, "big")
packets = [
    message([cp_t, cp_d, templates(template(256, plain), template(257, listed_ids))]),
    message([undecoded(256, IP("192.0.2.1").wire + (1).to_bytes(8, "big") + u32(5))]),
    message([undecoded(257, IP("192.0.2.2").wire + ipfix.short(Pair(ids, None)).wire + u32(6))], sequence_number=1),
]
pcap = HERE / "cp_list_of_ids.pcap"
write_pcap(pcap, [d for d, _ in packets])
print("# 10.1.2: a flow naming its common properties directly, then in a basicList of commonPropertiesId")
for line in collect(pcap, "common").stdout.decode().splitlines():
    f = json.loads(line); print("  ", {k: f.get(k) for k in ("src_addr", "dst_addr", "dst_port", "packets")})

print("# 10.1.1: a set of common properties holding a basicList and a port; the flow names it")
cp_t2 = options_templates(options_template(261, [(137, 8)], [(291, VARIABLE), (11, 2)]))
ports = u8(ALL_OF) + u16(7) + u16(2) + u16(80)
packets = [
    message([cp_t2, undecoded(261, (2).to_bytes(8, "big") + ipfix.short(Pair(ports, None)).wire + u16(443)), templates(template(256, plain))]),
    message([undecoded(256, IP("192.0.2.1").wire + (2).to_bytes(8, "big") + u32(5))]),
]
pcap = HERE / "cp_holding_list.pcap"
write_pcap(pcap, [d for d, _ in packets])
r = collect(pcap, "common")
for line in r.stdout.decode().splitlines():
    f = json.loads(line); print("  ", {k: f.get(k) for k in ("src_addr", "dst_addr", "dst_port", "packets")})
print("   stderr:", r.stderr.decode()[-200:])
