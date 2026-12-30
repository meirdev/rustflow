"""Other elements of list type, lists a template holds twice, large lists."""
import json
from harness import *
from scope import show, msg, ALL_OF  # reruns scope.py's prints; ignore them

print("\n\n######## more.py")
community = u8(4) + u16(483) + u16(4) + u32(0xFDE80064) + u32(0xFDE800C8)
print("# IANA elements of list type other than 291 to 293: bgpSourceCommunityList (484), mibObjectValueTable (443)")
show("iana_list_elements", [msg([templates(template(301, [(7, 2)]), template(256, [(484, VARIABLE), (443, VARIABLE)])),
                                 undecoded(256, ipfix.short(Pair(community, None)).wire + ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(80), None)).wire)])])

print("# an enterprise element an RFC 5610 type record describes as a basicList (data type 20)")
scope, options = [(303, 2), (346, 4)], [(339, 1), (344, 1), (341, VARIABLE)]
row = u16(9) + u32(PEN) + u8(20) + u8(0) + ipfix.short(STR("exampleList")).wire
show("learned_list_element", [msg([options_templates(options_template(257, scope, options)), undecoded(257, row)]),
                              msg([templates(template(256, [(9, VARIABLE, PEN)])), undecoded(256, ipfix.short(Pair(u8(ALL_OF) + u16(7) + u16(2) + u16(80), None)).wire)])])

print("# two basicLists and two subTemplateLists in one template (RFC 6313 10.2, RFC 5471 3.3.3)")
ports = lambda *n: ipfix.short(Pair(u8(ALL_OF) + u16(7) + u16(2) + b"".join(map(u16, n)), None)).wire
sub = lambda *n: ipfix.short(Pair(u8(ALL_OF) + u16(301) + b"".join(map(u16, n)), None)).wire
show("repeated_lists", [msg([templates(template(301, [(7, 2)]), template(256, [(291, VARIABLE), (292, VARIABLE), (291, VARIABLE), (292, VARIABLE)])),
                             undecoded(256, ports(80) + sub(81) + ports(443, 8080) + sub(82, 83))])])

print("# a list filling a 60000-octet message")
big = u8(ALL_OF) + u16(7) + u16(2) + b"".join(u16(i % 65536) for i in range(29950))
lines = show("big_list", [msg([templates(template(256, [(10, 4), (291, VARIABLE), (14, 4)])),
                               undecoded(256, u32(1) + ipfix.long(Pair(big, None)).wire + u32(11))])])
try:
    rec = lines[-1]["packet"]["sets"][-1]["records"][0]
    print("   values:", len(rec["basicList"]["values"]), "last:", rec["basicList"]["values"][-1], "egress:", rec["egressInterface"], "message length:", lines[-1]["packet"]["length"])
except Exception as e:
    print("   not decoded:", e, len(lines))

print("# a list field of a fixed length too short for the list's own header")
show("fixed_length_2", [msg([templates(template(256, [(10, 4), (291, 2), (14, 4)])), undecoded(256, u32(1) + b"\x03\x00" + u32(11))])])
