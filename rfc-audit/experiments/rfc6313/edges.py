"""What the collector makes of lists the RFC leaves open or forbids, and of
rules no existing case checks. Prints the value read for each."""
import json
from harness import *

ALL_OF = 3
SUB = [(7, 2)]            # template 301: sourceTransportPort
PAIR = [(8, 4), (7, 2)]   # template 300


def value_of(name, element, content, extra_templates=(), length=None, show=True, domain=0, pre=()):
    """The value the collector reads for a field `element` holding `content`."""
    field = [(10, 4), (element, VARIABLE if length is None else length), (14, 4)]
    body = uint4(1) + (ipfix.long(Pair(content, None)).wire if length is None else content) + uint4(11)
    packets = [*pre, message([templates(template(301, SUB), template(300, PAIR), *extra_templates, template(256, field))], domain=domain),
               message([undecoded(256, body)], domain=domain)]
    pcap = HERE / f"edge_{name}.pcap"
    write_pcap(pcap, [d for d, _ in packets])
    r = collect(pcap)
    lines = [json.loads(l) for l in r.stdout.splitlines()]
    last = lines[-1]["packet"]["sets"][-1]
    out = last["records"][0] if last["type"] == "data" else last
    if show:
        key = ipfix.NAMES.get(element, str(element))
        got = out.get(key, out) if isinstance(out, dict) else out
        ok = (isinstance(out, dict) and out.get("ingressInterface") == 1 and out.get("egressInterface") == 11)
        print(f"{name:42} neighbours {'ok ' if ok else 'BAD'} -> {json.dumps(got)[:330]}")
        if r.stderr.strip(): print("    stderr:", r.stderr.decode()[-300:])
    return out


uint4 = lambda n: u32(n)
bl = lambda semantic, spec, content: u8(semantic) + ipfix.spec_wire(spec) + content

print("# semantics by name")
for s in (0, 1, 2, 3, 4, 0xFF):
    value_of(f"semantic_{s}", 291, bl(s, (7, 2), u16(80)))

print("# basicList, malformed or odd")
value_of("bl_zero_length_field", 291, b"")
value_of("bl_header_cut_4_octets", 291, u8(ALL_OF) + u16(7) + b"\0")
value_of("bl_trailing_octet", 291, bl(ALL_OF, (7, 2), u16(80) + b"\x01"))
value_of("bl_enterprise_number_cut", 291, u8(ALL_OF) + u16(0x8005) + u16(4) + b"\0\0")
value_of("bl_element_length_0_with_content", 291, bl(ALL_OF, (7, 0), u16(80)))
value_of("bl_variable_element_overruns", 291, bl(ALL_OF, (82, VARIABLE), u8(9) + b"abc"))
value_of("bl_reduced_size_element", 291, bl(ALL_OF, (10, 2), u16(1) + u16(2)))
value_of("bl_element_too_long_for_type", 291, bl(ALL_OF, (7, 3), b"\0\0\x50"))
value_of("bl_255_or_more_octets", 291, bl(ALL_OF, (7, 2), b"".join(u16(i) for i in range(150))), show=False)
r = value_of("bl_255_or_more_octets", 291, bl(ALL_OF, (7, 2), b"".join(u16(i) for i in range(150))), show=False)
print(f"{'bl_255_or_more_octets':42} values read: {len(r['basicList']['values'])}, last {r['basicList']['values'][-1]}, egress {r['egressInterface']}")
value_of("bl_of_sub_template_multi_list", 291, bl(ALL_OF, (293, VARIABLE), ipfix.short(Pair(u8(ALL_OF) + u16(301) + u16(6) + u16(80), None)).wire))
value_of("bl_of_padding_octets", 291, bl(ALL_OF, (210, 2), b"\0\0\0\0"))

print("# subTemplateList")
value_of("stl_zero_length_field", 292, b"")
value_of("stl_header_cut", 292, u8(ALL_OF) + b"\x01")
value_of("stl_partial_record", 292, u8(ALL_OF) + u16(301) + u16(80) + b"\x01")
value_of("stl_fixed_length_field", 292, u8(ALL_OF) + u16(301) + u16(80) + u16(443), length=7)
value_of("stl_template_id_below_256", 292, u8(ALL_OF) + u16(2) + u16(80))
value_of("stl_refers_to_its_own_template", 292, u8(ALL_OF) + u16(256) + uint4(2) + ipfix.long(Pair(u8(ALL_OF) + u16(256), None)).wire + uint4(12))
value_of("stl_options_template", 292, u8(ALL_OF) + u16(400) + u32(5) + u32(77),
         extra_templates=())  # options template added below
value_of("stl_padding_in_sub_template", 292, u8(ALL_OF) + u16(310) + u16(80) + b"\0\0" + u16(443) + b"\0\0",
         extra_templates=[template(310, [(7, 2), (210, 2)])])

print("# subTemplateMultiList")
g = lambda tid, rows, length=None: u16(tid) + u16(4 + len(rows) if length is None else length) + rows
value_of("stml_zero_length_field", 293, b"")
value_of("stml_only_semantic", 293, u8(ALL_OF))
value_of("stml_group_length_0", 293, u8(ALL_OF) + g(301, b"", 0) + g(301, u16(80)))
for n in (1, 2, 3):
    value_of(f"stml_group_length_{n}", 293, u8(ALL_OF) + g(301, b"", n) + g(301, u16(80)))
value_of("stml_group_length_4_empty", 293, u8(ALL_OF) + g(301, b""))
value_of("stml_group_overruns_list", 293, u8(ALL_OF) + g(301, u16(80), 40))
value_of("stml_trailing_3_octets", 293, u8(ALL_OF) + g(301, u16(80)) + b"\x01\x2d\x00")
value_of("stml_partial_record_in_group", 293, u8(ALL_OF) + g(301, u16(80) + b"\x01") + g(301, u16(443)))
value_of("stml_fixed_length_field", 293, u8(ALL_OF) + g(301, u16(80)) + g(300, IP("192.0.2.1").wire + u16(9)), length=17)
value_of("stml_same_template_twice", 293, u8(ALL_OF) + g(301, u16(80)) + g(301, u16(443)))
value_of("stml_group_refers_to_own_template", 293, u8(ALL_OF) + g(256, uint4(2) + ipfix.long(Pair(u8(ALL_OF), None)).wire + uint4(12)))
