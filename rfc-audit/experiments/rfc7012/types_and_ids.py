"""RFC 7012 sections 3.1 and 4.

1. Every abstract data type name of section 3.1 in an --ie-mapping file, for enterprise
   elements 1..23 of PEN 32473, each sent at its natural size (lists left out of the data).
2. Reserved and unassigned identifiers: IANA 0, enterprise 0, IANA 105 (NetFlow v9
   compatibility range, unassigned), IANA 32767 (highest), enterprise 32767.
3. Strings that are well-formed byte sequences but not Unicode scalar values.

Usage: python3 -B types_and_ids.py
"""
import json, struct, subprocess, sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from ipfix import PEN, VARIABLE, data, message, names, ntp, short, template, templates
from values import F32, F64, HEX, IP, MAC, STR, S, U
from wire import Pair, u32, write_pcap

HERE = Path(__file__).parent
BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"

TYPES = [  # (enterprise element id, RFC 7012 section, type name, wire length, value)
    (1, "3.1.1", "unsigned8", 1, U(255, 1)),
    (2, "3.1.2", "unsigned16", 2, U(65535, 2)),
    (3, "3.1.3", "unsigned32", 4, U(4294967295, 4)),
    (4, "3.1.4", "unsigned64", 8, U(18446744073709551615, 8)),
    (5, "3.1.5", "signed8", 1, S(-128, 1)),
    (6, "3.1.6", "signed16", 2, S(-32768, 2)),
    (7, "3.1.7", "signed32", 4, S(-2147483648, 4)),
    (8, "3.1.8", "signed64", 8, S(-9223372036854775808, 8)),
    (9, "3.1.9", "float32", 4, F32(0.5)),
    (10, "3.1.10", "float64", 8, F64(-2.5)),
    (11, "3.1.11", "boolean", 1, Pair(b"\x02", False)),
    (12, "3.1.12", "macAddress", 6, MAC("02:00:00:00:00:aa")),
    (13, "3.1.13", "octetArray", VARIABLE, short(HEX("00ff10"))),
    (14, "3.1.14", "string", VARIABLE, short(STR("naïve"))),
    (15, "3.1.15", "dateTimeSeconds", 4, Pair(u32(951_782_400), "2000-02-29T00:00:00")),
    (16, "3.1.16", "dateTimeMilliseconds", 8, Pair((951_782_400_999).to_bytes(8, "big"), "2000-02-29T00:00:00.999")),
    (17, "3.1.17", "dateTimeMicroseconds", 8, ntp(951_782_400, 0xC000_0000, "2000-02-29T00:00:00.750000")),
    (18, "3.1.18", "dateTimeNanoseconds", 8, ntp(951_782_400, 0x2000_0000, "2000-02-29T00:00:00.125000000")),
    (19, "3.1.19", "ipv4Address", 4, IP("192.0.2.1")),
    (20, "3.1.20", "ipv6Address", 16, IP("2001:db8::1")),
]
LIST_TYPES = [(21, "basicList"), (22, "subTemplateList"), (23, "subTemplateMultiList")]

mapping = HERE / "all_types.csv"
mapping.write_text("id,enterprise_number,name,data_type\n" + "".join(
    f"{i},{PEN},example{name[0].upper()}{name[1:]},{name}\n"
    for i, name in [(t[0], t[2]) for t in TYPES] + LIST_TYPES))

typed = [(i, length, PEN) for i, _, _, length, _ in TYPES]
second = [U(0, 1), U(0, 2), U(0, 4), U(0, 8), S(127, 1), S(32767, 2), S(2147483647, 4),
          S(9223372036854775807, 8), F32(-0.0), F64(0.0), Pair(b"\x01", True), MAC("ff:ff:ff:ff:ff:ff"),
          short(HEX("")), short(STR("")), Pair(u32(0), "1970-01-01T00:00:00"),
          Pair(bytes(8), "1970-01-01T00:00:00.000"), ntp(0, 0, "1970-01-01T00:00:00.000000"),
          ntp(0, 0, "1970-01-01T00:00:00.000000000"), IP("0.0.0.0"), IP("::")]

ids = [(0, 4), (0, 4, PEN), (105, 2), (32767, 2), (32767, 2, PEN), (8, 4)]
id_rows = [[HEX("01020304"), HEX("05060708"), HEX("0a0b"), HEX("0c0d"), HEX("0e0f"), IP("192.0.2.1")]]

text = [(82, VARIABLE), (10, 4)]
text_rows = [
    [short(HEX(b"\xed\xa0\x80")), U(1, 4)],          # a surrogate, U+D800, in UTF-8 form
    [short(HEX(b"\xf4\x90\x80\x80")), U(2, 4)],      # past U+10FFFF
    [short(HEX(b"\xc0\x80")), U(3, 4)],              # an overlong NUL
    [short(STR("\ufffe \U0010ffff")), U(4, 4)],      # noncharacters are still Unicode scalar values
    [short(STR("\ufeffbom")), U(5, 4)],              # a byte order mark is a character
]

datagram, expected = message([
    templates(template(256, typed), template(257, ids), template(258, text)),
    data(256, names(typed), [[t[4] for t in TYPES], second]),
    data(257, names(ids), id_rows),
    data(258, names(text), text_rows),
])
write_pcap(HERE / "types_and_ids.pcap", [datagram])


def collect(*extra):
    return subprocess.run([BIN, "collect", "-I", f"netflow+pcap://{HERE / 'types_and_ids.pcap'}", "-f", "raw",
                           "--metrics-port", "0", *extra], capture_output=True, text=True, timeout=60)


run = collect("--ie-mapping", str(mapping))
print("exit", run.returncode, [l for l in run.stderr.splitlines() if "Loaded" in l or "rror" in l])
got = json.loads(run.stdout.splitlines()[0])
for g, w in zip(got["packet"]["sets"][1:], expected["packet"]["sets"][1:]):
    for n, (gr, wr) in enumerate(zip(g["records"], w["records"])):
        diff = {k: (gr.get(k), wr[k]) for k in wr if gr.get(k) != wr[k]}
        print("template", g["template_id"], "record", n, "equal" if gr == wr else f"DIFF {diff}")
        if g["template_id"] != 256:
            print("    ", json.dumps(gr))
print("whole packet equal:", got == expected)

# Without the mapping the enterprise elements have no type: octets.
bare = json.loads(collect().stdout.splitlines()[0])["packet"]["sets"][1]["records"][0]
print("without mapping:", json.dumps(bare)[:200])

# Names that are not abstract data types, and identifiers out of range.
for row, why in [
    (f"30,{PEN},x,unsigned128", "not a type"),
    (f"30,{PEN},x,Unsigned8", "wrong case"),
    (f"30,{PEN},x,ipv4address", "wrong case"),
    (f"30,{PEN},x,unsigned256", "RFC 9740 type, not in RFC 7012"),
    (f"32768,{PEN},x,unsigned8", "identifier past 32767"),
    (f"0,{PEN},x,unsigned8", "enterprise identifier 0, reserved"),
    ("0,,x,unsigned8", "IANA identifier 0, reserved"),
    ("8,,sourceIPv4Address,string", "redefines an IANA element"),
]:
    bad = HERE / "bad.csv"
    bad.write_text("id,enterprise_number,name,data_type\n" + row + "\n")
    r = collect("--ie-mapping", str(bad))
    last = (r.stderr.strip().splitlines() or [""])[-1]
    print(f"{why:38} exit {r.returncode}  {last[:150]}")
