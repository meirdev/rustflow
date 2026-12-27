"""Every non-list element of the embedded IANA table, sent at the natural size of the
abstract type the table gives it (RFC 7012 section 3.1, encodings of RFC 7011 section 6.1),
and what `--format raw` must print for it. Also: the table against the suite's own NAMES.

Usage: python3 -B every_element.py   then run the collector on every_element.pcap and
       python3 -B every_element.py check <raw.ndjson>
"""
import ipaddress, json, re, struct, sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
import ipfix
from ipfix import VARIABLE, a_set, short, template, templates
from wire import Datagram, Pair, u16, u32, write_pcap

HERE = Path(__file__).parent
src = open("/home/meirelbaz/rustflow/crates/rustflow_core/src/information_element/iana.rs").read()
rows = [(int(i), n, t) for i, _, n, t, _, _ in re.findall(
    r'^\s*\((\d+), ([A-Z0-9_]+), "([^"]+)", (\w+), (None|Some\((\w+)\))\),', src, re.M)]

if len(sys.argv) == 1:
    by_id = {i: n for i, n, _ in rows}
    wrong = {i: (n, by_id.get(i)) for i, n in ipfix.NAMES.items() if by_id.get(i) != n}
    print("suite NAMES entries:", len(ipfix.NAMES), "disagreeing with the table:", wrong)

SIZES = {"Unsigned8": 1, "Unsigned16": 2, "Unsigned32": 4, "Unsigned64": 8, "Unsigned256": 32,
         "Signed8": 1, "Signed16": 2, "Signed32": 4, "Signed64": 8, "Float32": 4, "Float64": 8,
         "Boolean": 1, "MacAddress": 6, "DateTimeSeconds": 4, "DateTimeMilliseconds": 8,
         "DateTimeMicroseconds": 8, "DateTimeNanoseconds": 8, "Ipv4Address": 4, "Ipv6Address": 16}
T0 = 1_700_000_000


def value(i: int, t: str) -> Pair:
    if t in ("Unsigned8", "Unsigned16", "Unsigned32", "Unsigned64"):
        n = SIZES[t]
        v = (1 << (8 * n)) - 1 - i % 200   # near the top of the range
        return Pair(v.to_bytes(n, "big"), v)
    if t == "Unsigned256":
        b = bytes([0x80]) + bytes(29) + u16(i)
        return Pair(b, "0x" + b.hex())
    if t == "Signed32":
        return Pair(struct.pack(">i", -i), -i)
    if t == "Float64":
        return Pair(struct.pack(">d", i + 0.5), i + 0.5)
    if t == "Boolean":
        return Pair(bytes([1 + i % 2]), i % 2 == 0)
    if t == "MacAddress":
        b = bytes([2, 0, 0, 0]) + u16(i)
        return Pair(b, ":".join(f"{x:02x}" for x in b))
    if t == "Ipv4Address":
        a = ipaddress.IPv4Address(f"198.51.{i // 256}.{i % 256}")
        return Pair(a.packed, str(a))
    if t == "Ipv6Address":
        a = ipaddress.IPv6Address(f"2001:db8::{i:x}")
        return Pair(a.packed, str(a))
    if t == "DateTimeSeconds":
        return Pair(u32(T0 + i), "2023-11-14T22:%02d:%02d" % divmod(13 * 60 + 20 + i, 60))
    if t == "DateTimeMilliseconds":
        return Pair(((T0 + i) * 1000 + 250).to_bytes(8, "big"), "2023-11-14T22:%02d:%02d.250" % divmod(13 * 60 + 20 + i, 60))
    if t == "DateTimeMicroseconds":
        return Pair(u32(T0 + i + 2_208_988_800) + u32(0x4000_0000), "2023-11-14T22:%02d:%02d.250000" % divmod(13 * 60 + 20 + i, 60))
    if t == "DateTimeNanoseconds":
        return Pair(u32(T0 + i + 2_208_988_800) + u32(0x4000_0000), "2023-11-14T22:%02d:%02d.250000000" % divmod(13 * 60 + 20 + i, 60))
    if t == "String":
        s = f"élément {i}"
        return short(Pair(s.encode(), s))
    if t == "OctetArray":
        b = b"\xff" + u16(i)
        return short(Pair(b, b.hex()))
    raise ValueError(t)


lists = [r for r in rows if r[2] in ("BasicList", "SubTemplateList", "SubTemplateMultiList")]
plain = [r for r in rows if r not in lists]
datagrams, expected = [], {}
CHUNK = 40
for k in range(0, len(plain), CHUNK):
    chunk = plain[k:k + CHUNK]
    tid = 256 + k // CHUNK
    specs = [(i, SIZES.get(t, VARIABLE)) for i, n, t in chunk]
    values = [value(i, t) for i, n, t in chunk]
    for (i, n, t), v in zip(chunk, values):
        expected[n] = v.text
    body = templates(template(tid, specs)).wire + a_set(tid, b"".join(v.wire for v in values))
    wire = u16(10) + u16(16 + len(body)) + u32(T0) + u32(k // CHUNK) + u32(0) + body
    datagrams.append(Datagram(wire, dst_port=4739))

if len(sys.argv) == 1:
    write_pcap(HERE / "every_element.pcap", datagrams)
    print("elements sent:", len(plain), "lists left out:", len(lists), "datagrams:", len(datagrams),
          "largest:", max(len(d.payload) for d in datagrams))
else:
    got = {}
    for line in open(sys.argv[2]):
        for s in json.loads(line)["packet"]["sets"]:
            for r in s.get("records", []):
                got.update(r)
    bad = [(n, got.get(n), want) for n, want in expected.items() if got.get(n) != want]
    print("elements checked:", len(expected), "printed:", len(got), "different:", len(bad))
    for b in bad[:40]:
        print("  DIFF", b)
    print("keys printed but not expected:", sorted(set(got) - set(expected))[:20])
