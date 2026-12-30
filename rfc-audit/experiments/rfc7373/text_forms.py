"""RFC 7373 edge values: one IPFIX capture, read with --format raw and --format common.

Usage: python3 -B text_forms.py   (writes text_forms.pcap next to itself)
"""
import ipaddress, struct, sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from ipfix import VARIABLE, data, message, names, ntp, short, template, templates
from values import F32, F64, HEX, IP, STR, S, U
from wire import Pair, u32, write_pcap

HERE = Path(__file__).parent


def ip6(packed_text: str, expected: str) -> Pair:
    return Pair(ipaddress.IPv6Address(packed_text).packed, expected)


# RFC 5952 (RFC 7373 section 4.10): expected text per section 4 of RFC 5952.
v6 = [(27, 16), (10, 4)]
v6_rows = [
    [ip6("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"), U(1, 4)],   # 4.2.2 one 16-bit 0 field is not shortened
    [ip6("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"), U(2, 4)],           # 4.2.3 longest run
    [ip6("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"), U(3, 4)],     # 4.2.3 tie: the first run
    [ip6("::ffff:192.0.2.1", "::ffff:192.0.2.1"), U(4, 4)],          # section 5 mixed notation (RECOMMENDED)
    [ip6("::192.0.2.1", "::c000:201"), U(5, 4)],                     # IPv4-compatible, deprecated: either form
    [ip6("64:ff9b::192.0.2.33", "64:ff9b::c000:221"), U(6, 4)],      # NAT64 prefix: either form
    [ip6("::", "::"), U(7, 4)],
    [ip6("::1", "::1"), U(8, 4)],
    [ip6("2001:DB8:ABCD:EF01:2345:6789:ABCD:EF01", "2001:db8:abcd:ef01:2345:6789:abcd:ef01"), U(9, 4)],  # 4.3 lower case
    [ip6("1:0:0:0:0:0:0:0", "1::"), U(10, 4)],
    [ip6("0:0:0:0:0:0:0:1000", "::1000"), U(11, 4)],
    [ip6("0:1:0:1:0:1:0:1", "0:1:0:1:0:1:0:1"), U(12, 4)],
    [ip6("fe80:0:0:0:0:0:a00:1", "fe80::a00:1"), U(13, 4)],
]

# Strings (4.7): reserved and control characters must be escaped by the enclosing context.
text = [(82, VARIABLE), (10, 4)]
strings = [
    'quote " backslash \\ slash /',
    "tab\there",
    "line\nfeed and\rreturn",
    "nul\x00inside",
    "\x01\x1f\x7f",
    "comma, semicolon; and 'single'",
    "emoji \U0001F600 and U+2028 \u2028 end",
    "",
    "trailing space ",
]
text_rows = [[short(Pair(s.encode(), s)), U(i + 1, 4)] for i, s in enumerate(strings)]

# octetArray (4.1): variable length, empty and not.
octets = [(313, VARIABLE), (10, 4)]
octet_rows = [
    [short(HEX(b"")), U(1, 4)],
    [short(HEX(b"\x00")), U(2, 4)],
    [short(HEX(bytes(range(250, 256)) + b"\x0a\xbc")), U(3, 4)],
]

# Integers out of the abstract type's range (4.2: "MUST be in range"): an
# unsigned8 element sent in 2 octets, an unsigned16 element in 4.
wide = [(4, 2), (7, 4), (10, 4)]
wide_rows = [
    [U(300, 2), U(70000, 4), U(1, 4)],
    [U(6, 2), U(443, 4), U(2, 4)],
]

# Timestamps (4.8).
times = [(150, 4), (152, 8), (154, 8), (156, 8)]
def ntp_raw(seconds: int, fraction: int, text: str) -> Pair:
    return Pair(u32(seconds) + u32(fraction), text)
time_rows = [
    # the epoch itself
    [Pair(u32(0), "1970-01-01T00:00:00"), Pair((0).to_bytes(8, "big"), "1970-01-01T00:00:00.000"),
     ntp(0, 0, "1970-01-01T00:00:00.000000"), ntp(0, 0, "1970-01-01T00:00:00.000000000")],
    # the last second a dateTimeSeconds holds; before 1970 with every fraction bit set
    [Pair(u32(0xFFFFFFFF), "2106-02-07T06:28:15"), Pair((999).to_bytes(8, "big"), "1970-01-01T00:00:00.999"),
     ntp(-1, 0xFFFFFFFF, "1969-12-31T23:59:59.999999"), ntp(-1, 0xFFFFFFFF, "1969-12-31T23:59:59.999999999")],
    # NTP seconds 0 (era 1 by the RFC 4330 pivot), and the lowest fraction
    [Pair(u32(1), "1970-01-01T00:00:01"), Pair((1).to_bytes(8, "big"), "1970-01-01T00:00:00.001"),
     ntp_raw(0, 1 << 11, "2036-02-07T06:28:16.000000"), ntp_raw(0, 1, "2036-02-07T06:28:16.000000000")],
    # a leap day and the end of a year
    [Pair(u32(1709251199), "2024-02-29T23:59:59"), Pair((1735689599999).to_bytes(8, "big"), "2024-12-31T23:59:59.999"),
     ntp(1709251199, 0x80000000, "2024-02-29T23:59:59.500000"), ntp(1709251199, 0x80000000, "2024-02-29T23:59:59.500000000")],
]

# Signed (4.3) and float (4.4) in the registry's own types.
signed = [(434, 4), (311, 8), (10, 4)]
signed_rows = [
    [S(-2147483648, 4), F64(-0.0), U(1, 4)],
    [S(2147483647, 4), F64(0.1), U(2, 4)],
    [S(0, 4), F64(123456789012345680000.0), U(3, 4)],
    [S(-1, 4), F64(1e-7), U(4, 4)],
]

# An element nobody defines, and an enterprise one (section 3: names identify elements).
unknown = [(32000, 2), (5, 3, 32473), (10, 4)]
unknown_rows = [[HEX("abcd"), HEX("010203"), U(1, 4)]]

sets = [
    templates(template(256, v6), template(257, text), template(258, octets), template(259, wide),
              template(260, times), template(261, signed), template(262, unknown)),
    data(256, names(v6), v6_rows),
    data(257, names(text), text_rows),
    data(258, ["ipHeaderPacketSection", "ingressInterface"], octet_rows),
    data(259, names(wide), wide_rows),
    data(260, names(times), time_rows),
    data(261, names(signed), signed_rows),
    data(262, names(unknown), unknown_rows),
]
datagram, expected = message(sets)
write_pcap(HERE / "text_forms.pcap", [datagram])
import json
(HERE / "text_forms.expected.json").write_text(json.dumps(expected, indent=1, ensure_ascii=False))
print("wrote", HERE / "text_forms.pcap", len(datagram.payload), "octets")
