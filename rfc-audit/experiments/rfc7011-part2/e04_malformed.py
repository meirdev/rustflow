"""9.1 and around it: what rustflow discards, and what it keeps.
Each odd message is followed by a good one (template 256 + data) so that the
state after it shows."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
V4 = X.V4
row = X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)
good = lambda seq, dom: m([d(256, X.names(V4), [row])], sequence_number=seq, domain=dom)

def raw_msg(body, length=None, version=10, domain=0, seq=0):
    length = 16 + len(body) if length is None else length
    return Datagram(u16(version) + u16(length) + u32(1_700_000_000) + u32(seq) + u32(domain) + body, dst_port=4739)

tset = T(t(256, V4)).wire
dset = d(256, X.names(V4), [row]).wire
cases = {
    # name: datagram
    "a trailing octets after the message (datagram longer than Length)": raw_msg(tset + dset).payload + b"\xde\xad\xbe\xef",
    "b two messages in one datagram": raw_msg(tset).payload + raw_msg(dset).payload,
    "c template ID 100 (<256) with fields": raw_msg(X.a_set(2, t(100, V4).wire) + tset + dset).payload,
    "d template ID 2 with fields in a Template Set": raw_msg(X.a_set(2, t(2, V4).wire) + tset + dset).payload,
    "e template ID 3 field count 0 in a Template Set": raw_msg(X.a_set(2, t(3, []).wire) + tset + dset).payload,
    "f data set id 256 with length 4 (no records)": raw_msg(tset + X.a_set(256, b"") + dset).payload,
    "g set of reserved id 5 between good sets": raw_msg(tset + X.a_set(5, b"\1\2\3\4") + dset).payload,
    "h message Length 16 + one stray octet inside Length (set header cut)": raw_msg(tset + dset + b"\0", ).payload,
    "i 3 stray octets at the end of the message (inside Length)": raw_msg(tset + dset + b"\0\0\0").payload,
    "j template set with 4 non-zero padding octets": raw_msg(X.a_set(2, t(256, V4).wire, b"\xff\xff\xff\xff") + dset).payload,
    "k template set with 3 non-zero padding octets": raw_msg(X.a_set(2, t(256, V4).wire, b"\xff\xff\xff") + dset).payload,
    "l field length 0 in a template (record of no octets)": raw_msg(X.a_set(2, t(256, [(8, 0)]).wire) + X.a_set(256, b"\0\0\0\0")).payload,
    "m empty message body with Length 16 but 4 more octets in datagram": raw_msg(b"").payload + b"\0\0\0\0",
}
for i, (name, payload) in enumerate(cases.items()):
    dom = i + 1
    # put every message in its own observation domain
    payload = payload[:12] + u32(dom) + payload[16:]
    if name.startswith("b"):
        payload = payload[: 16 + len(tset) + 12] + u32(dom) + payload[16 + len(tset) + 16 :]
    print("\n####", name)
    show(f"e04_{name[0]}", [Datagram(payload, dst_port=4739), good(1, dom)], env={"RUST_LOG": "debug"})
