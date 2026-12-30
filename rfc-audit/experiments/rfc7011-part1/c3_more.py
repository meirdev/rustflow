from harness import *
from ipfix import *
from values import HEX, IP, STR, U

# ---- 3.3.1: padding is optional: Sets that end off a 4-octet boundary, one after another
five = [(8, 4), (4, 1)]
check("c3_unaligned_sets", [message([
    templates(template(256, five)),
    data(256, names(five), [[IP("192.0.2.1"), U(6, 1)]]),                     # 9 octets
    data(256, names(five), [[IP("192.0.2.2"), U(17, 1)], [IP("192.0.2.3"), U(1, 1)]]),  # 14 octets
    options_templates(options_template(257, [(149, 4)], [(34, 4)])),           # 18 octets, no padding
    options_data(257, names([(149, 4), (34, 4)]), [[U(0, 4), U(10, 4)]]),
    data(256, names(five), [[IP("192.0.2.4"), U(6, 1)]]),
])])

# ---- 6.1.6: more ill-formed UTF-8: an encoded surrogate, a code point above U+10FFFF, a 5-octet form, 0xFF
text = [(10, 4), (83, VARIABLE), (14, 4)]
bad = [b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xf8\x88\x80\x80\x80", b"a\xffb", b"\xc1\xbf"]
rows = [[U(i, 4), short(HEX(b)), U(100 + i, 4)] for i, b in enumerate(bad)]
rows.append([U(9, 4), short(STR("\U0010ffff\u0000 ok")), U(109, 4)])
check("c3_more_ill_formed_utf8", [message([templates(template(256, text)), data(256, names(text), rows)])])

# ---- 3.1: octets after the message's Length in the datagram are not part of it
t = templates(template(256, V4))
d = data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100)])
m1, text1 = message([t, d])
check("c3_octets_after_the_message", [(dgram(m1.payload + b"\xde\xad\xbe\xef"), text1)])
