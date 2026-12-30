"""10: 'A Collecting Process MUST be able to handle IPFIX Message lengths of
up to 65535 octets.'  Over UDP the largest payload is 65507 (IPv4) or 65527
(IPv6, no jumbogram).  A message of each size: one variable-length octetArray
that fills it."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
spec = [(313, X.VARIABLE)]   # ipHeaderPacketSection, octetArray
for src, size in (("192.0.2.1", 65507), ("2001:db8::1", 65527)):
    n = size - 16 - 4 - 3
    value = bytes(i % 251 for i in range(n))
    big = m([d(256, X.names(spec), [[X.long(HEX(value))]])], src=src)
    assert len(big[0].payload) == size
    lines, err = run(f"e07_{size}", [m([T(t(256, spec))], src=src), big])
    p = lines[-1]["packet"]
    rec = p["sets"][0]
    ok = rec["type"] == "data" and list(rec["records"][0].values()) == [value.hex()]
    print(src, "message length", p["length"], "decoded whole:", ok, err[:200])
