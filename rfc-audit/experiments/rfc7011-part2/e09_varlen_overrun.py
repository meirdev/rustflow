"""9.1: 'a variable-length Information Element longer than its enclosing Set'
makes the message malformed, to be discarded.  One message: Template 300, a
good Data Set of template 256, and a Data Set of 257 whose variable-length
value says 5 octets with 4 left.  Then data of template 300."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
V4 = X.V4
var = [(82, X.VARIABLE)]
row = X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)
bad = X.Pair(X.a_set(257, u8(5) + b"abcd"), None)
packets = [
    m([T(t(256, V4), t(257, var))]),
    m([T(t(300, V4)), d(256, X.names(V4), [row]), bad]),
    m([d(300, X.names(V4), [row])], sequence_number=1),
]
show("e09_varlen_overrun", packets, env={"RUST_LOG": "debug"})
lines, _ = run("e09_varlen_overrun", packets, fmt="common")
print("common flows:", len(lines))
