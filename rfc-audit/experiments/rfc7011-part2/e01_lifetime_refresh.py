"""8.4: a template sent again before its lifetime ends lives on from then.
Template at t0, again (identical) at t0+400, data at t0+800 (lifetime 600):
decoded.  Then a different definition at t0+1200 replaces and data at
t0+1700 is read by it.  Then silence past the lifetime: undecoded."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
V4 = X.V4
wide = [(8, 4), (12, 4), (2, 8), (1, 8)]
row = X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)
packets = [
    m([T(t(256, V4))]),
    X.after(400, m([T(t(256, V4))])),
    X.after(400, m([d(256, X.names(V4), [row])])),                      # t0+800
    X.after(400, m([T(t(256, wide))], sequence_number=1)),               # t0+1200
    X.after(500, m([d(256, X.names(wide), [[IP("192.0.2.2"), IP("198.51.100.2"), U(2, 8), U(200, 8)]])], sequence_number=1)),  # t0+1700
    X.after(200, m([d(256, X.names(wide), [[IP("192.0.2.3"), IP("198.51.100.3"), U(3, 8), U(300, 8)]])], sequence_number=2)),  # t0+1900: 700 after the template
]
show("e01_lifetime_refresh", packets)
