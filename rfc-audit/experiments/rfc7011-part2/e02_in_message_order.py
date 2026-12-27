"""8.1/8.2: template actions take effect in the order they appear in a
message.  One message: Template 256 (V4), data, Template 256 redefined
(wide), data.  And a message whose Data Set comes before its Template Set."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
V4 = X.V4
wide = [(8, 4), (12, 4), (2, 8), (1, 8)]
row = X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)
wrow = [IP("192.0.2.2"), IP("198.51.100.2"), U(2, 8), U(200, 8)]
packets = [
    m([T(t(256, V4)), d(256, X.names(V4), [row]), T(t(256, wide)), d(256, X.names(wide), [wrow])]),
    # data before its (first) template in the same message, other domain
    m([d(300, X.names(V4), [row]), T(t(300, V4)), d(300, X.names(V4), [row])], domain=9),
]
show("e02_in_message_order", packets)
