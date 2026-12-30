"""3.1 Length: octets after the message's Length in the same datagram, and two
messages in one datagram."""
from harness import *
from ipfix import *
from values import U, IP

t = templates(template(256, V4))
d = data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100)])
d2 = data(256, names(V4), [v4_row("192.0.2.11", "192.0.2.21", 2, 200)])
m1, _ = message([t, d])
m2, _ = message([d2], sequence_number=1)
show("e1_trailing_garbage", [dgram(m1.payload + b"\xde\xad\xbe\xef"), m2])
show("e1_two_messages_one_datagram", [dgram(m1.payload + m2.payload)])
show("e1_trailing_zeros", [dgram(m1.payload + bytes(4))])
