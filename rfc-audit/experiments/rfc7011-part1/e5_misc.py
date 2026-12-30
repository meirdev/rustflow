"""3.2 enterprise number 0; fixed fields of length 0; fixed-length string;
integers wider than their type; stray octets at the end of a message; non-zero
octets after the last template record."""
import json
from harness import *
from ipfix import *
from values import HEX, IP, STR, U

# --- E bit set with Enterprise Number 0 (reserved PEN)
pen0 = [(8, 4, 0), (12, 4)]
out = show("e5_enterprise_number_0", [message([templates(template(256, pen0)), a_pair := Pair(a_set(256, IP("192.0.2.10").wire + IP("192.0.2.20").wire), None)])])

# --- fixed Field Length 0: a string (82 interfaceName) of length 0 between two fields
zero = [(10, 4), (82, 0), (14, 4)]
show("e5_zero_length_string", [message([templates(template(256, zero)), Pair(a_set(256, U(1, 4).wire + U(2, 4).wire), None)])])
# an unsigned32 (10) of length 0
zero_u = [(10, 0), (14, 4)]
show("e5_zero_length_unsigned", [message([templates(template(256, zero_u)), Pair(a_set(256, U(2, 4).wire), None)])])
# every field of length 0
show("e5_all_zero_length", [message([templates(template(256, [(82, 0)])), Pair(a_set(256, b""), None), Pair(a_set(256, b"\0\0\0"), None)])])

# --- fixed-length string of 8 octets, exactly filled and NUL padded
fixed_s = [(82, 8), (10, 4)]
show("e5_fixed_length_string", [message([templates(template(256, fixed_s)), Pair(a_set(256, b"Ethernet" + U(1, 4).wire + b"eth0\0\0\0\0" + U(2, 4).wire), None)])])

# --- integers in more octets than their type: unsigned8 (4 protocolIdentifier) in 4, unsigned16 (7) in 4, unsigned32 (10) in 8
wide = [(4, 4), (7, 4), (10, 8), (1, 8)]
show("e5_wider_than_type", [message([templates(template(256, wide)), Pair(a_set(256, U(6, 4).wire + U(443, 4).wire + U(7, 8).wire + U(1000, 8).wire), None)])])

# --- 1 to 3 octets after the last Set, inside the message Length
good = templates(template(256, V4))
row = data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100)])
for n in (1, 2, 3):
    show(f"e5_stray_{n}_octets_in_message", [message([good, row, Pair(bytes(n), None)]), message([good, row])])

# --- non-zero octets (fewer than 4) after the last template record
show("e5_nonzero_template_padding", [message([templates(template(256, V4), padding=b"\xff\xff"), row])])
# --- 4 non-zero octets after the last template record
show("e5_nonzero_4_template_padding", [message([templates(template(256, V4), padding=b"\xff\xff\xff\xff"), row]), message([good, row])])
