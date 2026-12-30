"""RFC 5473: order inside a cascade; a set sent again with other elements; a list among the properties."""
from harness import run, show
from ipfix import (message, templates, template, options_templates, options_template,
                   options_data, data, names, spec_wire, VARIABLE, short)
from values import IP, U
from wire import Pair, u16

ID = (137, 8)
named = [ID, (1, 4)]
plain = [templates(template(257, named))]
def define(tid, props, rows):
    return [options_templates(options_template(tid, [ID], props)),
            options_data(tid, names([ID, *props]), rows)]
def naming(*ids):
    return data(257, names(named), [[U(i, 8), U(100, 4)] for i in ids])
H = __file__

# Set 1: dst port 80. Set 2: dst port 443, then set 1. Set 3: set 1, then dst port 443.
pk = [message([*plain,
               *define(256, [(11, 2)], [[U(1, 8), U(80, 2)]]),
               *define(258, [(11, 2), ID], [[U(2, 8), U(443, 2), U(1, 8)]]),
               *define(259, [ID, (11, 2)], [[U(3, 8), U(1, 8), U(443, 2)]]),
               naming(2, 3)])]
rows, err = run(H, "x1_cascade_order", pk)
show("X1 set 2 = (port 443, set 1 = port 80); set 3 = (set 1 = port 80, port 443): flows naming 2, then 3", rows, err)

# Set 1 sent as ports, then again (other template) as a source address only.
pk = [message([*plain, *define(256, [(7, 2), (11, 2)], [[U(1, 8), U(1001, 2), U(80, 2)]]), naming(1)]),
      message([*define(258, [(8, 4)], [[U(1, 8), IP("192.0.2.7")]]), naming(1)], sequence_number=1)]
rows, err = run(H, "x2_replaced_whole", pk)
show("X2 set 1 = ports; then set 1 = a source address only", rows, err)

# 129 elements in one set: element 129 (dst port) is left out.
many = [(7, 2)] * 128 + [(11, 2)]
pk = [message([*plain,
               options_templates(options_template(256, [ID], many)),
               Pair(u16(256) + u16(4 + 8 + 2 * 129) + (1).to_bytes(8, "big") + b"".join((1000 + i).to_bytes(2, "big") for i in range(128)) + (443).to_bytes(2, "big"), None),
               naming(1)])]
rows, err = run(H, "x3_129_elements", pk)
show("X3 a set of 128 source ports and then a destination port (129 elements)", rows, err)
