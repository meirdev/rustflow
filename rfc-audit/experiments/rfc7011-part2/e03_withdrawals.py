"""8.1/8.4: withdrawals over UDP are ignored, in every shape:
 a) several withdrawals in one Set padded with 4 zero octets (figure T + 'padding MAY be used');
 b) a withdrawal and a new definition of the same ID in one Set;
 c) a withdrawal of a template never sent (MUST ignore);
 d) all-templates withdrawal next to a template in one Set;
 e) an options withdrawal in a Template Set id 3 mixed with an options template."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
OT, ot, ow, od = X.options_templates, X.options_template, X.options_withdrawal, X.options_data
V4 = X.V4
swapped = [(12, 4), (8, 4), (1, 4), (2, 4)]
scope, options = [(141, 4)], [(41, 4)]
okeys = ["lineCardId", X.name((41,))]
row = X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)
srow = [IP("198.51.100.2"), IP("192.0.2.2"), U(200, 4), U(2, 4)]
packets = [
    m([T(t(256, V4), t(257, swapped)), OT(ot(258, scope, options))]),
    # a) two withdrawals + 4 zero octets of padding (8-octet boundary)
    m([T(t(256, []), t(257, []), padding=b"\0\0\0\0")]),
    m([d(256, X.names(V4), [row]), d(257, X.names(swapped), [srow])]),
    # c) withdrawal of templates never sent
    m([T(t(999, [])), OT(ow(998))], sequence_number=2),
    # b) withdrawal then redefinition of 256 in one Set
    m([T(t(256, []), t(256, swapped))], sequence_number=2),
    m([d(256, X.names(swapped), [srow])], sequence_number=2),
    # d) all templates withdrawal next to a template record
    m([T(t(2, []), t(257, V4))], sequence_number=3),
    m([d(257, X.names(V4), [row]), d(256, X.names(swapped), [srow])], sequence_number=3),
    # e) options withdrawal + all options withdrawal + options template in one set
    m([OT(ow(258), ow(3), ot(259, scope, options))], sequence_number=5),
    m([od(258, okeys, [[U(1, 4), U(10, 4)]]), od(259, okeys, [[U(2, 4), U(20, 4)]])], sequence_number=5),
]
show("e03_withdrawals", packets, env={"RUST_LOG": "debug"})
