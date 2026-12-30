"""Follow-up to e24a: two System-scoped samplers of different rates, and
data records naming sampler 0 (none), an unannounced sampler, or no sampler
field at all.  Announced in either order."""
from harness import run
from values import U, IP
from netflow_v9 import SYSTEM, data, name, options_data, options_template, options_templates, packet, template, templates

d = lambda p: p[0]
sampled = [(8, 4), (48, 1), (1, 4)]
plain = [(8, 4), (1, 4)]
sampler = options_template(300, [(SYSTEM, 4)], [(48, 1), (49, 1), (50, 4)])
names = ["system", name(48), name(49), name(50)]
one = [U(0, 4), U(1, 1), U(2, 1), U(100, 4)]
two = [U(0, 4), U(2, 1), U(2, 1), U(1000, 4)]
for label, rows in (("100_then_1000", [one, two]), ("1000_then_100", [two, one])):
    run(f"e25_{label}", [
        d(packet(3, [templates(template(256, sampled), template(257, plain)), options_templates(sampler)])),
        d(packet(2, [options_data(300, names, rows)], sequence_number=1)),
        d(packet(5, [data(256, [name(t) for t, _ in sampled],
                          [[IP("192.0.2.1"), U(1, 1), U(10, 4)],
                           [IP("192.0.2.2"), U(2, 1), U(20, 4)],
                           [IP("192.0.2.3"), U(0, 1), U(30, 4)],
                           [IP("192.0.2.4"), U(9, 1), U(40, 4)]]),
                     data(257, [name(t) for t, _ in plain], [[IP("192.0.2.5"), U(50, 4)]])],
                 sequence_number=2)),
    ], show_raw=False)
