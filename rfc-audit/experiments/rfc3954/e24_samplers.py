"""RFC 3954 section 8: FLOW_SAMPLER_ID (48), FLOW_SAMPLER_MODE (49) and
FLOW_SAMPLER_RANDOM_INTERVAL (50) in an options record, and a data record
naming its sampler by FLOW_SAMPLER_ID; SAMPLING_INTERVAL (34) with
SAMPLING_ALGORITHM (35) platform-wide."""
from dataclasses import replace
from harness import run
from values import U, IP
from netflow_v9 import (SYSTEM, INTERFACE, data, name, options_data, options_template, options_templates,
                        packet, template, templates)

d = lambda p: p[0]
sampled = [(8, 4), (48, 1), (1, 4)]
plain = [(8, 4), (1, 4)]
sampler = options_template(300, [(SYSTEM, 4)], [(48, 1), (49, 1), (50, 4)])
names = ["system", name(48), name(49), name(50)]

run("e24a_two_samplers", [
    d(packet(3, [templates(template(256, sampled), template(257, plain)), options_templates(sampler)])),
    d(packet(2, [options_data(300, names, [[U(0, 4), U(1, 1), U(2, 1), U(100, 4)],
                                            [U(0, 4), U(2, 1), U(2, 1), U(1000, 4)]], padding=b"\0\0\0\0"[:0])],
             sequence_number=1)),
    d(packet(4, [data(256, [name(t) for t, _ in sampled],
                      [[IP("192.0.2.1"), U(1, 1), U(10, 4)],
                       [IP("192.0.2.2"), U(2, 1), U(20, 4)],
                       [IP("192.0.2.3"), U(3, 1), U(30, 4)]], padding=b"\0\0\0"),
                 data(257, [name(t) for t, _ in plain], [[IP("192.0.2.4"), U(40, 4)]])],
             sequence_number=2)),
], show_raw=False)

# One sampler only: records naming no sampler take its rate.
run("e24b_one_sampler", [
    d(packet(3, [templates(template(256, sampled), template(257, plain)), options_templates(sampler)])),
    d(packet(1, [options_data(300, names, [[U(0, 4), U(1, 1), U(2, 1), U(100, 4)]], padding=b"\0\0")], sequence_number=1)),
    d(packet(3, [data(256, [name(t) for t, _ in sampled],
                      [[IP("192.0.2.1"), U(1, 1), U(10, 4)], [IP("192.0.2.3"), U(3, 1), U(30, 4)]], padding=b"\0\0"),
                 data(257, [name(t) for t, _ in plain], [[IP("192.0.2.4"), U(40, 4)]])],
             sequence_number=2)),
], show_raw=False)

# The rate is that of its source ID: source ID 2 has an interface-scoped
# sampler record only; source ID 3 nothing.
run("e24c_per_source_id", [
    d(packet(2, [templates(template(257, plain)), options_templates(options_template(300, [(INTERFACE, 4)], [(34, 4), (35, 1)]))], source_id=1)),
    d(packet(1, [options_data(300, ["interface", name(34), name(35)], [[U(7, 4), U(100, 4), U(1, 1)]], padding=b"\0\0\0")], source_id=1, sequence_number=1)),
    d(packet(1, [data(257, [name(t) for t, _ in plain], [[IP("192.0.2.4"), U(40, 4)]])], source_id=1, sequence_number=2)),
], show_raw=False)

# A rate of 0 in SAMPLING_INTERVAL, and a 1.
for rate in (0, 1):
    run(f"e24d_rate_{rate}", [
        d(packet(2, [templates(template(257, plain)), options_templates(options_template(300, [(SYSTEM, 4)], [(34, 4), (35, 1)]))])),
        d(packet(2, [options_data(300, ["system", name(34), name(35)], [[U(1, 4), U(rate, 4), U(1, 1)]], padding=b"\0\0\0"),
                     data(257, [name(t) for t, _ in plain], [[IP("192.0.2.4"), U(40, 4)]])], sequence_number=1)),
    ], show_raw=False)
