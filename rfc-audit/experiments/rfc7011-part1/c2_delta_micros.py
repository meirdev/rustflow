"""5.1: flow times given only as flowStartDeltaMicroseconds (158) and
flowEndDeltaMicroseconds (159), negative offsets from the Export Time. In
s5_timing every record also has flowStartSeconds/flowEndSeconds, which come
later in the template and decide the flow's times."""
from harness import *
from ipfix import *
from values import IP, U

only_delta = [(8, 4), (158, 4), (159, 4)]
packets = [
    message([
        templates(template(256, only_delta)),
        data(256, names(only_delta), [
            [IP("192.0.2.1"), U(5_000_000, 4), U(1, 4)],
            [IP("192.0.2.2"), U(2**32 - 1, 4), U(0, 4)],
        ]),
    ], export_time=1_700_000_000),
]
c, raw, common = check("c2_delta_microseconds_only", packets)
for f in common:
    print("  rustflow:", f.get("src_addr"), f.get("time_flow_start_ns"), f.get("time_flow_end_ns"))
for f in c.flows:
    print("  model:   ", f.get("src_addr"), f.get("time_flow_start_ns"), f.get("time_flow_end_ns"))
print("  by hand:  192.0.2.1", 1_700_000_000_000_000_000 - 5_000_000_000, 1_700_000_000_000_000_000 - 1_000)
print("  by hand:  192.0.2.2", 1_700_000_000_000_000_000 - (2**32 - 1) * 1000, 1_700_000_000_000_000_000)
