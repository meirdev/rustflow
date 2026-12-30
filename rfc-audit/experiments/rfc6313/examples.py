"""RFC 6313 section 9 and appendix B, value for value. The expected text is
written from the figures, not from the collector."""
from harness import *

NONE_OF, EXACTLY_ONE_OF, ONE_OR_MORE_OF, ALL_OF, ORDERED, UNDEFINED = 0, 1, 2, 3, 4, 0xFF

# --- 9.1, figures 11 to 13; 9.2, figure 14 -------------------------------
multicast = [(10, 4), (8, 4), (12, 4), (291, VARIABLE)]
t256 = templates(template(256, multicast))
assert len(t256.wire) == 24                                   # figure 11
egress = lambda semantic: u8(semantic) + u16(14) + u16(4) + u32(1) + u32(4) + u32(8)
assert len(egress(ALL_OF)) == 17                              # figure 12
head = [U(9, 4), IP("192.0.2.201"), IP("233.252.0.1")]
fig12 = data(256, names(multicast), [head + [long(Pair(egress(ALL_OF), listed(ALL_OF, (14, 4), [1, 4, 8])))]])
assert len(fig12.wire) == 36
ifnames = u8(ALL_OF) + u16(82) + u16(VARIABLE) + b"".join(short(STR(n)).wire for n in ("FE0/0", "FE10/10", "FE2/2"))
assert len(ifnames) == 25                                     # figure 13
fig13 = data(256, names(multicast), [head + [long(Pair(ifnames, listed(ALL_OF, (82, VARIABLE), ["FE0/0", "FE10/10", "FE2/2"])))]])
assert len(fig13.wire) == 44
fig14 = data(256, names(multicast), [head + [long(Pair(egress(EXACTLY_ONE_OF), listed(EXACTLY_ONE_OF, (14, 4), [1, 4, 8])))]])
assert len(fig14.wire) == 36
run("s9_1_9_2_basic_list", [message([t256, fig12]), message([fig13], sequence_number=1), message([fig14], sequence_number=2)])

# --- 9.3, figures 15 to 17 -------------------------------------------------
delay = [(324, 8), (326, 4)]
flow = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (292, VARIABLE)]
t257 = templates(template(257, delay)); assert len(t257.wire) == 16      # figure 15
t258 = templates(template(258, flow)); assert len(t258.wire) == 32       # figure 16
digests = [0x91230613, 0x91230650, 0x91230725, 0x91230844, 0x91230978]
rows = [record(names(delay), [ntp(1_700_000_000 + i, 0x8000_0000, f"2023-11-14T22:13:2{i}.500000"), U(d, 4)])
        for i, d in enumerate(digests)]
metrics = u8(ALL_OF) + u16(257) + b"".join(r.wire for r in rows)
assert len(metrics) == 63                                     # figure 17
fig17 = data(258, names(flow), [[IP("192.0.2.1"), IP("192.0.2.105"), U(1025, 2), U(80, 2), U(6, 1),
                                 long(Pair(metrics, sub_listed(ALL_OF, 257, [r.text for r in rows])))]])
assert len(fig17.wire) == 83
run("s9_3_sub_template_list", [message([t257, t258, fig17])])

# --- 9.4, figures 18 to 21 -------------------------------------------------
filtering = [(302, 4), (304, 1)]
sampling = [(302, 4), (304, 1), (305, 1), (306, 1)]
flow6 = [(27, 16), (28, 16), (7, 2), (11, 2), (4, 1), (85, 4), (86, 4), (293, VARIABLE)]
t259 = templates(template(259, filtering)); assert len(t259.wire) == 16  # figure 18
t260 = templates(template(260, sampling)); assert len(t260.wire) == 24   # figure 19
t261 = templates(template(261, flow6)); assert len(t261.wire) == 40      # figure 20
f = record(names(filtering), [U(100, 4), U(5, 1)])
s = record(names(sampling), [U(15, 4), U(1, 1), U(1, 1), U(99, 1)])
attributes = u8(ALL_OF) + u16(259) + u16(4 + len(f.wire)) + f.wire + u16(260) + u16(4 + len(s.wire)) + s.wire
assert len(f.wire) + 4 == 9 and len(s.wire) + 4 == 11 and len(attributes) == 21   # figure 21
fig21 = data(261, names(flow6), [[IP("2001:db8::1"), IP("2001:db8::2"), U(1025, 2), U(80, 2), U(6, 1), U(108000, 4), U(120, 4),
                                  long(Pair(attributes, multi_listed(ALL_OF, [group(259, [f.text]), group(260, [s.text])])))]])
assert len(fig21.wire) == 73
run("s9_4_sub_template_multi_list", [message([t259, t260, t261, fig21])])

# --- 9.5, figures 23 to 27. The figures number exporterIPv4Address 8, which
# is sourceIPv4Address; its own number is 130. Sent as in the figures. -------
ssri_scope, ssri_options = [(301, 4)], [(293, VARIABLE), (302, 4), (302, 4)]
t262 = options_templates(options_template(262, ssri_scope, ssri_options)); assert len(t262.wire) == 26   # figure 23
interface, linecard, both = [(8, 4), (10, 4)], [(8, 4), (141, 4)], [(8, 4), (141, 4), (10, 4)]
t263 = templates(template(263, interface)); assert len(t263.wire) == 16  # figure 24
t264 = templates(template(264, linecard)); assert len(t264.wire) == 16   # figure 25
t265 = templates(template(265, both)); assert len(t265.wire) == 20       # figure 26
A, B, C = 0xA, 0xB, 0xC
op1 = record(names(interface), [IP("192.0.2.11"), U(1, 4)])
op2 = record(names(linecard), [IP("192.0.2.12"), U(A, 4)])
op3 = record(names(linecard), [IP("192.0.2.13"), U(B, 4)])
op4 = record(names(both), [IP("192.0.2.14"), U(C, 4), U(2, 4)])
points = (u8(ALL_OF) + u16(263) + u16(12) + op1.wire + u16(264) + u16(20) + op2.wire + op3.wire
          + u16(265) + u16(16) + op4.wire)
assert len(points) == 49                                      # figure 27
fig27 = options_data(262, names(ssri_scope + ssri_options), [[
    U(7, 4),
    long(Pair(points, multi_listed(ALL_OF, [group(263, [op1.text]), group(264, [op2.text, op3.text]), group(265, [op4.text])]))),
    U(5, 4), U(10, 4)]])
assert len(fig27.wire) == 68
run("s9_5_options_with_sub_template_multi_list", [message([t263, t264, t265, t262, fig27])])

# --- appendix B, figures 31 to 35. signatureId and riskRating have no
# number in the RFC ("N/A"); enterprise elements 1 and 2 of 32473 here, so the
# alert template set is 8 octets longer than figure 34 says. -----------------
target, attacker = [(12, 4), (95, 4)], [(8, 4), (95, 4)]
participant = [(291, VARIABLE)]
alert = [(1, 2, PEN), (4, 1), (2, 1, PEN), (292, VARIABLE)]
t268 = templates(template(268, target)); assert len(t268.wire) == 16     # figure 31
t269 = templates(template(269, attacker)); assert len(t269.wire) == 16   # figure 32
t270 = templates(template(270, participant)); assert len(t270.wire) == 12  # figure 33
t271 = templates(template(271, alert)); assert len(t271.wire) == 24 + 8  # figure 34
app = lambda n: Pair(u32(n), u32(n).hex())                    # applicationId is an octetArray
A1 = record(names(attacker), [IP("192.0.2.3"), app(103)])
A2 = record(names(attacker), [IP("192.0.2.4"), app(104)])
A3 = record(names(attacker), [IP("192.0.2.5"), app(105)])
T1 = record(names(target), [IP("192.0.2.103"), app(3001)])
T2 = record(names(target), [IP("192.0.2.104"), app(4001)])
T3 = record(names(target), [IP("192.0.2.105"), app(5001)])
def stl(semantic, template_id, records):
    return long(Pair(u8(semantic) + u16(template_id) + b"".join(r.wire for r in records),
                     sub_listed(semantic, template_id, [r.text for r in records])))
def participant_record(first, second):
    content = u8(ALL_OF) + u16(292) + u16(VARIABLE) + first.wire + second.wire
    return record(names(participant), [long(Pair(content, listed(ALL_OF, (292, VARIABLE), [first.text, second.text])))])
p1_attackers, p1_targets = stl(EXACTLY_ONE_OF, 269, [A1, A2]), stl(UNDEFINED, 268, [T1])
p2_attackers, p2_targets = stl(UNDEFINED, 269, [A3]), stl(ALL_OF, 268, [T2, T3])
assert len(p1_attackers.wire) == 3 + 19 and len(p1_targets.wire) == 3 + 11
assert len(p2_attackers.wire) == 3 + 11 and len(p2_targets.wire) == 3 + 19
P1, P2 = participant_record(p1_attackers, p1_targets), participant_record(p2_attackers, p2_targets)
assert len(P1.wire) == 3 + 41 and len(P2.wire) == 3 + 41
participants = u8(ALL_OF) + u16(270) + P1.wire + P2.wire
assert len(participants) == 91                                # figure 35
fig35 = data(271, names(alert), [[HEX(u16(1003)), U(17, 1), HEX(u8(10)),
                                  long(Pair(participants, sub_listed(ALL_OF, 270, [P1.text, P2.text])))]])
assert len(fig35.wire) == 102
actual = run("appendix_b_ips_alert", [message([t268, t269, t270, t271, fig35])])
