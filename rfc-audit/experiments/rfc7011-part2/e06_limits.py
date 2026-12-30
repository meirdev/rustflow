"""8 / 11.4: the state limits.  4097 templates in one domain: one of the
oldest is gone.  4097 exporters: one exporter's state is gone."""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
one = [(1, 4)]
packets = []
ids = list(range(256, 256 + 4097))
for i in range(0, len(ids), 1000):
    packets.append(m([T(*[t(n, one) for n in ids[i:i + 1000]])]))
for i in range(0, len(ids), 1000):
    packets.append(m([X.Pair(X.a_set(n, U(n, 4).wire), None) for n in ids[i:i + 1000]]))
lines, err = run("e06_templates", packets)
und = [s["set_id"] for l in lines[5:] for s in l["packet"]["sets"] if s["type"] == "undecoded"]
dec = sum(1 for l in lines[5:] for s in l["packet"]["sets"] if s["type"] == "data")
print(f"4097 templates (first 1000 are the oldest): decoded {dec}, undecoded {und}")

packets = []
srcs = [f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in range(4097)]
for i, src in enumerate(srcs):
    packets.append(dataclasses.replace(m([T(t(256, one))])[0], src=src, after=1 if i == 1 else 0))
for src in srcs:
    packets.append(dataclasses.replace(m([d(256, X.names(one), [[U(7, 4)]])])[0], src=src, after=0))
lines, err = run("e06_exporters", packets)
und = [i for i, l in enumerate(lines[4097:]) if l["packet"]["sets"][0]["type"] == "undecoded"]
print(f"4097 exporters (the first is the oldest): undecoded data of exporters number {und}")
