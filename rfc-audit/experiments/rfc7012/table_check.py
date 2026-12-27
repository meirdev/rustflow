"""Internal consistency of the embedded IANA table against RFC 7012 sections 2.3, 3.2 and 4."""
import re, sys, collections
src = open("/home/meirelbaz/rustflow/crates/rustflow_core/src/information_element/iana.rs").read()
rows = re.findall(r'^\s*\((\d+), ([A-Z0-9_]+), "([^"]+)", (\w+), (None|Some\((\w+)\))\),', src, re.M)
print("rows", len(rows))
ids = [int(r[0]) for r in rows]
print("ascending, no duplicates:", ids == sorted(set(ids)), "min", min(ids), "max", max(ids))
names = collections.Counter(r[2] for r in rows)
print("duplicate names:", [n for n, c in names.items() if c > 1])
print("names not starting lowercase:", [r[2] for r in rows if not r[2][0].islower()])
print("names with non-alphanumerics:", [r[2] for r in rows if not re.fullmatch(r"[A-Za-z0-9]+", r[2])])
unsigned = {"Unsigned8", "Unsigned16", "Unsigned32", "Unsigned64", "Unsigned256"}
signed = {"Signed8", "Signed16", "Signed32", "Signed64"}
floats = {"Float32", "Float64"}
lists = {"BasicList", "SubTemplateList", "SubTemplateMultiList"}
bad = []
for id_, const, name, dt, _, sem in rows:
    if sem == "Flags" and dt not in unsigned: bad.append((id_, name, dt, sem, "3.2.5 flags MUST be unsigned"))
    if sem == "Identifier" and dt not in unsigned | signed: bad.append((id_, name, dt, sem, "3.2.4 identifier MUST be signed or unsigned"))
    if sem in ("TotalCounter", "DeltaCounter") and dt not in unsigned: bad.append((id_, name, dt, sem, "3.2.2/3 counters are unsigned integral"))
    if sem == "Quantity" and dt not in unsigned | signed | floats: bad.append((id_, name, dt, sem, "3.2.1 quantity is numeric"))
    if sem == "List" and dt not in lists: bad.append((id_, name, dt, sem, "list semantic on non-list"))
    if dt in lists and sem != "List": bad.append((id_, name, dt, sem, "list type without list semantic"))
for b in bad: print("VIOLATION", b)
print("violations", len(bad))
print("types:", collections.Counter(r[3] for r in rows).most_common())
print("semantics:", collections.Counter(r[5] or "None" for r in rows).most_common())
gaps = [i for i in range(1, max(ids) + 1) if i not in set(ids)]
print("IDs absent 1..max:", gaps)
