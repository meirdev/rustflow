"""Compare the collector's raw output with the hand-written expectation, set by set, record by record."""
import json, sys
got = [json.loads(line) for line in open(sys.argv[1])]
want = json.load(open(sys.argv[2]))
assert len(got) == 1, len(got)
g, w = got[0]["packet"]["sets"], want["packet"]["sets"]
print("sets", len(g), len(w))
for gs, ws in zip(g, w):
    if gs.get("type") == "templates":
        print("templates equal:", gs == ws); continue
    for i, (gr, wr) in enumerate(zip(gs["records"], ws["records"])):
        if gr != wr:
            for key in wr:
                if gr.get(key) != wr[key]:
                    print(f"DIFF template {gs['template_id']} record {i} {key}: got {gr.get(key)!r} want {wr[key]!r}")
    if len(gs["records"]) != len(ws["records"]): print("record count differs", gs["template_id"])
print("whole packet equal:", got[0] == want)
