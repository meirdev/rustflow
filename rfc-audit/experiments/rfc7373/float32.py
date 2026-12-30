"""float32 values in text (RFC 7373 section 4.4): an enterprise element typed float32 by
--ie-mapping, and samplingProbability (float64) sent in 4 octets.

Usage: python3 -B float32.py
"""
import json, struct, subprocess, sys
from pathlib import Path
sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from ipfix import PEN, data, message, names, template, templates
from wire import Pair, write_pcap
HERE = Path(__file__).parent
(HERE / "float32.csv").write_text(f"id,enterprise_number,name,data_type\n9,{PEN},exampleFloat32,float32\n")
def f32(bits_or_value, text):
    wire = struct.pack(">I", bits_or_value) if isinstance(bits_or_value, int) else struct.pack(">f", bits_or_value)
    return Pair(wire, text)
spec = [(9, 4, PEN), (311, 4)]
rows = [
    [f32(float("nan"), "NaN"), f32(float("nan"), "NaN")],
    [f32(0xFFC00001, "NaN"), f32(0xFFC00001, "NaN")],            # a negative NaN with a payload
    [f32(float("inf"), "+inf"), f32(float("inf"), "+inf")],
    [f32(float("-inf"), "-inf"), f32(float("-inf"), "-inf")],
    [f32(-0.0, -0.0), f32(-0.0, -0.0)],
    [f32(0.1, 0.1), f32(0.1, 0.1)],                               # 0.1 as float32; the float64 reading is 0.10000000149011612
    [f32(0x7F7FFFFF, 3.4028235e38), f32(0x7F7FFFFF, 3.4028235e38)],   # the largest float32
    [f32(0x00000001, 1e-45), f32(0x00000001, 1e-45)],             # the smallest subnormal
]
datagram, expected = message([templates(template(256, spec)), data(256, names(spec), rows)])
write_pcap(HERE / "float32.pcap", [datagram])
out = subprocess.run(["/home/meirelbaz/rustflow/target/debug/rustflow", "collect", "-I", f"netflow+pcap://{HERE / 'float32.pcap'}",
                      "-f", "raw", "--metrics-port", "0", "--ie-mapping", str(HERE / "float32.csv")], capture_output=True, text=True)
line = out.stdout.splitlines()[0]
for got, want in zip(json.loads(line)["packet"]["sets"][1]["records"], expected["packet"]["sets"][1]["records"]):
    print(got, "" if got == want else f"   <- hand-written: {want}")
print(line[line.index('"records"'):][:400])
