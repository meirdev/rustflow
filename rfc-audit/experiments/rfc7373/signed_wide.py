"""A signed8 element (by --ie-mapping) sent in 2 octets holding 300 and -300 (RFC 7373 section 4.3: in range MUST)."""
import json, subprocess, sys
from pathlib import Path
sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from ipfix import PEN, data, message, names, template, templates
from values import S, U
from wire import write_pcap
HERE = Path(__file__).parent
(HERE / "signed8.csv").write_text(f"id,enterprise_number,name,data_type\n5,{PEN},exampleSigned8,signed8\n")
spec = [(5, 2, PEN), (10, 4)]
datagram, _ = message([templates(template(256, spec)), data(256, names(spec), [[S(300, 2), U(1, 4)], [S(-300, 2), U(2, 4)], [S(-5, 2), U(3, 4)]])])
write_pcap(HERE / "signed_wide.pcap", [datagram])
out = subprocess.run(["/home/meirelbaz/rustflow/target/debug/rustflow", "collect", "-I", f"netflow+pcap://{HERE / 'signed_wide.pcap'}",
                      "-f", "raw", "--metrics-port", "0", "--ie-mapping", str(HERE / "signed8.csv")], capture_output=True, text=True)
print(json.loads(out.stdout.splitlines()[0])["packet"]["sets"][1]["records"])
