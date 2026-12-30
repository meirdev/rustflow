"""Shared by the RFC 3954 experiments: build a capture with the suite's own
encoders, run rustflow on it, print what it read.  Run with python3 -B."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from wire import Datagram, write_pcap  # noqa: E402

HERE = Path(__file__).parent
BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"


def run(name: str, datagrams: list[Datagram], *args: str, show_raw=True, show_common=True):
    pcap = HERE / f"{name}.pcap"
    write_pcap(pcap, datagrams)
    out = {}
    for fmt in ("raw", "common"):
        p = subprocess.run(
            [BIN, "collect", "-I", f"netflow+pcap://{pcap}", "-f", fmt, *args],
            capture_output=True, text=True,
        )
        out[fmt] = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
        out[fmt + "_stderr"] = p.stderr
    print(f"=== {name}: {len(datagrams)} datagrams")
    if show_raw:
        for packet in out["raw"]:
            body = packet["packet"]
            print("  raw seq", body.get("sequence_number"), "sid", body.get("source_id"),
                  json.dumps(body.get("flow_sets"))[:1500])
    if show_common:
        for flow in out["common"]:
            flow = {k: v for k, v in flow.items()
                    if k not in ("flow_type", "time_received_ns", "sampler_address")}
            print("  flow", json.dumps(flow))
    err = out["raw_stderr"].strip()
    if err:
        print("  stderr:", err[:600])
    return out
