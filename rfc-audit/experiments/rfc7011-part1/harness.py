"""Builds a capture from IPFIX messages with the suite's encoders and prints
what rustflow reads of it. Run with python3 -B."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
import ipfix  # noqa: E402
from wire import Datagram, write_pcap  # noqa: E402

HERE = Path(__file__).parent
BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"


def collect(name, datagrams, fmt="raw", extra=()):
    path = HERE / f"{name}.pcap"
    write_pcap(path, datagrams)
    out = subprocess.run(
        [BIN, "collect", "-I", f"netflow+pcap://{path}", "-f", fmt, *extra],
        capture_output=True,
        text=True,
        env={"RUST_LOG": "debug", "PATH": "/usr/bin:/bin"},
    )
    return out.stdout, out.stderr


def show(name, packets, fmt="raw", stderr=True, extra=()):
    """`packets` are (Datagram, text) pairs as ipfix.message gives, or bare
    Datagrams."""
    datagrams = [p[0] if isinstance(p, tuple) else p for p in packets]
    out, err = collect(name, datagrams, fmt, extra)
    print(f"===== {name} ({len(datagrams)} datagrams, {fmt})")
    for line in out.splitlines():
        try:
            print(json.dumps(json.loads(line), separators=(",", ":"))[:1500])
        except ValueError:
            print(line[:1500])
    if stderr:
        for line in err.splitlines():
            if "WARN" in line or "ERROR" in line or "DEBUG" in line:
                print("  stderr:", line[:300])
    return out


def dgram(payload, src="192.0.2.1", src_port=49152, after=1):
    return Datagram(payload, src=src, src_port=src_port, dst_port=4739, after=after)


def check(name, packets, reference="", description=""):
    """Treats `packets` as a conformance case: prints where rustflow's raw and
    common output differ from the hand-written packets and from the flows the
    suite's model (flows.py) derives from them."""
    sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
    from check import differences
    from wire import case

    c = case(name, reference, description, packets)
    raw_out, _ = collect(name, c.datagrams, "raw")
    common_out, _ = collect(name, c.datagrams, "common")
    raw = [json.loads(line) for line in raw_out.splitlines()]
    common = [json.loads(line) for line in common_out.splitlines()]
    d1 = differences(c.expected, raw)
    d2 = differences(c.flows, common, "flows")
    print(f"===== check {name}: {len(c.datagrams)} datagrams, {len(c.expected)} expected packets, {len(c.flows)} flows -> {'OK' if not d1 + d2 else 'DIFFERS'}")
    for line in d1 + d2:
        print("   ", line[:400])
    return c, raw, common
