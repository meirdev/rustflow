"""Shared by the RFC 5473 and RFC 5610 experiments: writes a capture with the
suite's encoders and prints what rustflow makes of it."""
import dataclasses
import json
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")

from wire import write_pcap  # noqa: E402

BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"
KEEP = (
    "src_addr dst_addr src_port dst_port packets bytes sampling_rate "
    "observation_domain_id proto"
).split()


def run(here: str, name: str, packets, fmt="common", query="", args=(), log=False):
    """`packets` are (Datagram, text) pairs as `ipfix.message` gives them."""
    path = Path(here).resolve().parent / f"{name}.pcap"
    write_pcap(path, [datagram for datagram, _ in packets])
    env = dict(os.environ, RUST_LOG="debug" if log else "warn")
    result = subprocess.run(
        [BIN, "collect", "-I", f"netflow+pcap://{path}{query}", "-f", fmt, *args],
        capture_output=True, text=True, timeout=60, env=env,
    )
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    return rows, result.stderr


def brief(flow: dict, extra=()) -> dict:
    return {k: flow[k] for k in [*KEEP, *extra] if flow.get(k) not in (None, 0, "")}


def from_port(packet, port: int, src: str | None = None):
    datagram, text = packet
    changes = {"src_port": port} | ({"src": src} if src else {})
    return dataclasses.replace(datagram, **changes), text


def show(title: str, rows, stderr="", extra=()):
    print(f"--- {title}")
    for row in rows:
        print("   ", json.dumps(brief(row, extra) if "time_received_ns" in row else row))
    for line in stderr.splitlines():
        if "WARN" in line or "ERROR" in line or "common" in line.lower() or "propert" in line.lower():
            print("    stderr:", line[:200])
