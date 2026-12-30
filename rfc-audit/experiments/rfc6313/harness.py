"""Shared by the RFC 6313 experiments: builds a capture with the suite's
encoders, runs the collector on it and compares with the hand-written
expectation."""
import json, subprocess, sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
import ipfix  # noqa: E402
from ipfix import *  # noqa: E402,F403
from wire import write_pcap, Pair, Datagram, u8, u16, u32  # noqa: E402
from values import U, IP, STR, HEX, record  # noqa: E402

BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"
HERE = Path(__file__).resolve().parent

# IANA names the suite's table lacks.
ipfix.NAMES.update({
    95: "applicationId", 301: "selectionSequenceId", 302: "selectorId",
    304: "selectorAlgorithm", 324: "observationTimeMicroseconds",
    483: "bgpCommunity", 484: "bgpSourceCommunityList",
    443: "mibObjectValueTable",
})


def collect(pcap, fmt="raw", *args):
    r = subprocess.run([BIN, "collect", "--input", f"netflow+pcap://{pcap}", "--format", fmt, *args],
                       capture_output=True, timeout=30)
    return r


def diff(expected, actual, path="$"):
    if type(expected) is not type(actual):
        return [f"{path}: expected {expected!r}, got {actual!r}"]
    if isinstance(expected, dict):
        out = []
        for k in sorted(set(expected) | set(actual)):
            if k not in expected: out.append(f"{path}.{k}: unexpected {actual[k]!r}")
            elif k not in actual: out.append(f"{path}.{k}: missing (expected {expected[k]!r})")
            else: out += diff(expected[k], actual[k], f"{path}.{k}")
        return out
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return [f"{path}: expected {len(expected)} items, got {len(actual)}: {actual!r}"]
        out = []
        for i, (e, a) in enumerate(zip(expected, actual)):
            out += diff(e, a, f"{path}[{i}]")
        return out
    return [] if expected == actual else [f"{path}: expected {expected!r}, got {actual!r}"]


def run(name, packets, show=False):
    """packets: [(Datagram, expected text or None)]. Prints PASS or the
    differences; returns what the collector printed."""
    pcap = HERE / f"{name}.pcap"
    write_pcap(pcap, [d for d, _ in packets])
    r = collect(pcap)
    actual = [json.loads(l) for l in r.stdout.splitlines()]
    expected = [t for _, t in packets if t is not None]
    d = diff(expected, actual)
    print(f"== {name}: {'PASS' if not d and r.returncode == 0 else 'DIFF'} (exit {r.returncode})")
    for line in d[:20]:
        print("   ", line)
    if r.stderr.strip():
        print("    stderr:", r.stderr.decode()[-400:])
    if show:
        for a in actual:
            print("   ", json.dumps(a)[:3000])
    return actual


def last_records(actual):
    """The records of the last set of the last packet."""
    return actual[-1]["packet"]["sets"][-1].get("records")
