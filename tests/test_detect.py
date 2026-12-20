"""`collect --detect`: alerts when the traffic matching a rule crosses its
threshold, replayed from a capture so the timing is exact.

One IPFIX datagram a second carries a second of traffic; seconds 30 to 59
add a flood to 192.0.2.53, UDP port 53.
"""

import json
import socket
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

T0 = 1_800_000_000
SECONDS = 120
FLOOD = range(30, 60)
FLOOD_PPS = 100_000

TEMPLATE = 256
# destinationIPv4Address, protocolIdentifier, destinationTransportPort,
# packetDeltaCount, octetDeltaCount, flowStartMilliseconds,
# flowEndMilliseconds.
SPECS = [(12, 4), (4, 1), (11, 2), (2, 8), (1, 8), (152, 8), (153, 8)]

RULES = """
defaults:
  window: 5s
  raise: 3s
  clear: 10s

rules:
  - name: acme-dns-udp
    match: { dst_addr: 192.0.2.53/32, proto: udp, dst_port: 53 }
    threshold: { pps: 20k }

  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24 }
    threshold: { bps: 1g }

  - name: acme-web-syn
    match: { dst_addr: 192.0.2.0/24, proto: tcp, tcp_flags: syn !ack }
    threshold: { pps: 1k }
"""


def a_set(set_id: int, body: bytes) -> bytes:
    return struct.pack("!HH", set_id, 4 + len(body)) + body


def record(dst: str, proto: int, port: int, packets: int, second: int) -> bytes:
    ms = (T0 + second) * 1000
    return (
        socket.inet_aton(dst)
        + struct.pack("!BHQQQQ", proto, port, packets, packets * 100, ms, ms)
    )


def datagram(second: int) -> bytes:
    records = record("192.0.2.9", 6, 443, 50, second)
    if second in FLOOD:
        records += record("192.0.2.53", 17, 53, FLOOD_PPS, second)
    sets = a_set(TEMPLATE, records)
    if second == 0:
        template = struct.pack("!HH", TEMPLATE, len(SPECS))
        template += b"".join(struct.pack("!HH", *spec) for spec in SPECS)
        sets = a_set(2, template) + sets
    header = struct.pack("!HHIII", 10, 16 + len(sets), T0 + second, second, 0)
    return header + sets


def write_pcap(path: Path) -> None:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for second in range(SECONDS):
        payload = datagram(second)
        udp = struct.pack("!HHHH", 40000, 2055, 8 + len(payload), 0) + payload
        addresses = socket.inet_aton("198.51.100.7") + socket.inet_aton("198.51.100.9")
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        frame = bytes(12) + b"\x08\x00" + ip + addresses + udp
        out += struct.pack("<IIII", T0 + second, 0, len(frame), len(frame))
        out += frame
    path.write_bytes(out)


def at(second: int) -> str:
    return datetime.fromtimestamp(T0 + second, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# A 5 s window averages 20k pps from the one holding the flood's first
# second to the one holding only its last; the alert starts with the first
# of them, and `raised` gives the highest of the 3 windows that raised it.
# It clears 10 s after the last.
EXPECTED = [
    {
        "event": "raised",
        "id": f"acme-dns-udp@{at(26)}",
        "rule": "acme-dns-udp",
        "start": at(26),
        "detected": at(32),
        "rates": {"bps": 48_000_000, "pps": 60_000, "fps": 0},
        "exceeded": ["pps"],
    },
    {
        "event": "cleared",
        "id": f"acme-dns-udp@{at(26)}",
        "rule": "acme-dns-udp",
        "start": at(26),
        "end": at(63),
        "detected": at(73),
        "peak": {"bps": 80_000_000, "pps": 100_000, "fps": 1},
    },
]


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    pcap = tmp_path / "flood.pcap"
    write_pcap(pcap)
    return pcap


@pytest.fixture
def rules(tmp_path: Path) -> Path:
    path = tmp_path / "rules.yaml"
    path.write_text(RULES)
    return path


def run(rustflow_bin: Path, capture: Path, *args: str) -> subprocess.CompletedProcess:
    cmd = [
        rustflow_bin, "collect", "--input", f"netflow+pcap://{capture}",
        "--format", "common", "--serialization", "discard", *args,
    ]  # fmt: skip
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def test_alerts_on_stdout(rustflow_bin, capture, rules):
    result = run(rustflow_bin, capture, "--detect", rules, "--alert", "stdout")
    assert result.returncode == 0, result.stderr
    assert [json.loads(line) for line in result.stdout.splitlines()] == EXPECTED


def test_alerts_to_a_command(rustflow_bin, capture, rules, tmp_path):
    received = tmp_path / "alerts.ndjson"
    script = tmp_path / "on-alert.sh"
    script.write_text(f"#!/bin/sh\necho handled\ncat >> {received}\n")
    script.chmod(0o755)
    result = run(rustflow_bin, capture, "--detect", rules, "--alert", f"exec://{script}")
    assert result.returncode == 0, result.stderr
    # The command's own output goes to stderr, never among the flows.
    assert result.stdout == ""
    assert result.stderr.count("handled") == len(EXPECTED)
    assert [json.loads(line) for line in received.read_text().splitlines()] == EXPECTED


def test_a_bad_rule_is_named(rustflow_bin, capture, tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(RULES.replace("dst_port: 53", "dst_port: 70000"))
    result = run(rustflow_bin, capture, "--detect", rules)
    assert result.returncode != 0
    assert "rule 'acme-dns-udp'" in result.stderr
    assert "dst_port" in result.stderr


def test_stdout_cannot_hold_both_flows_and_alerts(rustflow_bin, capture, rules):
    cmd = [
        rustflow_bin, "collect", "--input", f"netflow+pcap://{capture}",
        "--format", "common", "--detect", rules, "--alert", "stdout",
    ]  # fmt: skip
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    assert result.returncode != 0
    assert "--alert stdout" in result.stderr
