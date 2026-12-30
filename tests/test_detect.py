"""`collect --detect`: alerts when the traffic matching a rule crosses its
threshold, replayed from a capture so the timing is exact.

A second of traffic comes in several IPFIX datagrams spread over it;
seconds 30 to 59 add a flood to 192.0.2.53, UDP port 53.
"""

import dataclasses
import itertools
import json
import os
import signal
import socket
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

from packets import ipfix
from packets.values import IP, U
from packets.wire import CAPTURE_START, Datagram, Pair, write_pcap
from test_per_port import free_port

T0 = CAPTURE_START
SECONDS = 120
FLOOD = range(30, 60)
FLOOD_PPS = 100_000
# Datagrams a second: a rate is right only if all of them are counted.
PARTS = 4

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
    labels: { customer: acme, service: dns }
    match: { dst_addr: 192.0.2.53/32, proto: udp, dst_port: 53 }
    threshold: { pps: 20k, bps: 70m }

  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24 }
    threshold: { bps: 1g }

  - name: acme-web-syn
    match: { dst_addr: 192.0.2.0/24, proto: tcp, tcp_flags: syn !ack }
    threshold: { pps: 1k }
"""


def record(dst: str, proto: int, port: int, packets: int, second: int) -> list[Pair]:
    ms = (T0 + second) * 1000
    counts = [U(packets, 8), U(packets * 100, 8)]
    return [IP(dst), U(proto, 1), U(port, 2), *counts, U(ms, 8), U(ms, 8)]


def datagram(second: int, part: int = 0, template: bool = False) -> Datagram:
    records = [record("192.0.2.9", 6, 443, 50, second)] if part == 0 else []
    if second in FLOOD:
        records.append(record("192.0.2.53", 17, 53, FLOOD_PPS // PARTS, second))
    sets = []
    if (second, part) == (0, 0) or template:
        sets.append(ipfix.templates(ipfix.template(TEMPLATE, SPECS)))
    if records:
        sets.append(ipfix.data(TEMPLATE, ipfix.names(SPECS), records))
    sent, _ = ipfix.message(sets, export_time=T0 + second, sequence_number=second)
    return dataclasses.replace(sent, after=1 / PARTS)


def at(second: int) -> str:
    return datetime.fromtimestamp(T0 + second, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# A 5 s window averages 20k pps from the one holding the flood's first
# second to the one holding only its last; the alert starts with the first
# of them, and `raised` gives the highest of the 3 windows that raised it.
# Only a window full of the flood reaches 70 Mbps, which updates the alert.
# It clears 10 s after the last window over.
MATCH = {"dst_addr": "192.0.2.53/32", "proto": "udp", "dst_port": 53}
THRESHOLD = {"pps": 20_000, "bps": 70_000_000}
EXPECTED = [
    {
        "event": "raised",
        "id": f"acme-dns-udp@{at(26)}",
        "rule": "acme-dns-udp",
        "labels": {"customer": "acme", "service": "dns"},
        "match": MATCH,
        "threshold": THRESHOLD,
        "start": at(26),
        "detected": at(32),
        "rates": {"bps": 48_000_000, "pps": 60_000, "fps": 2},
        "exceeded": ["pps"],
    },
    {
        "event": "updated",
        "id": f"acme-dns-udp@{at(26)}",
        "rule": "acme-dns-udp",
        "labels": {"customer": "acme", "service": "dns"},
        "match": MATCH,
        "threshold": THRESHOLD,
        "start": at(26),
        "detected": at(34),
        "rates": {"bps": 80_000_000, "pps": 100_000, "fps": 4},
        "exceeded": ["bps", "pps"],
    },
    {
        "event": "cleared",
        "id": f"acme-dns-udp@{at(26)}",
        "rule": "acme-dns-udp",
        "labels": {"customer": "acme", "service": "dns"},
        "match": MATCH,
        "threshold": THRESHOLD,
        "start": at(26),
        "end": at(63),
        "detected": at(73),
        "peak": {"bps": 80_000_000, "pps": 100_000, "fps": 4},
        "exceeded": ["bps", "pps"],
    },
]


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    pcap = tmp_path / "flood.pcap"
    parts = itertools.product(range(SECONDS), range(PARTS))
    write_pcap(pcap, [datagram(second, part) for second, part in parts])
    return pcap


@pytest.fixture
def rules(tmp_path: Path) -> Path:
    path = tmp_path / "rules.yaml"
    path.write_text(RULES)
    return path


@pytest.fixture
def alert_command(tmp_path: Path) -> tuple[str, Path]:
    """An `--alert-exec` command that appends each alert to a file, and the
    file."""
    received = tmp_path / "received.ndjson"
    script = tmp_path / "keep-alerts.sh"
    script.write_text(f"#!/bin/sh\ncat >> {received}\n")
    script.chmod(0o755)
    return str(script), received


def alerts_in(path: Path) -> list[dict]:
    """The alerts written to `path` so far, a line still being written left
    out."""
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().split("\n")[:-1]]


def run(rustflow_bin: Path, capture: Path, *args: str, **kwargs) -> subprocess.CompletedProcess:
    cmd = [
        rustflow_bin, "collect", "--input", f"netflow+pcap://{capture}",
        "--format", "common", "--serialization", "discard", *args,
    ]  # fmt: skip
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kwargs)


def test_each_alert_command_run_is_logged_at_debug_level(
    rustflow_bin, capture, rules, alert_command
):
    command, received = alert_command
    env = {**os.environ, "RUST_LOG": "info,rustflow_detect::notify=debug"}
    result = run(rustflow_bin, capture, "--detect", rules, "--alert-exec", command, env=env)
    assert result.returncode == 0, result.stderr
    runs = [line for line in result.stderr.splitlines() if "Running alert command" in line]
    assert [json.loads(line.split(" with ", 1)[1]) for line in runs] == EXPECTED
    assert alerts_in(received) == EXPECTED


def test_alerts_to_a_command(rustflow_bin, capture, rules, tmp_path):
    received = tmp_path / "alerts.ndjson"
    script = tmp_path / "on-alert.sh"
    script.write_text(f"#!/bin/sh\necho handled\ncat >> {received}\n")
    script.chmod(0o755)
    result = run(rustflow_bin, capture, "--detect", rules, "--alert-exec", script)
    assert result.returncode == 0, result.stderr
    # The command's own output goes to stderr, never among the flows.
    assert result.stdout == ""
    assert result.stderr.count("handled") == len(EXPECTED)
    assert [json.loads(line) for line in received.read_text().splitlines()] == EXPECTED


@pytest.mark.parametrize(
    "given",
    ["defaults:\n  sampling: 10", "exporters:\n  - address: 192.0.2.1\n    sampling: 10\ndefaults:"],
    ids=["for every exporter", "for the exporter"],
)
def test_records_without_a_sampling_rate_take_the_one_of_the_rules(
    rustflow_bin, capture, tmp_path, alert_command, given
):
    # The capture's records carry no rate: at 1 in 10, the rates are 10
    # times what they hold, and over both thresholds from the start.
    rules = tmp_path / "rules.yaml"
    rules.write_text(RULES.replace("defaults:", given))
    command, received = alert_command
    result = run(rustflow_bin, capture, "--detect", rules, "--alert-exec", command)
    assert result.returncode == 0, result.stderr
    events = alerts_in(received)
    assert [(e["event"], e["exceeded"], e.get("rates", e.get("peak"))) for e in events] == [
        ("raised", ["bps", "pps"], {"bps": 480_000_000, "pps": 600_000, "fps": 2}),
        ("cleared", ["bps", "pps"], {"bps": 800_000_000, "pps": 1_000_000, "fps": 4}),
    ]


def test_an_alert_command_that_cannot_run_stops_the_start(rustflow_bin, capture, rules):
    result = run(rustflow_bin, capture, "--detect", rules, "--alert-exec", "/no/such/program")
    assert result.returncode != 0
    assert "/no/such/program was not found, or is not executable" in result.stderr


def test_a_bad_rule_is_named(rustflow_bin, capture, tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(RULES.replace("dst_port: 53", "dst_port: 70000"))
    result = run(rustflow_bin, capture, "--detect", rules)
    assert result.returncode != 0
    assert "rule 'acme-dns-udp'" in result.stderr
    assert "dst_port" in result.stderr


LIVE_RULES = """
defaults:
  window: 1s
  raise: 1s
  clear: 60s

rules:
  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24, proto: tcp }
    threshold: { pps: 1g }
"""

LIVE_DNS_RULE = """
  - name: acme-dns-udp
    labels: { service: dns, customer: acme }
    match: { dst_addr: 192.0.2.53/32, proto: udp, dst_port: 53 }
    threshold: { pps: 1k }
"""


def replace(path: Path, text: str) -> None:
    """Writes `path` the way editors and deploy tools do: a new file renamed
    over the old one."""
    staged = path.with_suffix(".new")
    staged.write_text(text)
    staged.rename(path)


def test_rules_reload_while_collecting(rustflow_bin, tmp_path, alert_command):
    command, received = alert_command
    rules = tmp_path / "rules.yaml"
    rules.write_text(LIVE_RULES)
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect", "--input", f"netflow://127.0.0.1:{port}",
            "--format", "common", "--serialization", "discard",
            "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port),
            "--detect", rules, "--alert-exec", command,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )  # fmt: skip
    taken = 0
    sending = threading.Event()
    sending.set()

    def flood():
        # Every datagram carries the template: the collector may start
        # listening after the first.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            second = 0
            while sending.is_set():
                sock.sendto(datagram(30 + second % 30, template=True).payload, ("127.0.0.1", port))
                second += 1
                time.sleep(0.02)

    def metrics() -> list[str]:
        url = f"http://127.0.0.1:{metrics_port}/metrics"
        return urllib.request.urlopen(url, timeout=5).read().decode().splitlines()

    def next_alert() -> dict:
        nonlocal taken
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if len(alerts := alerts_in(received)) > taken:
                taken += 1
                return alerts[taken - 1]
            time.sleep(0.05)
        pytest.fail("timed out waiting for an alert")

    sender = threading.Thread(target=flood, daemon=True)
    try:
        sender.start()
        time.sleep(1)
        replace(rules, LIVE_RULES + LIVE_DNS_RULE)
        raised = next_alert()
        assert (raised["event"], raised["rule"]) == ("raised", "acme-dns-udp")
        assert raised["labels"] == {"customer": "acme", "service": "dns"}
        assert raised["match"] == MATCH
        scraped = metrics()
        assert "detect_rules 2" in scraped
        # The flood's records carry no sampling rate, and the rules give none.
        assert "detect_matches_assumed_rate_total 0" in scraped
        unscaled = [line for line in scraped if line.startswith("detect_matches_unscaled_total ")]
        assert int(unscaled[0].split(" ")[1]) > 0
        # The rule's labels follow its name, in the order of their names.
        dns = 'rule="acme-dns-udp",customer="acme",service="dns"'
        assert f"detect_alert_active{{{dns}}} 1" in scraped
        assert f"detect_alerts_raised_total{{{dns}}} 1" in scraped
        # A rule under its threshold has rates, and no alert.
        assert 'detect_alert_active{rule="acme-web-total"} 0' in scraped
        over = [line for line in scraped if line.startswith("detect_threshold_ratio")]
        assert [line.split(" ")[0] for line in over] == [
            'detect_threshold_ratio{rule="acme-web-total",rate="pps"}',
            f'detect_threshold_ratio{{{dns},rate="pps"}}',
        ]
        assert float(over[1].split(" ")[1]) >= 1

        # A broken file leaves the rules in use, and the alert up.
        replace(rules, LIVE_RULES + LIVE_DNS_RULE.replace("1k", "lots"))
        time.sleep(1)
        assert len(alerts_in(received)) == taken

        # The rule's alert goes with the rule, without waiting for `clear`.
        replace(rules, LIVE_RULES)
        cleared = next_alert()
        assert (cleared["event"], cleared["id"]) == ("cleared", raised["id"])
        assert cleared["labels"] == raised["labels"]
        scraped = metrics()
        assert "detect_rules 1" in scraped
        assert "detect_rules_reloads_total 2" in scraped
        assert "detect_rules_reload_failures_total 1" in scraped
        assert not [line for line in scraped if "acme-dns-udp" in line]
    finally:
        sending.clear()
        sender.join()
        collector.send_signal(signal.SIGTERM)
        _, stderr = collector.communicate(timeout=10)
    assert collector.returncode == 0, stderr
    assert "keeping the rules in use" in stderr
    assert "Rules reloaded: 1 kept, 1 added, 0 removed" in stderr
    assert "Rules reloaded: 1 kept, 0 added, 1 removed" in stderr


SIGNATURE_RULES = """
defaults: { window: 1s, raise: 2s, signature: true }

rules:
  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24 }
    threshold: { pps: 1k }
"""


def flood(dst: str, proto: int, port: int) -> bytes:
    """A datagram of 25,000 packets to one service."""
    sets = [
        ipfix.templates(ipfix.template(TEMPLATE, SPECS)),
        ipfix.data(TEMPLATE, ipfix.names(SPECS), [record(dst, proto, port, 25_000, 0)]),
    ]
    sent, _ = ipfix.message(sets, export_time=T0, sequence_number=0)
    return sent.payload


def test_an_alert_tells_what_most_of_its_flows_have_in_common(
    rustflow_bin, tmp_path, alert_command
):
    """Sent live: a signature is of the flows that arrive after the collector
    has seen the rule over its threshold, which a capture is read too fast
    for."""
    command, received = alert_command
    rules = tmp_path / "rules.yaml"
    rules.write_text(SIGNATURE_RULES)
    port = free_port(socket.SOCK_DGRAM)
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect", "--input", f"netflow://127.0.0.1:{port}",
            "--format", "common", "--serialization", "discard",
            "--detect", rules, "--alert-exec", command,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )  # fmt: skip

    def send_until(event: str, datagram: bytes) -> dict:
        deadline = time.monotonic() + 10
        while not (alerts := [a for a in alerts_in(received) if a["event"] == event]):
            assert time.monotonic() < deadline, f"timed out waiting for {event}"
            sock.sendto(datagram, ("127.0.0.1", port))
            time.sleep(0.02)
        return alerts[0]

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            raised = send_until("raised", flood("192.0.2.53", 17, 53))
            # The same alert, once a whole second is of another flood.
            updated = send_until("updated", flood("192.0.2.9", 6, 443))
    finally:
        collector.send_signal(signal.SIGTERM)
        _, stderr = collector.communicate(timeout=10)
    assert collector.returncode == 0, stderr

    assert (raised["event"], raised["exceeded"]) == ("raised", ["pps"])
    signature = raised["signature"]
    assert signature.pop("records") > 0
    assert signature == {
        "by": "packets",
        "dominant": True,
        "top": [
            {
                "share": 1.0,
                "match": {
                    "etype": 0x0800,
                    "dst_addr": "192.0.2.53",
                    "dst_port": 53,
                    "proto": 17,
                },
                "packet_length": {"min": 100, "max": 100},
                "samplers": [{"sampler_address": "127.0.0.1", "share": 1.0}],
            }
        ],
    }
    assert (
        "; 100% of packets is etype=2048 dst_addr=192.0.2.53 dst_port=53 proto=17"
        in stderr
    )

    assert updated["id"] == raised["id"]
    assert updated["signature"]["top"][0]["match"] == {
        "etype": 0x0800,
        "dst_addr": "192.0.2.9",
        "dst_port": 443,
        "proto": 6,
    }
