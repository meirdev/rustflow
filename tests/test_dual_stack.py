"""An IPv4 exporter heard on a dual-stack socket, listening on `[::]`: the
system hands its datagrams over with an IPv4-mapped IPv6 address, and the
collector reports the exporter by its IPv4 address, as when heard over
IPv4.
"""

import json
import signal
import socket
import subprocess
import urllib.request

import pytest

from test_detect import datagram
from test_per_port import counters, free_port, wait_for


def test_an_ipv4_exporter_is_reported_by_its_ipv4_address(rustflow_bin):
    if not socket.has_ipv6:
        pytest.skip("IPv6 is not available")
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect", "--input", f"netflow://[::]:{port}",
            "--format", "common", "--serialization", "ndjson",
            "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )  # fmt: skip
    try:
        wait_for(lambda: counters(metrics_port) is not None, "the collector to listen")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(datagram(0, template=True).payload, ("127.0.0.1", port))
        wait_for(
            lambda: counters(metrics_port).get("packets_received_total") == 1,
            "the datagram to be counted",
        )
        url = f"http://127.0.0.1:{metrics_port}/metrics"
        scraped = urllib.request.urlopen(url, timeout=1).read().decode()
    finally:
        collector.send_signal(signal.SIGTERM)
        stdout, stderr = collector.communicate(timeout=10)
    assert collector.returncode == 0, stderr

    flows = [json.loads(line) for line in stdout.splitlines()]
    assert [flow["sampler_address"] for flow in flows] == ["127.0.0.1"]
    assert 'source_ip="127.0.0.1"' in scraped
    assert "::ffff:" not in scraped
