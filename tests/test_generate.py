"""`rustflow generate` sending to `rustflow collect` over the loopback
interface: the collector reads every flow the generator sends, with the
values the generator was asked for.
"""

import ipaddress
import json
import signal
import socket
import subprocess

import pytest

from test_per_port import counters, free_port, wait_for

PACKETS, FLOWS_PER_PACKET = 20, 10
FLOWS = PACKETS * FLOWS_PER_PACKET


@pytest.mark.parametrize(
    ("src_cidr", "dst_cidr", "etype"),
    [
        ("10.1.0.0/16", "192.168.7.0/24", 0x0800),
        ("2001:db8:1::/48", "2001:db8:2::/64", 0x86DD),
    ],
    ids=["ipv4", "ipv6"],
)
def test_the_collector_reads_what_the_generator_sends(
    rustflow_bin, tmp_path, src_cidr, dst_cidr, etype
):
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    output = tmp_path / "flows.ndjson"
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect", "--input", f"netflow://127.0.0.1:{port}",
            "--format", "common", "--serialization", "ndjson", "--output", output,
            "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port),
        ],
        stderr=subprocess.PIPE,
        text=True,
    )  # fmt: skip
    try:
        wait_for(lambda: counters(metrics_port) is not None, "the collector to listen")
        subprocess.run(
            [
                rustflow_bin, "generate", "--collector-host", "127.0.0.1", "--collector-port", str(port),
                "--count", str(PACKETS), "--flows-per-packet", str(FLOWS_PER_PACKET),
                "--observation-domain-id", "7",
                "--src-cidr", src_cidr, "--dst-cidr", dst_cidr,
                "--protocols", "6", "--tcp-flags", "syn",
                "--src-port-range", "1024-2048", "--dst-port-range", "443-443",
                "--octet-range", "100-200", "--packet-range", "1-5",
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )  # fmt: skip
        wait_for(
            lambda: counters(metrics_port).get("flows_processed_total") == FLOWS,
            "the flows to be read",
        )
        totals = counters(metrics_port)
    finally:
        collector.send_signal(signal.SIGTERM)
        _, stderr = collector.communicate(timeout=10)
    assert collector.returncode == 0, stderr

    # The templates, the sampling rate and the data, with no gap in the
    # sequence numbers between them.
    assert totals["packets_received_total"] == PACKETS + 2
    for counter in (
        "parse_errors_total",
        "undecoded_sets_total",
        "sequence_missing_total",
    ):
        assert totals[counter] == 0, counter

    flows = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(flows) == FLOWS
    sources, destinations = (
        ipaddress.ip_network(src_cidr),
        ipaddress.ip_network(dst_cidr),
    )
    for flow in flows:
        assert flow["flow_type"] == "IPFIX"
        assert flow["sampler_address"] == "127.0.0.1"
        assert flow["observation_domain_id"] == 7
        assert flow["sampling_rate"] == 1
        assert ipaddress.ip_address(flow["src_addr"]) in sources
        assert ipaddress.ip_address(flow["dst_addr"]) in destinations
        assert flow["etype"] == etype
        assert (flow["proto"], flow["tcp_flags"]) == (6, 0x02)
        assert 1024 <= flow["src_port"] <= 2048
        assert flow["dst_port"] == 443
        assert 100 <= flow["bytes"] <= 200
        assert 1 <= flow["packets"] <= 5
        assert flow["time_flow_start_ns"] <= flow["time_flow_end_ns"]
