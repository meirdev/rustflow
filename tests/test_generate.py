"""`rustflow generate` sending to `rustflow collect` over the loopback
interface: the collector reads every flow the generator sends, with the
values the generator was asked for. And the messages themselves, read off a
socket: what RFC 7011 section 8 has an exporter do with its templates over
UDP.
"""

import ipaddress
import json
import signal
import socket
import struct
import subprocess
import time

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


TEMPLATES, OPTIONS, DATA = "templates", "options record", "data"
KINDS = {(2, 3): TEMPLATES, (257,): OPTIONS, (256,): DATA}


def generated(rustflow_bin, *args: str) -> list[bytes]:
    """The datagrams `generate` sends, in the order they arrive."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as collector:
        collector.bind(("127.0.0.1", 0))
        collector.settimeout(0.2)
        subprocess.run(
            [
                rustflow_bin, "generate", "--collector-host", "127.0.0.1",
                "--collector-port", str(collector.getsockname()[1]), *args,
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )  # fmt: skip
        datagrams = []
        while True:
            try:
                datagrams.append(collector.recv(65535))
            except TimeoutError:
                return datagrams


def sets(message: bytes) -> dict[int, bytes]:
    """The body of each Set of an IPFIX message, by Set ID."""
    version, length = struct.unpack_from("!HH", message)
    assert (version, length) == (10, len(message))
    out, at = {}, 16
    while at < length:
        set_id, set_length = struct.unpack_from("!HH", message, at)
        out[set_id] = message[at + 4 : at + set_length]
        at += set_length
    return out


def kinds(datagrams: list[bytes]) -> list[str]:
    """What each message holds: a message holds templates or records, never
    both."""
    return [KINDS[tuple(sets(datagram))] for datagram in datagrams]


def test_templates_are_sent_before_the_data_and_again_every_interval(rustflow_bin):
    started = int(time.time())
    datagrams = generated(
        rustflow_bin,
        "--count", "40", "--rate", "100", "--flows-per-packet", "2",
        "--template-interval", "200ms",
    )  # fmt: skip
    sent = kinds(datagrams)

    assert sent[:2] == [TEMPLATES, OPTIONS]
    assert sent.count(DATA) == 40
    again = sent.index(TEMPLATES, 1)
    assert sent[again + 1] == OPTIONS

    # The Sequence Number counts the records sent before the message, and
    # the Export Time is the time of sending.
    records = {TEMPLATES: 0, OPTIONS: 1, DATA: 2}
    expected = 0
    export_times = []
    for datagram, kind in zip(datagrams, sent):
        export_time, sequence_number = struct.unpack_from("!II", datagram, 4)
        assert sequence_number == expected
        expected += records[kind]
        export_times.append(export_time)
    assert export_times == sorted(export_times)
    assert started <= export_times[0] and export_times[-1] <= time.time()

    # Over UDP a template is never withdrawn: each record has fields.
    for datagram in (datagrams[0], datagrams[again]):
        for set_id, template_id in ((2, 256), (3, 257)):
            record = struct.unpack_from("!HH", sets(datagram)[set_id])
            assert record[0] == template_id and record[1] > 0


def test_templates_are_sent_once_when_the_interval_does_not_pass(rustflow_bin):
    datagrams = generated(rustflow_bin, "--count", "40", "--rate", "0")

    assert kinds(datagrams) == [TEMPLATES, OPTIONS] + [DATA] * 40


def test_the_most_flows_a_packet_takes_fit_the_mtu(rustflow_bin):
    datagrams = generated(
        rustflow_bin, "--count", "3", "--rate", "0", "--flows-per-packet", "29"
    )

    assert kinds(datagrams).count(DATA) == 3
    assert max(map(len, datagrams)) <= 1400


@pytest.mark.parametrize("flows", ["0", "30"])
def test_flows_that_do_not_make_one_message_are_refused(rustflow_bin, flows):
    result = subprocess.run(
        [rustflow_bin, "generate", "--count", "1", "--flows-per-packet", flows],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode != 0
    assert "--flows-per-packet must be between 1 and 29" in result.stderr
