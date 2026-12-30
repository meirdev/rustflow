"""NetFlow v9 (RFC 3954) where a replayed conformance capture cannot reach.

Sequence numbers show only in the counters of a listening collector, and
the template timeout is an option the conformance checker does not pass.
"""

import json
import signal
import socket
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from packets import netflow_v9
from packets.values import IP, U
from packets.wire import Datagram, Pair, write_pcap
from test_per_port import counters, free_port, wait_for

FLOWS, RATES = 256, 300
FLOWS_TEMPLATE = netflow_v9.templates(netflow_v9.template(FLOWS, [(8, 4), (1, 4)]))
RATES_TEMPLATE = netflow_v9.options_templates(
    netflow_v9.options_template(RATES, [(netflow_v9.SYSTEM, 4)], [(34, 4)]),
    padding=bytes(2),
)


def flows_of(*octets: int) -> Pair:
    """A flow record of `FLOWS_TEMPLATE` for each count of octets."""
    return netflow_v9.data(
        FLOWS,
        ["sourceIPv4Address", "octetDeltaCount"],
        [[IP("192.0.2.1"), U(count, 4)] for count in octets],
    )


def packet(sequence: int, *flow_sets: Pair, after: int = 1) -> Datagram:
    """An export packet of FlowSets that hold one record each, captured
    `after` seconds after the one before it."""
    datagram, _ = netflow_v9.packet(
        len(flow_sets), list(flow_sets), sequence_number=sequence
    )
    return replace(datagram, after=after)


def flows_packet(sequence: int, records: int, source_id: int) -> bytes:
    """The template and `records` flow records of it."""
    datagram, _ = netflow_v9.packet(
        1 + records,
        [FLOWS_TEMPLATE, flows_of(*[100] * records)],
        sequence_number=sequence,
        source_id=source_id,
    )
    return datagram.payload


def reported(rustflow_bin: Path, sends, per_port: bool = False) -> dict[str, int]:
    """The sequence counters of a collector after `sends`: the (socket,
    source ID, sequence number, records) of each packet, in order."""
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect",
            "--input", f"netflow://127.0.0.1:{port}?per_port={str(per_port).lower()}",
            "--format", "common", "--serialization", "discard",
            "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port),
        ],
        stderr=subprocess.PIPE,
    )  # fmt: skip

    def received(count: int) -> None:
        wait_for(
            lambda: counters(metrics_port).get("packets_received_total") == count,
            f"packet {count} to be counted",
        )

    try:
        wait_for(lambda: counters(metrics_port) is not None, "the collector to listen")
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b,
        ):
            for count, (sender, source_id, sequence, records) in enumerate(sends, 1):
                datagram = flows_packet(sequence, records, source_id)
                (a, b)[sender].sendto(datagram, ("127.0.0.1", port))
                received(count)
            # A packet is counted before its sequence number is; one more,
            # the first of a source ID of its own, sees the others through.
            a.sendto(flows_packet(0, 1, 0xFFFF), ("127.0.0.1", port))
            received(len(sends) + 1)
        totals = counters(metrics_port)
    finally:
        collector.send_signal(signal.SIGTERM)
        _, stderr = collector.communicate(timeout=10)
    assert collector.returncode == 0, stderr.decode()

    return {
        kind: totals.get(f"sequence_{kind}_total", 0)
        for kind in ("missing", "recovered", "restarts")
    }


IN_ORDER = {"missing": 0, "recovered": 0, "restarts": 0}


@pytest.mark.parametrize(
    ("sends", "expected"),
    [
        pytest.param(
            [(0, 1, 0, 1), (0, 1, 1, 5), (0, 1, 2, 30), (0, 1, 3, 1)],
            IN_ORDER,
            id="one_step_for_a_packet_whatever_it_holds",
        ),
        pytest.param(
            [(0, 1, 0, 1), (0, 1, 1, 1), (0, 1, 2, 1), (0, 1, 6, 1)],
            IN_ORDER | {"missing": 3},
            id="three_packets_missed",
        ),
        pytest.param(
            [(0, 1, 0, 1), (0, 2, 500, 1), (0, 1, 1, 1), (0, 2, 501, 1)],
            IN_ORDER,
            id="each_source_id_numbers_its_own",
        ),
        pytest.param(
            [(0, 1, 0, 1), (0, 1, 2, 1), (0, 1, 1, 1), (0, 1, 3, 1)],
            IN_ORDER | {"missing": 1, "recovered": 1},
            id="a_late_packet",
        ),
        pytest.param(
            [(0, 1, 1_000_000, 1), (0, 1, 1_000_001, 1), (0, 1, 0, 1), (0, 1, 1, 1)],
            IN_ORDER | {"restarts": 1},
            id="an_exporter_that_starts_again",
        ),
        pytest.param(
            [(0, 1, 0xFFFFFFFE, 1), (0, 1, 0xFFFFFFFF, 1), (0, 1, 0, 1), (0, 1, 1, 1)],
            IN_ORDER,
            id="the_number_wraps",
        ),
    ],
)
def test_sequence_numbers_count_export_packets(rustflow_bin, sends, expected):
    assert reported(rustflow_bin, sends) == expected


@pytest.mark.parametrize("per_port", [True, False])
def test_each_source_port_numbers_its_own_packets(rustflow_bin, per_port):
    # Two exporting processes with one address and source ID.
    sends = [(0, 1, 0, 1), (1, 1, 9000, 1), (0, 1, 1, 1), (1, 1, 9001, 1)]

    assert reported(rustflow_bin, sends, per_port) == IN_ORDER


@pytest.fixture
def flows(collect, tmp_path):
    """The (bytes, sampling rate) of the flows read from the datagrams."""

    def read(datagrams: list[Datagram], *args: str):
        pcap = tmp_path / "timed.pcap"
        write_pcap(pcap, datagrams)
        out = collect(
            pcap, "netflow", "--format", "common", "--serialization", "ndjson", *args
        )
        records = map(json.loads, out.splitlines())
        return [(flow.get("bytes"), flow.get("sampling_rate")) for flow in records]

    return read


def test_the_template_timeout_is_an_option(flows):
    datagrams = [
        packet(0, FLOWS_TEMPLATE),
        packet(1, flows_of(100), after=59),
        packet(2, flows_of(200), after=2),
    ]

    assert flows(datagrams) == [(100, None), (200, None)]
    assert flows(datagrams, "--template-timeout", "60") == [(100, None)]


def test_a_template_timeout_of_zero_is_refused(rustflow_bin):
    """It would leave every flow without a template, and say nothing."""
    result = subprocess.run(
        [rustflow_bin, "collect", "--input", "netflow://127.0.0.1:0"]
        + ["--template-timeout", "0s"],
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert b"templates would expire as they arrive" in result.stderr


def test_a_stated_sampling_rate_expires_with_the_template_timeout(flows):
    templates = [FLOWS_TEMPLATE, RATES_TEMPLATE]
    rate = netflow_v9.options_data(
        RATES, ["system", "samplingInterval"], [[U(0, 4), U(100, 4)]]
    )
    datagrams = [
        packet(0, *templates, rate),
        # The templates again, not the rate.
        packet(1, *templates, after=1790),
        packet(2, flows_of(100), after=9),
        packet(3, flows_of(200), after=2),
    ]

    assert flows(datagrams) == [(100, 100), (200, None)]
