"""NetFlow v9 (RFC 3954) where a replayed conformance capture cannot reach.

Sequence numbers show only in the counters of a listening collector, and
the template timeout is an option the conformance checker does not pass.
"""

import json
import signal
import socket
import struct
import subprocess
from pathlib import Path

import pytest

from test_per_port import (
    OCTETS,
    OPTIONS_TEMPLATE,
    SOURCE_ADDRESS,
    TEMPLATE,
    NetflowV9,
    a_set,
    address_then_octets,
    counters,
    free_port,
    wait_for,
)

FLOWS_TEMPLATE = NetflowV9.template([SOURCE_ADDRESS, OCTETS])


def packet(sequence: int, *flow_sets: bytes, source_id: int = 0) -> bytes:
    header = struct.pack(
        "!HHIIII", 9, len(flow_sets), 1000, 1_700_000_000, sequence, source_id
    )
    return header + b"".join(flow_sets)


def flows_packet(sequence: int, records: int, source_id: int) -> bytes:
    """The template and `records` flow records of it."""
    record = socket.inet_aton("192.0.2.1") + struct.pack("!I", 100)
    return packet(
        sequence,
        FLOWS_TEMPLATE,
        a_set(TEMPLATE, record * records),
        source_id=source_id,
    )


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


def write_pcap(path: Path, datagrams: list[tuple[int, bytes]]) -> None:
    """`datagrams` are (seconds after the first, payload), from one
    exporter."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for second, payload in datagrams:
        udp = struct.pack("!HHHH", 40001, 2055, 8 + len(payload), 0) + payload
        addresses = socket.inet_aton("198.51.100.7") + socket.inet_aton("198.51.100.9")
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        frame = bytes(12) + b"\x08\x00" + ip + addresses + udp
        out += struct.pack("<IIII", 1_700_000_000 + second, 0, len(frame), len(frame))
        out += frame
    path.write_bytes(out)


@pytest.fixture
def flows(collect, tmp_path):
    """The (bytes, sampling rate) of the flows read from the datagrams."""

    def read(datagrams: list[tuple[int, bytes]], *args: str):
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
        (0, packet(0, FLOWS_TEMPLATE)),
        (59, packet(1, address_then_octets("192.0.2.1", 100))),
        (61, packet(2, address_then_octets("192.0.2.1", 200))),
    ]

    assert flows(datagrams) == [(100, None), (200, None)]
    assert flows(datagrams, "--template-timeout", "60") == [(100, None)]


def test_a_stated_sampling_rate_expires_with_the_template_timeout(flows):
    templates = [FLOWS_TEMPLATE, NetflowV9.sampling_template()]
    rate = a_set(OPTIONS_TEMPLATE, struct.pack("!II", 0, 100))
    datagrams = [
        (0, packet(0, *templates, rate)),
        # The templates again, not the rate.
        (590, packet(1, *templates)),
        (599, packet(2, address_then_octets("192.0.2.1", 100))),
        (601, packet(3, address_then_octets("192.0.2.1", 200))),
    ]

    assert flows(datagrams) == [(100, 100), (200, None)]
