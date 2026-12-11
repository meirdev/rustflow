"""`?per_port=true` on an input: two exporting processes behind one address,
told apart by their UDP source port.

The NetFlow cases replay a capture with datagrams from two source ports.
The sFlow case needs the sequence counters, which only a listening
collector serves, so it sends to one over the loopback interface.
"""

import json
import signal
import socket
import struct
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

PORT_A, PORT_B = 40001, 40002
SOURCE_ADDRESS, OCTETS, SAMPLING_INTERVAL = (8, 4), (1, 4), (34, 4)
TEMPLATE, OPTIONS_TEMPLATE = 256, 300


def a_set(set_id: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    return struct.pack("!HH", set_id, 4 + len(body)) + body


def fields(specs: list[tuple[int, int]]) -> bytes:
    return b"".join(struct.pack("!HH", *spec) for spec in specs)


class Ipfix:
    name = "ipfix"

    @staticmethod
    def message(*sets: bytes, sequence: int = 0) -> bytes:
        body = b"".join(sets)
        header = struct.pack("!HHIII", 10, 16 + len(body), 1_700_000_000, sequence, 0)
        return header + body

    @staticmethod
    def template(specs: list[tuple[int, int]]) -> bytes:
        return a_set(2, struct.pack("!HH", TEMPLATE, len(specs)) + fields(specs))

    @staticmethod
    def sampling_template() -> bytes:
        # Scoped to the observation domain.
        head = struct.pack("!HHH", OPTIONS_TEMPLATE, 2, 1)
        return a_set(3, head + fields([(149, 4), SAMPLING_INTERVAL]))


class NetflowV9:
    name = "netflow_v9"

    @staticmethod
    def message(*flow_sets: bytes, sequence: int = 0) -> bytes:
        header = struct.pack(
            "!HHIIII", 9, len(flow_sets), 1000, 1_700_000_000, sequence, 0
        )
        return header + b"".join(flow_sets)

    @staticmethod
    def template(specs: list[tuple[int, int]]) -> bytes:
        return a_set(0, struct.pack("!HH", TEMPLATE, len(specs)) + fields(specs))

    @staticmethod
    def sampling_template() -> bytes:
        # Scoped to the system.
        head = struct.pack("!HHH", OPTIONS_TEMPLATE, 4, 4)
        return a_set(1, head + fields([(1, 4), SAMPLING_INTERVAL]))


PROTOCOLS = pytest.mark.parametrize(
    "protocol", [Ipfix, NetflowV9], ids=lambda protocol: protocol.name
)


def address_then_octets(address: str, octets: int) -> bytes:
    return a_set(TEMPLATE, socket.inet_aton(address) + struct.pack("!I", octets))


def octets_then_address(octets: int, address: str) -> bytes:
    return a_set(TEMPLATE, struct.pack("!I", octets) + socket.inet_aton(address))


def write_pcap(path: Path, datagrams: list[tuple[int, bytes]]) -> None:
    """`datagrams` are (source port, payload), all from one address."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for second, (source_port, payload) in enumerate(datagrams):
        udp = struct.pack("!HHHH", source_port, 2055, 8 + len(payload), 0) + payload
        addresses = socket.inet_aton("198.51.100.7") + socket.inet_aton("198.51.100.9")
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        frame = bytes(12) + b"\x08\x00" + ip + addresses + udp
        out += struct.pack("<IIII", 1_700_000_000 + second, 0, len(frame), len(frame))
        out += frame
    path.write_bytes(out)


@pytest.fixture
def flows(collect, tmp_path):
    """The (source address, bytes, sampling rate) of the flows read from
    the datagrams."""

    def read(datagrams: list[tuple[int, bytes]], per_port: bool):
        pcap = tmp_path / "two_ports.pcap"
        write_pcap(pcap, datagrams)
        out = collect(
            f"{pcap}?per_port={str(per_port).lower()}",
            "netflow",
            "--format", "common", "--serialization", "ndjson",
        )  # fmt: skip
        records = map(json.loads, out.splitlines())
        return [
            (flow.get("src_addr"), flow.get("bytes"), flow.get("sampling_rate"))
            for flow in records
        ]

    return read


@PROTOCOLS
def test_each_port_has_its_own_templates(protocol, flows):
    datagrams = [
        (PORT_A, protocol.message(protocol.template([SOURCE_ADDRESS, OCTETS]))),
        (PORT_B, protocol.message(protocol.template([OCTETS, SOURCE_ADDRESS]))),
        (PORT_A, protocol.message(address_then_octets("192.0.2.1", 100), sequence=1)),
        (PORT_B, protocol.message(octets_then_address(200, "192.0.2.2"), sequence=1)),
    ]

    assert flows(datagrams, per_port=True) == [
        ("192.0.2.1", 100, None),
        ("192.0.2.2", 200, None),
    ]
    # One template 256 for the address: port B's replaces port A's, whose
    # record is then read with the fields the other way around.
    assert flows(datagrams, per_port=False) == [
        ("0.0.0.100", 0xC0000201, None),
        ("192.0.2.2", 200, None),
    ]


@PROTOCOLS
def test_a_template_of_one_port_does_not_decode_the_data_of_another(protocol, flows):
    datagrams = [
        (PORT_A, protocol.message(protocol.template([SOURCE_ADDRESS, OCTETS]))),
        (PORT_B, protocol.message(address_then_octets("192.0.2.1", 100))),
    ]

    assert flows(datagrams, per_port=True) == []
    assert flows(datagrams, per_port=False) == [("192.0.2.1", 100, None)]


@PROTOCOLS
def test_a_sampling_rate_is_that_of_the_port_which_announced_it(protocol, flows):
    template = protocol.template([SOURCE_ADDRESS, OCTETS])
    rate = a_set(OPTIONS_TEMPLATE, struct.pack("!II", 0, 100))
    datagrams = [
        (PORT_A, protocol.message(template, protocol.sampling_template())),
        (PORT_A, protocol.message(rate, sequence=1)),
        (PORT_B, protocol.message(template)),
        (PORT_A, protocol.message(address_then_octets("192.0.2.1", 100), sequence=2)),
        (PORT_B, protocol.message(address_then_octets("192.0.2.2", 100), sequence=1)),
    ]

    assert flows(datagrams, per_port=True) == [
        ("192.0.2.1", 100, 100),
        ("192.0.2.2", 100, None),
    ]
    assert flows(datagrams, per_port=False) == [
        ("192.0.2.1", 100, 100),
        ("192.0.2.2", 100, 100),
    ]


def free_port(kind: socket.SocketKind) -> int:
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def counters(metrics_port: int) -> dict[str, int]:
    """The collector's counters, each summed over its labels."""
    url = f"http://127.0.0.1:{metrics_port}/metrics"
    text = urllib.request.urlopen(url, timeout=1).read().decode()
    totals: dict[str, int] = {}
    for line in text.splitlines():
        if line.startswith("#") or " " not in line:
            continue
        name, value = line.rsplit(" ", 1)
        name = name.split("{")[0]
        totals[name] = totals.get(name, 0) + int(float(value))
    return totals


def wait_for(condition, what: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if condition():
                return
        except OSError:
            pass
        time.sleep(0.02)
    pytest.fail(f"timed out waiting for {what}")


def sflow_datagram(sequence: int) -> bytes:
    """An sFlow v5 datagram with no samples, of sub-agent 0 of the agent
    192.0.2.50."""
    agent = struct.pack("!II", 5, 1) + socket.inet_aton("192.0.2.50")
    return agent + struct.pack("!IIII", 0, sequence, 1000, 0)


@pytest.mark.parametrize("per_port", [True, False])
def test_sflow_sequence_numbers_are_kept_for_each_port(rustflow_bin, per_port):
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect",
            "--input", f"sflow://127.0.0.1:{port}?per_port={str(per_port).lower()}",
            "--format", "common", "--serialization", "discard",
            "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port),
        ],
        stderr=subprocess.PIPE,
    )  # fmt: skip
    try:
        wait_for(lambda: counters(metrics_port) is not None, "the collector to listen")
        # Two processes with the same agent address and sub-agent ID, each
        # numbering its own datagrams.
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b,
        ):
            for step in range(5):
                a.sendto(sflow_datagram(1 + step), ("127.0.0.1", port))
                b.sendto(sflow_datagram(5000 + step), ("127.0.0.1", port))
        wait_for(
            lambda: counters(metrics_port).get("packets_received_total") == 10,
            "the datagrams to be counted",
        )
        totals = counters(metrics_port)
    finally:
        collector.send_signal(signal.SIGTERM)
        _, stderr = collector.communicate(timeout=10)
    assert collector.returncode == 0, stderr.decode()

    reported = sum(
        totals.get(f"sequence_{kind}_total", 0)
        for kind in ("missing", "recovered", "restarts")
    )
    if per_port:
        assert reported == 0
    else:
        # One stream for the address: its numbers jump between the two.
        assert reported > 0
