"""`?per_port=true` on an input: two exporting processes behind one address,
told apart by their UDP source port.

The NetFlow cases replay a capture with datagrams from two source ports.
The sFlow case needs the sequence counters, which only a listening
collector serves, so it sends to one over the loopback interface.
"""

import json
import signal
import socket
import subprocess
import time
import urllib.request
from dataclasses import replace

import pytest

from packets import ipfix, netflow_v9, sflow_v5
from packets.values import IP, U
from packets.wire import Datagram, Pair, write_pcap

PORT_A, PORT_B = 40001, 40002
SOURCE_ADDRESS, OCTETS, SAMPLING_INTERVAL = (8, 4), (1, 4), (34, 4)
TEMPLATE, OPTIONS_TEMPLATE = 256, 300


class Ipfix:
    name = "ipfix"

    @staticmethod
    def message(*sets: Pair, sequence: int = 0) -> Datagram:
        return ipfix.message(list(sets), sequence_number=sequence)[0]

    @staticmethod
    def template(specs: list[tuple[int, int]]) -> Pair:
        return ipfix.templates(ipfix.template(TEMPLATE, specs))

    @staticmethod
    def sampling_template() -> Pair:
        # Scoped to the observation domain.
        template = ipfix.options_template(
            OPTIONS_TEMPLATE, [(149, 4)], [SAMPLING_INTERVAL]
        )
        return ipfix.options_templates(template, padding=bytes(2))


class NetflowV9:
    name = "netflow_v9"

    @staticmethod
    def message(*flow_sets: Pair, sequence: int = 0) -> Datagram:
        """An export packet of FlowSets that hold one record each."""
        count = len(flow_sets)
        return netflow_v9.packet(count, list(flow_sets), sequence_number=sequence)[0]

    @staticmethod
    def template(specs: list[tuple[int, int]]) -> Pair:
        return netflow_v9.templates(netflow_v9.template(TEMPLATE, specs))

    @staticmethod
    def sampling_template() -> Pair:
        template = netflow_v9.options_template(
            OPTIONS_TEMPLATE, [(netflow_v9.SYSTEM, 4)], [SAMPLING_INTERVAL]
        )
        return netflow_v9.options_templates(template, padding=bytes(2))


PROTOCOLS = pytest.mark.parametrize(
    "protocol", [Ipfix, NetflowV9], ids=lambda protocol: protocol.name
)


# An IPFIX Data Set and a NetFlow v9 Data FlowSet are the same octets.


def address_then_octets(address: str, octets: int) -> Pair:
    names = ["sourceIPv4Address", "octetDeltaCount"]
    return ipfix.data(TEMPLATE, names, [[IP(address), U(octets, 4)]])


def octets_then_address(octets: int, address: str) -> Pair:
    names = ["octetDeltaCount", "sourceIPv4Address"]
    return ipfix.data(TEMPLATE, names, [[U(octets, 4), IP(address)]])


def sampling_rate(rate: int) -> Pair:
    names = ["scope", "samplingInterval"]
    return ipfix.options_data(OPTIONS_TEMPLATE, names, [[U(0, 4), U(rate, 4)]])


@pytest.fixture
def flows(collect, tmp_path):
    """The (source address, bytes, sampling rate) of the flows read from
    the datagrams, each with the source port it is sent from."""

    def read(datagrams: list[tuple[int, Datagram]], per_port: bool):
        pcap = tmp_path / "two_ports.pcap"
        write_pcap(pcap, [replace(sent, src_port=port) for port, sent in datagrams])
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
    rate = sampling_rate(100)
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
    datagram, _ = sflow_v5.datagram([], agent="192.0.2.50", sequence_number=sequence)
    return datagram.payload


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
