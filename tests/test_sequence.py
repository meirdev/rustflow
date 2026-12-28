"""The IPFIX Sequence Number at a listening collector (RFC 7011 sections
3.1, 9, 10.3.2 and 11.6): what its three sequence counters say of messages
that arrive in order, are lost, come late or carry a number out of thin
air.

The messages are built with the encoders of the conformance cases.
"""

import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from test_per_port import counters, free_port, wait_for

sys.path.insert(0, str(Path(__file__).resolve().parent / "conformance"))

import ipfix
from values import U

LINE_CARD, EXPORTED_MESSAGES = (141, 4), (41, 4)


class Collector:
    def __init__(self, port: int, metrics_port: int):
        self.port, self.metrics_port = port, metrics_port
        self.sent = 0

    def receive(self, exporter: socket.socket, payload: bytes) -> None:
        """Waits for the datagram to be read, so that datagrams are read in
        the order they are sent."""
        exporter.sendto(payload, ("127.0.0.1", self.port))
        self.sent += 1
        wait_for(
            lambda: self.total("packets_received") == self.sent,
            "the datagram to be read",
        )

    def total(self, counter: str) -> int:
        return counters(self.metrics_port).get(f"{counter}_total", 0)

    def sequence(self) -> dict[str, int]:
        """The sequence counters that are not zero."""
        totals = counters(self.metrics_port)
        kinds = ("missing", "recovered", "restarts")
        found = {kind: totals.get(f"sequence_{kind}_total", 0) for kind in kinds}
        return {kind: count for kind, count in found.items() if count}


@pytest.fixture
def collector(rustflow_bin, request):
    """A collector listening on the loopback interface; a test may ask for
    `per_port` through its parameter."""
    per_port = getattr(request, "param", False)
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    process = subprocess.Popen(
        [
            rustflow_bin, "collect",
            "--input", f"netflow://127.0.0.1:{port}?per_port={str(per_port).lower()}",
            "--format", "common", "--serialization", "discard",
            "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port),
        ],
        stderr=subprocess.PIPE,
    )  # fmt: skip
    try:
        wait_for(lambda: counters(metrics_port) is not None, "the collector to listen")
        yield Collector(port, metrics_port)
    finally:
        process.send_signal(signal.SIGTERM)
        _, stderr = process.communicate(timeout=10)
    assert process.returncode == 0, stderr.decode()


@pytest.fixture
def exporter():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as exporter:
        yield exporter


def templates(sequence: int, domain: int = 0) -> bytes:
    sets = [
        ipfix.templates(ipfix.template(256, ipfix.V4)),
        ipfix.options_templates(
            ipfix.options_template(257, [LINE_CARD], [EXPORTED_MESSAGES])
        ),
    ]
    return message(sets, sequence, domain)


def records(count: int, sequence: int, domain: int = 0) -> bytes:
    rows = [ipfix.v4_row("192.0.2.1", "198.51.100.1", 1, 100)] * count
    return message([ipfix.data(256, ipfix.names(ipfix.V4), rows)], sequence, domain)


def options_record(sequence: int) -> bytes:
    keys = ipfix.names([LINE_CARD, EXPORTED_MESSAGES])
    return message([ipfix.options_data(257, keys, [[U(1, 4), U(10, 4)]])], sequence, 0)


def message(sets: list, sequence: int, domain: int) -> bytes:
    datagram, _ = ipfix.message(sets, sequence_number=sequence, domain=domain)
    return datagram.payload


def test_the_number_counts_data_and_options_records_not_templates(collector, exporter):
    for payload in [
        templates(sequence=0),
        records(2, sequence=0),
        options_record(sequence=2),
        templates(sequence=3),
        records(3, sequence=3),
        records(1, sequence=6),
    ]:
        collector.receive(exporter, payload)

    assert collector.sequence() == {}


def test_a_number_ahead_of_the_expected_one_is_that_many_records_missing(
    collector, exporter
):
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(2, sequence=0))
    collector.receive(exporter, records(1, sequence=5))
    assert collector.sequence() == {"missing": 3}

    collector.receive(exporter, records(1, sequence=6))
    assert collector.sequence() == {"missing": 3}


def test_a_late_message_gives_back_the_records_it_carries(collector, exporter):
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(1, sequence=0))
    collector.receive(exporter, records(1, sequence=4))
    assert collector.sequence() == {"missing": 3}

    collector.receive(exporter, records(3, sequence=1))
    assert collector.sequence() == {"missing": 3, "recovered": 3}

    collector.receive(exporter, records(1, sequence=5))
    assert collector.sequence() == {"missing": 3, "recovered": 3}


def test_a_message_delivered_twice_gives_nothing_back(collector, exporter):
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(1, sequence=0))
    collector.receive(exporter, records(1, sequence=4))
    assert collector.sequence() == {"missing": 3}

    collector.receive(exporter, records(1, sequence=4))
    collector.receive(exporter, records(1, sequence=0))
    assert collector.sequence() == {"missing": 3}

    collector.receive(exporter, records(2, sequence=2))
    collector.receive(exporter, records(2, sequence=2))
    assert collector.sequence() == {"missing": 3, "recovered": 2}


def test_the_number_is_of_the_records_sent_before_the_message(collector, exporter):
    """An exporter that counts the message's own records too is ahead by
    them in every message."""
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(2, sequence=2))
    assert collector.sequence() == {"missing": 2}

    collector.receive(exporter, records(3, sequence=5))
    assert collector.sequence() == {"missing": 3}


def test_the_number_wraps_at_two_to_the_32(collector, exporter):
    for payload in [
        templates(sequence=2**32 - 2),
        records(1, sequence=2**32 - 2),
        records(3, sequence=2**32 - 1),
        records(1, sequence=2),
    ]:
        collector.receive(exporter, payload)

    assert collector.sequence() == {}


def test_each_observation_domain_has_its_own_numbers(collector, exporter):
    for payload in [
        templates(sequence=0, domain=1),
        templates(sequence=0, domain=2),
        records(2, sequence=0, domain=1),
        records(5, sequence=0, domain=2),
        records(1, sequence=2, domain=1),
        records(1, sequence=5, domain=2),
    ]:
        collector.receive(exporter, payload)

    assert collector.sequence() == {}


@pytest.mark.parametrize("collector", [False, True], indirect=True, ids=str)
def test_each_source_port_has_its_own_numbers(collector, exporter):
    """Whether or not templates are kept for each port (`per_port`)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        for sender, payload in [
            (exporter, templates(sequence=0)),
            (other, templates(sequence=0)),
            (exporter, records(2, sequence=0)),
            (other, records(4, sequence=0)),
            (exporter, records(1, sequence=2)),
            (other, records(1, sequence=4)),
        ]:
            collector.receive(sender, payload)

    assert collector.sequence() == {}


def test_a_message_that_is_not_decoded_leaves_the_next_one_unjudged(
    collector, exporter
):
    """How many records a Data Set without a template holds cannot be
    told, so neither can the number that follows it."""
    for payload in [
        records(2, sequence=0),
        templates(sequence=2),
        records(1, sequence=2),
        records(1, sequence=3),
    ]:
        collector.receive(exporter, payload)

    assert collector.total("undecoded_sets") == 1
    assert collector.sequence() == {}


def test_tracking_is_back_in_step_after_a_number_out_of_thin_air(collector, exporter):
    """One injected message is a false loss and a false restart, and the
    exporter's own messages after it are in order again."""
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(1, sequence=0))
    collector.receive(exporter, records(1, sequence=1_000_000))
    assert collector.sequence() == {"missing": 999_999}

    collector.receive(exporter, records(1, sequence=1))
    assert collector.sequence() == {"missing": 999_999, "restarts": 1}

    collector.receive(exporter, records(1, sequence=2))
    assert collector.sequence() == {"missing": 999_999, "restarts": 1}
