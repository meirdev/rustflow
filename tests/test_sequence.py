"""The IPFIX Sequence Number at a listening collector (RFC 7011 sections
3.1, 9, 10.3.2 and 11.6): what its three sequence counters say of messages
that arrive in order, are lost, come late or carry a number out of thin
air.

The messages are built with the encoders of `packets/`.
"""

import signal
import socket
import subprocess
from contextlib import contextmanager

import pytest

from packets import ipfix
from packets.values import U
from test_per_port import counters, free_port, wait_for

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


@contextmanager
def listening(rustflow_bin, protocol: str, per_port: bool = False):
    """A collector listening on the loopback interface."""
    port = free_port(socket.SOCK_DGRAM)
    metrics_port = free_port(socket.SOCK_STREAM)
    process = subprocess.Popen(
        [
            rustflow_bin, "collect",
            "--input", f"{protocol}://127.0.0.1:{port}?per_port={str(per_port).lower()}",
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
def collector(rustflow_bin, request):
    """A test may ask for `per_port` through its parameter."""
    per_port = getattr(request, "param", False)
    with listening(rustflow_bin, "netflow", per_port) as collector:
        yield collector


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


def test_a_large_message_that_comes_late_is_not_a_restart(collector, exporter):
    """Of two swapped messages of 600 records, the late one is 1,200 numbers
    behind."""
    protocol = [(4, 1)]

    # One-octet records, to keep the message in one unfragmented datagram.
    def large(sequence: int) -> bytes:
        rows = [[U(6, 1)]] * 600
        return message([ipfix.data(258, ipfix.names(protocol), rows)], sequence, 0)

    template = ipfix.templates(ipfix.template(258, protocol))
    collector.receive(exporter, message([template], 0, 0))
    for sequence in (0, 1200, 600, 1800):
        collector.receive(exporter, large(sequence))
    assert collector.sequence() == {"missing": 600, "recovered": 600}


def test_a_message_delivered_twice_gives_back_no_more_than_is_missing(
    collector, exporter
):
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(1, sequence=0))
    collector.receive(exporter, records(1, sequence=0))
    assert collector.sequence() == {}

    collector.receive(exporter, records(1, sequence=4))
    collector.receive(exporter, records(2, sequence=2))
    collector.receive(exporter, records(2, sequence=2))
    collector.receive(exporter, records(2, sequence=2))
    assert collector.sequence() == {"missing": 3, "recovered": 3}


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


def test_a_loss_where_the_number_wraps_is_not_a_restart(collector, exporter):
    collector.receive(exporter, templates(sequence=2**32 - 2))
    collector.receive(exporter, records(1, sequence=2**32 - 2))
    collector.receive(exporter, records(1, sequence=9))
    assert collector.sequence() == {"missing": 10}


@pytest.mark.parametrize("last", [1_000_000_000, 3_000_000_000])
def test_a_restart_is_not_a_loss(collector, exporter, last):
    """Zero is ahead of a number past 2**31, going around the wrap."""
    collector.receive(exporter, templates(sequence=last))
    collector.receive(exporter, records(1, sequence=last))
    collector.receive(exporter, templates(sequence=0))
    collector.receive(exporter, records(1, sequence=0))
    assert collector.sequence() == {"restarts": 1}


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
