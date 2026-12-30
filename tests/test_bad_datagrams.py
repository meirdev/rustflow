"""What a listening collector says and does when datagrams cannot be decoded,
and what it says of its socket."""

import signal
import socket
import subprocess
import sys
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import pytest

from packets import ipfix
from test_per_port import counters, free_port, wait_for

RMEM_MAX = Path("/proc/sys/net/core/rmem_max")
# Too short to hold a version, of a version that does not exist, and a
# NetFlow v5 header cut short.
BAD = [b"x", b"\0\x08" + bytes(30), b"\0\x05\0\x02" + bytes(10)]


class Collector:
    def __init__(self, port: int, metrics_port: int, output: Path):
        self.address = ("127.0.0.1", port)
        self.metrics_port = metrics_port
        self.output = output
        self.log = ""


@pytest.fixture
def listening(rustflow_bin, tmp_path):
    @contextmanager
    def run(*args: str):
        """A collector on the loopback interface. Its log is there once it
        has stopped."""
        collector = Collector(
            free_port(socket.SOCK_DGRAM),
            free_port(socket.SOCK_STREAM),
            tmp_path / "output",
        )
        with collector.output.open("wb") as output:
            process = subprocess.Popen(
                [
                    rustflow_bin, "collect",
                    "--input", f"netflow://127.0.0.1:{collector.address[1]}",
                    "--metrics-host", "127.0.0.1",
                    "--metrics-port", str(collector.metrics_port), *args,
                ],
                stdout=output, stderr=subprocess.PIPE,
            )  # fmt: skip
        try:
            wait_for(
                lambda: counters(collector.metrics_port) is not None,
                "the collector to listen",
            )
            yield collector
        finally:
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=10)
            collector.log = stderr.decode()
        assert process.returncode == 0, collector.log

    return run


@pytest.fixture
def exporter():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as exporter:
        yield exporter


def test_the_first_reason_is_logged_and_the_rest_counted(listening, exporter):
    with listening("--format", "common") as collector:
        for payload in BAD * 10:
            exporter.sendto(payload, collector.address)
        wait_for(
            lambda: (
                counters(collector.metrics_port).get("packets_received_total")
                == len(BAD) * 10
            ),
            "the datagrams to be counted",
        )
        totals = counters(collector.metrics_port)

    assert totals["unknown_version_total"] == 20
    assert totals["parse_errors_total"] == 10
    name = "127.0.0.1:{}".format(collector.address[1])
    sender = "127.0.0.1:{}".format(exporter.getsockname()[1])
    assert (
        f"Failed to decode a datagram from {sender} ({name}): "
        "the datagram is too short to hold a version"
    ) in collector.log
    assert f"Failed to decode 29 more datagrams ({name})" in collector.log
    assert collector.log.count("Failed to decode") == 2


@pytest.mark.parametrize("output_format", ["raw", "common"])
def test_bad_datagrams_do_not_hold_the_output_back(listening, exporter, output_format):
    """They arrive faster than the collector's idle timeout, so it is never
    idle."""
    sets = [
        ipfix.templates(ipfix.template(256, [(8, 4)])),
        ipfix.Pair(b"\x01\x00\x00\x08" + bytes([192, 0, 2, 1]), None),
    ]
    good = ipfix.message(sets, sequence_number=0)[0].payload
    with listening("--format", output_format, "--serialization", "ndjson") as collector:
        exporter.sendto(good, collector.address)
        deadline = time.monotonic() + 5
        while not collector.output.stat().st_size:
            assert time.monotonic() < deadline, "held back"
            exporter.sendto(BAD[2], collector.address)
            time.sleep(0.01)


@pytest.mark.skipif(sys.platform != "linux", reason="reads Linux's own limit")
def test_a_receive_buffer_the_system_limits(listening):
    limit = int(RMEM_MAX.read_text())
    with listening("--recv-buffer", str(limit)) as collector:
        pass
    assert f"(receive buffer {limit} bytes)" in collector.log
    assert "Receive buffer limited" not in collector.log

    # Linux reports twice what it grants, which is more than this.
    asked = limit * 3 // 2
    with listening("--recv-buffer", str(asked)) as collector:
        pass
    assert f"Receive buffer limited to {limit} bytes by the system" in collector.log


def test_metrics_are_served_whatever_the_query(listening):
    with listening() as collector:
        url = f"http://127.0.0.1:{collector.metrics_port}/metrics?job=rustflow"
        with urllib.request.urlopen(url, timeout=5) as response:
            assert response.status == 200
