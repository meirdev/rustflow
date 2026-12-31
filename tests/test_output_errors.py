"""An output that cannot be written: when the collector gives up, when it
tries again, and what it says of it."""

import json
import resource
import signal
import socket
import subprocess
import time

import pytest

from packets import ipfix
from packets.wire import write_pcap
from test_per_port import counters, free_port, wait_for

MESSAGE, _ = ipfix.message(
    [
        ipfix.templates(ipfix.template(256, [(8, 4)])),
        ipfix.Pair(b"\x01\x00\x00\x08" + bytes([192, 0, 2, 1]), None),
    ],
    sequence_number=0,
)


class Collector:
    def __init__(self, rustflow_bin, *args, **kwargs):
        self.port = free_port(socket.SOCK_DGRAM)
        self.metrics_port = free_port(socket.SOCK_STREAM)
        self.process = subprocess.Popen(
            [
                rustflow_bin, "collect", "--input", f"netflow://127.0.0.1:{self.port}",
                "--metrics-host", "127.0.0.1", "--metrics-port", str(self.metrics_port),
                *args,
            ],
            stderr=subprocess.PIPE, **kwargs,
        )  # fmt: skip
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        wait_for(lambda: counters(self.metrics_port) is not None, "it to listen")

    def send_until(self, condition, what: str) -> None:
        def sent():
            self.socket.sendto(MESSAGE.payload, ("127.0.0.1", self.port))
            return condition()

        wait_for(sent, what)

    def metric(self, name: str) -> float:
        return counters(self.metrics_port)[name]


@pytest.fixture
def start(rustflow_bin):
    collectors = []

    def start(*args, **kwargs) -> Collector:
        collectors.append(Collector(rustflow_bin, *args, **kwargs))
        return collectors[-1]

    yield start
    for collector in collectors:
        collector.process.kill()
        collector.process.communicate()
        collector.socket.close()


@pytest.mark.parametrize(
    "args",
    [["-f", "raw"], ["-f", "common", "-s", "csv"], ["-f", "common", "-s", "arrow-ipc"]],
    ids=["raw", "csv", "arrow-ipc"],
)
def test_the_collector_stops_when_nobody_reads_its_stdout(start, args):
    collector = start(*args, stdout=subprocess.PIPE)
    collector.process.stdout.close()
    collector.send_until(lambda: collector.process.poll() is not None, "it to stop")
    log = collector.process.stderr.read().decode()
    assert collector.process.returncode == 1, log
    assert "stdout was closed by its reader" in log


@pytest.mark.parametrize("serialization", ["ndjson", "arrow-ipc"])
def test_a_write_has_recovered_only_once_bytes_are_written(
    start, tmp_path, serialization
):
    def limit_files():
        resource.setrlimit(resource.RLIMIT_FSIZE, (16384, resource.RLIM_INFINITY))

    # Python ignores SIGXFSZ, and with `restore_signals=False` so does the
    # collector: writing beyond the limit is an error, as on a full disk.
    collector = start(
        "-f", "common", "-s", serialization, "-o", tmp_path / "out",
        preexec_fn=limit_files, restore_signals=False,
    )  # fmt: skip
    for _ in range(2):
        failures = collector.metric("output_write_errors_total")
        collector.send_until(
            lambda: collector.metric("output_write_errors_total") > failures,
            "writes to fail",
        )
        # A flush with nothing to write succeeds, and recovers nothing.
        time.sleep(0.6)
    written = collector.metric("output_bytes_total")

    unlimited = (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
    resource.prlimit(collector.process.pid, resource.RLIMIT_FSIZE, unlimited)
    collector.send_until(
        lambda: collector.metric("output_bytes_total") > written, "bytes to be written"
    )
    # The recovery is seen at the write or flush after it.
    time.sleep(0.6)
    collector.process.send_signal(signal.SIGTERM)
    _, stderr = collector.process.communicate(timeout=10)
    log = stderr.decode()
    assert log.count("failed: ") == 1, log
    assert log.count("recovered") == 1, log


def test_alerts_are_delivered_though_the_output_fails(rustflow_bin, tmp_path):
    names = [f"rule-{number}" for number in range(10)]
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "defaults: { window: 1s, raise: 1s }\nrules:\n"
        + "".join(
            f"  - {{ name: {name}, threshold: {{ fps: 1 }} }}\n" for name in names
        )
    )
    # Slower than the output, whose error must wait for it.
    heard = tmp_path / "heard"
    command = tmp_path / "alert.sh"
    command.write_text(f"sleep 0.1\ncat >> {heard}\n")
    capture = tmp_path / "flows.pcap"
    write_pcap(capture, [MESSAGE] * 5)

    result = subprocess.run(
        [
            rustflow_bin, "collect", "--input", f"netflow+pcap://{capture}",
            "-f", "common", "-o", "/dev/full",
            "--detect", rules, "--alert-exec", f"sh {command}",
        ],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    alerts = [json.loads(line) for line in heard.read_text().splitlines()]
    raised = [alert["rule"] for alert in alerts if alert["event"] == "raised"]
    assert sorted(raised) == names
    assert result.returncode == 1
    assert "Failed to write the output" in result.stderr
