"""An output that cannot be written: when the collector gives up, when it
tries again, and what it says of it."""

import ipaddress
import json
import resource
import signal
import socket
import subprocess
import time

import pyarrow as pa
import pytest

from packets import ipfix
from packets.wire import Datagram, u16, write_pcap
from test_fields import common_flow_class, csv_rows, ndjson_rows, protobuf_rows
from test_per_port import counters, free_port, wait_for


def message(flows: int = 1, last_octet: int = 1) -> bytes:
    """An IPFIX message with its template, and flows from 192.0.2.x."""
    records = bytes([192, 0, 2, last_octet]) * flows
    data = u16(256) + u16(4 + len(records)) + records
    sets = [ipfix.templates(ipfix.template(256, [(8, 4)])), ipfix.Pair(data, None)]
    return ipfix.message(sets, sequence_number=0)[0].payload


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

    def send(self, payload: bytes) -> None:
        self.socket.sendto(payload, ("127.0.0.1", self.port))

    def send_until(self, condition, what: str, payload: bytes = message()) -> None:
        def sent():
            self.send(payload)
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


def sources(serialization: str, output: bytes, directory) -> list[str]:
    """The source address of each flow of an output."""
    match serialization:
        case "ndjson":
            return [row["src_addr"] for row in ndjson_rows(output)]
        case "csv":
            return [row["src_addr"] for row in csv_rows(output)]
        case "protobuf":
            flows = protobuf_rows(common_flow_class(directory), output)
            return [str(ipaddress.ip_address(flow["src_addr"])) for flow in flows]
        case "arrow-ipc":
            return pa.ipc.open_stream(output).read_all()["src_addr"].to_pylist()


@pytest.mark.parametrize("serialization", ["ndjson", "csv", "protobuf", "arrow-ipc"])
@pytest.mark.parametrize("flows", [1, 300], ids=["trickle", "flood"])
def test_an_output_continues_where_a_failed_write_stopped(
    start, tmp_path, serialization, flows
):
    def limit_files():
        resource.setrlimit(resource.RLIMIT_FSIZE, (4096, resource.RLIM_INFINITY))

    output = tmp_path / "out"
    # Python ignores SIGXFSZ, and with `restore_signals=False` so does the
    # collector: writing beyond the limit is an error, as on a full disk.
    collector = start(
        "-f", "common", "-s", serialization, "-o", output,
        preexec_fn=limit_files, restore_signals=False,
    )  # fmt: skip

    # A flood fills the buffer, and then each datagram is an error of its own.
    errors = 3 if flows == 1 else 30
    collector.send_until(
        lambda: collector.metric("output_write_errors_total") >= errors,
        "writes to fail",
        message(flows),
    )
    written = collector.metric("output_bytes_total")
    unlimited = (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
    resource.prlimit(collector.process.pid, resource.RLIMIT_FSIZE, unlimited)
    wait_for(
        lambda: collector.metric("output_bytes_total") > written, "bytes to be written"
    )
    # The recovery is seen at the write or flush after it.
    time.sleep(0.3)
    collector.send(message(last_octet=9))
    time.sleep(0.3)
    received = collector.metric("output_flows_total")
    collector.process.send_signal(signal.SIGTERM)
    _, stderr = collector.process.communicate(timeout=10)

    log = stderr.decode()
    assert log.count("failed: ") == 1, log
    assert log.count("recovered") == 1, log
    read = sources(serialization, output.read_bytes(), tmp_path)
    assert read[-1] == "192.0.2.9"
    if flows == 1:
        assert len(read) == received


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
    write_pcap(capture, [Datagram(message())] * 5)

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
