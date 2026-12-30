"""Command lines the collector refuses, and what it says of them."""

import signal
import subprocess
import time

import pytest

ENRICH = "type=exact,source=x.csv,key_column=a,fields=proto@b:c"
COMMON = ["--format", "common"]
ROTATED = ["--interval", "1h", "--expire", "1h"]
ADDRESS = "expected :PORT, IPv4:PORT or [IPv6]:PORT"


@pytest.mark.parametrize(
    ("args", "message"),
    [
        pytest.param(
            ["--enrich", ENRICH],
            "--enrich requires --format common",
            id="enrichment_of_raw_packets",
        ),
        pytest.param(
            ["--interval", "1h", "--prefix", "../flows"],
            "expected the start of a file name, not a path",
            id="prefix_with_a_path",
        ),
        pytest.param(
            ["--recv-buffer", str(2**32)],
            "4294967296 is not in 0..=2147483647",
            id="receive_buffer_beyond_an_int",
        ),
        pytest.param(
            [*COMMON, "--extra-field", "v=70000"],
            "70000 is too large",
            id="element_id_too_large",
        ),
        pytest.param(
            [*COMMON, "-s", "protobuf", "--extra-field", "a b=ipVersion"],
            "Field 'a b': a protobuf field name is letters, digits and underscores",
            id="name_protobuf_does_not_allow",
        ),
        pytest.param(
            [*COMMON, "-s", "protobuf", "--extra-field", "2nd=ipVersion"],
            "Field '2nd': a protobuf field name",
            id="protobuf_name_that_starts_with_a_digit",
        ),
        pytest.param(
            [*ROTATED, "--exec", "/no/such/program %f"],
            "-x command /no/such/program was not found, or is not executable",
            id="command_that_is_not_there",
        ),
        pytest.param(
            [*ROTATED, "--expire-exec", "no-such-program"],
            "--expire-exec command no-such-program was not found",
            id="expire_command_that_is_not_there",
        ),
        pytest.param(
            [*ROTATED, "--exec", "touch %z"],
            "-x: unknown placeholder in '%z'",
            id="unknown_placeholder",
        ),
        # Without brackets, the end of an address passes for a port.
        *(
            pytest.param(["--input", f"sflow://{address}"], ADDRESS, id=address)
            for address in ["2001:db8::1:10", "::1:6343", "[[::1]]:6343", "[::1]", "[127.0.0.1]:1"]
        ),
    ],
)  # fmt: skip
def test_a_command_line_that_is_refused(
    rustflow_bin, pcap_dir, tmp_path, args, message
):
    output = tmp_path / "out"
    capture = f"netflow+pcap://{pcap_dir / 'ipfix_sanity.pcap'}"
    result = subprocess.run(
        [rustflow_bin, "collect", "--input", capture, "--output", output, *args],
        capture_output=True, timeout=30,
    )  # fmt: skip
    assert result.returncode != 0
    assert message in result.stderr.decode()
    assert not output.exists()


def test_any_name_will_do_where_there_is_no_protobuf(collect, pcap_dir):
    out = collect(
        pcap_dir / "ipfix_sanity.pcap", "netflow", *COMMON,
        "-s", "csv", "--extra-field", "a b=ipVersion", "--fields", "a b",
    )  # fmt: skip
    assert out.splitlines()[0] == b"a b"


def test_the_metrics_port_that_is_logged_is_the_one_it_got(rustflow_bin, tmp_path):
    log = tmp_path / "log"
    with log.open("wb") as stderr:
        process = subprocess.Popen(
            [
                rustflow_bin, "collect", "--input", "sflow://127.0.0.1:0",
                "--metrics-host", "127.0.0.1", "--metrics-port", "0",
            ],
            stderr=stderr,
        )  # fmt: skip
    try:
        deadline = time.monotonic() + 10
        while "Metrics server listening" not in log.read_text():
            assert time.monotonic() < deadline, log.read_text()
            time.sleep(0.02)
    finally:
        process.send_signal(signal.SIGTERM)
        process.wait(timeout=10)
    assert "http://127.0.0.1:" in log.read_text()
    assert "http://127.0.0.1:0/" not in log.read_text()
