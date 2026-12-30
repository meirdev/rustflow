"""`--interval` and `--output`: which files there are in the end, and what is
said of a path that cannot be written."""

import os
import signal
import subprocess
import time

import pytest


@pytest.fixture
def run(rustflow_bin, pcap_dir):
    def run(capture: str, output, *args: str):
        return subprocess.run(
            [
                rustflow_bin, "collect", "--output", output,
                "--input", f"netflow+pcap://{pcap_dir / capture}",
                "--format", "common", *args,
            ],
            capture_output=True, text=True, timeout=10,
        )  # fmt: skip

    return run


@pytest.mark.parametrize("serialization", ["ndjson", "csv", "parquet"])
def test_without_flows_there_is_no_file_and_no_command(run, tmp_path, serialization):
    output, heard = tmp_path / "out", tmp_path / "heard"
    heard.mkdir()
    args = ["-s", serialization, "--interval", "1h", "--exec", f"touch {heard}/%t"]

    # An sFlow capture has no NetFlow in it.
    result = run("sflow_v5_sanity.pcap", output, *args)
    assert result.returncode == 0, result.stderr
    assert list(output.iterdir()) == []
    assert list(heard.iterdir()) == []

    result = run("ipfix_sanity.pcap", output, *args)
    assert result.returncode == 0, result.stderr
    [file] = output.iterdir()
    assert file.stat().st_size > 0
    assert len(list(heard.iterdir())) == 1


def test_a_path_that_cannot_be_written_is_named(run, tmp_path):
    directory, file = tmp_path / "directory", tmp_path / "file"
    directory.mkdir()
    file.touch()

    for output, args in [(directory, []), (file, ["--interval", "1h"])]:
        result = run("ipfix_sanity.pcap", output, *args)
        assert result.returncode != 0
        assert f"cannot create {output}: " in result.stderr


def test_ctrl_c_leaves_a_running_command_to_finish(rustflow_bin, pcap_dir, tmp_path):
    started, go, done = (tmp_path / name for name in ("started", "go", "done"))
    script = tmp_path / "upload.sh"
    script.write_text(
        f"touch {started}\nuntil [ -e {go} ]; do sleep 0.02; done\ntouch {done}\n"
    )
    log = tmp_path / "log"

    def wait_until(condition):
        deadline = time.monotonic() + 10
        while not condition():
            assert time.monotonic() < deadline, log.read_text()
            time.sleep(0.02)

    with log.open("wb") as stderr:
        process = subprocess.Popen(
            [
                rustflow_bin, "collect", "--output", tmp_path / "out",
                "--input", f"netflow+pcap://{pcap_dir / 'ipfix_sanity.pcap'}",
                "--format", "common", "--interval", "1h", "--exec", f"sh {script} %f",
            ],
            stderr=stderr, start_new_session=True,
        )  # fmt: skip
    try:
        wait_until(started.exists)
        # As a terminal sends it, to the collector's whole process group.
        os.killpg(process.pid, signal.SIGINT)
        wait_until(lambda: "-x commands to finish, 1 left" in log.read_text())
        assert process.poll() is None
        go.touch()
        assert process.wait(timeout=10) == 0, log.read_text()
    finally:
        go.touch()
        process.kill()
        process.wait()
    assert done.exists()
