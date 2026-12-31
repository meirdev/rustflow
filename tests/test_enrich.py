"""`--enrich`: which lookup wins, what is said of a table with mistakes in it,
and when a table is loaded again."""

import json
import signal
import subprocess
from pathlib import Path

import pytest

from test_output_errors import Collector
from test_per_port import wait_for

# Two addresses of the flows in the capture.
SOURCE, DESTINATION = "192.0.2.1", "198.51.100.20"


@pytest.fixture
def enrich(rustflow_bin, pcap_dir):
    """Replays a capture with the lookups given, and returns the first flow
    and the log."""

    def run(*lookups: str, status: int = 0) -> tuple[dict, str]:
        pcap = pcap_dir / "netflow_v5_sanity.pcap"
        command = [rustflow_bin, "collect", "--input", f"netflow+pcap://{pcap}"]
        command += ["--format", "common"]
        for lookup in lookups:
            command += ["--enrich", lookup]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert result.returncode == status, result.stderr
        return json.loads((result.stdout or "{}").split("\n")[0]), result.stderr

    return run


@pytest.fixture
def table(tmp_path):
    def write(*lines: str) -> Path:
        path = tmp_path / "table.csv"
        path.write_text("".join(f"{line}\n" for line in lines))
        return path

    return write


def test_the_last_lookup_with_a_value_fills_the_field(enrich, table):
    path = table("ip,a,b", f"{SOURCE},source-a,source-b", f"{DESTINATION},dest-a,")
    exact = f"type=exact,source={path},key_column=ip,fields="

    for fields, expected in [
        ("src_addr@a:x;dst_addr@a:x", "dest-a"),
        ("src_addr@a:x;dst_addr@a:x;src_addr@b:x", "source-b"),
        ("src_addr@b:x;dst_addr@b:x", "source-b"),
    ]:
        flow, _ = enrich(exact + fields)
        assert flow["x"] == expected, fields

    flow, _ = enrich(f"{exact}src_addr@a:x", f"{exact}dst_addr@a:x")
    assert flow["x"] == "dest-a"


@pytest.mark.parametrize(
    "kind,keys",
    [
        ("exact", [SOURCE, "10.0.0.1", SOURCE, SOURCE]),
        # One network, written in two ways.
        ("prefix_lookup", ["192.0.2.0/24", "10.0.0.0/8", "192.0.2.7/24", "192.0.2.0/24"]),
    ],
)  # fmt: skip
def test_the_last_row_of_a_key_is_used_and_the_others_are_logged(
    enrich, table, kind, keys
):
    path = table("key,name", *(f"{key},row {i}" for i, key in enumerate(keys)))
    flow, log = enrich(
        f"type={kind},source={path},key_column=key,fields=src_addr@name:x"
    )
    assert flow["x"] == "row 3"
    assert (
        f"{path}: rows that replaced an earlier one with the same key: 2, "
        f"the first on line 4 ('{keys[2]}')"
    ) in log


@pytest.mark.parametrize(
    "lookup,row,message",
    [
        ("exact:ip:src_addr", "10.0.0,x", "line 3: '10.0.0' in column 'ip' is not an IP address"),
        ("exact:ip:proto", "tcp,x", "line 3: 'tcp' in column 'ip' is not an unsigned number"),
        ("exact:ip:proto", ",x", "line 3: empty key"),
        (
            "prefix_lookup:ip:src_addr", "10.0.0.1,x",
            "line 3: '10.0.0.1' in column 'ip' is not a prefix like 192.0.2.0/24",
        ),
        (
            "exact:ip+a:src_addr+proto", "10.0.0.1,x",
            "line 3: 'x' in column 'a' is not an unsigned number",
        ),
    ],
)  # fmt: skip
def test_a_bad_cell_is_reported_with_its_line_and_column(
    enrich, table, lookup, row, message
):
    kind, columns, keys = lookup.split(":")
    good = {"exact:ip:proto": "1,1", "exact:ip:src_addr": "1.1.1.1,1"}
    path = table(
        "ip,a",
        good.get(lookup, "1.1.1.1/32,1" if kind != "exact" else "1.1.1.1,1"),
        row,
    )
    fields = f"key_column={columns},fields={keys}@a:x"
    _, log = enrich(f"type={kind},source={path},{fields}", status=1)
    assert message in log


def test_a_bad_value_is_reported_with_its_line_and_column(enrich, table):
    path = table("ip,asn", "1.1.1.1,13335", "8.8.8.8,AS15169")
    _, log = enrich(
        f"type=exact,source={path},key_column=ip,fields=src_addr@asn:x:unsigned",
        status=1,
    )
    assert "line 3: 'AS15169' in column 'asn' is not an unsigned number" in log


def test_the_reason_a_table_did_not_load_is_given_once(enrich, tmp_path):
    path = tmp_path / "missing.csv"
    _, log = enrich(
        f"type=exact,source={path},key_column=ip,fields=src_addr@a:x", status=1
    )
    assert log.count(str(path)) == 1
    assert log.count("No such file") == 1


def u16(value: int) -> tuple[int, bytes]:
    return 5, value.to_bytes(2, "big")


def encode(value) -> bytes:
    """`value` in the data format of MaxMind databases. A number is given as
    its type and its bytes."""

    def control(number: int, size: int) -> bytes:
        assert size < 29
        return bytes([number << 5 | size] if number < 8 else [size, number - 7])

    match value:
        case str():
            return control(2, len(value)) + value.encode()
        case list():
            return control(11, len(value)) + b"".join(map(encode, value))
        case (kind, data):
            return control(kind, len(data)) + data
        case dict():
            items = (encode(k) + encode(v) for k, v in value.items())
            return control(7, len(value)) + b"".join(items)
    raise TypeError(value)


def mmdb(path: Path, record: dict) -> Path:
    """Writes a database that has `record` for every IPv4 address."""
    metadata = {
        "binary_format_major_version": u16(2),
        "binary_format_minor_version": u16(0),
        "build_epoch": (9, bytes(8)),
        "database_type": "Test",
        "description": {},
        "ip_version": u16(4),
        "languages": [],
        "node_count": (6, b"\x01"),
        "record_size": u16(24),
    }
    # One node, whose two halves lead to the start of the data.
    tree = (1 + 16).to_bytes(3, "big") * 2
    marker = b"\xab\xcd\xefMaxMind.com"
    path.write_bytes(tree + bytes(16) + encode(record) + marker + encode(metadata))
    return path


def test_a_maxmind_path_goes_through_arrays(enrich, tmp_path):
    subdivisions = [{"iso_code": "CA"}, {"iso_code": "ALA"}]
    path = mmdb(tmp_path / "city.mmdb", {"subdivisions": subdivisions})
    flow, log = enrich(
        f"type=prefix_lookup,source={path},fields=src_addr@"
        "subdivisions.0.iso_code:first|subdivisions.1.iso_code:second|"
        "subdivisions:all"
    )
    assert (flow["first"], flow["second"]) == ("CA", "ALA")
    assert json.loads(flow["all"]) == subdivisions
    assert "no record has" not in log


def test_a_maxmind_column_that_no_record_has_is_logged(enrich, tmp_path):
    path = mmdb(tmp_path / "country.mmdb", {"country": {"iso_code": "IL"}})
    flow, log = enrich(
        f"type=prefix_lookup,source={path},fields=src_addr@"
        "country.iso_code:country|country.isocode:typo|country.0:item"
    )
    assert flow["country"] == "IL"
    assert not {"typo", "item"} & set(flow)
    assert f"{path}: no record has a column 'country.isocode'" in log
    assert f"{path}: no record has a column 'country.0'" in log
    assert log.count("no record has") == 2


def test_ctrl_c_ends_a_command_that_loads_a_table(rustflow_bin, tmp_path):
    started, survived = tmp_path / "started", tmp_path / "survived"
    script = tmp_path / "slow.sh"
    script.write_text(f"#!/bin/sh\ntouch {started}\nsleep 3\ntouch {survived}\n")
    script.chmod(0o755)
    collector = subprocess.Popen(
        [
            rustflow_bin, "collect", "--input", "netflow://127.0.0.1:0",
            "--format", "common", "--enrich",
            f"type=exact,command={script},key_column=ip,fields=src_addr@a:x",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    wait_for(started.exists, "the command to start")
    collector.send_signal(signal.SIGINT)
    _, log = collector.communicate(timeout=2)
    assert collector.returncode == 0, log
    assert "Listening" not in log
    assert not survived.exists()


def plain(directory: Path, name: str, text: str) -> None:
    (directory / name).write_text(text)


def renamed(directory: Path, name: str, text: str) -> None:
    (directory / "staged").write_text(text)
    (directory / "staged").rename(directory / name)


@pytest.mark.parametrize("write", [plain, renamed])
def test_a_watched_file_is_loaded_again_when_it_changes(rustflow_bin, tmp_path, write):
    table = "ip,name\n1.1.1.1,one\n"
    write(tmp_path, "table.csv", table)
    lookup = f"type=exact,source={tmp_path}/table.csv,reload=watch"
    collector = Collector(
        rustflow_bin, "--format", "common", "--serialization", "discard",
        "--enrich", f"{lookup},key_column=ip,fields=src_addr@name:x",
    )  # fmt: skip
    try:
        assert collector.metric("enrichment_loaded_rows") == 1
        write(tmp_path, "table.csv", table + "2.2.2.2,two\n")
        wait_for(lambda: collector.metric("enrichment_loaded_rows") == 2, "a reload")
        assert collector.metric("enrichment_loads_total") == 2

        # A table that does not load leaves the one in use.
        write(tmp_path, "table.csv", table + "2.2.2,two\n3.3.3.3,three\n")
        failures = "enrichment_reload_failures_total"
        wait_for(lambda: collector.metric(failures) == 1, "a failure")
        assert collector.metric("enrichment_loaded_rows") == 2
    finally:
        collector.process.terminate()
        _, log = collector.process.communicate(timeout=10)
        collector.socket.close()
    assert b"line 3: '2.2.2' in column 'ip' is not an IP address; keeping" in log
