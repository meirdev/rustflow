"""`--fields` and `--extra-field`, end to end on the fixture captures.

`--fields` is checked against the full output of the same capture: what it
writes must be that output with the other columns left out. `--extra-field`
is checked against the raw output, which holds every element of every data
record as the exporter sent it.
"""

import csv
import io
import json
import re
import socket
import subprocess
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, proto
from grpc_tools import protoc

from conftest import REPO_DIR
from packets import ipfix
from packets.values import F32, F64, HEX, IP, MAC, STR, S, U
from packets.wire import Pair, u32, write_pcap

# pcap name -> input protocol
PCAPS = {
    "netflow_v5": "netflow",
    "netflow_v9": "netflow",
    "ipfix": "netflow",
    "sflow_v5": "sflow",
}
SERIALIZATIONS = ["ndjson", "csv", "protobuf", "parquet"]

# Listed out of the order the columns are written in.
SELECTED = ["dst_addr", "bytes", "flow_type", "in_if", "src_addr", "next_hop"]

# Elements the IPFIX and NetFlow v9 fixtures send and the flow has no
# field for, by name, by ID and with a protobuf field number, and one that
# only the IPv4 records have.
EXTRA_FIELDS = [
    "--extra-field", "end_reason=flowEndReason",
    "--extra-field", "ip_version=60",
    "--extra-field", "start_ms=flowStartMilliseconds",
    "--extra-field", "v4_src=sourceIPv4Address@1005",
]  # fmt: skip


PROTO = REPO_DIR / "crates/rustflow_collect/proto/rustflow.proto"


def common_flow_class(directory: Path, added: list[str] | None = None):
    """The class of `CommonFlow` in `rustflow.proto`, compiled in
    `directory`, with the lines of `added` in it as the collector logs
    them for the fields it adds."""
    source = PROTO.read_text().rstrip().removesuffix("}")
    source += "".join(f"  {line}\n" for line in added or []) + "}\n"
    (directory / "rustflow.proto").write_text(source)
    compiled = directory / "rustflow.desc"
    arguments = [f"-I{directory}", f"--descriptor_set_out={compiled}", "rustflow.proto"]
    assert protoc.main(["protoc", *arguments]) == 0
    # A pool of its own: each test compiles the schema with its own fields.
    pool = descriptor_pool.DescriptorPool()
    files = descriptor_pb2.FileDescriptorSet.FromString(compiled.read_bytes())
    for file in files.file:
        pool.Add(file)
    return message_factory.GetMessageClass(
        pool.FindMessageTypeByName("rustflow.CommonFlow")
    )


def protobuf_rows(message_class, data: bytes) -> list[dict]:
    """The length-delimited messages of `data`, each as the values of the
    fields it has, by name."""
    stream = io.BytesIO(data)
    rows = []
    while stream.tell() < len(data):
        message = proto.parse_length_prefixed(message_class, stream)
        rows.append({field.name: value for field, value in message.ListFields()})
    return rows


def csv_rows(out: bytes) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(out.decode())))


def ndjson_rows(out: bytes) -> list[dict]:
    return [json.loads(line) for line in out.splitlines()]


def raw_records(out: bytes) -> list[dict]:
    """The data records of a raw output, in order."""
    records = []
    for packet in ndjson_rows(out):
        packet = packet["packet"]
        for a_set in packet.get("sets") or packet.get("flow_sets") or []:
            if a_set["type"] == "data":
                records += a_set["records"]
    return records


@pytest.fixture
def common(collect, pcap_dir, tmp_path):
    """Replays a fixture capture in the common format and returns the
    output: the bytes, or for Parquet the table."""

    def run(name: str, serialization: str, *args: str):
        pcap = pcap_dir / f"{name}_sanity.pcap"
        args = ("--format", "common", "--serialization", serialization, *args)
        if serialization != "parquet":
            return collect(pcap, PCAPS[name], *args)
        output = tmp_path / f"{len(list(tmp_path.iterdir()))}.parquet"
        collect(pcap, PCAPS[name], *args, output=output)
        return pq.read_table(output)

    return run


@pytest.mark.parametrize("serialization", SERIALIZATIONS)
@pytest.mark.parametrize("name", PCAPS)
def test_fields_writes_only_the_listed_columns(common, tmp_path, name, serialization):
    full = common(name, serialization)
    selected = common(name, serialization, "--fields", ",".join(SELECTED))

    if serialization == "ndjson":
        full, selected = ndjson_rows(full), ndjson_rows(selected)
        assert any(selected)
        for row, full_row in zip(selected, full, strict=True):
            kept = {key: value for key, value in full_row.items() if key in SELECTED}
            assert list(row.items()) == list(kept.items())
    elif serialization == "csv":
        full, selected = csv_rows(full), csv_rows(selected)
        columns = [column for column in full[0] if column in SELECTED]
        assert len(columns) == len(SELECTED)
        assert [list(row.items()) for row in selected] == [
            [(column, row[column]) for column in columns] for row in full
        ]
    elif serialization == "parquet":
        columns = [column for column in full.schema.names if column in SELECTED]
        assert len(columns) == len(SELECTED)
        assert selected.schema.names == columns
        assert selected.equals(full.select(columns))
    else:
        common_flow = common_flow_class(tmp_path)
        full = protobuf_rows(common_flow, full)
        selected = protobuf_rows(common_flow, selected)
        assert any(selected)
        assert selected == [
            {field: value for field, value in row.items() if field in SELECTED}
            for row in full
        ]


def test_a_single_csv_column_has_a_row_for_each_flow(common):
    full = [row["src_mac"] for row in csv_rows(common("ipfix", "csv"))]
    selected = csv_rows(common("ipfix", "csv", "--fields", "src_mac"))
    assert "" in full
    assert [row["src_mac"] for row in selected] == full


@pytest.mark.parametrize("name", ["ipfix", "netflow_v9"])
def test_an_extra_field_has_the_value_of_its_element_in_each_record(
    collect, common, pcap_dir, name
):
    raw = collect(pcap_dir / f"{name}_sanity.pcap", "netflow", "--format", "raw")
    records = raw_records(raw)
    flows = ndjson_rows(common(name, "ndjson", *EXTRA_FIELDS))

    assert {record.get("ipVersion") for record in records} == {4, None}
    for flow, record in zip(flows, records, strict=True):
        assert flow.get("end_reason") == record.get("flowEndReason")
        assert flow.get("ip_version") == record.get("ipVersion")
        assert flow.get("v4_src") == record.get("sourceIPv4Address")
        if "flowStartMilliseconds" in record:
            # The flow's own start time is read from the same element.
            assert flow["start_ms"] == flow["time_flow_start_ns"]
        else:
            assert "start_ms" not in flow
    # Extra fields add to the flow's fields and change none of them.
    added = {"end_reason", "ip_version", "start_ms", "v4_src"}
    assert [
        {key: value for key, value in flow.items() if key not in added}
        for flow in flows
    ] == ndjson_rows(common(name, "ndjson"))


def test_an_extra_field_is_found_among_the_common_properties(collect):
    pcap = REPO_DIR / "tests/fixtures" / "conformance/ipfix/rfc5473_a1_per_flow.pcap"
    flows = ndjson_rows(
        collect(
            pcap, "netflow", "-f", "common",
            "--extra-field", "port=destinationTransportPort",
            "--extra-field", "set=commonPropertiesId",
            "--extra-field", "packets_sent=packetDeltaCount",
        )
    )  # fmt: skip
    assert [(f["port"], f["set"], f["packets_sent"]) for f in flows] == [
        (80, 101, 30),
        (80, 101, 50),
        (1932, 102, 60),
        (80, 101, 40),
        (80, 101, 60),
        (1932, 102, 54),
    ]


def test_an_extra_field_leaves_out_a_string_that_is_not_utf8(collect):
    """RFC 7011 section 6.1.6 has a collector ignore such a value."""
    pcap = REPO_DIR / "tests/fixtures/conformance/ipfix/s6_1_6_ill_formed_utf8.pcap"
    flows = ndjson_rows(
        collect(
            pcap, "netflow", "-f", "common",
            "--extra-field", "name=interfaceName",
            "--extra-field", "description=interfaceDescription",
        )
    )  # fmt: skip
    assert [(f.get("name"), f.get("description")) for f in flows] == [
        (None, None),
        ("eth1", "café → 東京"),
        ("eth2", None),
    ]


@pytest.mark.parametrize("serialization", ["ndjson", "csv"])
def test_a_string_reads_back_from_the_text_serializations(collect, serialization):
    pcap = (
        REPO_DIR / "tests/fixtures/conformance/ipfix/rfc7373_4_7_string_escaping.pcap"
    )
    records = raw_records(collect(pcap, "netflow", "--format", "raw"))
    sent = [record["interfaceName"] for record in records]
    assert 'comma, "quotes" and\na line feed' in sent

    out = collect(
        pcap, "netflow", "--format", "common", "--serialization", serialization,
        "--extra-field", "name=interfaceName",
    )  # fmt: skip
    flows = csv_rows(out) if serialization == "csv" else ndjson_rows(out)
    assert [flow.get("name", "") for flow in flows] == sent


def test_extra_fields_are_columns_after_the_flow_fields(common):
    flow_fields = list(csv_rows(common("ipfix", "csv"))[0])
    names = ["end_reason", "ip_version", "start_ms", "v4_src"]
    expected = ndjson_rows(common("ipfix", "ndjson", *EXTRA_FIELDS))

    rows = csv_rows(common("ipfix", "csv", *EXTRA_FIELDS))
    assert list(rows[0]) == flow_fields + names
    assert [[row[name] for name in names] for row in rows] == [
        [str(flow.get(name, "")) for name in names] for flow in expected
    ]

    table = common("ipfix", "parquet", *EXTRA_FIELDS)
    assert table.schema.names == flow_fields + names
    assert [table.schema.field(name).type for name in names] == [
        pa.uint64(),
        pa.uint64(),
        pa.timestamp("ns", tz="UTC"),
        pa.string(),
    ]
    assert table.column("ip_version").to_pylist() == [
        flow.get("ip_version") for flow in expected
    ]
    assert table.column("v4_src").to_pylist() == [
        flow.get("v4_src") for flow in expected
    ]
    assert table.column("start_ms").cast(pa.int64()).to_pylist() == [
        flow.get("start_ms") for flow in expected
    ]


def test_extra_fields_have_protobuf_numbers_from_1000(rustflow_bin, pcap_dir, tmp_path):
    result = subprocess.run(
        [
            rustflow_bin, "collect",
            "--input", f"netflow+pcap://{pcap_dir / 'ipfix_sanity.pcap'}",
            "--format", "common", "--serialization", "protobuf",
            *EXTRA_FIELDS,
        ],
        capture_output=True, check=True, timeout=30,
    )  # fmt: skip
    expected = ndjson_rows(
        subprocess.run(
            [
                rustflow_bin, "collect",
                "--input", f"netflow+pcap://{pcap_dir / 'ipfix_sanity.pcap'}",
                "--format", "common", *EXTRA_FIELDS,
            ],
            capture_output=True, check=True, timeout=30,
        ).stdout
    )  # fmt: skip

    # The number given, or else the next free one; the collector says
    # what to add to the schema.
    log = result.stderr.decode()
    added = re.findall(r"Add to CommonFlow in rustflow.proto: (.*)", log)
    assert added == [
        "optional uint64 end_reason = 1000;",
        "optional uint64 ip_version = 1001;",
        "optional int64 start_ms = 1002;",
        "optional bytes v4_src = 1005;",
    ]

    # With those lines in the schema, a reader has the fields.
    rows = protobuf_rows(common_flow_class(tmp_path, added), result.stdout)
    for row, flow in zip(rows, expected, strict=True):
        assert row.get("end_reason") == flow.get("end_reason")
        assert row.get("ip_version") == flow.get("ip_version")
        assert row.get("start_ms") == flow.get("start_ms")
        address = flow.get("v4_src")
        assert row.get("v4_src") == (address and socket.inet_aton(address))
        assert row["bytes"] == flow["bytes"]


def test_fields_can_list_extra_and_enrichment_fields(common, enrich_args):
    args = [*EXTRA_FIELDS, *enrich_args]
    full = csv_rows(common("ipfix", "csv", *args))
    # They keep their place: the flow's fields, the extra fields, then the
    # enrichment's.
    columns = ["src_addr", "ip_version", "v4_src", "src_country"]
    listed = "src_country,v4_src,src_addr,ip_version"

    selected = csv_rows(common("ipfix", "csv", *args, "--fields", listed))
    assert [list(row.items()) for row in selected] == [
        [(column, row[column]) for column in columns] for row in full
    ]
    assert any(row["ip_version"] and row["src_country"] for row in selected)

    table = common("ipfix", "parquet", *args, "--fields", listed)
    assert table.schema.names == columns

    for flow, row in zip(
        ndjson_rows(common("ipfix", "ndjson", *args, "--fields", listed)),
        full,
        strict=True,
    ):
        assert {key: str(value) for key, value in flow.items()} == {
            column: row[column] for column in columns if row[column]
        }


@pytest.mark.parametrize("name", ["netflow_v5", "sflow_v5"])
def test_a_protocol_without_elements_leaves_extra_fields_empty(common, name):
    rows = csv_rows(common(name, "csv", *EXTRA_FIELDS))
    assert rows
    assert all(row["end_reason"] == "" and row["v4_src"] == "" for row in rows)

    assert ndjson_rows(common(name, "ndjson", *EXTRA_FIELDS)) == ndjson_rows(
        common(name, "ndjson")
    )


@pytest.mark.parametrize(
    "args,message",
    [
        (["--format", "common", "--fields", "bytes,nope"], "Unknown field 'nope'"),
        (
            ["--format", "common", "--fields", "bytes,bytes"],
            "Field 'bytes' is selected twice",
        ),
        (
            ["--format", "common", "--extra-field", "x=noSuchElement"],
            "cannot look up element 'noSuchElement'",
        ),
        (
            ["--format", "common", "--extra-field", "x=basicList"],
            "cannot be a column",
        ),
        (
            ["--format", "common", "--extra-field", "bytes=ipVersion"],
            "already the name of a field",
        ),
        (
            [
                "--format",
                "common",
                "--extra-field",
                "a=ipVersion",
                "--extra-field",
                "a=60",
            ],
            "already the name of a field",
        ),
        (
            ["--format", "common", "--extra-field", "vrf"],
            "expected NAME=ELEMENT[@NUMBER]",
        ),
        (
            ["--format", "common", "--extra-field", "a=ipVersion@7"],
            "number 7 is not between 1000",
        ),
        (["--format", "raw", "--fields", "bytes"], "--fields requires --format common"),
        (
            ["--format", "raw", "--extra-field", "a=ipVersion"],
            "--extra-field requires --format common",
        ),
    ],
    ids=[
        "unknown-field",
        "field-twice",
        "unknown-element",
        "element-without-a-column-form",
        "name-of-a-flow-field",
        "name-twice",
        "no-element",
        "number-of-a-flow-field",
        "fields-with-raw",
        "extra-field-with-raw",
    ],
)
def test_bad_fields_stop_the_collector(rustflow_bin, pcap_dir, tmp_path, args, message):
    output: Path = tmp_path / "out"
    result = subprocess.run(
        [
            rustflow_bin, "collect",
            "--input", f"netflow+pcap://{pcap_dir / 'ipfix_sanity.pcap'}",
            "--output", output,
            *args,
        ],
        capture_output=True, check=False, timeout=30,
    )  # fmt: skip
    assert result.returncode != 0
    assert message in result.stderr.decode()
    assert not output.exists()


def test_ie_mapping_takes_every_abstract_data_type(collect, tmp_path):
    """RFC 7012 section 3.1: an element of enterprise 32473 for each type,
    sent at the ends of the type's range, is read by the type its mapping
    names. The three list types (RFC 6313) are named and not sent."""
    seconds = 951_782_400
    types = [
        ("unsigned8", 1, U(0, 1), U(2**8 - 1, 1)),
        ("unsigned16", 2, U(0, 2), U(2**16 - 1, 2)),
        ("unsigned32", 4, U(0, 4), U(2**32 - 1, 4)),
        ("unsigned64", 8, U(0, 8), U(2**64 - 1, 8)),
        ("signed8", 1, S(-(2**7), 1), S(2**7 - 1, 1)),
        ("signed16", 2, S(-(2**15), 2), S(2**15 - 1, 2)),
        ("signed32", 4, S(-(2**31), 4), S(2**31 - 1, 4)),
        ("signed64", 8, S(-(2**63), 8), S(2**63 - 1, 8)),
        ("float32", 4, F32(-0.5), F32(1.5)),
        ("float64", 8, F64(-2.5), F64(1e300)),
        ("boolean", 1, Pair(b"\x02", False), Pair(b"\x01", True)),
        ("macAddress", 6, MAC("00:00:00:00:00:00"), MAC("ff:ff:ff:ff:ff:ff")),
        ("octetArray", 3, HEX("000000"), HEX("00ff10")),
        ("string", 6, STR("abcdef"), STR("na\u00efve")),
        (
            "dateTimeSeconds",
            4,
            Pair(u32(0), "1970-01-01T00:00:00"),
            Pair(u32(seconds), "2000-02-29T00:00:00"),
        ),
        (
            "dateTimeMilliseconds",
            8,
            Pair(bytes(8), "1970-01-01T00:00:00.000"),
            Pair((seconds * 1000 + 999).to_bytes(8, "big"), "2000-02-29T00:00:00.999"),
        ),
        (
            "dateTimeMicroseconds",
            8,
            ipfix.ntp(0, 0, "1970-01-01T00:00:00.000000"),
            ipfix.ntp(seconds, 0xC000_0000, "2000-02-29T00:00:00.750000"),
        ),
        (
            "dateTimeNanoseconds",
            8,
            ipfix.ntp(0, 0, "1970-01-01T00:00:00.000000000"),
            ipfix.ntp(seconds, 0x2000_0000, "2000-02-29T00:00:00.125000000"),
        ),
        ("ipv4Address", 4, IP("0.0.0.0"), IP("255.255.255.255")),
        ("ipv6Address", 16, IP("::"), IP("2001:db8::1")),
    ]
    lists = ["basicList", "subTemplateList", "subTemplateMultiList"]
    mapping = tmp_path / "mapping.csv"
    mapping.write_text(
        "id,enterprise_number,name,data_type\n"
        + "".join(
            f"{i},{ipfix.PEN},example{i},{data_type}\n"
            for i, data_type in enumerate([t[0] for t in types] + lists, 1)
        )
    )
    specs = [(i, length, ipfix.PEN) for i, (_, length, _, _) in enumerate(types, 1)]
    rows = [[low for *_, low, _ in types], [high for *_, high in types]]
    datagram, expected = ipfix.message(
        [
            ipfix.templates(ipfix.template(256, specs)),
            ipfix.data(256, ipfix.names(specs), rows),
        ]
    )
    pcap = tmp_path / "capture.pcap"
    write_pcap(pcap, [datagram])

    def records(*args: str) -> list[dict]:
        return raw_records(collect(pcap, "netflow", "--format", "raw", *args))

    assert records("--ie-mapping", mapping) == expected["packet"]["sets"][1]["records"]
    # Without the mapping the elements have no type and keep their octets.
    assert records() == [
        {name: value.wire.hex() for name, value in zip(ipfix.names(specs), row)}
        for row in rows
    ]


def test_a_name_of_several_elements_needs_an_id(rustflow_bin, pcap_dir, tmp_path):
    mapping = tmp_path / "mapping.csv"
    mapping.write_text(
        "id,enterprise_number,name,data_type\n1,9,octetDeltaCount,string\n"
    )

    def extra(element: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                rustflow_bin, "collect",
                "--input", f"netflow+pcap://{pcap_dir / 'ipfix_sanity.pcap'}",
                "--ie-mapping", mapping,
                "--format", "common",
                "--fields", "bytes,x",
                "--extra-field", f"x={element}",
            ],
            capture_output=True, check=False, timeout=30,
        )  # fmt: skip

    by_name = extra("octetDeltaCount")
    assert by_name.returncode != 0
    assert "elements 1 and 9/1 both have that name" in by_name.stderr.decode()

    rows = ndjson_rows(extra("1").stdout)
    assert rows
    assert all(row["x"] == row["bytes"] for row in rows)
    assert ndjson_rows(extra("9/1").stdout) == [{"bytes": row["bytes"]} for row in rows]
