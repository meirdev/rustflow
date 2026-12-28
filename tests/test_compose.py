"""The Docker Compose example, whose ClickHouse view names the columns of
the Parquet files by hand."""

import re

import pyarrow as pa
import pyarrow.parquet as pq

from conftest import REPO_DIR

VIEW = REPO_DIR / "compose/clickhouse/initdb/01-rustflow.sql"

CLICKHOUSE_TYPES = {
    pa.string(): "String",
    pa.uint8(): "UInt8",
    pa.uint16(): "UInt16",
    pa.uint32(): "UInt32",
    pa.uint64(): "UInt64",
    pa.timestamp("ns", tz="UTC"): "DateTime64(9, 'UTC')",
}


def clickhouse_type(field: pa.Field) -> str:
    name = CLICKHOUSE_TYPES[field.type]
    return f"Nullable({name})" if field.nullable else name


def test_the_view_has_the_columns_of_a_flow(collect, pcap_dir, tmp_path):
    output = tmp_path / "flows.parquet"
    collect(
        pcap_dir / "ipfix_sanity.pcap",
        "netflow",
        *("--format", "common", "--serialization", "parquet"),
        output=output,
    )
    flow = [
        f"{field.name} {clickhouse_type(field)}" for field in pq.read_schema(output)
    ]

    structure = re.search(r"Parquet,\s*'(.*)'\s*\)", VIEW.read_text(), re.DOTALL)
    view = structure[1].replace("''", "'").split(",\n")

    assert [column.strip() for column in view] == flow
