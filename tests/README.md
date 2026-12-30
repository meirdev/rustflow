# rustflow tests

End-to-end tests for the `rustflow` binary.

## Running

The tests need a built binary and [uv](https://docs.astral.sh/uv/).

```sh
cargo build --release          # from the repository root
cd tests
uv run pytest
```

The binary is looked up under `target/release/` then `target/debug/`.

Set `RUSTFLOW_BIN` to test another build:

```sh
RUSTFLOW_BIN=/path/to/rustflow uv run pytest
```

## Layout

```
packets/            writes NetFlow, IPFIX and sFlow packets, and captures of them
conformance/        the conformance cases, and what writes their captures
edge_cases/         what writes the edge-case captures
fixtures/
  pcap/             one capture per protocol: netflow_v5, netflow_v9, ipfix, sflow_v5
  snapshots/        expected output, <pcap>.<variant>.<ext>, and the flows of the conformance cases
  conformance/      one capture per section of the protocol specifications
  edge_cases/       captures of what an exporter does not decide, such as pcapng timestamps
  csv/              networks.csv (prefix lookup), protocols.csv (exact lookup)
  mmdb/             country.mmdb, asn.mmdb (small hand-built databases)
```

The captures are synthetic. They are shaped like real exporters, including
templates sent ahead of data for v9 and IPFIX, and use only documentation
address ranges.

A test that needs a packet of its own builds it with `packets/`: an encoder
for each protocol, `values.py` for the values of its records, and `wire.py`
for the capture file.

## Variants

Every pcap is run through nine variants:

| variant  | `--format` | `--serialization`              | snapshot extension |
| -------- | ---------- | ------------------------------ | ------------------ |
| raw      | raw        | ndjson                         | `.raw.ndjson`      |
| common   | common     | ndjson, csv, protobuf, parquet | `.common.<ext>`    |
| enriched | common     | ndjson, csv, protobuf, parquet | `.enriched.<ext>`  |

Protobuf snapshots have the `.pb` extension. Parquet is stored as
`.parquet.txt`: the Arrow schema followed by one JSON row per line, so a
failing diff is readable and the file is stable across Parquet writers.

The enriched variant adds four sources through `--enrich`, defined by the
`enrich_args` fixture in `conftest.py`:

- `mmdb/country.mmdb`: `src_country`, `dst_country`
- `mmdb/asn.mmdb`: `src_asn`, `src_as_org`, `dst_asn`, `dst_as_org`
- `csv/networks.csv` by prefix: `csv_src_asn`, `csv_src_country`, `next_hop_org`
- `csv/protocols.csv` by exact match: `proto_name`

## Command enrichment

`test_enrich_command.py` checks a `command` source against the same data read
from a file, and that a command which fails, prints no rows, or times out stops
the collector.

`test_expire.py` seeds an output tree and checks that `--expire` removes only
the collector's own old files.

`test_fields.py` checks `--fields` against the full output of the same capture,
in every serialization, and `--extra-field` against the elements of the raw
output.

`test_per_port.py` checks `?per_port=true` on an input: templates, sampling
rates and sFlow sequence numbers of two source ports of one address are kept
apart with it, and shared without it.

`test_parser_limits.py` checks what the parsers decide where the RFCs do not:
how many empty fields a template may have, and when a conflict between two
definitions of an element ends.

`test_sflow_v5.py` checks that a listening collector counts the sFlow samples
it cannot parse.

`test_capture_files.py` checks what the collector says of capture files it
cannot read all of: an unsupported link type or pcapng block, or a file cut
short.

## Protocol conformance

`test_conformance.py` replays the captures under `fixtures/conformance/`,
one per section of the protocol specifications, and compares what rustflow
reads with expected results written from the specifications. See
[conformance/README.md](conformance/README.md).

## Edge cases

`test_edge_cases.py` replays the captures under `fixtures/edge_cases/`. They hold what the
conformance cases cannot: those are about the protocols, in classic pcap files. These are pcapng
files about the capture itself, such as each interface's clock, or a timestamp that once stopped
the collector. A `<name>.json` beside each capture says what the case is and lists the fields its
flows must have; other fields are not compared.

`edge_cases/generate.py` writes the captures and the expected results. To add a case, add it
there and regenerate:

```sh
make captures
```

## Updating a snapshot

The flows of the conformance cases are recorded with `make record-flows`
(see [conformance/README.md](conformance/README.md#the-flows)).

For the others, when an output change is intended, regenerate the affected snapshot with
the same command the test runs and review the diff before committing:

```sh
./target/release/rustflow collect \
  --input netflow+pcap://tests/fixtures/pcap/ipfix_sanity.pcap \
  --format common --serialization ndjson \
  > tests/fixtures/snapshots/ipfix.common.ndjson
```

For the enriched variant, pass the `--enrich` arguments from `conftest.py`.
For Parquet, write to a file with `--output` and convert it with the
`parquet_as_text` helper in `test_sanity.py`.
