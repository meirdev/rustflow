# Output

Use `--format` (`-f`) to choose what a record contains and `--serialization`
(`-s`) to choose how RustFlow writes it.

- **Raw** (the default) keeps each decoded packet in its original protocol
  structure. RustFlow writes one JSON object per line.
- **Common** gives each flow the same schema across NetFlow, IPFIX, and
  sFlow. Choose NDJSON, CSV, Protobuf, Parquet, or Arrow IPC.

To measure collection throughput without writing records, use
[`-s discard`](#discard) with either format.

## Common flow

With `-f common`, every flow includes the protocol, receive time, exporter
address, and sequence number. The other fields depend on what the exporter
sent. RustFlow leaves missing values unset.

| Field                   | Type      | Optional | Description                                      |
| ----------------------- | --------- | -------- | ------------------------------------------------ |
| `flow_type`             | string    | No       | Source protocol and version                      |
| `time_received_ns`      | timestamp | No       | Time the collector received the flow             |
| `sampler_address`       | string    | No       | IP address of the exporter or sampler            |
| `sequence_num`          | uint32    | No       | Export packet sequence number                    |
| `sampling_rate`         | uint32    | Yes      | Sampling rate reported by the exporter           |
| `time_flow_start_ns`    | timestamp | Yes      | Flow start time                                  |
| `time_flow_end_ns`      | timestamp | Yes      | Flow end time                                    |
| `bytes`                 | uint64    | Yes      | Number of bytes in the flow                      |
| `packets`               | uint64    | Yes      | Number of packets in the flow                    |
| `src_addr`              | string    | Yes      | Source IPv4 or IPv6 address                      |
| `dst_addr`              | string    | Yes      | Destination IPv4 or IPv6 address                 |
| `src_mac`               | string    | Yes      | Source MAC address                               |
| `dst_mac`               | string    | Yes      | Destination MAC address                          |
| `etype`                 | uint16    | Yes      | EtherType                                        |
| `proto`                 | uint8     | Yes      | IP protocol number                               |
| `src_port`              | uint16    | Yes      | Source transport port                            |
| `dst_port`              | uint16    | Yes      | Destination transport port                       |
| `in_if`                 | uint32    | Yes      | Input interface index                            |
| `out_if`                | uint32    | Yes      | Output interface index                           |
| `ip_tos`                | uint8     | Yes      | IPv4 type of service or IPv6 traffic class       |
| `ip_ttl`                | uint8     | Yes      | IPv4 time to live or IPv6 hop limit              |
| `tcp_flags`             | uint16    | Yes      | TCP flags bitmask                                |
| `icmp_type`             | uint8     | Yes      | ICMP type                                        |
| `icmp_code`             | uint8     | Yes      | ICMP code                                        |
| `ipv6_flow_label`       | uint32    | Yes      | IPv6 flow label                                  |
| `fragment_id`           | uint32    | Yes      | IP fragment identifier                           |
| `fragment_offset`       | uint16    | Yes      | IP fragment offset                               |
| `src_as`                | uint32    | Yes      | Source autonomous system number                  |
| `dst_as`                | uint32    | Yes      | Destination autonomous system number             |
| `next_hop`              | string    | Yes      | IP next-hop address                              |
| `src_net`               | uint8     | Yes      | Source prefix length                             |
| `dst_net`               | uint8     | Yes      | Destination prefix length                        |
| `bgp_next_hop`          | string    | Yes      | BGP next-hop address                             |
| `src_vlan`              | uint16    | Yes      | Source VLAN ID                                   |
| `dst_vlan`              | uint16    | Yes      | Destination VLAN ID                              |
| `observation_domain_id` | uint32    | Yes      | IPFIX observation domain ID                      |
| `forwarding_status`     | uint32    | Yes      | NetFlow v9 or IPFIX forwarding status and reason |

`flow_type` is one of `NETFLOW_V5`, `NETFLOW_V9`, `IPFIX`, or `SFLOW_V5`.

For `forwarding_status`, read the low byte. The top two bits indicate
forwarded (1), dropped (2), or consumed (3). The remaining six bits give
the reason.

[Extra fields](collector.md#extra-fields) follow the standard fields, then
come the [enrichment fields](enrichment.md). Use
[`--fields`](collector.md#selecting-fields) to write a subset of columns.

## NDJSON

With `-f common -s ndjson`, each line contains one flow. RustFlow skips
fields that have no value. Here's one record, split across lines for
readability.

```json
{
  "flow_type": "IPFIX",
  "time_received_ns": 1700000003000000000,
  "sampler_address": "192.0.2.1",
  "sequence_num": 1234,
  "bytes": 1500,
  "packets": 10,
  "src_addr": "192.0.2.10",
  "dst_addr": "198.51.100.20",
  "proto": 6,
  "src_port": 54321,
  "dst_port": 443
}
```

## CSV

With `-s csv`, the first row lists the column names. Each subsequent row
contains one flow, with empty cells for missing values. Here's an abbreviated
header.

```text
flow_type,time_received_ns,sampler_address,sequence_num,sampling_rate,...,forwarding_status
```

## Parquet

Parquet files use the common schema and Snappy compression. RustFlow stores
IP and MAC addresses as UTF-8 strings, timestamps as Arrow timestamps, and
integer fields with the widths and signedness shown in the schema.

## File output

By default, RustFlow writes to stdout. Pass a file path to `--output`
(`-o`) to save the stream in a single file.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s ndjson \
  -o flows.ndjson
```

For a Parquet file, use `-f common -s parquet` and supply an output path.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows.parquet
```

A Parquet reader needs the footer that RustFlow writes when it closes the
file. If you use `-s parquet` without `-o`, RustFlow streams Arrow IPC to
stdout. You can also request that stream directly with `-s arrow-ipc`.

## Protobuf

With `-f common -s protobuf`, RustFlow writes a stream of `CommonFlow`
messages using the [Protobuf schema](../crates/rustflow_collect/proto/rustflow.proto).
Each message starts with its length in bytes, encoded as a varint.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s protobuf \
  -o flows.pb
```

RustFlow assigns each extra or enrichment field a unique field number
starting at 1000. You can [assign numbers to extra fields](collector.md#extra-fields)
and [enrichment outputs](enrichment.md#types) yourself. Otherwise, RustFlow
takes the next available number in column order.

**Assign numbers explicitly if you need to read old files after changing
the schema.** Adding or removing a column can shift automatic field numbers.

To decode the added fields, copy the declarations from the collector's
startup log into `CommonFlow` in your copy of `rustflow.proto`. With
`-s protobuf`, field names can only have letters, digits, and underscores,
and can't start with a digit.

```text
Add to CommonFlow in rustflow.proto: optional uint64 vrf = 1000;
Add to CommonFlow in rustflow.proto: optional string src_country = 1001;
```

Readers with the original schema can still decode the standard fields.
For added fields, use these Protobuf types.

| Value                                   | Protobuf type |
| --------------------------------------- | ------------- |
| Unsigned integer                        | `uint64`      |
| Signed integer                          | `sint64`      |
| Floating-point number                   | `double`      |
| Boolean                                 | `bool`        |
| Timestamp                               | `int64`       |
| String                                  | `string`      |
| IP address, MAC address, or octet array | `bytes`       |

## Discard

Use `-s discard` to test how quickly the collector can decode flows.
RustFlow still counts them in [Prometheus metrics](collector.md#prometheus-metrics)
while skipping serialization and disk writes.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s discard
```

## File rotation

Without `--interval`, `--output` names a single file. **RustFlow replaces
the file each time it starts**, including when a service manager restarts it.

With `--interval` (`-i`), `--output` names a directory. This command starts
a new Parquet file under `flows/` every ten minutes. If no flows arrive
during an interval, RustFlow skips that file.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows \
  --interval 10m
```

File names start with `flows` by default. Set `--prefix` to change that
part of the name to `netflow`. It can't contain a path.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows \
  --interval 10m \
  --prefix netflow
```

The timestamp in the file name marks the start of the interval in UTC.

```text
netflow-20260820T120000Z.parquet
```

RustFlow assigns a flow to a file when it writes the flow, up to about 0.1
seconds after it arrives, or longer if the output can't keep up. A flow
received at the very end of an interval can end up in the next file. When
the exact time matters, include the next file in your query and filter on
`time_received_ns`.

While RustFlow is writing a file, the name starts with a dot and ends in
`.tmp`. A crash leaves the unfinished file under that name. Only
[`--expire`](#expiring-old-files) removes it.

## Running a command per file

Use `-x` with `--interval` to run a command each time RustFlow finishes a
file. This example copies each file to S3 and preserves the directory
structure under `flows/`.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows \
  --interval 10m \
  --level 2 \
  -x "aws s3 cp %f s3://bucket/flows/%p"
```

RustFlow splits the command on whitespace and runs it without a shell, so
quotes, pipes and variables don't work. Put any shell logic in a script.

RustFlow substitutes the following placeholders for each file. If you omit
placeholders, it appends the file path to the command.

| Placeholder | Value                                                                                                 |
| ----------- | ----------------------------------------------------------------------------------------------------- |
| `%f`        | File path                                                                                             |
| `%p`        | Path relative to the output directory, e.g. `2026/08/20/12/flows-20260820T120000Z.parquet` at level 2 |
| `%t`        | Interval start as it appears in the file name, e.g. `20260820T120000Z`                                |
| `%u`        | Interval start as a Unix timestamp                                                                    |
| `%%`        | Literal percent sign                                                                                  |

- The collector checks at startup that the program exists and is executable.
- Up to eight commands run at once. Other files wait their turn.
- RustFlow logs failed commands without retrying them, and increments
  `output_hook_errors`.
- On shutdown, the collector waits for every command to finish, with no time
  limit. Press Ctrl-C a second time to exit right away. Commands already
  running carry on, but those still waiting never start.

## Expiring old files

Use `--expire` with `--interval` to set how long to keep rotated files.
The retention period must be at least as long as the rotation interval.
This example keeps 30 days of data.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows \
  --interval 10m \
  --expire 30d
```

The retention period starts when a file's interval ends, which RustFlow
works out from the timestamp in the file name and the current `--interval`.
It checks at startup and periodically afterward, typically once an hour or
more often for short retention periods. A file can stay on disk until the
next check.

Cleanup doesn't wait for [`-x`](#running-a-command-per-file). Choose a
retention period longer than your command could take, including any time
spent waiting for other commands.

Cleanup only removes files that match the collector's prefix and output
format. It also removes any partition directories it leaves empty.

To log each deletion, add `--expire-exec`. It accepts the same placeholders
as [`-x`](#running-a-command-per-file).

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows \
  --interval 10m \
  --expire 30d \
  --expire-exec "logger expired %p"
```

The file is already gone when the command runs. If the command fails,
RustFlow increments `output_hook_errors`.

## Partitioning

Use `--level` (`-l`) with `--interval` to group rotated files by time.

| Level  | Directory layout                                 |
| ------ | ------------------------------------------------ |
| (none) | Flat output directory                            |
| `1`    | `%Y/%m/%d`                                       |
| `2`    | `%Y/%m/%d/%H`                                    |
| `3`    | `%Y/%m/%d/%H` with an additional 5-minute bucket |

Choose an interval that divides evenly into the partition length. That's
one day at level 1, one hour at level 2, and five minutes at level 3.
RustFlow aligns intervals to the clock, so a five-minute interval starts
at 13:55, 14:00, 14:05, and so on.

For example, to put five-minute files in hourly directories, use level 2.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s parquet \
  -o flows \
  --interval 5m \
  --level 2
```

The first three files for the noon hour would look like this.

```text
flows/
└── 2026/
    └── 08/
        └── 20/
            └── 12/
                ├── flows-20260820T120000Z.parquet
                ├── flows-20260820T120500Z.parquet
                └── flows-20260820T121000Z.parquet
```

### Hive partitioning

Add `--hive` to `--level` to name partition directories with `key=value`
pairs.

| Level | Directory layout                                     |
| ----- | ---------------------------------------------------- |
| `1`   | `date=%Y-%m-%d`                                      |
| `2`   | `date=%Y-%m-%d/hour=%H`                              |
| `3`   | `date=%Y-%m-%d/hour=%H/minute=%M`, in 5-minute steps |

Query engines such as DuckDB, Spark, and DataFusion can read `date`, `hour`,
and `minute` as columns. A filter on those columns lets the engine skip
entire directories.

For example, this DuckDB query calculates the average bit rate for each
of two hours. With one file every ten seconds, the query needs 720 files
out of the 259,200 in a full 30 days.

```sql
SELECT hour, sum(bytes * coalesce(sampling_rate, 1)) * 8 / 3600 AS bits_per_second
FROM read_parquet('flows/**/*.parquet', hive_partitioning = true)
WHERE date = '2026-08-27' AND hour BETWEEN 12 AND 13
GROUP BY hour ORDER BY hour;
```

Filter on the partition columns even if you also filter on
`time_received_ns`. The timestamp alone doesn't tell the engine which
directories it can skip. On a large directory tree, you can also limit
the file search to a single day with `flows/date=2026-08-27/**/*.parquet`.
