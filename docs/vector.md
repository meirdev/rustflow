# Vector integration

[Vector](https://vector.dev) can decode RustFlow's [Protobuf output](output.md#protobuf)
and forward flows to any of its sinks. In this example, Vector starts
`rustflow collect`, reads normalized flows from its stdout, and writes
selected fields to ClickHouse.

You'll need **Vector 0.58.0 or later**, a local ClickHouse instance, and
`rustflow` on Vector's `PATH`.

## Descriptor file

Vector needs a compiled `FileDescriptorSet` to decode the stream. From
the repository root, run `protoc` on
[`rustflow.proto`](../crates/rustflow_collect/proto/rustflow.proto) to
create `rustflow.desc`.

```bash
protoc -I crates/rustflow_collect/proto \
       -o rustflow.desc \
       crates/rustflow_collect/proto/rustflow.proto
```

If you don't have `protoc` installed, you can run the compiler bundled
with `grpcio-tools` through `uvx`.

```bash
uvx --from grpcio-tools python -m grpc_tools.protoc \
    -I crates/rustflow_collect/proto \
    -o rustflow.desc \
    crates/rustflow_collect/proto/rustflow.proto
```

Copy the descriptor to the path the Vector configuration uses.

```bash
sudo mkdir -p /etc/vector
sudo cp rustflow.desc /etc/vector/
```

## ClickHouse table

In ClickHouse, create a table for the ten fields that Vector will send.
The table groups flows by the day the collector received them.

```sql
CREATE TABLE flows
(
    time_received    DateTime64(9),
    sampling_rate    UInt32,
    sampler_address  String,
    bytes            UInt64,
    packets          UInt64,
    src_addr         String,
    dst_addr         String,
    src_port         UInt16,
    dst_port         UInt16,
    proto            UInt8
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(time_received)
ORDER BY (time_received, src_addr, dst_addr);
```

The Vector configuration below calls `ip_ntop` to turn binary IP addresses
into text, so the address columns use `String`. To keep addresses in binary
form, use ClickHouse's `IPv6` type and adjust the transform to omit those
calls.

## Vector configuration

Save this configuration as `/etc/vector/vector.yaml`. The `exec` source
reads length-prefixed messages from the collector's stdout. Setting
`include_stderr: false` keeps log messages out of the Protobuf stream.

```yaml
sources:
  rustflow:
    type: exec
    mode: streaming
    command:
      - rustflow
      - collect
      - --input
      - netflow://:9995
      - -f
      - common
      - -s
      - protobuf
    include_stderr: false
    framing:
      method: varint_length_delimited
    decoding:
      codec: protobuf
      protobuf:
        desc_file: /etc/vector/rustflow.desc
        message_type: rustflow.CommonFlow

transforms:
  flows:
    type: remap
    inputs:
      - rustflow
    source: |
      ts = to_int(.time_received_ns) ?? 0

      sampler = ip_ntop(.sampler_address) ?? ""
      src = ip_ntop(.src_addr) ?? ""
      dst = ip_ntop(.dst_addr) ?? ""

      . = {
        "time_received":   from_unix_timestamp(ts, unit: "nanoseconds") ?? now(),
        "sampling_rate":   to_int(.sampling_rate) ?? 0,
        "sampler_address": sampler,
        "bytes":           to_int(.bytes) ?? 0,
        "packets":         to_int(.packets) ?? 0,
        "src_addr":        src,
        "dst_addr":        dst,
        "src_port":        to_int(.src_port) ?? 0,
        "dst_port":        to_int(.dst_port) ?? 0,
        "proto":           to_int(.proto) ?? 0,
      }

sinks:
  clickhouse:
    type: clickhouse
    inputs:
      - flows
    endpoint: http://localhost:8123
    database: default
    table: flows
    date_time_best_effort: true
    batch:
      timeout_secs: 5
```

## Running it

Start Vector with the configuration you just saved.

```bash
vector --config /etc/vector/vector.yaml
```

Send NetFlow or IPFIX traffic to UDP port 9995 on the Vector host. Once
Vector has sent a batch, run this query in ClickHouse to see the ten
most recent flows.

```sql
SELECT time_received, src_addr, dst_addr, src_port, dst_port, proto, bytes, packets
FROM flows
ORDER BY time_received DESC
LIMIT 10;
```
