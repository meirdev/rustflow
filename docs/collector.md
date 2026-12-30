# Collector

Use `rustflow collect` to listen for NetFlow, IPFIX, or sFlow over UDP.
You can also [read a PCAP file](#pcap-input) or combine live traffic with
a capture.

## Network input

Set `--input` to the protocol and UDP address you want to listen on. This
command accepts NetFlow v5, NetFlow v9, and IPFIX on port 9995. RustFlow
detects the version in each datagram.

```bash
rustflow collect --input netflow://:9995
```

For sFlow v5, use `sflow://`.

```bash
rustflow collect --input sflow://:6343
```

If you omit the host, RustFlow listens on all IPv4 interfaces (`0.0.0.0`).
To bind to a specific address, include it before the port. Enclose IPv6
addresses in brackets.

```bash
rustflow collect --input netflow://192.0.2.10:9995
rustflow collect --input "sflow://[2001:db8::10]:6343"
```

### Several inputs

Repeat `--input` to collect from several sources at once. Here, NetFlow and
sFlow arrive on separate ports and share one output stream.

```bash
rustflow collect \
  --input netflow://:9995 \
  --input sflow://:6343 \
  -f common
```

Each input runs on its own thread. Use `-f common` to give every flow the
same set of fields. With `--format raw`, the stream mixes protocol-specific
records, so you'll need to inspect their fields to tell them apart.

See [Supported protocols](protocols.md) for the protocol specifications.

## PCAP input

Add `+pcap` to the protocol and put the file path after `://`. Keep the
leading slash on an absolute path, as in the second command below.

```bash
rustflow collect --input netflow+pcap://capture.pcap
rustflow collect --input sflow+pcap:///var/captures/sflow.pcap
```

You can use both kinds of input in one command. RustFlow reads the file on
its own thread while the sockets continue listening.

If a capture is cut off or damaged, RustFlow writes the flows before the
damage and finishes the other inputs. It then exits with an error.

## Output

By default, the collector writes each decoded packet to stdout as one line
of JSON (NDJSON), preserving the protocol's structure. Use `--format common`
to write one normalized record per flow.

```bash
rustflow collect \
  --input netflow://:9995 \
  --format common
```

See [Output](output.md) for the common schema, serialization formats, file
rotation, and partitioning.

## Custom information elements

If RustFlow doesn't recognize an IPFIX Information Element, define it in
a CSV file. For example, suppose enterprise 32473 uses element 1 for an
unsigned 32-bit application ID. Save this mapping as `ie-mapping.csv`.

```csv
id,enterprise_number,name,data_type
1,32473,exampleAppId,unsigned32
```

Load the file with `--ie-mapping`.

```bash
rustflow collect \
  --input netflow://:4739 \
  --ie-mapping ie-mapping.csv
```

Use the type names of IPFIX, such as `unsigned64`, `ipv4Address`, or `string`.

Leave `enterprise_number` empty for NetFlow v9 fields, including those with
IDs above 32767, such as 40000 for the user name from a Cisco ASA firewall.
**Always fill it in for a vendor's IPFIX element.** Without it, the row
replaces the standard element with the same ID. RustFlow logs a warning when
that happens.

Exporters can also describe their elements in type records
([RFC 5610](https://datatracker.ietf.org/doc/html/rfc5610)). RustFlow uses
a type record only if neither the built-in registry nor your CSV defines
the element. The definition applies only to the exporter and observation
domain that sent it. If two type records disagree on the type or semantics,
RustFlow leaves the element undecoded.

## Extra fields

To keep a NetFlow v9 or IPFIX element outside the [common flow
schema](output.md#common-flow), add a column with `--extra-field NAME=ELEMENT`.
This example uses the mapping above to keep the application ID alongside
the flow direction and VRF.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  --ie-mapping ie-mapping.csv \
  --extra-field direction=flowDirection \
  --extra-field vrf=ingressVRFID \
  --extra-field app=32473/1
```

Use an element name (`flowDirection`), a numeric ID (`61`), or an enterprise
number and ID (`32473/1`). If a name matches several elements, use the ID.
Append `@NUMBER` to assign a [Protobuf field number](output.md#protobuf),
as in `vrf=ingressVRFID@1000`.

`--extra-field` requires `--format common`. RustFlow gets the column type
from the IANA registry or your `--ie-mapping` file.

| Element data type                       | Column                              |
| --------------------------------------- | ----------------------------------- |
| unsigned integers                       | uint64                              |
| signed integers                         | int64                               |
| float32, float64                        | float64                             |
| boolean                                 | boolean                             |
| dateTimeSeconds ... dateTimeNanoseconds | timestamp in nanoseconds            |
| IPv4 and IPv6 addresses, MAC addresses  | string in standard address notation |
| string                                  | string                              |
| octetArray                              | hexadecimal string                  |

Protobuf stores IP addresses, MAC addresses, and octet arrays as `bytes`.
You can't use lists or `unsigned256` as extra fields.

A missing element leaves the column empty, as do NetFlow v5 and sFlow
records. If a template lists an element twice, RustFlow takes the first
value. Give each column a unique name.

## Selecting fields

With `--format common`, use `--fields` to choose which columns to write.
You can mix standard fields, extra fields, and enrichment outputs.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  -s csv \
  --extra-field direction=flowDirection \
  --fields time_received_ns,src_addr,dst_addr,bytes,packets,direction
```

The list selects columns without changing their order. Standard fields
come first, followed by extra fields and then enrichment outputs. Protobuf
leaves unselected fields unset and keeps the other field numbers intact.

You can still use a field as an enrichment key even if you leave it out of
the output.

## Template cache

NetFlow v9 and IPFIX exporters send templates that describe how to decode
their data records. The collector caches each template for 30 minutes by
default. Set the timeout to at least three times the exporter's template
refresh interval, or templates may expire before they are sent again. This
example extends it to one hour.

```bash
rustflow collect \
  --input netflow://:4739 \
  --template-timeout 1h
```

### Exporters per source port

Some routers send templates on one UDP source port and data on another.
By default, RustFlow groups templates and exporter options (such as the
sampling rate) by exporter IP address so it can decode those records.

If several exporters share an IP address and reuse the same observation
domain or source ID, set `per_port=true` to keep their templates separate.
This follows the IPFIX scoping rules in
[RFC 7011](https://datatracker.ietf.org/doc/html/rfc7011).

```bash
rustflow collect --input "netflow://:4739?per_port=true"
```

Set this option on each input that needs it. On `netflow` inputs it applies
to both NetFlow v9 and IPFIX. On `sflow` inputs it tracks sequence numbers
separately for each port, so two agents behind one address won't make it
look as though datagrams went missing.

## Common properties

An IPFIX exporter can send values that many flows share, such as an address,
once in an options record. Each flow then refers to those values by
`commonPropertiesId` ([RFC 5473](https://datatracker.ietf.org/doc/html/rfc5473)).
The ID must be the only scope field in the options record.

With `--format common`, RustFlow fills in the shared values when the flow
arrives. You can select them with `--extra-field` too. If a referenced set
is missing, RustFlow writes the flow immediately without those values.
With `--format raw`, you see the options and data records separately.

RustFlow tracks sets by exporter and observation domain. They expire after
`--template-timeout`. Set this to at least three times the exporter's
refresh interval for common properties.

- Each exporter can have up to 4,096 sets.
- Each set holds up to 128 elements and 1,024 octets of values. RustFlow
  skips lists and any value that won't fit.
- Sets can reference other sets. RustFlow follows references up to eight
  levels deep and uses up to 128 elements in total, taking the values
  available when the flow arrives.

## Receive buffer

While the collector flushes output, incoming datagrams wait in the socket
receive buffer. If it fills up, the kernel drops new datagrams silently.
NetFlow won't retransmit them.

`--recv-buffer` sets the requested size in bytes. The default is 4 MiB.
This command requests 16 MiB.

```bash
rustflow collect \
  --input netflow://:4739 \
  --recv-buffer 16777216
```

If the kernel grants a smaller buffer, RustFlow logs a warning at startup.
On Linux, you can raise the limit with `net.core.rmem_max`.

```bash
sysctl -w net.core.rmem_max=16777216
```

Check the `drops` column in `/proc/net/udp` or run `ss -ulm` to see whether
the kernel is dropping datagrams.

## Enrichment

Use `--enrich` once per data source. Here the destination network comes
from [`asn.csv`](enrichment.md#prefix-lookup) and the country code comes
from a MaxMind database.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  --enrich "type=prefix_lookup,source=asn.csv,key_column=prefix,fields=dst_addr@prefix:dst_network" \
  --enrich "type=prefix_lookup,source=GeoLite2-Country.mmdb,fields=dst_addr@country.iso_code:dst_country"
```

See [Enrichment](enrichment.md) for sample data and lookup options.

## Detection

Use `--detect` to check traffic against rules in a YAML file. RustFlow
logs each alert event and can also run a command with `--alert-exec`.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  --detect rules.yaml \
  --alert-exec /etc/rustflow/on-alert.sh
```

RustFlow reloads the rules when the file changes. See [Detection](detect.md)
for examples and guidance on choosing thresholds and time windows.

## Prometheus metrics

The collector serves Prometheus metrics over HTTP in OpenMetrics text
format. By default, it listens on all IPv4 interfaces.

```text
0.0.0.0:9090
```

To serve metrics only on localhost and change the port, set
`--metrics-host` and `--metrics-port`.

```bash
rustflow collect \
  --input netflow://:9995 \
  --metrics-host 127.0.0.1 \
  --metrics-port 9091
```

If an exporter's flows are missing from the output, check these counters.
Each has a `type` and a `source_ip` label.

| Counter                    | What it counts                                                                                              |
| -------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `parse_errors_total`       | Datagrams that couldn't be parsed. The log says why.                                                        |
| `undecoded_sets_total`     | NetFlow v9 and IPFIX data sets without a matching template.                                                 |
| `undecoded_samples_total`  | sFlow samples in a standard format whose data doesn't follow it.                                            |
| `sequence_missing_total`   | Flows (NetFlow v5), records (IPFIX), or datagrams (NetFlow v9 and sFlow) that the sequence numbers skipped. |
| `sequence_recovered_total` | What arrived late out of the missing. Subtract it to estimate the loss.                                     |
| `sequence_restarts_total`  | Times an exporter's sequence numbers started over.                                                          |

Datagrams too short to hold a version, or of a version the input's protocol
doesn't have, are counted in `unknown_version_total`, which has only a
`source_ip` label. An sFlow exporter that sends to a NetFlow input ends up
there.

RustFlow also logs why a datagram couldn't be decoded, at most once a
minute for each input. The next message says how many more there were.

## CLI options

List all collector options and their defaults with `--help`.

```bash
rustflow collect --help
```
