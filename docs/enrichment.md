# Enrichment

Use `--enrich` to add context to a flow. For example, you can look up the
country for a destination IP address or turn an interface index into a name.
RustFlow reads lookup data from CSV files, MaxMind databases (`.mmdb`), or
a command that prints CSV.

Run the collector with `-f common` and pass one `--enrich` argument per
source.

## Parameters

Each `--enrich` argument is a comma-separated list of `key=value` pairs.
Quote the whole argument so the shell passes characters like `|` and `;`
through to RustFlow.

| Parameter    | Description                                                                                             |
| ------------ | ------------------------------------------------------------------------------------------------------- |
| `type`       | Required. Use `prefix_lookup` for the longest matching prefix or `exact` for an exact match (CSV only). |
| `source`     | Path to a data file. Supply either `source` or `command`.                                               |
| `command`    | Path to an executable that prints CSV. See [Command](#command).                                         |
| `timeout`    | Time limit for `command`. Defaults to `30s`.                                                            |
| `format`     | `csv` or `mmdb`. Defaults to the file extension. Commands always produce CSV.                           |
| `fields`     | Required. Use `<key>@<source>:<output>[\|<source>:<output>...]` and separate lookup groups with `;`.    |
| `key_column` | Required for CSV. Join columns with `+` for a composite exact key. Omit for MMDB.                       |
| `reload`     | `never` (the default), an interval of at least `10s`, or `watch` to reload a file when it changes.      |

### Fields

The `fields` parameter tells RustFlow which flow field to look up and
what to copy from the matching row. For example, you can look up both
ends of a flow in the same table.

```text
fields=src_addr@asn:src_asn|org:src_org;dst_addr@asn:dst_asn
```

- `src_addr@` uses the source IP address as the lookup key.
- `asn:src_asn|org:src_org` copies two columns from that row. The `asn`
  value goes into `src_asn` and `org` goes into `src_org`.
- `;dst_addr@asn:dst_asn` starts a second lookup using the destination
  IP address and saves its ASN as `dst_asn`.

Choose output names that don't overlap with [common flow fields](output.md#common-flow)
or [extra fields](collector.md#extra-fields).

If several lookups fill the same output field, the last one that finds a
value wins. This also applies across `--enrich` arguments.

### Extra fields as keys

You can also look up an [extra field](collector.md#extra-fields) by the
name you gave it with `--extra-field`. For example, two routers might use
the same VRF ID for different networks. This lookup combines the exporter's
address with the VRF ID to find the right name in `vrfs.csv`.

```bash
rustflow collect \
  --input netflow://:9995 \
  -f common \
  --extra-field vrf=ingressVRFID \
  --enrich "type=exact,source=vrfs.csv,key_column=exporter+id,fields=sampler_address+vrf@name:vrf_name"
```

The extra field must be an unsigned integer or an IPv4 or IPv6 address.
RustFlow skips the lookup if the record lacks that element.

### Types

Enrichment values are strings by default. To store the ASN as a number and
keep the organization name as text, append `:unsigned` to `src_asn`.

```text
fields=src_addr@asn:src_asn:unsigned|org:src_org
```

Available types are `string`, `unsigned`, `signed`, `float`, `boolean`, and
`timestamp` (nanoseconds since the Unix epoch). NDJSON preserves numbers
and booleans as JSON values. Parquet and Arrow use native column types.

If a CSV cell doesn't match its declared type, RustFlow rejects the whole
table. On reload, it keeps using the previous table. For MaxMind DB,
RustFlow skips only the mismatched value.

To assign a [Protobuf field number](output.md#protobuf), append it after
the type, or directly after the output name if you want a string.

```text
fields=src_addr@asn:src_asn:unsigned:1001|org:src_org:1002
```

## CSV

### Prefix lookup

A prefix lookup finds the most specific IPv4 or IPv6 CIDR prefix that
contains an address. To add the destination network to each flow, save
these rows as `asn.csv`.

```csv
prefix,asn,org
1.0.0.0/24,13335,CLOUDFLARENET
1.0.16.0/24,2519,VECTANT ARTERIA Networks Corporation
```

Use `prefix` as the key column and look up `dst_addr`.

```bash
rustflow collect --input netflow://:9995 -f common \
  --enrich "type=prefix_lookup,source=asn.csv,key_column=prefix,fields=dst_addr@prefix:dst_network"
```

For a flow to `1.0.0.1`, the new `dst_network` field contains `1.0.0.0/24`.

### Exact lookup

Use an exact lookup for individual IP addresses or unsigned integers.
The key column must have the same type as the flow field.

For example, save this protocol table as `protocols.csv`.

```csv
number,name
6,tcp
17,udp
```

Look up the flow's `proto` number to add `proto_name`. A flow with
`proto=6` now has `proto_name=tcp`.

```bash
rustflow collect --input netflow://:9995 -f common \
  --enrich "type=exact,source=protocols.csv,key_column=number,fields=proto@name:proto_name"
```

#### Composite keys

An interface index is only meaningful on the router that assigned it.
To look up interface names, combine the exporter's address and the
interface index. Save these rows as `ifnames.csv`.

```csv
exporter,ifindex,name
10.0.0.1,1,uplink
10.0.0.1,2,lan
```

Join the key columns with `+` and list the flow fields in the same order.
This example looks up both the input and output interfaces.

```bash
rustflow collect --input netflow://:9995 -f common \
  --enrich "type=exact,source=ifnames.csv,key_column=exporter+ifindex,fields=sampler_address+in_if@name:in_if_name;sampler_address+out_if@name:out_if_name"
```

You can combine up to four fields. Every part of the key must match the
same row. If any part is missing, RustFlow skips that lookup.

### Repeated keys

If several rows have the same key, RustFlow uses the last one and logs a
warning. This applies to both kinds of lookup.

## Command

If your interface names change frequently, you can have a script fetch
them from your routers. Set `command` to the executable path and omit
`source`. RustFlow runs the program without arguments and reads CSV from
its standard output.

Save this script as `/etc/rustflow/ifnames.sh` and make it executable.
It uses `snmpwalk` to fetch interface names from two routers.

```sh
#!/bin/sh
set -eu

echo "exporter,ifindex,name"
for router in 10.0.0.1 10.0.0.2; do
  names=$(snmpwalk -v2c -c public -Oqs "$router" IF-MIB::ifName)
  echo "$names" | sed -n "s/^ifName\.\([0-9]*\) \(.*\)$/$router,\1,\2/p"
done
```

Set `reload=10m` to refresh the table every ten minutes.

```bash
rustflow collect --input netflow://:9995 -f common \
  --enrich "type=exact,command=/etc/rustflow/ifnames.sh,reload=10m,key_column=exporter+ifindex,fields=sampler_address+in_if@name:in_if_name;sampler_address+out_if@name:out_if_name"
```

The command must print at least one data row and exit with status 0
within `timeout`. If a refresh fails, RustFlow keeps the previous data.

## MaxMind DB

MaxMind databases support prefix lookups only. Use dotted paths up to
eight levels deep to read nested values. This example adds the source
country code and the English name of the source city.

```bash
rustflow collect --input netflow://:9995 -f common \
  --enrich "type=prefix_lookup,source=GeoLite2-City.mmdb,fields=src_addr@country.iso_code:src_country|city.names.en:src_city"
```

To read an item of an array, use its position, starting from 0. For example,
`subdivisions.0.iso_code` is the code of the first subdivision. If no record
in the database has a column, RustFlow logs a warning.

By default, RustFlow converts values to strings and formats arrays and
maps as JSON. You can also [specify an output type](#types).

## Multiple enrichments

Repeat `--enrich` to combine data from several sources. Here, `asn.csv`
supplies the destination ASN and organization, and a MaxMind database
supplies the country code.

```bash
rustflow collect --input netflow://:9995 -f common \
  --enrich "type=prefix_lookup,source=asn.csv,key_column=prefix,fields=dst_addr@asn:dst_asn|org:dst_org" \
  --enrich "type=prefix_lookup,source=GeoLite2-Country.mmdb,fields=dst_addr@country.iso_code:dst_country"
```
