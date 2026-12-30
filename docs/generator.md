# Generator

Use `rustflow generate` to test a [collector](collector.md) with synthetic
IPFIX traffic. You control the send rate and the contents of each flow record.

## Basic usage

With a collector listening on `127.0.0.1:4739`, run the generator in
another terminal.

```bash
rustflow generate
```

By default, it sends 1,000 data packets per second with 10 records each.
That's 10,000 flow records per second. The generator keeps running until
you stop it.

To send traffic to a remote collector, set the host with `-H` and the
port with `-p`.

```bash
rustflow generate \
  -H 192.0.2.10 \
  -p 4739
```

## Rate

Set `--rate` (`-r`) to the number of IPFIX data packets you want to send
per second. Use `0` to send as fast as possible.

```bash
rustflow generate \
  --rate 5000
```

## Flows per packet

`--flows-per-packet` (`-f`) sets the number of flow records in each data
packet. At the default packet rate, changing this from 10 to 25 gives
you 25,000 records per second.

```bash
rustflow generate \
  --flows-per-packet 25
```

## Packet count

For a test that ends on its own, set `--count` (`-n`). This run stops
after 10,000 data packets. Template and options packets don't count
toward the limit. The default, `0`, keeps the generator running.

```bash
rustflow generate \
  --count 10000
```

## Observation domain

The generator uses IPFIX observation domain ID `1` by default. Set
`--observation-domain-id` to identify a different domain in the collector.

```bash
rustflow generate \
  --observation-domain-id 100
```

## Template refresh

The generator sends templates and options at startup and every 30 seconds
after that. Set `--template-interval` in seconds or include a unit such
as `5m`. This example refreshes once a minute.

```bash
rustflow generate \
  --template-interval 60
```

## Address ranges

RustFlow picks source and destination addresses from these default ranges.

```text
Source:      10.0.0.0/8
Destination: 192.168.0.0/16
```

Set `--src-cidr` and `--dst-cidr` to choose different networks.

```bash
rustflow generate \
  --src-cidr 172.16.0.0/12 \
  --dst-cidr 10.0.0.0/8
```

Both addresses share one IPFIX template, so they must belong to the same
address family. For IPv6, change both ranges.

```bash
rustflow generate \
  --src-cidr 2001:db8:1::/48 \
  --dst-cidr 2001:db8:2::/48
```

## Protocols

By default, the generator picks between TCP and UDP (`6,17`).
`--protocols` accepts a comma-separated list of numbers or names. The
supported names are `tcp`, `udp`, `icmp`, `icmp6`, `gre`, `esp`, `ah`, and
`sctp`. To generate only TCP flows, give it a single name.

```bash
rustflow generate \
  --protocols tcp
```

To include UDP and ICMP as well, list all three.

```bash
rustflow generate \
  --protocols tcp,udp,icmp
```

## Port ranges

The generator picks ports from these ranges by default.

```text
Source ports:      1024-65535
Destination ports: 1-1024
```

Both ends of each range are inclusive. For example, `--dst-port-range 80-443`
allows every port from 80 through 443.

```bash
rustflow generate \
  --src-port-range 30000-60000 \
  --dst-port-range 80-443
```

## TCP flags

RustFlow picks one entry at random from `--tcp-flags` for each TCP flow.
The default is `0`. Flows for other protocols always use `0`.

Flag names are case-insensitive. You can use `fin`, `syn`, `rst`, `psh`,
`ack`, `urg`, `ece`, `cwr`, or `ns`. To combine flags in one entry, use a
numeric bitmask. This example generates flows with SYN, ACK, or both
(`18`).

```bash
rustflow generate \
  --protocols 6 \
  --tcp-flags syn,ack,18
```

## Flow data ranges

`--octet-range` and `--packet-range` set the byte and packet counts
reported **inside each flow record**. By default, each flow reports
64–65,535 bytes and 1–99 packets. Both ranges include their endpoints.

```bash
rustflow generate \
  --octet-range 1200-9000 \
  --packet-range 10-100
```

Changing `--packet-range` affects the values the collector sees. To
limit how many IPFIX packets the generator sends, use [`--count`](#packet-count).

## Example

This test sends 100,000 data packets to `192.0.2.10:4739` at a target
rate of 10,000 packets per second. Each packet carries 15 IPv6 TCP flow
records, for a total of 1.5 million records.

```bash
rustflow generate \
  -H 192.0.2.10 \
  -p 4739 \
  --rate 10000 \
  --flows-per-packet 15 \
  --count 100000 \
  --src-cidr 2001:db8:1::/48 \
  --dst-cidr 2001:db8:2::/48 \
  --protocols 6 \
  --tcp-flags syn,ack,18 \
  --octet-range 1200-9000 \
  --packet-range 10-100
```

## CLI options

List all generator options and their defaults with `--help`.

```bash
rustflow generate --help
```
