# Exporter

RustFlow can capture packets from a network interface, aggregate them into flows, and export them as IPFIX to a collector.

## Basic Usage

By default, the exporter captures from the loopback interface and sends IPFIX to `127.0.0.1:4739`.

```bash
rustflow export
```

To capture from a specific interface:

```bash
rustflow export -i eth0
```

To send flows to a remote collector:

```bash
rustflow export \
  -i eth0 \
  -H 192.0.2.10 \
  -p 4739
```

## Observation Domain

The IPFIX observation domain ID can be configured with `--observation-domain-id`.

```bash
rustflow export \
  -i eth0 \
  --observation-domain-id 100
```

The default observation domain ID is `1`.

## Flow Timeouts

The exporter uses active and inactive timeouts to determine when flows are exported. They are
given in seconds, or with a unit such as `90s` or `2m`.

### Active Timeout

`--active-timeout` controls how long an active flow can remain in the flow table before it is exported.

The default is `60` seconds.

```bash
rustflow export \
  -i eth0 \
  --active-timeout 120
```

### Inactive Timeout

`--inactive-timeout` controls how long an inactive flow remains in the flow table before it is exported.

The default is `15` seconds.

```bash
rustflow export \
  -i eth0 \
  --inactive-timeout 30
```

### Flow Table Size

`--max-flows` limits how many flows the flow table holds at once, so a scan or flood of new
flows cannot use unbounded memory. When the table is full, the flows idle longest are exported
early, an eighth of the table at a time, with the flow end reason `lackOfResources` (5).

The default is `262144` flows.

## Template Refresh

IPFIX templates, and the sampling rate with them, are periodically re-exported using
`--template-interval`.

The default refresh interval is `60` seconds. It takes a unit too, such as `5m`.

```bash
rustflow export \
  -i eth0 \
  --template-interval 30
```

## Sampling

Packet sampling can be configured using `--sampling-packet-interval`.

The default value is `1`, which processes every packet.

For example, to sample one out of every 100 packets:

```bash
rustflow export \
  -i eth0 \
  --sampling-packet-interval 100
```

## Packet Export

By default the exporter aggregates the sampled packets into flows. With `--mode packet` it exports every sampled packet instead:

```bash
rustflow export \
  -i eth0 \
  --mode packet \
  --sampling-packet-interval 1000 \
  --clip-length 128
```

## Promiscuous Mode

Use `--promiscuous` to enable promiscuous mode on the capture interface:

```bash
rustflow export \
  -i eth0 \
  --promiscuous
```

## Capture Backends

`--capture` selects how packets are captured:

| Backend     | Platforms                  | Notes                                               |
| ----------- | -------------------------- | --------------------------------------------------- |
| `auto`      | all                        | The default: `af-packet` on Linux, `pcap` elsewhere |
| `af-packet` | Linux                      | `AF_PACKET` mmap ring                               |
| `pcap`      | Linux, macOS, BSD, Windows | libpcap, or Npcap on Windows                        |

> The `pcap` backend is compiled in with the `pcap` cargo feature, which links against libpcap.

When packets arrive faster than the exporter reads them, the kernel drops them. The exporter
logs a warning with their number, at most every 10 seconds and once more when it stops.

## Filtering

`--filter` takes a tcpdump expression and captures only the packets that
match it:

```bash
rustflow export -i eth0 --filter "ip and not port 4739"
```

The expression is compiled by libpcap, so the option exists in builds with the
`pcap` feature.

## Permissions

Capturing packets from a network interface requires sufficient privileges.

The exporter can be run as root:

```bash
sudo rustflow export -i eth0
```

Alternatively, appropriate Linux capabilities can be granted to the RustFlow binary.

## CLI Options

Run:

```bash
rustflow export --help
```

for the complete list of exporter options.
