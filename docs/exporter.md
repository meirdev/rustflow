# Exporter

`rustflow export` captures packets on a network interface, groups them into
flows, and sends IPFIX records to a [collector](collector.md).

## Basic usage

Run the exporter without arguments to capture loopback traffic and send
the records to a local collector at `127.0.0.1:4739`.

```bash
rustflow export
```

To capture traffic on another interface, pass its name with `-i`.

```bash
rustflow export -i eth0
```

If your collector runs on another machine, set its host with `-H` and
its UDP port with `-p`.

```bash
rustflow export \
  -i eth0 \
  -H 192.0.2.10 \
  -p 4739
```

## Observation domain

The collector uses the IPFIX observation domain ID to distinguish streams
from the same exporter. Use `--observation-domain-id` to change the
default ID of `1`.

```bash
rustflow export \
  -i eth0 \
  --observation-domain-id 100
```

## Flow timeouts

Two timers determine when the exporter sends a flow record. You can give
either timeout in seconds or include a unit, as in `90s` or `2m`.

### Active timeout

By default, the exporter reports on long-running flows every 60 seconds.
Set `--active-timeout` to `120` to report every two minutes.

```bash
rustflow export \
  -i eth0 \
  --active-timeout 120
```

### Inactive timeout

Once packets stop arriving for a flow, the exporter waits 15 seconds by
default before sending the record. Increase `--inactive-timeout` if you
want to keep a flow open across longer pauses.

```bash
rustflow export \
  -i eth0 \
  --inactive-timeout 30
```

### Flow table size

`--max-flows` limits the number of flows the exporter keeps in memory.
The default is 262,144. If a scan or flood fills the table, the exporter
makes room by exporting the flows that have been idle the longest.
It frees an eighth of the table at a time and marks those records with
the flow end reason `lackOfResources` (5).

## Template refresh

The exporter resends its IPFIX templates and sampling rate every 60 seconds.
If a collector starts midway through a stream, it may have to wait for
the next refresh before it can decode records.

Set `--template-interval` in seconds or include a unit such as `5m`.
This example shortens the wait to 30 seconds.

```bash
rustflow export \
  -i eth0 \
  --template-interval 30
```

## Sampling

By default, the exporter processes every packet (`--sampling-packet-interval 1`).
To sample one packet out of every 100, set the interval to `100`.

```bash
rustflow export \
  -i eth0 \
  --sampling-packet-interval 100
```

## Packet export

In the default flow mode, the exporter groups sampled packets into flows.
Use `--mode packet` to export the beginning of each sampled packet.
This example samples one packet in 1,000 and keeps up to 128 bytes of each.

```bash
rustflow export \
  -i eth0 \
  --mode packet \
  --sampling-packet-interval 1000 \
  --clip-length 128
```

## Promiscuous mode

If you're capturing traffic on a mirror port, use `--promiscuous` so the
interface can receive frames addressed to other devices.

```bash
rustflow export \
  -i eth0 \
  --promiscuous
```

## Capture backends

Use `--capture` to choose a backend or leave it at `auto` to use the
platform default.

| Backend     | Platforms                  | Notes                                     |
| ----------- | -------------------------- | ----------------------------------------- |
| `auto`      | all                        | `af-packet` on Linux and `pcap` elsewhere |
| `af-packet` | Linux                      | Memory-mapped `AF_PACKET` ring buffer     |
| `pcap`      | Linux, macOS, BSD, Windows | libpcap, or Npcap on Windows              |

The `pcap` Cargo feature links RustFlow against libpcap. On macOS the
exporter includes libpcap support by default.

If packets arrive faster than the exporter can read them, the kernel
drops some of them. The exporter logs the drop count at most once every
10 seconds and reports any remaining drops when it stops.

## Filtering

Pass a tcpdump expression to `--filter` to limit which packets the exporter
captures. For example, if IPFIX leaves on the interface you're monitoring,
you can exclude port 4739 to keep those reports out of the IPv4 capture.

```bash
rustflow export -i eth0 --filter "ip and not port 4739"
```

RustFlow uses libpcap to compile the filter. The `--filter` option is
available in builds with the `pcap` feature.

## Permissions

The exporter needs permission to capture packets on the interface. You can
run it as root or grant the binary the necessary Linux capabilities.

```bash
sudo rustflow export -i eth0
```

## CLI options

Check `--help` for the options available in your build.

```bash
rustflow export --help
```
