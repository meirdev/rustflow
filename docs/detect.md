# Detection

`rustflow collect` can alert you when traffic reaches a threshold. For
example, you can watch for a surge in UDP traffic to your DNS server
without counting requests to other hosts on the same network.

Save the [rules below](#rules) as `rules.yaml`. The following command
checks them while saving flows to Parquet for later investigation.

```bash
rustflow collect -I netflow://:2055 -f common -s parquet -o /var/lib/flows -i 5m \
  --detect rules.yaml --alert-exec /etc/rustflow/on-alert.sh
```

Detection requires `-f common`. The collector always logs alerts. Omit
`--alert-exec` and its path unless you've set up an
[alert script](#alert-commands) to receive events as JSON.

To run detection without saving flows, use `-s discard` and omit the
output path and rotation interval.

## Rules

The `acme-dns-udp` rule watches UDP port 53 on `192.0.2.53`. It fires when
the 60-second average reaches 20,000 packets per second and stays at or
above that rate for three consecutive seconds. The rate must then stay
below the threshold for two minutes before the alert clears.

```yaml
defaults:
  window: 60s
  raise: 3s
  clear: 60s

rules:
  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24 }
    threshold: { bps: 1g, pps: 300k }

  - name: acme-web-syn
    match: { dst_addr: 192.0.2.0/24, proto: tcp, tcp_flags: syn !ack }
    threshold: { pps: 50k }

  - name: acme-dns-udp
    labels: { customer: acme, service: dns }
    match: { dst_addr: 192.0.2.53, proto: udp, dst_port: 53 }
    threshold: { pps: 20k }
    clear: 2m

  - name: acme-v6-icmp
    match: { dst_addr: 2001:db8:10::/48, proto: icmp6 }
    threshold: { pps: 10k }
```

Give each rule a unique `name` and at least one `threshold`. Use `match` to
narrow the traffic it counts. Each rule can override `window`, `raise`,
and `clear`. See [Timing](#timing) for how these settings work together.

Use `labels` to route [alerts](#alerts) or group [metrics](#metrics) by
customer, service, or severity. Label names must start with a letter and
can contain letters, digits, and underscores. RustFlow reserves `rule`
and `rate`.

### Match

A flow must match every field you specify. For example, the DNS rule
requires the right destination address, protocol, and port. If a flow
lacks any of those fields, the rule skips it.

Within a field, a list like `dst_port: [53, 853]` matches either port.
The exception is `tcp_flags`, where every condition must hold. Omit
`match` to count all traffic. An empty field is an error.

| Field                  | Values                                                                         |
| ---------------------- | ------------------------------------------------------------------------------ |
| `dst_addr`, `src_addr` | An IP address or CIDR prefix such as `192.0.2.0/24`                            |
| `proto`                | A protocol number or `tcp`, `udp`, `icmp`, `icmp6`, `gre`, `esp`, `ah`, `sctp` |
| `dst_port`, `src_port` | A port or an inclusive range such as `1024-65535`                              |
| `tcp_flags`            | Flags to require (`syn`) or exclude (`!ack`)                                   |
| `icmp_type`            | An ICMP type number                                                            |
| `in_if`, `out_if`      | An interface index                                                             |
| `src_as`, `dst_as`     | An AS number                                                                   |
| `sampler_address`      | The exporter's address or prefix                                               |

Flag names are case-insensitive. RustFlow recognizes `fin`, `syn`, `rst`,
`psh`, `ack`, `urg`, `ece`, `cwr`, and `ns`.

A flow record can combine flags from many packets. An ordinary TCP
connection may therefore have both SYN and ACK set. To look for a SYN
flood, use `syn !ack` to require SYN and exclude ACK. In YAML, quote a
value that starts with `!`, as in `tcp_flags: "!ack"`.

### Threshold

A rule can track several rates. Reaching any one of the configured
thresholds starts the `raise` timer.

| Field | Rate                    |
| ----- | ----------------------- |
| `bps` | Bits per second         |
| `pps` | Packets per second      |
| `fps` | Flow records per second |

Use whole numbers with an optional decimal suffix (`k`, `m`, `g`, or `t`).
For example, `300k` means 300,000 per second. For 1.5 billion, write
`1500m` because fractional values like `1.5g` are invalid. To trigger an
alert on a single packet, set `threshold: { pps: 1 }`, `window: 1s`,
and `raise: 1s`.

RustFlow adjusts byte and packet counts for [sampling](#sampling).
Each record contributes one to the flow record count. A long flow can
produce a new record at every active timeout, so it may contribute
several times to `fps`.

### Sampling

If an exporter samples one packet in 1,000, RustFlow multiplies the
reported packet and byte counts by 1,000 to estimate the traffic volume.
Without a sampling rate, it counts only what the record reports. In this
example, that would give you just 0.1% of the traffic.

NetFlow v9 and IPFIX exporters often send the sampling rate separately,
sometimes minutes apart. You may see flows before the first rate arrives,
and some exporters never send one. Set a fallback rate for those records
in `rules.yaml`.

```yaml
defaults:
  sampling: 1000

exporters:
  - address: 192.0.2.1
    sampling: 2000
  - address: [198.51.100.0/24, 2001:db8::/48]
    sampling: 500
```

RustFlow uses the first available rate in this order.

1. The sampling rate on the flow record.
2. The rate for the longest matching exporter address prefix.
3. The `sampling` value under `defaults`.

List each address or prefix only once. These fallbacks affect detection
only. The collector writes the original flow values.

If no rate is available, [`detect_matches_unscaled_total`](#metrics)
counts matches from the first unscaled record. The collector logs a
warning after 15 minutes without a rate for that exporter.

## Timing

| Setting  | Default | Meaning                                                                      |
| -------- | ------- | ---------------------------------------------------------------------------- |
| `window` | `60s`   | How much recent traffic to include in the average.                           |
| `raise`  | `3s`    | How long at least one threshold must be met before the alert fires.          |
| `clear`  | `60s`   | How long all rates must stay below their thresholds before the alert clears. |

Specify each duration in whole seconds, from one second to one hour.
For example, `120`, `120s`, and `2m` all mean two minutes.

### How traffic is counted

Every second, RustFlow adds up the traffic reported during the last
`window` seconds and divides by the window length. With a 10-second
window, 380,000 packets give a moving average of 38,000 packets per
second. One second later, the oldest second drops out and the newest
one takes its place.

![Bars show packet counts for each second. The line shows the average over the last 10 seconds.](images/detect-moving-average.svg)

The entire record counts in the second it arrives. Flow start and end
times come from the exporter's clock and can be misleading. Some
exporters keep the original start time for a long flow even when each
report counts only the traffic since the previous one.

**Choose a window at least as long as the longest active timeout among
your exporters.** A steady flow of 10,000 packets per second produces
a report of 600,000 packets every 60 seconds. A 60-second window gives
the expected 10,000 pps. A 10-second window gives 60,000 pps just after
each report and zero between spikes. That can trigger a false alert.

![A 60-second window shows steady traffic. A 10-second window produces spikes above the 30,000 pps threshold.](images/detect-window-and-active-timeout.svg)

**Allow for reporting delays.** A flood of short flows may first appear
after the exporter's inactive timeout. For long flows, such as traffic
from a fixed set of reflectors, reports may arrive throughout the first
active timeout. For faster detection, consider shorter exporter timeouts
of 10 to 15 seconds and a matching window.

In the example below, the first reports arrive 15 seconds into a flood.
The average reaches the threshold 29 seconds later. That counts as the
first of three consecutive seconds at or above the threshold, so the
alert fires 46 seconds after the flood starts.

![The flood lasts two minutes. The alert fires 46 seconds after it starts and clears 104 seconds after it ends.](images/detect-flood-to-alert.svg)

**Combining inputs.** For live traffic, RustFlow uses the time it
receives each datagram. For a capture, it uses the recorded timestamp.
RustFlow normally evaluates each second once all inputs have passed it.
If an input falls more than two seconds behind the others, RustFlow
continues without waiting for it. When you replay an old capture alongside
live traffic, records older than a rule's current window won't count.

If the clock moves back more than two seconds, RustFlow logs a warning
and starts calculating rates from the new time. Active alerts stay open
and clear according to the new clock.

**Troubleshooting.** Enable debug logging briefly to see every matching
record, its packet and byte counts after scaling, and the rule's rates
over the current window. This can generate a lot of output.

```bash
RUST_LOG=info,rustflow_detect=debug rustflow collect \
  -I netflow://:2055 -f common -s discard --detect rules.yaml
```

## Alerts

A rule can have one active alert at a time. All events for that alert
share an `id`.

- `raised` means the rule met at least one threshold for `raise` consecutive
  seconds.
- `updated` means the same alert reached another threshold for the first
  time, or its [signature](#signature) changed.
- `cleared` means all rates stayed below their thresholds for `clear`
  consecutive seconds. Removing an active rule also clears its alert.

In this example, the DNS rule has two thresholds,
`threshold: { pps: 20k, bps: 70m }`, and shorter timers (`window: 5s`,
`raise: 3s`, `clear: 10s`). The packet rate triggers the alert. Two seconds
later, the bit rate reaches its threshold and RustFlow sends an update.

```json
{"event":"raised","id":"acme-dns-udp@2027-01-15T08:00:26Z","rule":"acme-dns-udp","labels":{"customer":"acme","service":"dns"},"match":{"dst_addr":"192.0.2.53","dst_port":53,"proto":"udp"},"threshold":{"bps":70000000,"pps":20000},"start":"2027-01-15T08:00:26Z","detected":"2027-01-15T08:00:32Z","rates":{"bps":48000000,"pps":60000,"fps":2},"exceeded":["pps"]}
{"event":"updated","id":"acme-dns-udp@2027-01-15T08:00:26Z","rule":"acme-dns-udp","labels":{"customer":"acme","service":"dns"},"match":{"dst_addr":"192.0.2.53","dst_port":53,"proto":"udp"},"threshold":{"bps":70000000,"pps":20000},"start":"2027-01-15T08:00:26Z","detected":"2027-01-15T08:00:34Z","rates":{"bps":80000000,"pps":100000,"fps":4},"exceeded":["bps","pps"]}
{"event":"cleared","id":"acme-dns-udp@2027-01-15T08:00:26Z","rule":"acme-dns-udp","labels":{"customer":"acme","service":"dns"},"match":{"dst_addr":"192.0.2.53","dst_port":53,"proto":"udp"},"threshold":{"bps":70000000,"pps":20000},"start":"2027-01-15T08:00:26Z","end":"2027-01-15T08:01:03Z","detected":"2027-01-15T08:01:13Z","peak":{"bps":80000000,"pps":100000,"fps":4},"exceeded":["bps","pps"]}
```

| Field       | Meaning                                                                           |
| ----------- | --------------------------------------------------------------------------------- |
| `labels`    | Labels from the rule, or an empty object.                                         |
| `match`     | Match conditions as written in the rule, or an empty object.                      |
| `threshold` | Configured thresholds in units per second, with suffixes expanded.                |
| `start`     | Start of the first window that met a threshold.                                   |
| `end`       | End of the last window that met a threshold. Only present on `cleared`.           |
| `detected`  | Time when the detector generated this event.                                      |
| `rates`     | Peak rates so far on `raised` and current window rates on `updated`.              |
| `exceeded`  | All thresholds reached since the alert began.                                     |
| `peak`      | Highest rate for each measure across the entire alert. Only present on `cleared`. |
| `signature` | What most of the traffic has in common. On `raised`, and on `updated` when it changed; see [Signature](#signature). |

To investigate a cleared alert, filter the collector's output to records
that match the rule and whose `time_received_ns` falls between `start` and
`end`. The `detected` timestamps tell you when RustFlow reported each
event, which can be later.

### Signature

A rule can match far more than the traffic that set it off. With
`signature`, a `raised` event also says what most of that traffic has in
common, so your script can act on the attack and leave the rest alone.

Turn it on under `defaults`, or for single rules.

```yaml
defaults:
  signature: true

rules:
  - name: acme-web-total
    match: { dst_addr: 192.0.2.0/24 }
    threshold: { pps: 300k }
    signature: { share: 70%, top: 3 }

  - name: acme-dns-udp
    match: { dst_addr: 192.0.2.53, proto: udp, dst_port: 53 }
    threshold: { pps: 20k }
    signature: false
```

| Setting | Default | Meaning                                                              |
| ------- | ------- | -------------------------------------------------------------------- |
| `share` | `50%`   | How much of the traffic the signature must cover.                    |
| `top`   | `5`     | Most patterns to report when no single one covers `share`, up to 10. |

Here a SYN flood on one web server set off `acme-web-total`.

```json
"signature":{"by":"packets","records":1840,"dominant":true,"top":[{"share":0.83,"match":{"etype":2048,"dst_addr":"192.0.2.10","dst_port":443,"proto":6,"tcp_flags":2},"packet_length":{"min":60,"max":64},"samplers":[{"sampler_address":"198.51.100.1","share":0.7},{"sampler_address":"198.51.100.2","share":0.3}]}]}
```

| Field            | Meaning                                                                                      |
| ---------------- | -------------------------------------------------------------------------------------------- |
| `by`             | What the shares count: `bytes` if `bps` was exceeded, else `packets` for `pps`, else `records`. |
| `records`        | Flow records the signature was drawn from.                                                   |
| `dominant`       | Whether a single pattern covers `share`.                                                     |
| `top`            | The patterns, largest first: one if `dominant`, otherwise up to `top`.                       |
| `share`          | The pattern's part of the traffic, from 0 to 1.                                              |
| `match`          | Values its flows share, as numbers, under the names of the collector's output.               |
| `packet_length`  | The smallest and largest bytes per packet among its flow records.                            |
| `samplers`       | The exporters that reported the pattern and each one's part of it, largest first.            |

RustFlow tries the sets of fields below in order, from the narrowest to
the widest. The signature is the first set where one combination of values
covers `share`. Every set also has `etype`, and `tcp_flags` is only told
for TCP.

1. `src_addr`, `src_port`, `dst_addr`, `dst_port`, `proto`, `tcp_flags`
2. `src_addr`, `dst_addr`, `dst_port`, `proto`, `tcp_flags`
3. `dst_addr`, `dst_port`, `proto`, `tcp_flags`
4. `src_addr`, `src_port`, `proto`, `tcp_flags`
5. `src_port`, `dst_addr`, `proto`, `tcp_flags`
6. `dst_addr`, `proto`, `tcp_flags`
7. `src_addr`, `proto`, `tcp_flags`
8. `dst_port`, `proto`, `tcp_flags`
9. `src_port`, `proto`, `tcp_flags`
10. `src_addr`
11. `dst_addr`
12. `proto`, `tcp_flags`

If no set has such a combination, `dominant` is `false` and `top` lists
the most common combinations of the first set where they cover `share`
together.

While the alert is active, RustFlow draws the signature again from every
`window` that is over the threshold. When its patterns are not the ones it
last sent, an `updated` event carries the new signature.

- A signature is drawn from the flows that arrive between the first second
  over the threshold and the raise, so the rule needs a `raise` of at
  least `2s`. A short `raise` gives it few flow records to go by; check
  `records`.
- RustFlow keeps up to 4,096 flow records per rule, an even sample when
  there are more.
- Up to 256 rules are followed at once, each for as long as it is over its
  threshold. A rule that goes over while they all are raises its alert
  without a signature, and gets one in an `updated` event once another
  rule is under its threshold.
- A capture file is read faster than detection reacts, so alerts from a
  replay usually have no signature.

### Alert commands

`--alert-exec` runs one command per event, in order. Your script receives
the `raised` event before the corresponding `cleared` event. It reads a
single JSON event from standard input.

You can pass arguments, as in `--alert-exec '/usr/local/bin/notify --to ops'`.
RustFlow splits the command on whitespace and runs it without a shell.
Put any shell logic in a script. For example, this script posts the event
to a webhook using the `ALERT_URL` environment variable.

```sh
#!/bin/sh
curl -fsS -m 10 -H 'Content-Type: application/json' --data-binary @- "$ALERT_URL"
```

- The collector checks at startup that the program exists and is executable.
- Both stdout and stderr from the program go to the collector's stderr,
  keeping the flow output separate.
- RustFlow logs failed commands without retrying them. If a command is
  still running after 30 seconds, RustFlow stops it and its child processes.
- Up to 1,024 events can wait in the queue. When the queue fills up,
  RustFlow drops new events and logs an error.
- Set `RUST_LOG=debug` to see each command invocation and its JSON input.

On shutdown, the collector allows 30 seconds for pending events, then
logs how many it couldn't deliver.

Shutting down leaves active alerts open because traffic may still be
flowing. If the rule triggers again after a restart, the alert gets a new
`id`. If your receiver tracks open alerts, have it close stale ones after
a timeout or when the same `rule` fires again.

## Metrics

Detection metrics appear alongside the collector's other
[Prometheus metrics](collector.md#prometheus-metrics). A rule gets its
own series while it has traffic in its window. Once it has triggered an
alert, its series stays available even when traffic stops.

| Metric                                 | Meaning                                                                    |
| -------------------------------------- | -------------------------------------------------------------------------- |
| `detect_bits_per_second{rule}`         | Average bits per second in the last evaluated window.                      |
| `detect_packets_per_second{rule}`      | Average packets per second in that window.                                 |
| `detect_flow_records_per_second{rule}` | Average flow records per second in that window.                            |
| `detect_threshold_ratio{rule,rate}`    | Rate divided by its threshold. A value of 1 or higher meets the threshold. |
| `detect_alert_active{rule}`            | 1 while an alert is active, otherwise 0.                                   |
| `detect_alerts_raised_total{rule}`     | Total alerts raised by this rule.                                          |
| `detect_rules`                         | Number of rules currently loaded.                                          |
| `detect_rules_reloads_total`           | Successful rule reloads.                                                   |
| `detect_rules_reload_failures_total`   | Failed reloads that left the previous rules in place.                      |
| `detect_clock_timestamp_seconds`       | Unix timestamp before which the detector has evaluated all traffic.        |
| `detect_clock_set_back_total`          | Times the clock moved backward far enough to reset rate calculations.      |
| `detect_matches_total`                 | Flow records counted once for each rule they match.                        |
| `detect_matches_late_total`            | Matches that arrived too late for the rule's window.                       |
| `detect_matches_assumed_rate_total`    | Matches scaled with a fallback sampling rate from the rules file.          |
| `detect_matches_unscaled_total`        | Matches counted without scaling because no sampling rate was available.    |
| `detect_alerts_dropped_total`          | Events dropped because the alert command queue was full.                   |
| `detect_alerts_failed_total`           | Events the alert command failed to deliver.                                |

Each rule's metrics include its `labels`. For example, the DNS rule
includes both the customer and the service.

```text
detect_packets_per_second{rule="acme-dns-udp",customer="acme",service="dns"} 60000
```

To find the ten rules with the highest rate relative to a threshold,
compare their ratios across all configured rates.

```promql
topk(10, max by (rule) (detect_threshold_ratio))
```

Count active alerts by customer.

```promql
sum by (customer) (detect_alert_active)
```

For live inputs, check whether the detector has fallen more than
30 seconds behind.

```promql
time() - detect_clock_timestamp_seconds > 30
```

RustFlow evaluates rules every second. A short alert can start and end
between Prometheus scrapes. Use `detect_alert_active` for alerts that
are still open and `increase(detect_alerts_raised_total[5m])` to catch
alerts raised in the last five minutes.

## Reloading the rules

The collector watches the rules file and reloads it when you save changes.
If the file fails to load, the collector logs the error and keeps using the
previous rules.

RustFlow tracks rules by `name`.

- **Edit a rule** and it keeps its traffic history and active alert, even
  if you change the match, thresholds, or timing. If you resize the window,
  RustFlow keeps the seconds that fall in both windows.
- **Remove a rule** and RustFlow immediately clears its active alert. The
  `detected` time is the time of the reload.
- **Add a rule** and it starts with no traffic history. Renaming a rule
  removes the old one and adds a new one.

## Many rules

RustFlow indexes rules by `dst_addr` prefix, falling back to `src_addr`
when a rule has no destination address. Each prefix length has its own
hash table. For each flow, RustFlow checks only the rules under matching
prefixes, plus any rules with no address filter.

The number of distinct prefix lengths and the number of rules that match
the same prefix both affect lookup cost. Rules without an address filter
run on every flow. The collector logs how many of these rules it found at
startup.

Run the matcher benchmark from the repository root to measure lookup
performance.

```bash
cargo bench -p rustflow_detect --bench matcher
```
