# Detection

RustFlow can raise an alert when the traffic matching a rule crosses a threshold, such as
UDP traffic to a DNS server above 20,000 packets per second. Detection runs inside
`collect`, on the same flows it writes, so the flows behind an alert are in its output.

Use `-f common`, a rules file, and where alerts should go:

```bash
rustflow collect -I netflow://:2055 -f common -s parquet -o /var/lib/flows -i 5m \
  --detect rules.yaml --alert-exec /etc/rustflow/on-alert.sh
```

Alerts are always logged. `--alert-exec COMMAND` sends them on as well: it runs a command
for each event of an alert, with the event as JSON on standard input (see
[Alert commands](#alert-commands)).

Use `-s discard` to detect without writing flows.

## Rules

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

Each rule has a unique `name`, a `match`, and a `threshold`. It may also set its own
`window`, `raise` and `clear`; see [Timing](#timing).

A rule's `labels` are added to its [alerts](#alerts) and [metrics](#metrics), to route
alerts and to group rules by: a customer, a service, a severity. Their names are letters, digits and underscores, starting
with a letter; `rule` and `rate` are taken.

### Match

A flow matches a rule when it matches every field of the rule's `match`. A field takes one
value or a list, `[53, 853]`, and matches any of them; only `tcp_flags` asks for all of its
list. A flow without the field does not match. A rule with no `match` counts all traffic; a
field left empty is an error.

| Field                  | Values                                                                    |
| ---------------------- | ------------------------------------------------------------------------- |
| `dst_addr`, `src_addr` | A prefix, `192.0.2.0/24`, or an address                                   |
| `proto`                | A number, or `tcp`, `udp`, `icmp`, `icmp6`, `gre`, `esp`, `ah`, `sctp`    |
| `dst_port`, `src_port` | A port, or a range: `1024-65535`                                          |
| `tcp_flags`            | Flags that must be set, and with `!` flags that must be clear: `syn !ack` |
| `icmp_type`            | A number                                                                  |
| `in_if`, `out_if`      | An interface index                                                        |
| `src_as`, `dst_as`     | An AS number                                                              |
| `sampler_address`      | The exporter's address or prefix                                          |

The flags are `fin`, `syn`, `rst`, `psh`, `ack`, `urg`, `ece`, `cwr` and `ns`, in either case.
TCP flags in a flow record are those of all its packets together, so every flow of an
ordinary connection has SYN set. A SYN flood is `syn !ack`: SYN without ACK. In YAML, a
value starting with `!` has to be quoted: `tcp_flags: "!ack"`.

### Threshold

| Field | Rate                    |
| ----- | ----------------------- |
| `bps` | Bits per second         |
| `pps` | Packets per second      |
| `fps` | Flow records per second |

A rate is a whole number per second, with an optional decimal unit, `k`, `m`, `g` or `t`:
`300k`, `2g`. Fractions such as `1.5g` or `0.5` are refused: write `1500m`. For a rule that
fires on a single packet, use `pps: 1` with `window: 1s`.
Give one or more; the alert is raised when any of them is reached. Bytes and packets are
multiplied by each flow's [sampling rate](#sampling).

A long flow is reported again at every active timeout, so `fps` counts flow records, not
distinct flows.

### Sampling

A flow record's bytes and packets are multiplied by its sampling rate. A record may carry
none: NetFlow v9 and IPFIX exporters send their rate apart from the flows, every few
minutes, so the first records after `collect` starts have none, and some exporters never
send it. Such a record counts as unsampled, which reads a 1-in-1,000 exporter at a
thousandth of its traffic.

Give the rate to count those records by, for every exporter or for some:

```yaml
defaults:
  sampling: 1000

exporters:
  - address: 192.0.2.1
    sampling: 2000
  - address: [198.51.100.0/24, 2001:db8::/48]
    sampling: 500
```

An exporter takes the rate of the longest prefix holding its address, and `defaults:
sampling` when none does. An address or prefix may be listed only once. A record that
carries a rate always counts by its own. The rate is for detection only: the flows
`collect` writes are not changed.

With no rate to go by, `collect` warns once an exporter's records have carried none for 15
minutes, and [`detect_matches_unscaled_total`](#metrics) counts them from the first.

## Timing

| Setting  | Default | Meaning                                                                    |
| -------- | ------- | -------------------------------------------------------------------------- |
| `window` | `60s`   | Rates are averaged over this span. At least the exporters' active timeout. |
| `raise`  | `3s`    | Seconds in a row at or over the threshold before an alert is raised.       |
| `clear`  | `60s`   | Seconds in a row under the threshold before an alert is cleared.           |

Each is whole seconds, up to an hour: `60s`, `2m`, or a number of seconds.

### How traffic is counted

Each flow record counts in the second it arrives, and a rule's rate is what arrived over the
last `window` seconds, divided by `window`. It is a moving average, judged every second: the
same as summing a minute of flows and dividing by 60, but sliding by a second rather than a
minute.

![Packets arriving each second as columns, and the rule's rate as a line: the sum of the
last 10 seconds, divided by 10.](images/detect-moving-average.svg)

The flows' own start and end times are not used. They come from the exporter's clock, and
many exporters keep a long flow's first packet as its start across reports, while its
counters hold only the traffic since the last one.

An exporter reports a long flow once per active timeout, with that timeout's traffic at
once. A `window` at least as long as the active timeout averages each report out; a shorter
one turns it into a spike, and can raise false alerts on ordinary large transfers. Keep
`window` at the exporters' active timeout or more.

![A steady flow reported every 60 seconds: a flat 10k pps with a 60 second window, and
spikes of 60k pps over the threshold with a 10 second
window.](images/detect-window-and-active-timeout.svg)

Detection cannot be faster than the exporters report. A flood of short flows shows up after
their inactive timeout. Traffic in long flows, such as an amplification attack from a fixed
set of reflectors, shows up over the first active timeout, as its reports arrive. Short
exporter timeouts, about 10 to 15 seconds with a `window` to match, detect sooner.

![A two-minute flood of short flows: its records arrive 15 seconds later, the rule's rate
climbs as the window fills, and the alert is raised 46 seconds after the flood starts and
cleared 104 seconds after it ends.](images/detect-flood-to-alert.svg)

The clock is the time datagrams are received; replaying a capture uses the capture's times.
A second is judged once every input has passed it, so several inputs are counted together.
An input more than 2 seconds behind the others, such as a capture replayed next to live
traffic, is not waited for, and what it brings from before a rule's window is not counted.

If the clock is set back by more than 2 seconds, a warning is logged and rates are counted
over from the new time. Alerts stay raised, and clear by the new clock.

To see what each rule counts, log at debug level for the detector. Every flow record a rule
matches is logged, with its bytes and packets after sampling and the rule's rates over its
window, so keep it to troubleshooting:

```bash
RUST_LOG=info,rustflow_detect=debug rustflow collect ...
```

## Alerts

An alert is raised and later cleared; every event of an alert carries its `id`. In between,
it is updated when it reaches a threshold of its rule that it had not reached before: here,
a rule with `threshold: { pps: 20k, bps: 70m }` is raised by its packets, and reaches its
bits two seconds later. A rule has one alert at a time, so an update is not a second alert.

```json
{"event":"raised","id":"acme-dns-udp@2027-01-15T08:00:26Z","rule":"acme-dns-udp","labels":{"customer":"acme","service":"dns"},"match":{"dst_addr":"192.0.2.53","dst_port":53,"proto":"udp"},"threshold":{"bps":70000000,"pps":20000},"start":"2027-01-15T08:00:26Z","detected":"2027-01-15T08:00:32Z","rates":{"bps":48000000,"pps":60000,"fps":2},"exceeded":["pps"]}
{"event":"updated","id":"acme-dns-udp@2027-01-15T08:00:26Z","rule":"acme-dns-udp","labels":{"customer":"acme","service":"dns"},"match":{"dst_addr":"192.0.2.53","dst_port":53,"proto":"udp"},"threshold":{"bps":70000000,"pps":20000},"start":"2027-01-15T08:00:26Z","detected":"2027-01-15T08:00:34Z","rates":{"bps":80000000,"pps":100000,"fps":4},"exceeded":["bps","pps"]}
{"event":"cleared","id":"acme-dns-udp@2027-01-15T08:00:26Z","rule":"acme-dns-udp","labels":{"customer":"acme","service":"dns"},"match":{"dst_addr":"192.0.2.53","dst_port":53,"proto":"udp"},"threshold":{"bps":70000000,"pps":20000},"start":"2027-01-15T08:00:26Z","end":"2027-01-15T08:01:03Z","detected":"2027-01-15T08:01:13Z","peak":{"bps":80000000,"pps":100000,"fps":4},"exceeded":["bps","pps"]}
```

| Field       | Meaning                                                                          |
| ----------- | -------------------------------------------------------------------------------- |
| `labels`    | The rule's `labels`; empty when it has none.                                     |
| `match`     | The rule's `match`, its values as written; empty when it has none.               |
| `threshold` | The rule's `threshold`, in plain numbers per second; only the rates it sets.     |
| `start`     | Start of the first window over the threshold.                                    |
| `end`       | End of the last window over the threshold. Only when cleared.                    |
| `detected`  | The second the event came at.                                                    |
| `rates`     | When raised, the highest rates over a window so far; when updated, the window's. |
| `exceeded`  | The thresholds reached since the alert started.                                  |
| `peak`      | The highest rates over a window for the whole alert. Only when cleared.          |

Times are when flows arrived, as in their `time_received_ns`. The flows behind an alert are
those received from `start` to `end` that match the rule, in `collect`'s output.

### Alert commands

The command is split on whitespace and run without a shell, so anything more than a
program and its arguments belongs in a script: `--alert-exec '/usr/local/bin/notify --to ops'`.
It runs once per event, one at a time, so it sees an alert's `raised` before its
`cleared`. For example, to post alerts to a
chat webhook:

```sh
#!/bin/sh
curl -fsS -m 10 -H 'Content-Type: application/json' --data-binary @- "$ALERT_URL"
```

- The program must be there when `collect` starts: one that is missing or not executable
  is an error then, not at the first alert.
- Its standard output and standard error go to `collect`'s standard error, never among the
  flows.
- A command that exits unsuccessfully is logged; it is not retried.
- A command still running after 30 seconds is killed, with everything it started, so the
  alerts after it are not held up.
- Alerts wait for the command in a queue of 1,024; when it is full, new ones are dropped and
  an error is logged.
- With `RUST_LOG=debug`, each run is logged with the JSON the command is given, to check a
  script against what it receives.

When `collect` stops, alerts still waiting are given 30 seconds; after that it logs how many
were not delivered, and exits.

Stopping does not clear the alerts that are up, since their traffic may go on: they get no
`cleared`. If it does go on, `collect` raises them again when it is back, as new alerts with
an `id` of their own. A receiver that keeps alerts open should close them itself after a
while, or when the same `rule` is raised again.

## Metrics

`collect` exports what detection is doing with its other [Prometheus
metrics](collector.md#prometheus-metrics). A rule has series of its own only while it has
traffic in its window, or once it has raised an alert, so their number follows the traffic
rather than the size of the rules file.

| Metric                                         | Meaning                                                                    |
| ---------------------------------------------- | -------------------------------------------------------------------------- |
| `detect_bits_per_second{rule}`                 | The rule's rate over its window, as last judged.                           |
| `detect_packets_per_second{rule}`              | The same, in packets.                                                      |
| `detect_flow_records_per_second{rule}`         | The same, in flow records.                                                 |
| `detect_threshold_ratio{rule,rate}`            | The rate over its threshold, for each threshold set: 1 or more is over it. |
| `detect_alert_active{rule}`                    | 1 while the rule's alert is raised.                                        |
| `detect_alerts_raised_total{rule}`             | Alerts the rule has raised.                                                |
| `detect_rules`                                 | Rules loaded.                                                              |
| `detect_rules_reloads_total`                   | Times the rules were reloaded.                                             |
| `detect_rules_reload_failures_total`           | Reloads that failed and left the rules as they were.                       |
| `detect_clock_timestamp_seconds`               | The time up to which the traffic has been judged.                          |
| `detect_clock_set_back_total`                  | Times the clock went back and rates were counted over.                     |
| `detect_matches_total`                         | Flow records counted for a rule, once per rule matched.                    |
| `detect_matches_late_total`                    | Matches left out, received before their rule's window.                     |
| `detect_matches_assumed_rate_total`            | Matches of records without a sampling rate, scaled by the rules file's.    |
| `detect_matches_unscaled_total`                | Matches of records without one, and none in the rules file: unsampled.     |
| `detect_alerts_dropped_total`                  | Alerts dropped because the alert command was not keeping up.               |
| `detect_alerts_failed_total`                   | Alerts the alert command failed on.                                        |

A rule's `labels` follow `rule` on each of its series:

```text
detect_packets_per_second{rule="acme-dns-udp",customer="acme",service="dns"} 60000
```

The rules closest to a threshold, whatever it is set in:

```promql
topk(10, max by (rule) (detect_threshold_ratio))
```

The alerts raised now, by customer:

```promql
sum by (customer) (detect_alert_active)
```

Detection that has stopped judging, with live inputs:

```promql
time() - detect_clock_timestamp_seconds > 30
```

Alerts are raised and cleared by `collect`, every second. A scrape can miss a short one, so
alert on `detect_alert_active` or `increase(detect_alerts_raised_total[5m])` rather than on
the rates.

## Reloading the rules

`collect` watches the rules file and loads it again whenever it changes, without stopping.
Rules are known by their `name`:

- A rule that keeps its name keeps its traffic and its alert, even when its match,
  threshold or timing changed. A new `window` keeps the seconds both windows hold.
- A rule that is gone has its active alert cleared right away, with `detected` the second
  of the reload.
- A new rule starts with no traffic.

A file that fails to load is logged, and the rules in use stay until the file is fixed.
Renaming a rule is removing it and adding another.

## Many rules

Rules are filed under their `dst_addr` prefixes, or `src_addr` when they have no
`dst_addr`, in a hash table per prefix length. A flow is tested only against the rules of
the prefixes holding its addresses, so matching costs about the same with 100,000 rules as
with 1,000. It grows with the number of distinct prefix lengths the rules use. Rules with
neither address are tested against every flow; their number is logged at startup.

```bash
cargo bench -p rustflow_detect --bench matcher
```
