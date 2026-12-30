# Supported protocols

Choose the [collector input](collector.md#network-input) that matches your
exporter. The same `netflow://` input accepts both NetFlow versions and IPFIX.

| Protocol | Version | Input        |
| -------- | ------- | ------------ |
| NetFlow  | v5      | `netflow://` |
| NetFlow  | v9      | `netflow://` |
| IPFIX    | v10     | `netflow://` |
| sFlow    | v5      | `sflow://`   |

## NetFlow v5

- [NetFlow Version 5 Flow-Record Format](https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html)

## NetFlow v9

- [RFC 3954 — Cisco Systems NetFlow Services Export Version 9](https://datatracker.ietf.org/doc/html/rfc3954)

## IPFIX

For live IPFIX collection, configure your exporter to send over UDP.
RustFlow can also [read IPFIX datagrams from a capture](collector.md#pcap-input).

- [RFC 7011 — Specification of the IP Flow Information Export (IPFIX) Protocol](https://datatracker.ietf.org/doc/html/rfc7011)
- [RFC 7012 — Information Model for IP Flow Information Export](https://datatracker.ietf.org/doc/html/rfc7012)
- [RFC 5473 — Reducing Redundancy in IP Flow Information Export (IPFIX) and Packet Sampling (PSAMP) Reports](https://datatracker.ietf.org/doc/html/rfc5473)
- [RFC 5610 — Exporting Type Information for IPFIX Information Elements](https://datatracker.ietf.org/doc/html/rfc5610)
- [RFC 6313 — Export of Structured Data in IP Flow Information Export (IPFIX)](https://datatracker.ietf.org/doc/html/rfc6313)
- [RFC 7373 — Textual Representation of IP Flow Information Export (IPFIX) Abstract Data Types](https://datatracker.ietf.org/doc/html/rfc7373)
- [IANA IPFIX Information Elements](https://www.iana.org/assignments/ipfix/ipfix.xhtml)

## sFlow v5

- [sFlow Version 5 Specification](https://sflow.org/sflow_version_5.txt)
- [sFlow Dropped Packet Notification Structures](https://sflow.org/sflow_drops.txt)

## Limits and choices

RustFlow doesn't implement every part of these specifications, and in a few
places it reads them its own way. The section numbers are those of the
RFC named beside them.

### Not supported

- **Other transports:** the collector and the exporter use UDP only. RFC
  7011 also has SCTP, TCP, and DTLS (10.1, 11.1).
- **Data before its template:** RustFlow doesn't keep such data to decode
  later. Raw output shows it undecoded, and it gives no flows (RFC 3954 9,
  RFC 7011 8).
- **Sampling rates of an interface or a line card:** RustFlow doesn't apply
  them to the flows of that interface or card (RFC 3954 6.1).
- **Reports about the exporter:** the options records of RFC 7011 4, such
  as the number of flows not sent, appear only in raw output. RustFlow's
  own exporter doesn't send them.
- **Common properties:** RustFlow doesn't read a set with several IDs as its
  scope (RFC 5473 7.1). It leaves out a list inside a set, and doesn't
  expand a flow's list of set IDs (RFC 6313 10.1).
- **Type records without `privateEnterpriseNumber`:** RustFlow ignores them
  (RFC 5610 3.8).

### Different from the specification

- **Templates belong to an exporter's address**, not to its address and
  source port. Set [`per_port=true`](collector.md#exporters-per-source-port)
  to follow RFC 7011 8 and RFC 3954 5.1.
- **A flow whose common properties are missing or expired** is written
  without them. RFC 5473 6.1 discards it when they have expired.
- **A value longer than its set** doesn't discard the whole message, as RFC
  7011 9.1 asks. RustFlow keeps the rest of the message and shows that set
  undecoded.
- **A message that arrives twice** gives its flows twice.
- **An integer sent in more octets than its type has** can be out of the
  type's range, such as a protocol of 300. Raw output prints it as sent (RFC
  7373 4.2), and the common flow leaves it out.
- **Lists** are JSON structures in raw output. RFC 7373 4.11 gives them no
  text form.
- **Elements that only `--ie-mapping` or a type record defines** appear in
  raw output by number, such as `32473/5`, not by name (RFC 7373 3).
- **Malformed messages** are all counted in the metrics, but the log explains
  at most one a minute for each input (RFC 7011 9.1).

### Where the specification leaves it open

- **A sampling rate** from an options record expires after
  `--template-timeout`, like a template. An exporter has to repeat it.
- **Total counters** (`octetTotalCount`, `packetTotalCount`) fill `bytes` and
  `packets` when a record has no delta counters. If the exporter reports the
  same flow again, adding up its records counts the earlier traffic twice.
- **Stored state** is limited to 4,096 exporters for each input and 4,096
  templates for each exporter. Beyond that, RustFlow drops the entry
  closest to expiring.
- **Lists inside lists** are read eight deep. A deeper or malformed list
  appears in raw output as hexadecimal octets, and the rest of the record is
  still read.
- **A template with an ID below 256**, or 1 to 3 stray octets after the last
  set, discards the whole IPFIX message.
- **An `--ie-mapping` definition** can replace that of an IANA element.
  RustFlow logs a warning when it does.
- **Data after the end of an IPFIX message** in the same datagram is ignored.
