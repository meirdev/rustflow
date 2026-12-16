# Supported Protocols

RustFlow supports the following flow protocols:

| Protocol | Version |
| -------- | ------- |
| NetFlow  | v5      |
| NetFlow  | v9      |
| IPFIX    | v10     |
| sFlow    | v5      |

## NetFlow v5

- [NetFlow Version 5 Flow-Record Format](https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html)

## NetFlow v9

- [RFC 3954 — Cisco Systems NetFlow Services Export Version 9](https://datatracker.ietf.org/doc/html/rfc3954)

## IPFIX

**Note:** IPFIX collection is currently supported over UDP only.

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
