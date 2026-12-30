# RFC audit, December 2026

Every RFC that `docs/protocols.md` lists was read section by section against the code, and
each requirement was given a verdict. The tables are one file per RFC; the scripts behind
the experiments are in `experiments/`.

| RFC | File | Requirements | Tested before | Held, no test | Fails | Not implemented | Two readings | Does not apply |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3954, NetFlow v9 | [rfc3954.md](rfc3954.md) | 120 | 74 | 28 | 1 | 3 | 6 | 8 |
| 7011, IPFIX, sections 1 to 7 | [rfc7011-part1.md](rfc7011-part1.md) | 114 | 74 | 22 | 2 | 4 | 3 | 9 |
| 7011, IPFIX, sections 8 to 13 | [rfc7011-part2.md](rfc7011-part2.md) | 117 | 37 | 25 | 5 | 18 | 4 | 28 |
| 7012, information model | [rfc7012.md](rfc7012.md) | 38 | 17 | 10 | 0 | 1 | 1 | 9 |
| 5473, common properties | [rfc5473.md](rfc5473.md) | 56 | 17 | 7 | 5 | 8 | 2 | 17 |
| 5610, type information | [rfc5610.md](rfc5610.md) | 51 | 20 | 13 | 4 | 1 | 3 | 10 |
| 6313, structured data | [rfc6313.md](rfc6313.md) | 73 | 28 | 33 | 1 | 3 | 1 | 7 |
| 7373, text form of values | [rfc7373.md](rfc7373.md) | 43 | 20 | 5 | 2 | 2 | 4 | 10 |
| Total | | 612 | 287 | 143 | 20 | 40 | 24 | 98 |

The verdicts in the tables are as found, before any test was added. "Held, no test" rows
were checked by an experiment or by reading the code. Rows are numbered `<section>-<n>`.

sFlow v5 and NetFlow v5 are not RFCs and were not part of this pass.

## Tests added from the audit

Nothing in rustflow's behaviour was changed. Added:

- 71 conformance cases (122 before, 193 now): 14 for RFC 3954, 17 for RFC 7011, 19 for
  RFC 6313, 8 for RFC 5610, 6 for RFC 5473, 2 for RFC 7012, 5 for RFC 7373. The list is in
  `tests/fixtures/conformance/INDEX.md`.
- Live-collector tests: `tests/test_sequence.py` (IPFIX sequence numbers),
  `tests/test_netflow_v9.py` (NetFlow v9 sequence numbers, `--template-timeout`, the life
  of a stated sampling rate), `tests/test_type_information.py`, and additions to
  `tests/test_generate.py`, `tests/test_fields.py` and `tests/test_parser_limits.py`.
- Rust: `crates/rustflow_core/tests/round_trip.rs` now parses, writes and parses again
  every NetFlow v9 and IPFIX conformance capture, and checks that the examples the RFCs
  print (RFC 3954 section 11, RFC 7011 appendix A) are written back octet for octet; unit
  tests for set padding and refused template records in both encoders; a test that an
  exported message carries the current time.

Three of the new cases stated what the RFC requires and failed when they were added:
`ipfix/rfc6313_5_5_set_padding_after_lists`, `ipfix/rfc5610_3_9_observation_domain` and
`ipfix/rfc5610_3_10_unassigned_semantics`. All three pass since the fixes below.

Rows that still have no test: integers in a field wider than their type (waits for a
decision, below); the bytes the IPFIX encoder writes for lists; `rustflow export` sending
templates first and again (it needs root); eviction past 4096 exporters; the UDP checksum.

## Where rustflow does not do what the RFC says

### Bugs

| Row | What happens | Seen with |
| --- | --- | --- |
| 6313 `5.5-2` (fixed) | When a template holds only a variable-length list, each padding octet at the end of a Set was read as one more record, and an empty flow was written for it. Records of zeros at the end of such a Set are now its padding. | `experiments/rfc6313/padding.py` |
| 5610 `3.9-1` (fixed) | Type records were kept per exporter, not per observation domain: a record sent in domain 1 typed the element in domain 2. They are now kept per domain, as `docs/collector.md` says. | `experiments/rfc5610/exp1.py` |
| 5610 `3.10-5b` (fixed) | A type record with a semantics value IANA has not assigned was accepted as if it had none. It is now a semantics like any other: valid for a numeric type, ignored for the types that allow only default. | same |
| 3954 `8-S` (not an RFC rule, fixed) | With two samplers of different rates, a flow that names no sampler, sampler 0 or an unknown one took the rate of whichever sampler was announced last. It now has no rate unless the samplers agree. | `experiments/rfc3954/e25_unsampled_sampler_0.py` |
| 7011 `10.3.2-5` (counter fixed) | A duplicated message is taken for a late one and its flows are written again. It was also counted as recovering an earlier loss; a late message now recovers only the numbers a gap skipped, each once. | `experiments/rfc7011-part2/e05_sequence_live.py` |
| 7011 `2-5` (fixed) | `generate --flows-per-packet 0` sent Data Sets with no record. It is now refused. | `experiments/rfc7011-part1/e8_generate.py` |
| 7011 `10.3.3-2` (fixed) | `generate` had no bound on message size: above 30 IPv4 flows per packet the datagram was larger than a 1500-octet MTU. More flows than a 1400-octet message holds (29 IPv4, 19 IPv6) are now refused. | `experiments/rfc7011-part2/e08_generate.py` |
| 7011 `9.1-2` | A variable-length value longer than its Set does not get the whole message discarded (the deviation the suite already had). | `ipfix/s9_1_malformed_variable_length` |

### Choices we made that the RFC words differently

- **Templates per exporter address, not per UDP session**, unless `per_port=true`
  (7011 `8-3`, `8.4-10`, `3.1-10`; 3954 `5.1-8` with erratum 2979; 5473 `5-2`;
  5610 `3.9-2b`). Documented and tested both ways.
- **Common properties** (5473): a flow that names an expired or withdrawn set is written
  without the properties, where 6.1 says the record MUST be discarded (`6.1-2`, `6.1-4`,
  `6-7`). The lifetime defaults to 600 seconds, where 6.1 asks for at least three times
  the exporter's refresh, 1800 seconds at the RFC's defaults (`6.1-6`). Nothing is logged
  when a set expires (`6.1-3`). Flows are not held until their properties arrive
  (`6-3`). Properties scoped to several IDs (figure 7) are not read.
- **Data before its template is not kept** and decoded later (3954 `9-1`, a SHOULD;
  7011 `8-9`, a MAY).
- **A stated sampling rate is dropped after the template timeout**, even while the
  exporter keeps sending data and templates. The RFCs do not ask for this and the docs do
  not say it (3954 `6.2-5`).
- **Integers in a field wider than their type** are read at the field's width, so raw
  output can print a protocol of 300 or a port of 70000 (7373 `4.2-4`, `4.3-2`). The
  common flow leaves such a value out.
- **Lists are printed as JSON structures** in raw output, where RFC 7373 4.11 says lists
  have no text form.

### Not implemented

- Transport: SCTP and DTLS (both a MUST in RFC 7011), TCP, the default port 4739.
- Collector: no log line for a malformed message or an ignored withdrawal, only counters
  (7011 `9.1-3`, `8.1-9`); no shutting out of an exporter that keeps sending malformed
  messages (`9.1-6`); state limits are constants, not options (`11.4-2`); no list of
  allowed exporter addresses (`11.5-1`); the four reporting options templates of RFC 7011
  section 4 are decoded but nothing is made of them (`4-2`).
- Exporter: one copy of the templates before the first data, not several (`8.4-3`); the
  message size of `export` is fixed at 1400 (`10.3.3-1`); none of the section 4 options
  templates is sent.
- RFC 5610: a type record without privateEnterpriseNumber is not read (`3.8-2`).
- RFC 6313: a list inside a set of common properties is left out; a basicList of
  commonPropertiesId in a flow record is not expanded; the encoder writes the one-octet
  length for short lists where the three-octet form is RECOMMENDED.
- RFC 7012: `--ie-mapping` accepts a definition of the reserved element 0 and a
  redefinition of an IANA element (`4-7`).
- RFC 7373: an element known only from `--ie-mapping` or a type record is printed under
  its number, not its name, in raw output (`3-2`).
- RFC 3954: no discarding of templates when the exporter's clock changes (`9-7`); a rate
  scoped to an interface or a line card is not applied to that interface's flows.

### Where the RFC is silent and rustflow picks a reading

Now pinned by robustness cases: octets after the message's Length, a second message
included, are dropped without a count; a template record with a reserved ID discards the
whole message; 1 to 3 stray octets after the last Set discard the message; a
subTemplateMultiList group with a length of 0 is an empty group, where erratum 3232 calls
anything under 4 invalid; lists nest 8 deep and a deeper one is kept as octets; a
malformed list is kept as octets and its neighbours are still read.

## Docs that do not match

- Not written anywhere: the life of a stated sampling rate, the list nesting limit, what a
  malformed list is printed as, that a basicList of commonPropertiesId is not expanded.
