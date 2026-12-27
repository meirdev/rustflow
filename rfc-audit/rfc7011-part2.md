# RFC 7011, part 2: sections 8 to 13, appendix A, errata

Read in full: lines 2117 to 3870 of `rfc7011.txt` (sections 8 to 13 and appendix A) and
`errata7011.txt`. RFC 7011 has **no appendix B**; appendix A is followed by the references.

Experiments are in `rfc-audit/experiments/rfc7011-part2/`
(`lib.py` holds the helpers; each `eNN_*.py` runs alone with `python3 -B`). "e05 S3" means
scenario S3 printed by `e05_sequence_live.py`.

## Result

| Verdict | Rows |
| --- | --- |
| ok, tested | 37 |
| ok, untested | 25 |
| fails | 5 |
| not implemented | 18 |
| unclear | 4 |
| n/a | 28 (grouped) |

**FAILS**

- `9.1-2` A variable-length value longer than its Set does not get the message discarded (the
  suite's one known deviation; `s9_1_malformed_variable_length`, confirmed by e09).
- `8-3`, `8.4-10` By default a Transport Session is the exporter's address without its UDP
  source port, so templates of one session decode data of another. Deliberate, documented,
  `?per_port=true` follows the RFC; `tests/test_per_port.py` asserts both behaviours.
- `10.3.2-5` A duplicated message is not told apart from a late one: its flows are written
  a second time, and it is counted as `sequence_recovered` whenever an earlier loss is still
  outstanding (e05 S4, S4b).
- `10.3.3-2` `rustflow generate` has no bound on the message size: above 30 IPv4 flows per
  packet the datagram passes a 1500-octet MTU (e08 B).

**NOT IMPLEMENTED** (MUST or SHOULD)

- `10.1-1` SCTP (MUST for a compliant implementation). `11.1-1` DTLS for UDP (MUST).
- `10.3.3-1` No option for the exporter's maximum message size (fixed at 1400 octets).
- `10.3.3-3` 512-octet packets when the path MTU is unknown (SHOULD).
- `8.4-3` Several copies of the templates before the first data (SHOULD); one copy is sent.
- `9.1-3`, `8.1-9` No log entry for a malformed message or a withdrawal of an unknown
  template (SHOULD); malformed messages are counted in `parse_errors_total` only.
- `9.1-6` No stop for a clearly malfunctioning exporter (SHOULD).
- `10.1-4` `collect` has no default port (4739); the input URL must name one.
- `11.4-2` The state limits are constants, not options (SHOULD if provided).
- `11.5-1` No way to accept only known exporter addresses ("open" collector, discouraged).
- `11-1` Packet contents (`export --mode packet`) go out unencrypted (SHOULD secure).
- MAY, not done: `8-9`/`9.3-3` buffering data that waits for its template, `8.2-4` ordering
  template actions by Export Time, `9.1-5`, `10.1-3` TCP, `10.3.5-1` several collectors.

**UNCLEAR**

- `10.3.2-3` Is the Sequence Number one count per Transport Session (10.3.2) or per
  Observation Domain within it (3.1)? rustflow: per source address and port, per domain.
- `9.1-7` rustflow also discards whole messages for reasons 9.1 does not list (Template ID
  below 256, stray octets after the last Set).
- `9.1-8` Octets after the message's Length in a datagram, or a second message in the same
  datagram, are dropped without any error or count (e04 a, b).
- `9.1-4b` Four non-zero octets after the last record of a Template Set get the message
  discarded (e04 j).

**OK BUT UNTESTED** (most important first)

- `9-4`, `9-5`, `10.3.2-2`, `10.3.2-4`, `11.6-1` IPFIX sequence tracking end to end: no test
  sends IPFIX with a gap, a swap, a wrap or two domains (only `test_generate.py` asserts
  zero). e05.
- `8.4-4b` A template sent again before its lifetime ends lives on from then (e01).
- `8.1-3` Template actions take effect in the order they appear inside one message (e02).
- `8.1-2b`, `8.1-6b`, `8.1-8` Withdrawals in other shapes: several in one Set with padding,
  next to a new definition, of a template never sent (e03).
- `8.4-1`, `8.4-2`, `8-7`, `8-11`, `8.2-1` Exporter side: templates first, sent again every
  `--template-interval`, with the options template in one message, Export Time not going
  back (e08).
- `9.3-1` Session state (the sampling rate) is dropped after the idle timeout (e10).
- `10-1b` The largest message a datagram holds over IPv6, 65527 octets (e07).
- `8-2b` What happens past 4096 templates or 4096 exporters (e06).

## 8. Template Management

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 8-1 | "The Exporting Process assigns and maintains Template IDs per Transport Session and Observation Domain. A newly created Template Record is assigned an unused Template ID" | exporter | Fixed IDs: export 256 to 260 (`crates/rustflow_export/src/ipfix/template.rs:10-14`), generate 256 and 257 (`crates/rustflow_generate/src/lib.rs:24-25`), one domain (`--observation-domain-id`). | `exporter.rs` tests `ipv4_and_ipv6_flows_are_sent`, `tests/test_generate.py` (the collector decodes every record) | ok, tested | |
| 8-2 | "The Collecting Process MUST store all received Template Record information for the duration of each Transport Session until reuse or withdrawal ... or expiry over UDP" | collector | One store per exporter, keyed by (domain, Template ID) (`crates/rustflow_core/src/ipfix/parser.rs:26,112-120`; `reader/processor.rs:219-232`). | `s8_template_refresh`, `s3_4_1_template_record`, `rfc5471_3_5_3_largest_template` | ok, tested | |
| 8-2b | same, past the limit | collector | At most 4096 templates per exporter (all domains together) and 4096 exporters per input (`reader/processor.rs:18,22`); past that the entry nearest its expiry is dropped (`timed_map.rs:32-36,75-85`), with no log or counter. | experiment e06: 4097 templates leave one of the oldest undecoded; 4097 exporters lose one exporter's state | ok, untested | pytest (robustness): 4097 Template Records of one field (IDs 256 to 4352) in five messages 1 s apart, then one Data Set per template. Expect 4096 decoded Sets and exactly 1 undecoded, its ID among the first message's. `e06_limits.py` builds it. |
| 8-3 | "a Collecting Process MUST NOT use Templates from one Transport Session to decode Data Sets in a subsequent Transport Session" | collector | Over UDP a session is the exporter's address; the source port counts only with `?per_port=true` (`reader/processor.rs:289-294`). By default data from a new source port (a restarted Exporting Process) is decoded by the templates of the old one until they are replaced or expire. Deliberate: `docs/collector.md:172-186`. | `tests/test_per_port.py::test_a_template_of_one_port_does_not_decode_the_data_of_another`, `::test_each_port_has_its_own_templates` (assert both modes) | fails | None: both behaviours are tested. Decision for Meir: keep the default, or follow the RFC by default. |
| 8-4 | "the Exporting Process MAY choose to export Flow Records without this Information Element in a Data Record described by a new Template" | exporter | Not used: an IPv4 and an IPv6 template, always whole. | | n/a | |
| 8-5 | "the different occurrences of this Information Element SHOULD follow the logical order of their treatments" | exporter | No template of export or generate holds an element twice. | code reading | n/a | |
| 8-6 | "Collecting Processes MUST properly handle Templates with multiple identical Information Elements." | collector | Every value is kept, in template order; in raw output a repeated element is an array. A common flow takes the **last** occurrence (in the RFC's IPv4-in-IPv4 example, the inner header). | `s3_4_1_template_record` (template 257: port twice, address three times; flow has port 1002 and 192.0.2.3) | ok, tested | |
| 8-7 | "The Exporting Process SHOULD transmit the Template Set and Options Template Set in advance of any Data Sets that use that (Options) Template ID" | exporter | export: `crates/rustflow_export/src/lib.rs:74-75` sends templates, then the options record, before the capture loop. generate: `crates/rustflow_generate/src/lib.rs:442-443`. | generate: `tests/test_generate.py` (`undecoded_sets_total == 0`), e08 A. export: code reading only | ok, untested | pytest for generate: receive on a loopback socket `generate -n 4 -f 10 -r 0`; the first datagram holds Set 2 (Template 256) and Set 3 (257) and no Data Set; no Data Set of 256 or 257 arrives before it. `e08_generate.py` decodes the datagrams. |
| 8-8 | "a Collecting Process MUST NOT assume that the Data Set and the associated Template Set (or Options Template Set) are exported in the same IPFIX Message." | collector | Templates are kept across messages (`ipfix/parser.rs:112-120`). | `s8_template_refresh`, `s8_template_id_scope` | ok, tested | |
| 8-9 | "the Collecting Process MAY buffer Data Records for which it has no Templates" | collector | Not done: the Set is reported undecoded and counted (`undecoded_sets_total`). | `s8_data_before_template` (shows they stay undecoded) | not implemented | |
| 8-10 | "Different Observation Domains within a Transport Session MAY use the same Template ID value to refer to different Templates; Collecting Processes MUST properly handle this case." | collector | Key is (domain, Template ID) (`ipfix/parser.rs:26`). | `s8_template_id_scope` | ok, tested | |
| 8-11 | "Options Templates and Templates that are related or interdependent ... SHOULD be sent together in the same IPFIX Message." | exporter | Both exporters send their templates and their options template in one message (`rustflow_export/src/exporter.rs:115-121`; `rustflow_generate/src/lib.rs:338-343`). | e08 A (first datagram: "template 256; options template 257") | ok, untested | Same pytest as 8-7: the first datagram holds both Sets. |

## 8.1 Template Withdrawal and Redefinition

Over UDP this section yields to 8.4: withdrawals are not sent and are ignored.

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 8.1-1 | "After receiving a Template Withdrawal, a Collecting Process MUST stop using the Template ... Note that this mechanism does not apply when UDP is used" | | UDP only. | | n/a | |
| 8.1-2 | "A Template Withdrawal consists of a Template Record for the Template ID to be withdrawn, with a Field Count of 0." "The Set ID field MUST contain the value 2 ... or the value 3" | collector | Read as a record of no fields; an options withdrawal has no Scope Field Count (`ipfix/parser.rs:400-436`, `ipfix/mod.rs:49-63`); never stored (`parser.rs:82,89`). | `s8_1_template_withdrawal` | ok, tested | |
| 8.1-2b | "Multiple Template IDs MAY be withdrawn with a single Template Withdrawal; in that case, padding MAY be used." | collector | Records are read while 4 or more octets remain and are not all zero (`parser.rs:346-358`), so 4 zero octets after two withdrawals are padding. | experiment e03 (message 2) | ok, untested | Add to `s8_1_template_withdrawal`: a Template Set of withdrawals of 256 and 257 followed by 4 zero octets (Set Length 16). The message is read (two records of no fields), and Data of 256 and 257 after it is decoded by the templates sent before. |
| 8.1-3 | "Template Withdrawals MAY appear interleaved with Template Sets, Options Template Sets, and Data Sets ... the Templates and Template Withdrawals shall be interpreted as taking effect in the order in which they appear in the IPFIX Message." | collector | Sets are handled one after another (`parser.rs:68-71`): each Data Set is read by the definition in force at its place. | experiment e02 | ok, untested | New case `s8_1_actions_in_message_order`: one message with Template 256 = (8/4, 12/4, 2/4, 1/4), a Data Set of it, Template 256 = (8/4, 12/4, 2/8, 1/8), a Data Set of that. Expect both Data Sets decoded, each by the template before it. Second message, other domain: Data Set 300, then Template 300, then Data Set 300: the first is undecoded, the second decoded. `e02_in_message_order.py`. |
| 8.1-4 | "An Exporting Process SHOULD NOT send a Template Withdrawal until sufficient time has elapsed" | | Never sends one. | | n/a | |
| 8.1-5 | "The end of a Transport Session implicitly withdraws all the Templates ... This applies to SCTP and TCP only" | | | | n/a | |
| 8.1-6 | All Templates Withdrawal (Set 2, Template ID 2, Field Count 0) and All Options Templates Withdrawal (Set 3, Template ID 3), figures U and V | collector | Accepted as the only Template IDs below 256 (`ipfix/mod.rs:49-51`), and ignored. | `s8_1_template_withdrawal` | ok, tested | |
| 8.1-6b | the same, in one Set with other records | collector | Each record is judged alone. | experiment e03 (messages 7 and 9) | ok, untested | Add to the case of 8.1-2b: a Template Set holding (Template ID 2, count 0) and then Template 257 with fields; an Options Template Set holding a withdrawal of 258, (Template ID 3, count 0) and options template 259. The new templates are kept, the old ones too. |
| 8.1-7 | "Template IDs MAY be reused ... after withdrawing the Template." | | Over UDP reuse is by redefinition, 8.4-9. | | n/a | |
| 8.1-8 | "If a Collecting Process receives a Template Withdrawal for a Template or Options Template it does not presently have stored ... the Collecting Process MUST ignore the Template Withdrawal" | collector | Every withdrawal is ignored, known or not. | experiment e03 (message 4: withdrawals of 999 and 998) | ok, untested | Add to the case of 8.1-2b: withdrawals of Template 999 and options template 998, never sent. The message is read and changes nothing. |
| 8.1-9 | "... and SHOULD log the error." | collector | Nothing is logged at any level (e03 ran with `RUST_LOG=debug`). Over UDP 8.4 has every withdrawal ignored, so the error is the exporter sending one at all. | experiment e03 | not implemented | |
| 8.1-10 | identical template received again: "it SHOULD log the retransmission" | | Over UDP 8.4-8 says the opposite and takes precedence. | | n/a | |
| 8.1-11 | different template for an allocated ID: "the Collecting Process SHOULD log the error. Further Collecting Process actions are out of scope" | | Over UDP 8.4-9 (MUST replace) takes precedence. | | n/a | |

## 8.2 Sequencing Template Management Actions

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 8.2-1 | "an Exporting Process MUST sequence all Template management actions ... using the Export Time field" and "MUST NOT export a Data Set described by a new Template in an IPFIX Message with an Export Time before the Export Time of the IPFIX Message containing that Template." | exporter | Export Time is the wall clock at each send (`rustflow_export/src/exporter.rs:86`; generate `lib.rs` `send_sets`), and templates go first. Only a wall clock stepping back between the two sends could break it. | e08 A (Export Times never decrease) | ok, untested | In the pytest of 8-7: the Export Time of every message is at or after that of the first template message, and within a few seconds of the test's clock. |
| 8.2-2 | "If a new Template and a Data Set described by it appear in the same IPFIX Message, the Template Set containing the Template MUST appear before the Data Set in the Message." | exporter | Neither exporter puts templates and data in one message (`exporter.rs:103-127`). | e08 A; code reading | ok, untested | Covered by the pytest of 8-7 (no datagram holds both a Template Set and a Data Set). |
| 8.2-3 | "An Exporting Process MUST NOT export any Data Sets described by a withdrawn Template ..." | | No withdrawals. | | n/a | |
| 8.2-4 | "A Collecting Process MAY implement a buffer and use Export Time information to disambiguate the order of Template management actions. This buffer, if implemented, SHOULD be configurable" | collector | Not done: actions apply in arrival order and Export Time is not consulted, so an older definition arriving late replaces a newer one. | code reading (`ipfix/parser.rs:112-116`) | not implemented | |

## 8.3 Template Management over SCTP

| # | Requirement | Binds | | | Verdict | |
| --- | --- | --- | --- | --- | --- | --- |
| 8.3-1 | all of 8.3 (four MUST/MAY on SCTP streams and ordered delivery) | | SCTP only. | | n/a | |

## 8.4 Template Management over UDP

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 8.4-1 | "Exporting Processes using UDP as the transport protocol MUST periodically retransmit each active Template at regular intervals." | exporter | export: checked once a second (`rustflow_export/src/lib.rs:98-104`, `exporter.rs:75-77`), templates and the options record again. generate: `rustflow_generate/src/lib.rs:462-466`. | no test in the repository. generate: e08 A (templates at +0.00 s and +2.00 s with a 2 s interval). export: code reading | ok, untested | pytest for generate: `generate -r 2 -n 8 -f 1 --template-interval 2s` to a loopback socket; expect a second datagram with Sets 2 and 3 about 2 s after the first, followed by the options record, and its Sequence Number equal to the records sent before it. For export a Rust test next to `options_and_data_records_advance_the_sequence_number`: with `--template-interval 0s`, `should_send_template()` is true and `send_templates()` sends all templates of the mode plus the options template. |
| 8.4-2 | "The Template retransmission interval MUST be configurable" | exporter | `--template-interval` (export `args.rs:65-67`, default 60 s; generate default 30 s). | e08 A | ok, untested | Same pytest as 8.4-1. |
| 8.4-3 | "Before exporting any Data Records described by a given Template Record ... the Exporting Process SHOULD send multiple copies of the Template Record in a separate IPFIX Message" | exporter | A separate message, but one copy (`exporter.rs:112-127`); a collector that misses it waits a whole interval. | e08 A | not implemented | |
| 8.4-4 | "the Collecting Process MAY associate a lifetime with each Template received in a Transport Session. Templates not refreshed by the Exporting Process within the lifetime can then be discarded." "MAY be exposed by a configuration parameter" | collector | `--template-timeout`, 600 s by default (`rustflow_collect/src/args.rs:135-141`), counted from when the template was last received (`timed_map.rs:39-42,46-51`). Data does not refresh it. | `rfc5471_3_6_8_3_2_template_lifetime` | ok, tested | |
| 8.4-4b | the same: "refreshed ... within the lifetime" | collector | A template received again, identical or redefined, starts its lifetime anew (`parser.rs:115` inserts with a new expiry). | experiment e01: template at 0 s and 400 s, data at 800 s decoded; redefined at 1200 s, data at 1700 s decoded, at 1900 s undecoded | ok, untested | New case `s8_4_template_refresh_extends_lifetime` (times after the first message): Template 256 at 0 s; the same at 400 s; Data at 800 s is **decoded**; Template 256 redefined at 1200 s; Data at 1700 s decoded by the new definition; Data at 1900 s (700 s after the last template) undecoded. `e01_lifetime_refresh.py`. |
| 8.4-4c | "or MAY be derived from observation of the interval of periodic Template retransmissions ... In this latter case, the Template lifetime SHOULD default to at least 3 times the observed retransmission rate." | | Not derived, so the SHOULD does not apply. An exporter that resends templates less often than every 600 s loses them between resends unless `--template-timeout` is raised. | | n/a | |
| 8.4-5 | "Template Withdrawals (Section 8.1) MUST NOT be sent by Exporting Processes exporting via UDP" | exporter | No code in `rustflow_export` or `rustflow_generate` builds one (grep for "withdraw": none). | code reading; e08 A (no template record with Field Count 0) | ok, untested | Covered by the pytest of 8-7: no Template or Options Template record has a Field Count of 0. |
| 8.4-6 | "... and MUST be ignored by Collecting Processes collecting via UDP." | collector | `ipfix/parser.rs:78-93`: withdrawals are parsed and not applied. | `s8_1_template_withdrawal` | ok, tested | |
| 8.4-7 | "Template IDs MAY be reused by Exporting Processes by exporting a new Template for the Template ID after waiting at least 3 times the retransmission delay." | | The exporters never redefine a template. | | n/a | |
| 8.4-8 | identical template received again: "it SHOULD NOT log the retransmission" | collector | Nothing is logged; the stored template is replaced by an equal one. | behaviour: `s8_template_refresh`; no log: e03 with `RUST_LOG=debug` | ok, tested | |
| 8.4-9 | different template for an allocated ID: "the Collecting Process MUST replace the Template or Options Template for that Template ID with the newly received" | collector | `ipfix/parser.rs:112-116`; one key for templates and options templates, so either kind replaces the other. | `s8_4_template_id_reuse` | ok, tested | |
| 8.4-10 | "the Collecting Process SHOULD maintain the following ...: <IPFIX Device, Exporter source UDP port, Collector IP address, Collector destination UDP port, Observation Domain ID, Template ID, Template Definition, Last Received>." | collector | Kept: device address, domain, Template ID, definition, expiry; one store per input, so the collector's port is implied (`rustflow_collect/src/ingest.rs:153-162`). The exporter's source port only with `?per_port=true`. The collector's own address is not told apart on an input bound to a wildcard address. | `tests/test_per_port.py` | fails | None (see 8-3). |

## 9. The Collecting Process's Side

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 9-1 | "The Collecting Process MUST listen for association requests / connections" | collector | Binds a UDP socket per input (`reader/source.rs:56-58`); UDP has no connections. | every live pytest (`tests/test_generate.py`) | ok, tested | |
| 9-2 | "The Collecting Process MUST note the Information Element identifier of any Information Element that it does not understand and MAY discard that Information Element" | collector | Kept under its number (and enterprise number) with its octets. | `s9_unknown_information_elements`, `rfc7012_4_reserved_element_zero`, `s3_2_field_specifier` | ok, tested | |
| 9-3 | "The Collecting Process MUST accept padding in Data Records and Template Records. The padding size is the Set Length minus the size of the Set Header ..., modulo the minimum Record size" | collector | Data: `parser.rs:156-163`; templates: `parser.rs:346-358`. | `s3_3_1_set_padding`, `s3_3_1_template_set_padding`, `rfc5471_3_2_4_record_padding`, `s3_3_1_no_padding_after_variable_length_records` | ok, tested | |
| 9-4 | "A Collector SHOULD provide a logging mechanism for tracking out-of-sequence IPFIX Messages." | collector | Counters per exporter address and protocol: `sequence_missing_total`, `sequence_recovered_total`, `sequence_restarts_total` (`rustflow_collect/src/metrics.rs:416-433`), from `reader/sequence.rs`. No log line, and not per domain. | logic: unit tests in `reader/sequence.rs`. End to end for IPFIX: only `tests/test_generate.py` (all three are 0). Experiment e05 | ok, untested | New pytest `test_ipfix_sequence.py`, a listening collector with metrics (as `test_sflow_sequence_numbers_are_kept_for_each_port`), template (8/4, 12/4, 2/4, 1/4), one socket unless said. After each step read the three counters. (1) template message seq 0, Data of 2 records seq 0, options record seq 2, template again seq 3, Data of 1 record seq 3, of 1 record seq 4: all three stay 0. (2) Data seq 10: missing +5. (3) Data of 1 record seq 14, then Data of 3 records seq 11: missing +3, then recovered +3. `e05_sequence_live.py` S1 to S3. |
| 9-5 | "The IPFIX protocol has a Sequence Number field in the Export header that increases with the number of IPFIX Data Records in the IPFIX Message." | collector, exporter | Collector: the step of a message is its records in Data Sets, options records included, template records not (`reader/processor.rs:179-193`). A message with an undecoded Set has an unknown step: the next message is not judged (e05 S9: a loss right after it goes unseen). Exporter: `rustflow_export/src/exporter.rs:97`; generate `lib.rs:353,368-370`. | exporter: `exporter.rs` test `options_and_data_records_advance_the_sequence_number`, `tests/test_generate.py`. Collector: e05 S1 | ok, untested | Step (1) of the pytest of 9-4. Also in it: Data seq 2^32-2 of 4 records, then seq 2: no counter moves (wrap; e05 S6). |

## 9.1 Collecting Process Handling of Malformed IPFIX Messages

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 9.1-1 | "If the Collecting Process receives a malformed IPFIX Message, it MUST discard the IPFIX Message" for "a Set longer than its enclosing IPFIX Message, or an IPFIX Message shorter than an IPFIX Message Header" or "a reserved Version value" | collector | Header and every Set header and template record are checked before anything is kept (`ipfix/parser.rs:59-66,333-344,360-377`); another version is not IPFIX (`reader/processor.rs:311-335`). | `s9_1_malformed_message_header`, `s9_1_malformed_set_length`, `s9_1_templates_of_a_discarded_message`, `s9_1_template_record_overruns_set`, `rfc5471_3_6_4_options_template_without_scope` | ok, tested | |
| 9.1-2 | the same for "a variable-length Information Element longer than its enclosing Set" | collector | The message is kept: its templates are stored, its other Sets reported, and the broken Set reported undecoded (`parser.rs:158-162`), counted in `undecoded_sets_total`, not in `parse_errors_total`. | `s9_1_malformed_variable_length` (carries the deviation note); experiment e09: Template 300 sent in the broken message decodes later data, and the good Set's flow is written | fails | None: the case exists. Decision for Meir: fix (check Data Sets of known templates before keeping anything) or keep the deviation. |
| 9.1-3 | "... and SHOULD log the error." | collector | Counted (`parse_errors_total` by exporter and protocol, `unknown_version_total`; `rustflow_collect/src/ingest.rs:251-257`); no log line at any level, so what was wrong with the message is not recorded anywhere. | experiment e05 S11 (`RUST_LOG=debug`: no line; `parse_errors` +1, `unknown_version` +2) | not implemented | If kept as counters only: add to the pytest of 9-4 a message with Length 15: `parse_errors_total` +1; a datagram with version 11: `unknown_version_total` +1. |
| 9.1-4 | "Note that non-zero Set padding does not constitute a malformed IPFIX Message." | collector | Padding octets are never looked at in a Data Set; in a Template Set fewer than 4 octets are never looked at. | Data Set: `s3_3_1_set_padding`. Template Set with 3 octets 0xff: experiment e04 k | ok, tested | Optional, in `s3_3_1_template_set_padding`: a Template Set whose record is followed by 3 octets 0xff (not a 4-octet boundary, which is only a SHOULD): the template is kept. |
| 9.1-4b | the same, 4 non-zero octets after the last record of a Template Set | collector | Read as a record (Template ID 65535, Field Count 65535), which overruns the Set: the message is discarded. | experiment e04 j | unclear | Reading A: 3.3.1 has padding "shorter than any allowable record in this Set", and a withdrawal is 4 octets, so 4 octets are a record, not padding, and the message is rightly malformed. Reading B: over UDP withdrawals are not allowed, the shortest record is 8 octets, so 4 non-zero octets are padding and must not make the message malformed. rustflow follows A for non-zero octets and B for zero octets (`s3_3_1_template_set_padding`). No test until decided. |
| 9.1-5 | "the Collecting Process MAY attempt to rectify the situation any way it sees fit, including: ... buffering and saving malformed IPFIX Message(s) to assist in diagnosis ..." | collector | None of them. | | not implemented | |
| 9.1-6 | "the Collecting Process SHOULD stop processing IPFIX Messages from clearly malfunctioning Exporting Processes (e.g., those from which the last few IPFIX Messages have been malformed)." | collector | Every datagram is judged alone (`reader/processor.rs:305-337`); an exporter is never shut out. | code reading; e04 (a good message right after each bad one is read) | not implemented | |
| 9.1-7 | "A malformed IPFIX Message is one that cannot be interpreted due to nonsensical length values (e.g., ...) or a reserved Version value" | collector | rustflow also discards the whole message for: a Template ID below 256 other than the two withdraw-all forms (`ipfix/mod.rs:49-51`); a Scope Field Count of 0 or above the Field Count; 1 to 3 octets after the last Set, inside the message's Length. | Scope counts: `rfc5471_3_6_4_options_template_without_scope`, `s9_1_template_record_overruns_set`. Template ID 100, Template ID 2 with fields, Template ID 3 in a Template Set, stray octets: experiment e04 c, d, e, h, i | unclear | Reading A: the list is "e.g.", and such a message cannot be interpreted, so discarding it is right. Reading B: only lengths and the version make a message malformed; a record with a reserved Template ID should be skipped and the rest of the message kept. rustflow follows A. Test to add either way (it pins the choice), in `s9_1_template_record_overruns_set` or a new `s9_1_reserved_template_id`: a message holding a Template Set with Template ID 100 and four fields, then a valid Template 256 and its Data Set, is discarded; so is one whose first record is (Template ID 3, Field Count 0) in a Template Set; so is a valid message followed by 3 zero octets inside its Length. The Data Set of 256 in the next message is undecoded. `e04_malformed.py`. |
| 9.1-8 | (nothing in 9.1 or 10.3 says what a datagram holds besides one message) | collector | The parser reads one message by its Length and drops the rest of the datagram without an error or a count (`ipfix/parser.rs:54-63`): 4 stray octets after the message are ignored, and a second whole message in the same datagram is lost. | experiment e04 a, b | unclear | Reading A: over UDP a datagram is one message, the Length field is authoritative and anything after it is not IPFIX. Reading B: octets the Length does not cover make the datagram malformed, or a second message must be read too (as over TCP, 10.4.3). rustflow follows A, silently. Robustness case once decided: a datagram of a template message followed by a data message; today only the first is printed. |

## 9.2 and 9.3 Additional Considerations

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 9.2-1 | "the Collecting Process MUST support the opening of multiple SCTP Streams." | | SCTP. | | n/a | |
| 9.3-1 | "the Collecting Process MAY discard all Transport Session state after no IPFIX Messages are received from a given Exporting Process within a given Transport Session during a configurable idle timeout." | collector | An exporter not heard from for `--template-timeout` loses everything kept for it (`reader/processor.rs:212,256-260,279-284`; `timed_map.rs:53-65`). | templates: `rfc5471_3_6_8_3_2_template_lifetime`. Other state: experiment e10 (a sampling rate is gone after 601 s of silence) | ok, untested | New case `s9_3_session_idle_timeout`: domain 1 sends Template 256 and options template 257 (scope observationDomainId 149/4, samplingInterval 34/4), an options record (1, 100), and a flow: `sampling_rate` 100. 601 s later Template 256 again with a flow in one message: the flow has no `sampling_rate`. `e10_session_idle.py`. Needs the flows model (`flows.py`) to forget an exporter after 600 s. |
| 9.3-2 | "The Collecting Process SHOULD accept Data Records without the associated Template Record (or other definitions such as Common Properties) required to decode the Data Record." | collector | The message is accepted and the Set reported undecoded (`ipfix/parser.rs:130-137`); a flow naming unknown common properties is read without them. | `s8_data_before_template`, `rfc5473_5_id_management` | ok, tested | |
| 9.3-3 | "the Collecting Process MAY store the Data Records for a short period of time and decode them after the Template Records or other definitions are received" | collector | Not done (see 8-9). | | not implemented | |

## 10. Transport Protocol

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 10-1 | "A Collecting Process MUST be able to handle IPFIX Message lengths of up to 65535 octets." | collector | Receive buffer of 65535 octets (`reader/source.rs:15,51`); all lengths are 16-bit. A UDP datagram holds at most 65507 octets over IPv4 and 65527 over IPv6. | `rfc5471_3_5_3_largest_template` (65504 octets, IPv4) | ok, tested | |
| 10-1b | the same, the largest a datagram can hold | collector | Read whole. | experiment e07: 65507 over IPv4 and 65527 over IPv6, one variable-length value filling the message | ok, untested | New case `s10_largest_message`: from 2001:db8::1, Template 256 = (ipHeaderPacketSection 313, variable); next message of exactly 65527 octets: one record, three-octet length 65504, value octet i = i mod 251. Expect the value whole. `e07_largest_message.py`. |
| 10-2 | "The IPFIX Message Header 16-bit Length field limits the length of an IPFIX Message to 65535 octets" | exporter | The encoder refuses a longer message or Set (`ipfix/encoder.rs:221,297`); generate exits with the error. | experiment e08 B (`-f 1400`: "set 256 is 65804 octets, more than its length field holds", exit 1) | ok, untested | Rust test in `ipfix/encoder.rs` if there is none: a Data Set whose records total over 65531 octets gives `SetTooLong`. (Part 1 may list the same.) |
| 10-3 | "Transport Session state MUST NOT be migrated ... among Transport Sessions using different transport protocols" | | One transport. | | n/a | |
| 10.1-1 | "SCTP [RFC4960] using the Partially Reliable SCTP (PR-SCTP) extension ... MUST be implemented by all compliant implementations." | collector, exporter | Not implemented; `docs/protocols.md` says UDP only. By this sentence rustflow is not a compliant IPFIX implementation. | | not implemented | |
| 10.1-2 | "UDP [UDP] MAY also be implemented" | collector, exporter | Implemented. | whole suite | ok, tested | |
| 10.1-3 | "TCP [TCP] MAY also be implemented" | collector, exporter | Not implemented (deferred by Meir). | | not implemented | |
| 10.1-4 | "By default, the Collecting Process listens for connections on SCTP, TCP, and/or UDP port 4739." | collector | No default: `-I netflow://[host]:port` must name a port ("missing port", `rustflow_collect/src/args.rs:288`). | `target/debug/rustflow collect -I netflow://127.0.0.1` | not implemented | |
| 10.1-5 | "By default, the Exporting Process attempts to connect to one of these ports." | exporter | `--collector-port` defaults to 4739 in export (`args.rs:40-42`) and generate. | code reading; `docs/exporter.md:7`, `docs/generator.md:7` | ok, untested | Rust test in each crate's `args`: parsed with no arguments, the collector port is 4739. |
| 10.1-6 | "It MUST be possible to configure both the Exporting and Collecting Processes to use different ports than the default." | collector, exporter | The input URL; `-p`. | `tests/test_generate.py` (free ports on both sides) | ok, tested | |
| 10.1-7 | secure port 4740; "UDP may be used ... the IPFIX traffic between the Exporter and Collector must be separately contained or provisioned" | | No DTLS; deployment. | | n/a | |
| 10.2 | all of 10.2.1 to 10.2.6 (SCTP) | | SCTP only. The one rule that reads generally, "If Data Records are discarded, the IPFIX Sequence Numbers used for export MUST reflect the loss of data", is about SCTP send queues; over UDP export counts a record only once `send_to` has succeeded (`exporter.rs:96-97`). | | n/a | |

## 10.3 UDP

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 10.3.1-1 | "UDP MAY be used in deployments where Exporters and Collectors always communicate over dedicated links" | | Deployment. | | n/a | |
| 10.3.2-1 | "UDP MUST NOT be used unless the application can tolerate some loss of IPFIX Messages." | | Deployment. | | n/a | |
| 10.3.2-2 | "The Collecting Process SHOULD deduce the loss and reordering of IPFIX Data Records by looking at the discontinuities in the IPFIX Sequence Number." | collector | `reader/sequence.rs:73-117`: ahead of the expected number is a gap of that many records; up to 1024 behind is a late message, which gives back what it carries of the missing; further behind is a restart. | unit tests in `reader/sequence.rs`; experiment e05 S2, S3 | ok, untested | Steps (2) and (3) of the pytest of 9-4. |
| 10.3.2-3 | "In the case of UDP, the IPFIX Sequence Number contains the total number of IPFIX Data Records sent for the Transport Session prior to the receipt of this IPFIX Message, modulo 2^32." (3.1: "... sent in the current stream from the current Observation Domain") | collector, exporter | Collector: one count per source address and port and per Observation Domain (`reader/processor.rs:160-166,370-376`), with or without `per_port`. Exporters send one domain, so both readings give the same numbers. | experiment e05 S7 (two domains, each its own count: no gap), S8 (two source ports: no gap) | unclear | Reading A (3.1 and erratum 4396): one count per Observation Domain within the session. Reading B (this sentence taken alone): one count for the whole session, all domains together. rustflow follows A; under B it would report a gap whenever an exporter alternates domains. Add to the pytest of 9-4, to pin A: domains 3 and 4 from one socket, interleaved, each counting its own records from 0: no counter moves; and a second socket sending domain 5 from 0 while the first is at 4: no counter moves. |
| 10.3.2-4 | "A Collector SHOULD detect out-of-sequence, dropped, or duplicate IPFIX Messages by tracking the Sequence Number." (out-of-sequence and dropped) | collector | As 10.3.2-2. | experiment e05 S2, S3 | ok, untested | As 9-4. |
| 10.3.2-5 | the same, "duplicate" | collector | A duplicate is a "late" message like any other (`sequence.rs:112-113`): its flows are written again; if an earlier loss is still outstanding it is counted as `sequence_recovered`, wrongly shrinking the loss; if nothing is missing no counter moves at all. Also seen: an exporter that restarts before it has sent 1024 records is taken for late messages until its count passes the old one, and loss in that time is not seen (e05 S5c). | experiment e05 S4 (the last message again: `flows_processed` +1, `sequence_recovered` +1 although nothing was recovered), S4b | fails | pytest, after step (2) of 9-4 (5 records missing): send the last Data message again. Expected by the RFC's wording: it is recognised as a duplicate, `sequence_recovered_total` does not move (and ideally a duplicates counter does, and the flow is not written twice). Today: `sequence_recovered_total` +1 and the flow is written again. |
| 10.3.2-6 | "Exporting Processes exporting IPFIX Messages via UDP MUST include a valid UDP checksum" | exporter | Sent through `std::net::UdpSocket` (`rustflow_export/src/exporter.rs:50-54,96`; generate); the kernel fills the checksum, and nothing sets `SO_NO_CHECK`. | code reading only | ok, untested | Needs a packet capture (root): capture `generate` on loopback and check the UDP checksum is non-zero and valid. Probably not worth a test. |
| 10.3.3-1 | "The maximum size of exported messages MUST be configured such that the total packet size does not exceed the PMTU." | exporter (export) | Messages are filled by octets up to 1400 (`exporter.rs:21-27,187-219`), which fits a 1500-octet MTU over IPv4 and IPv6. It is a constant: on a path with a smaller MTU the packets are fragmented and there is no option to lower it. | `exporter.rs` tests `flow_messages_are_filled_by_bytes_within_the_mtu`, `packet_messages_are_filled_by_bytes_within_the_mtu` | not implemented | If an option is added (say `--max-message-size`): the same two Rust tests with a smaller limit. |
| 10.3.3-2 | the same | exporter (generate) | The message holds `--flows-per-packet` records whatever their size (`rustflow_generate/src/lib.rs:356-372`): 30 IPv4 flows make a 1432-octet message (1460 with headers), 31 make 1508 with headers, 100 make 4720. No warning. | experiment e08 B | fails | pytest: `generate -n 1 -f 100 -r 0` to a loopback socket; every datagram must be at most 1472 octets (or 1400, as export). Today one datagram of 4720 octets arrives. |
| 10.3.3-3 | "If the PMTU is unknown, a maximum packet size of 512 octets SHOULD be used." | exporter | The path MTU is never looked up, and the sizes are 1400 (export) and whatever `-f` gives (generate; the default of 10 makes 520-octet packets). | experiment e08 A (492-octet messages) | not implemented | |
| 10.3.4-1 | "there is no real session establishment or shutdown for IPFIX over UDP" | | Descriptive. | | n/a | |
| 10.3.5-1 | "the Exporting Process MAY duplicate the IPFIX Message to several Collecting Processes." | exporter | One collector (`--collector-host`). | | not implemented | |
| 10.4 | all of 10.4.1 to 10.4.5 (TCP) | | TCP only. | | n/a | |

## 11. Security Considerations

| # | Requirement (quote, keyword in caps) | Binds | What rustflow does (file:line) | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 11-1 | "When an Information Element containing end-user payload information is exported, it SHOULD be transmitted to the Collecting Process using a means that secures its contents against eavesdropping." | exporter | `export --mode packet` sends up to `--clip-length` octets (128 by default, at most 1024) of each sampled packet over plain UDP. The RFC accepts "a direct point-to-point connection" as such a means, so it is left to the deployment; `docs/exporter.md` does not say so. | code reading | not implemented | |
| 11.1-1 | "IPFIX Exporting Processes and Collecting Processes using UDP or SCTP MUST support DTLS version 1.0 and SHOULD support DTLS version 1.2" | collector, exporter | No DTLS. | | not implemented | |
| 11.1-2 | rest of 11.1 (TLS for TCP, DTLS over SCTP, Heartbeat, no SSL), 11.2 (port 4740), 11.3 (mutual authentication, certificates, non-NULL ciphersuites) | | They bind an implementation "when using TLS or DTLS", which rustflow has not. | | n/a | |
| 11.4-1 | "SYN cookies SHOULD be used by any Collecting Process accepting TCP connections"; "Collector rate limiting SHOULD be used to protect TLS and DTLS" | | No TCP, TLS or DTLS. | | n/a | |
| 11.4-2 | "IPFIX state exhaustion attacks can be mitigated by limiting the rate at which new connections ... limiting the rate at which IPFIX Messages will be accepted ...; and adaptively limiting the amount of state kept, particularly for records waiting for Templates. These rate and state limits MAY be provided by a Collecting Process, and if provided, the limits SHOULD be user configurable." | collector | State is bounded: 4096 exporters per input, 4096 templates, 1024 learned elements and 1024 options entries per exporter (`reader/processor.rs:18-22`), 16384 sequence streams (`reader/sequence.rs:6`), and nothing waits for a template. No rate limit. None of the limits is an option. | experiment e06 | not implemented | (the SHOULD: configurable) The pytest of 8-2b pins the limit itself. |
| 11.5-1 | "Without TLS or DTLS mutual authentication, IPFIX Exporting Processes and Collecting Processes can fall back on using IP source addresses to authenticate their peers." "the use of open Collecting Processes (those that will accept IPFIX Messages from any Exporting Process regardless of IP address or identity) is discouraged." | collector | Accepts any source; there is no option to name the exporters it should listen to. Left to a firewall. | code reading (`rustflow_collect/src/args.rs`, `ingest.rs:173-260`) | not implemented | |
| 11.5-2 | "IPFIX Message traffic transported via UDP and not secured via DTLS SHOULD be protected via segregation to a dedicated network." | | Deployment. | | n/a | |
| 11.6-1 | "IPFIX Collecting Processes MUST detect potential IPFIX Message insertion or loss conditions by tracking the IPFIX Sequence Number" | collector | Loss is a gap; an inserted message shows as a gap, a late message or a restart (`reader/sequence.rs`). | unit tests in `reader/sequence.rs`; experiment e05 S2, S10 | ok, untested | As 9-4. |
| 11.6-2 | "... and SHOULD provide a logging mechanism for reporting out-of-sequence messages." | collector | The three counters of 9-4. | experiment e05 | ok, untested | As 9-4. |
| 11.6-3 | "a Collecting Process that simply resets the expected Sequence Number upon receipt of a later Sequence Number could be temporarily blinded by deliberate injection of later Sequence Numbers." | collector | It does move the expected number to the later one (`sequence.rs:95-97`). The next genuine message is then more than 1024 behind, reads as a restart, and tracking is back in step with it: one injected datagram costs a false `sequence_missing` of the jump and one false restart. | experiment e05 S10 (seq 0, then 1000000, then 1 and 2: missing +999999, restarts +1, the last in order) | ok, untested | Add to the pytest of 9-4: Data seq 0, seq 1000000, seq 1, seq 2 (one record each): missing +999999, restarts +1, and the last message moves nothing. |
| 11.6-4 | "SHOULD log any connection attempt that fails due to authentication failure ... or due to a connection attempt from an unauthorized IP address when TLS or DTLS is not in use." "SHOULD detect and log any SCTP association reset or TCP connection reset." | | No source is ever refused (11.5-1); no connections. | | n/a | |
| 11.7-1 | "IPFIX Message, Set, and variable-length Information Element lengths must be checked for consistency to avoid buffer-sizing vulnerabilities." | collector | Every length is taken with a bounds-checked `take` (`ipfix/parser.rs:61-63,327-329,190-191,394-397`); nothing is allocated from a length field alone (`parser.rs:156`). | `s9_1_*` cases, `tests/test_parser_limits.py`, fuzz target `fuzz/fuzz_targets/netflow.rs` | ok, tested | |
| 11.7-2 | "Collector implementors should also pay special attention to UTF-8 encoding of string data types" | collector | Ill-formed strings are reported as octets. | `s6_1_6_ill_formed_utf8` (part 1) | ok, tested | |
| 11.8-1 | "The storage of this data must be protected via technical as well as policy means" | | Out of the protocol's scope. | | n/a | |

## 12 and 13. Management and IANA Considerations

| # | Requirement | Binds | What rustflow does | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| 12-1 | MIB modules, YANG configuration model (informative) | | | | n/a | |
| 13-1 | "The IPFIX Version Number value of 0x000a (10) is reserved for the IPFIX protocol"; "Set ID values of 0 and 1 are not used"; 2 Template Set, 3 Options Template Set; "from 4 to 255 are reserved for future use. Set ID values above 255 are used for Data Sets." | collector | `ipfix/mod.rs:16-29`; a reserved Set is stepped over by its Length and reported as `unknown`. | `s3_3_2_set_ids`, `s9_1_malformed_message_header`, `s3_1_version_number` (part 1) | ok, tested | |

## Appendix A. IPFIX Encoding Examples (not normative)

Checked value for value against the text of the appendix.

| # | Example | Binds | In the suite | Proven by | Verdict | Test to add |
| --- | --- | --- | --- | --- | --- | --- |
| A-1 | A.1 header: Version 0x000a, Length 152; the message is a Template Set, a Data Set of three records, an Options Template Set, a Data Set of two records | collector | First message of the case: 16 + 28 + 64 + 24 + 20 = 152 (Wireshark: `cflow.len` 152). | `appendix_a_examples` | ok, tested | |
| A-2 | A.2.1: Set 2, Length 28, Template 256, 5 fields: 8/4, 12/4, 15/4, 2/4, 1/4 | collector | Same. | `appendix_a_examples` | ok, tested | |
| A-3 | A.2.2: Length 32, Template 257, third field enterprise-specific 15/4 with an enterprise number | collector | Same, enterprise 32473 (the RFC gives no number). | `appendix_a_examples` | ok, tested | |
| A-4 | A.3: Set 256, Length 64; (192.0.2.12, 192.0.2.254, 192.0.2.1, 5009, 5344385), (192.0.2.27, 192.0.2.23, 192.0.2.2, 748, 388934), (192.0.2.56, 192.0.2.65, 192.0.2.3, 5, 6534); no padding | collector | Same values. | `appendix_a_examples` | ok, tested | |
| A-5 | A.4.1: Set 3, Length 24, Template 258, Field Count 3, Scope Field Count 1, lineCardId 141/4, 41/2, 42/2, 2 octets of padding | collector | Same. | `appendix_a_examples` | ok, tested | |
| A-6 | A.4.2: Length 28, Template 259, 141/4 scope, 41/2, enterprise-specific 42/4, padding 2 | collector | Same. | `appendix_a_examples` | ok, tested | |
| A-7 | A.4.3: Length 28, Template 260, enterprise-specific scope 123/4, 41/2, 42/2, padding 2 | collector | Same. | `appendix_a_examples` | ok, tested | |
| A-8 | A.4.4: Set 260, Length 20; (1, 345, 10201), (2, 690, 20402) | collector | Same. | `appendix_a_examples` | ok, tested | |
| A-9 | A.5.1: length octet 5 and a 5-octet value. A.5.2: 255, 1000 and a 1000-octet value | collector | Same. | `appendix_a_5_variable_length` | ok, tested | |
| A-10 | the same examples as output of the encoder | exporter | Not checked here: whether `ipfix/encoder.rs` reproduces the appendix octet for octet is part 1's question (sections 3 and 7). | | n/a | |

## Errata (Verified or Held for Document Update)

| # | Erratum | Corrected text | rustflow | Proven by | Verdict |
| --- | --- | --- | --- | --- | --- |
| E-7875 | Verified, technical, 6.2 | A reduced-size signed integer drops leading ones when negative (sign extension). | Followed. | `s6_2_reduced_size_encoding` (-128 in 1 octet, -32768 in 2, -2^23 in 3) | ok, tested |
| E-4396 | Verified, editorial, 3.1 | The Sequence Number counts the Data Records sent "prior to the receipt of this IPFIX Message". | Followed on both sides: collector expects number + records next (`reader/sequence.rs:96`); exporters add the records after sending (`exporter.rs:97`). | `exporter.rs` test `options_and_data_records_advance_the_sequence_number`, `tests/test_generate.py`, unit tests in `reader/sequence.rs` | ok, tested |
| E-7413 | Held, technical, 3.4.1 | "The Field Count MUST NOT be zero, unless used in a Template Withdrawal." | A record with Field Count 0 is always a withdrawal, ignored over UDP and never stored, so no template of empty records exists. (A template whose fields all have length 0 is stored but its data stays undecoded: `tests/test_parser_limits.py`, e04 l.) | `s8_1_template_withdrawal` | ok, tested |
| E-8313 | Held, technical, 3.2 | The element identifier is an IANA one only when the E bit is zero. | Followed: the enterprise number is part of the element's identity. | `s3_2_field_specifier` | ok, tested |
| E-3732 | Held, editorial, 1.1 | dateTimeSeconds wraps in 2106, not 2038. | Followed. | `s5_timing` | ok, tested |
| E-4216 | Held, editorial, 3.4.2.2 | Defines "Scope Field" apart from "Scope Field Count". | No change of behaviour. | | n/a |

## Not in my part, noticed on the way

- `reader/processor.rs:311-314`: a datagram shorter than 2 octets is counted as
  `unknown_version_total`, not as a parse error (already on the open list).
- The collect docs never say that a duplicated datagram is written twice.
