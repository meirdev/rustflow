# Library

Use `rustflow_core` to decode NetFlow, IPFIX, and sFlow in your own application.
It includes the same parsers, readers, and flow conversions as `rustflow collect`.

```toml
[dependencies]
rustflow_core = "0.27"
```

Enable the `pcap` feature to read capture files, `tokio` for async I/O, or `serde`
to serialize packets and flows.

## Reading flows from the network

Bind a UDP socket and call `flows()` to iterate over normalized
[common flows](output.md#common-flow). This example prints the addresses and
byte count for each flow received on port 9995.

```rust,no_run
use rustflow_core::reader::NetflowReader;

fn main() -> std::io::Result<()> {
    for flow in NetflowReader::bind("0.0.0.0:9995")?.flows() {
        let flow = flow?;
        println!("{:?} -> {:?} {:?} bytes", flow.src_addr, flow.dst_addr, flow.bytes);
    }

    Ok(())
}
```

`NetflowReader` detects NetFlow v5, NetFlow v9, and IPFIX on the same socket
by checking the version in each datagram. For sFlow v5, use `SflowReader`.

A single datagram can contain several flows. The reader buffers them and returns
one at a time. Once the buffer is empty, the loop waits for more traffic. An
idle socket won't end the loop.

### Reading without an iterator

Call `read()` if you need to handle timeouts or inspect decoding errors. For
example, you can use a one-second timeout to check for shutdown even when
there's no traffic.

```rust,no_run
use std::time::Duration;

use rustflow_core::reader::{NetflowReader, Read};

fn main() -> std::io::Result<()> {
    let mut reader =
        NetflowReader::bind("0.0.0.0:9995")?.with_read_timeout(Some(Duration::from_secs(1)))?;

    while let Some(read) = reader.read()? {
        match read {
            Read::Item(flow) => println!("{flow:?}"),
            Read::Malformed { from, error, .. } => {
                eprintln!("undecodable datagram from {from}: {error}")
            }
            Read::Timeout => {
                // No flow within the timeout: flush metrics, check for
                // shutdown, then keep reading.
            }
        }
    }

    Ok(())
}
```

After a successful read, `Some(Read::Item(flow))` gives you the next flow.
`Read::Malformed` includes the sender, datagram length, and decoding error.
`Read::Timeout` means the wait timed out. Without `with_read_timeout`, the
reader blocks when it needs another datagram.

`None` marks the end of the input. To stop a socket reader from another
thread, get a `StopHandle` with `stop_handle()`. If the reader has no read
timeout, this sets one of 250 ms, so you'll see `Read::Timeout` that often.

`flows()` and `packets()` skip timeouts and malformed datagrams without
telling you. They take over the reader, so call `read()` or `read_raw()` in a
loop if you need the reader itself, for example to check its source.

### Reading one datagram at a time

For per-datagram metrics, call `read_datagram()`. Each `Batch` groups the
flows with the sender, receive time, payload length, and a `Summary` of the
datagram.

```rust,no_run
use rustflow_core::reader::{NetflowReader, Read};

fn main() -> std::io::Result<()> {
    let mut reader = NetflowReader::bind("0.0.0.0:9995")?;

    while let Some(read) = reader.read_datagram()? {
        match read {
            Read::Item(batch) => {
                let summary = batch.summary;
                println!(
                    "{} octets of {} from {}: {} flows, {} undecoded sets",
                    batch.length,
                    summary.flow_type.name(),
                    batch.from,
                    batch.flows.len(),
                    summary.undecoded_sets,
                );
            }
            Read::Malformed { from, error, .. } => {
                eprintln!("undecodable datagram from {from}: {error}")
            }
            Read::Timeout => {}
        }
    }

    Ok(())
}
```

`summary.undecoded_sets` counts data sets the reader skipped because it had
no matching template. If the count keeps rising for one exporter, check
whether its templates are arriving and match the data it sends.

`summary.undecoded_samples` counts sFlow samples in a standard format whose
data doesn't follow that format. Samples in a vendor's own format aren't
counted.

`summary.sequence` tells you how the datagram fits into the exporter's
sequence. Each NetFlow v5 engine, NetFlow v9 source ID, IPFIX observation
domain, or sFlow sub-agent has its own sequence.

| `Sequence` | Meaning |
| --- | --- |
| `Unknown` | There's no baseline yet. This is the first datagram or it follows an IPFIX message with an undecoded set. |
| `InOrder` | The sequence number matches the expected value. |
| `Gap { missing }` | The sequence number jumped ahead by `missing`. |
| `Late { recovered }` | An earlier datagram arrived. `recovered` counts the missing sequence numbers it fills in, up to what is still missing. A duplicate can't be told from a late datagram. |
| `Restarted` | The sequence started over, possibly because the exporter restarted. |

NetFlow v9 and IPFIX don't say how to recognize a restart, so RustFlow judges
by distance. A datagram up to 64 datagrams behind the expected one is late,
and one further behind is a restart. So is a number more than 16,777,216
ahead, which is what a restart from zero can look like across the wrap at
2^32.

UDP datagrams can arrive out of order. To estimate loss, add up `missing`
across gaps and subtract the total `recovered` from late arrivals. The units
depend on the protocol. A malformed datagram counts as missing too, because
its sequence number isn't read.

- NetFlow v5 counts flows.
- IPFIX counts data records.
- NetFlow v9 and sFlow count datagrams.

Some NetFlow v9 exporters count flows even though RFC 3954 specifies
datagrams. If you see a `Gap` on almost every datagram, check how the
exporter increments its sequence number.

## Reading from a PCAP file

Enable the `pcap` feature to read UDP datagrams from pcap or pcapng files
with `NetflowPcapReader` or `SflowPcapReader`. The iterator stops at the end
of the file, so you can sum the bytes across the whole capture in one loop.

```rust,no_run
use rustflow_core::reader::NetflowPcapReader;

fn main() -> std::io::Result<()> {
    let mut total = 0;
    for flow in NetflowPcapReader::open("capture.pcap")?.flows() {
        total += flow?.bytes.unwrap_or(0);
    }
    println!("{total} bytes across all flows");

    Ok(())
}
```

The reader uses capture timestamps for both receive times and template
expiry. Reading the file faster won't change when templates expire.

If the file is damaged or cut short, the reader returns one error and then
ends. It skips packets whose link type or pcapng block type isn't supported.
To check whether a capture had any, call `reader.source().skipped()` from the
`Source` trait after reading it.

## Async

Enable the `tokio` feature to use `AsyncNetflowReader` and `AsyncSflowReader`.

```toml
[dependencies]
rustflow_core = { version = "0.27", features = ["tokio"] }
tokio = { version = "1", features = ["full"] }
```

Call `read().await` for the next flow. To limit how long you wait, wrap the
call in `tokio::time::timeout`. Both readers also implement `Stream`.

```rust,no_run
use rustflow_core::reader::{AsyncNetflowReader, Read};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut reader = AsyncNetflowReader::bind("0.0.0.0:9995").await?;

    loop {
        if let Read::Item(flow) = reader.read().await? {
            println!("{flow:?}");
        }
    }
}
```

## Custom information elements

Register enterprise-specific IPFIX Information Elements before you build the
processor. The collector uses the same registry for
[`--ie-mapping`](collector.md#custom-information-elements).

```rust,no_run
use std::borrow::Cow;

use rustflow_core::information_element::{DataType, ElementId, InformationElement, Registry};
use rustflow_core::reader::{NetflowProcessor, NetflowReader, Reader, UdpSource};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut registry = Registry::iana();
    registry.insert(InformationElement {
        id: ElementId::new(Some(9), 1)?,
        name: Cow::Borrowed("ciscoExample"),
        data_type: DataType::Unsigned32,
        semantic: None,
    })?;

    let reader: NetflowReader =
        Reader::new(UdpSource::bind("0.0.0.0:4739")?, NetflowProcessor::new(registry));
    for flow in reader.flows() {
        println!("{:?}", flow?);
    }

    Ok(())
}
```

Use `Registry::iana()` to extend the IANA definitions or `Registry::empty()`
to supply all the definitions yourself.

## Extra fields

If you need a NetFlow v9 or IPFIX element outside the standard `CommonFlow`
fields, add it to the processor with `with_extra_fields`. The values in
`flow.extra()` follow the order you specified. A missing element gives you
`None` in that position.

```rust,no_run
use rustflow_core::common_flow::ExtraFields;
use rustflow_core::information_element::ElementId;
use rustflow_core::reader::{NetflowProcessor, NetflowReader, Reader, UdpSource};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let extra = ExtraFields::new([
        ElementId::INGRESS_PHYSICAL_INTERFACE,
        ElementId::new(Some(9), 1)?,
    ]);
    let processor = NetflowProcessor::default().with_extra_fields(extra);
    let reader: NetflowReader = Reader::new(UdpSource::bind("0.0.0.0:4739")?, processor);

    for flow in reader.flows() {
        let flow = flow?;
        if let Some(Some(interface)) = flow.extra().first() {
            println!("{} came in on physical interface {interface:?}", flow.sampler_address);
        }
    }

    Ok(())
}
```

The processor uses the element's data type to decode its value. For a custom
enterprise element, register its type as shown [above](#custom-information-elements)
and pass that registry to `NetflowProcessor::new`. If a template lists the
same element twice, the processor takes the first value.

NetFlow v5 and sFlow don't provide extra values. If you configure no extra
fields, `extra()` returns an empty slice without allocating storage for them.

## Template cache

A reader needs the matching template before it can decode a NetFlow v9 or
IPFIX data record. The library caches templates for 30 minutes by default.
The same limit applies to sampling rates and other details an exporter sends
about itself. This example shortens it to 10 minutes.

```rust,no_run
use std::time::Duration;

use rustflow_core::information_element::Registry;
use rustflow_core::reader::{NetflowProcessor, NetflowReader, Reader, UdpSource};

fn main() -> std::io::Result<()> {
    let processor = NetflowProcessor::new(Registry::iana()).with_template_ttl(Duration::from_secs(600));
    let reader: NetflowReader = Reader::new(UdpSource::bind("0.0.0.0:9995")?, processor);

    for flow in reader.flows() {
        println!("{:?}", flow?);
    }

    Ok(())
}
```

## Raw protocol access

Use `packets()` when you need the original packet structure, including
templates, individual field values, and options records. Use `read_raw()`
if you also need to handle timeouts and malformed datagrams.

```rust,no_run
use rustflow_core::reader::{NetflowPacket, NetflowReader};

fn main() -> std::io::Result<()> {
    for raw in NetflowReader::bind("0.0.0.0:9995")?.packets() {
        let raw = raw?;
        match raw.packet {
            NetflowPacket::V5(packet) => {
                println!("v5 from {}: {} records", raw.from, packet.flow_records.len())
            }
            NetflowPacket::V9(packet) => {
                println!("v9 from {}: {} flow sets", raw.from, packet.flow_sets.len())
            }
            NetflowPacket::Ipfix(packet) => {
                println!("ipfix from {}: {} sets", raw.from, packet.sets.len())
            }
        }
    }

    Ok(())
}
```

For sFlow, match on `SflowPacket::V5`. Each protocol has its own parser and
encoder in `rustflow_core::ipfix`, `rustflow_core::netflow_v5`,
`rustflow_core::netflow_v9`, or `rustflow_core::sflow_v5`. Enable `serde` to
serialize these packets in the same form as the collector's raw output.

## Bringing your own transport

If you already get datagrams from a message queue or capture library, pass
the sender's socket address and UDP payload directly to `NetflowProcessor`.
For sFlow, use `SflowProcessor`. The example uses `jiff::Timestamp`, so add
`jiff = "0.2"` to your dependencies.

```rust,no_run
use std::net::SocketAddr;
use std::time::Instant;

use jiff::Timestamp;
use rustflow_core::common_flow::CommonFlow;
use rustflow_core::reader::{Datagram, NetflowProcessor, Processor};

fn decode(exporter: SocketAddr, payload: &[u8], processor: &mut NetflowProcessor) {
    let datagram = Datagram {
        payload,
        from: exporter,
        received: Timestamp::now(),
        now: Instant::now(),
    };
    let mut flows: Vec<CommonFlow> = Vec::new();
    match processor.process(&datagram, &mut flows) {
        Ok(summary) => {
            println!("{}: {} flows", summary.flow_type.name(), summary.flows);
            for flow in flows {
                println!("{flow:?}");
            }
        }
        Err(error) => eprintln!("undecodable datagram from {exporter}: {error}"),
    }
}

fn main() {
    let mut processor = NetflowProcessor::default();
    decode(([192, 0, 2, 1], 4739).into(), &[/* a UDP payload */], &mut processor);
}
```

Reuse the processor across datagrams so it can keep track of templates,
exporter options, and sequence numbers. A `Datagram` carries the receive time
as a `Timestamp` and a monotonic `Instant` for template expiry.

By default, the processor identifies exporters by IP address because some
devices send a single stream from several source ports. Call
`with_per_port(true)` to include the port in the key, as RFC 7011 specifies
for IPFIX. `SflowProcessor` uses the same setting for sequence tracking.

`process()` parses the packet, checks its sequence number, and converts it to
flows. To keep the parsed packet, call `parse()`, which gives it with its
summary, and then `convert()`.
For loss tracking, call `sequence()` once per packet in receive order.

## Flow fields

See [Common flow](output.md#common-flow) for the fields and types in
`rustflow_core::common_flow::CommonFlow`. Optional fields use `Option<T>`.
Match on them so your code can handle records with missing values.

```rust,no_run
use rustflow_core::common_flow::CommonFlow;

fn describe(flow: &CommonFlow) -> String {
    match (flow.src_addr, flow.dst_addr) {
        (Some(src), Some(dst)) => format!("{src} -> {dst}"),
        _ => "no addresses in this record".to_string(),
    }
}
```
