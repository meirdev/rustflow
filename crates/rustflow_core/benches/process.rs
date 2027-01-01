//! Parsing datagrams and converting them to common flows, over the test
//! captures and over a steady stream of datagrams whose template is known:
//!
//! ```sh
//! cargo bench -p rustflow_core --features pcap --bench process
//! ```

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Instant;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use jiff::Timestamp;
use rustflow_core::reader::{
    Datagram, NetflowProcessor, PcapSource, Processor, Recv, SflowProcessor, Source,
};

struct Capture {
    /// Processed before measuring, to teach the processor the templates.
    templates: Vec<(SocketAddr, Vec<u8>)>,
    datagrams: Vec<(SocketAddr, Vec<u8>)>,
    received: Timestamp,
    now: Instant,
}

impl Capture {
    fn open(name: &str) -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/pcap")
            .join(name);
        let mut source = PcapSource::open(path).expect("the capture opens");
        let mut datagrams = Vec::new();
        while let Recv::Datagram(datagram) = source.recv().expect("the capture reads") {
            datagrams.push((datagram.from, datagram.payload.to_vec()));
        }
        Self {
            templates: Vec::new(),
            datagrams,
            received: Timestamp::now(),
            now: Instant::now(),
        }
    }

    fn datagram<'a>(&self, (from, payload): &'a (SocketAddr, Vec<u8>)) -> Datagram<'a> {
        Datagram {
            payload,
            from: *from,
            received: self.received,
            now: self.now,
        }
    }

    /// Reads every datagram, which leaves the processor knowing the
    /// capture's templates.
    fn process<P: Processor>(&self, processor: &mut P) -> usize {
        let mut flows = Vec::new();
        for datagram in self.templates.iter().chain(&self.datagrams) {
            processor
                .process(&self.datagram(datagram), &mut flows)
                .expect("the datagram parses");
        }
        flows.len()
    }
}

const STEADY_DATAGRAMS: u32 = 500;
const STEADY_RECORDS: u32 = 20;
const EXPORT_TIME: u32 = 1_780_000_000;
const SYS_UPTIME: u32 = 10_000_000;

/// What a router commonly exports: addresses, ports, protocol, ToS, TCP
/// flags, interfaces, counters, the flow's start and end, AS numbers, next
/// hop and prefix lengths. The flow times are `times`.
fn steady_fields(times: [(u16, u16); 2]) -> [(u16, u16); 18] {
    let [start, end] = times;
    [
        (8, 4),
        (12, 4),
        (7, 2),
        (11, 2),
        (4, 1),
        (5, 1),
        (6, 1),
        (10, 4),
        (14, 4),
        (1, 8),
        (2, 8),
        start,
        end,
        (16, 4),
        (17, 4),
        (15, 4),
        (9, 1),
        (13, 1),
    ]
}

/// The values of record `i` for [`steady_fields`], given its times.
fn steady_values(i: u32, start: u64, end: u64) -> [u64; 18] {
    let address = |a, b, c, d| u64::from(Ipv4Addr::new(a, b, c, d).to_bits());
    let n = u64::from(i);
    [
        address(10, 0, 0, 0) + n,
        address(192, 168, 0, 0) + (n * 7) % 65_536,
        1024 + n % 60_000,
        [53, 80, 443][i as usize % 3],
        [6, 17][i as usize % 2],
        0,
        n % 64,
        1 + n % 48,
        1 + n / 48 % 48,
        64 + n * 37 % 1_000_000,
        1 + n % 999,
        start - n % 1_000,
        end - n % 1_000,
        64_496 + n % 16,
        64_496 + n / 16 % 16,
        address(10, 0, 0, 1) + n % 8,
        24,
        24,
    ]
}

fn put_set(out: &mut Vec<u8>, set_id: u16, body: &[u8]) {
    out.extend(set_id.to_be_bytes());
    out.extend(u16::try_from(4 + body.len()).unwrap().to_be_bytes());
    out.extend(body);
}

fn put_template(out: &mut Vec<u8>, set_id: u16, fields: &[(u16, u16)]) {
    let mut body = Vec::new();
    body.extend(256u16.to_be_bytes());
    body.extend(u16::try_from(fields.len()).unwrap().to_be_bytes());
    for (id, length) in fields {
        body.extend(id.to_be_bytes());
        body.extend(length.to_be_bytes());
    }
    put_set(out, set_id, &body);
}

fn put_records(out: &mut Vec<u8>, fields: &[(u16, u16)], first: u32, times: (u64, u64)) {
    let mut body = Vec::new();
    for i in first..first + STEADY_RECORDS {
        for ((_, length), value) in fields.iter().zip(steady_values(i, times.0, times.1)) {
            body.extend(&value.to_be_bytes()[8 - usize::from(*length)..]);
        }
    }
    put_set(out, 256, &body);
}

/// Datagrams of [`STEADY_RECORDS`] flows each, after one giving their
/// template: what a collector receives most of the time. The test captures
/// are a few flows each, with their templates, which costs as much again.
fn steady(version: u16) -> Capture {
    let from = SocketAddr::from(([192, 0, 2, 1], 4739));
    let message = |sequence: u32, count: u32, sets: Vec<u8>| {
        let mut out = Vec::new();
        out.extend(version.to_be_bytes());
        if version == 10 {
            out.extend(u16::try_from(16 + sets.len()).unwrap().to_be_bytes());
            out.extend(EXPORT_TIME.to_be_bytes());
        } else {
            out.extend(u16::try_from(count).unwrap().to_be_bytes());
            out.extend(SYS_UPTIME.to_be_bytes());
            out.extend(EXPORT_TIME.to_be_bytes());
        }
        out.extend(sequence.to_be_bytes());
        out.extend(1u32.to_be_bytes());
        out.extend(sets);
        (from, out)
    };
    let (template_set, fields, times) = if version == 10 {
        let ms = u64::from(EXPORT_TIME) * 1_000;
        (2, steady_fields([(152, 8), (153, 8)]), (ms - 5_000, ms))
    } else {
        let uptime = u64::from(SYS_UPTIME);
        (
            0,
            steady_fields([(22, 4), (21, 4)]),
            (uptime - 5_000, uptime),
        )
    };

    let mut template = Vec::new();
    put_template(&mut template, template_set, &fields);
    let datagrams = (0..STEADY_DATAGRAMS)
        .map(|n| {
            let first = n * STEADY_RECORDS;
            let mut sets = Vec::new();
            put_records(&mut sets, &fields, first, times);
            // IPFIX counts the data records sent before, NetFlow v9 the
            // datagrams.
            let sequence = if version == 10 { first } else { n + 1 };
            message(sequence, STEADY_RECORDS, sets)
        })
        .collect();
    Capture {
        templates: vec![message(0, 1, template)],
        datagrams,
        received: Timestamp::now(),
        now: Instant::now(),
    }
}

fn bench<P: Processor + Default>(criterion: &mut Criterion, name: &str, capture: &str) {
    bench_capture::<P>(criterion, name, Capture::open(capture));
}

fn bench_capture<P: Processor + Default>(criterion: &mut Criterion, name: &str, capture: Capture) {
    let mut processor = P::default();
    let flows = capture.process(&mut processor);

    let mut group = criterion.benchmark_group(name);
    group.throughput(Throughput::Elements(flows as u64));
    group.bench_function("parse", |bencher| {
        bencher.iter(|| {
            for datagram in &capture.datagrams {
                black_box(processor.parse(&capture.datagram(datagram))).expect("it parses");
            }
        });
    });
    group.bench_function("process", |bencher| {
        bencher.iter_batched_ref(
            || Vec::with_capacity(flows),
            |out| {
                for datagram in &capture.datagrams {
                    processor
                        .process(&capture.datagram(datagram), out)
                        .expect("it parses");
                }
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

fn benches(criterion: &mut Criterion) {
    bench::<NetflowProcessor>(criterion, "netflow_v5", "netflow_v5_sanity.pcap");
    bench::<NetflowProcessor>(criterion, "netflow_v9", "netflow_v9_sanity.pcap");
    bench::<NetflowProcessor>(criterion, "ipfix", "ipfix_sanity.pcap");
    bench::<SflowProcessor>(criterion, "sflow_v5", "sflow_v5_sanity.pcap");
    bench_capture::<NetflowProcessor>(criterion, "netflow_v9_steady", steady(9));
    bench_capture::<NetflowProcessor>(criterion, "ipfix_steady", steady(10));
}

criterion_group!(group, benches);
criterion_main!(group);
