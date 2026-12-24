//! Matching flows against many rules: four rules per customer, and flows
//! to random addresses of those customers.

use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use rustflow_core::common_flow::{CommonFlow, FlowType};
use rustflow_detect::Rules;

const FLOWS: usize = 4096;

/// Each customer has a /16 of its own, of which the rules cover a part.
fn customer(i: usize) -> u32 {
    0x0100_0000 + ((i as u32) << 16)
}

/// With `mixed_lengths`, the customers' prefixes run from /24 to /16, and
/// their DNS servers' from /32 to /25: 17 prefix lengths in all.
fn rules(count: usize, mixed_lengths: bool) -> Rules {
    let mut text = String::from("rules:\n");
    for i in 0..count / 4 {
        let net = Ipv4Addr::from(customer(i));
        let dns = Ipv4Addr::from(customer(i) + 53);
        let (length, dns_length) = if mixed_lengths {
            (24 - i % 9, 32 - i % 8)
        } else {
            (24, 32)
        };
        text += &format!(
            "  - name: c{i}-total
    match: {{ dst_addr: {net}/{length} }}
    threshold: {{ bps: 1g, pps: 300k }}
  - name: c{i}-syn
    match: {{ dst_addr: {net}/{length}, proto: tcp, tcp_flags: syn !ack }}
    threshold: {{ pps: 50k }}
  - name: c{i}-dns
    match: {{ dst_addr: {dns}/{dns_length}, proto: udp, dst_port: 53 }}
    threshold: {{ pps: 20k }}
  - name: c{i}-icmp
    match: {{ dst_addr: {net}/{length}, proto: icmp }}
    threshold: {{ pps: 10k }}
"
        );
    }
    Rules::parse(&text).unwrap()
}

fn flows(customers: usize) -> Vec<CommonFlow> {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    (0..FLOWS)
        .map(|_| {
            let dst = customer(next() % customers) + (next() as u32 & 0xff);
            let mut flow = CommonFlow::new(FlowType::Ipfix, 0, [192, 0, 2, 1].into(), 0);
            flow.src_addr = Some(Ipv4Addr::from(next() as u32).into());
            flow.dst_addr = Some(Ipv4Addr::from(dst).into());
            let (proto, port, flags) =
                [(6, 443, 0x02), (6, 443, 0x1b), (17, 53, 0), (1, 0, 0)][next() % 4];
            flow.proto = Some(proto);
            flow.dst_port = Some(port);
            flow.tcp_flags = (proto == 6).then_some(flags);
            flow
        })
        .collect()
}

fn bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("match");
    group.throughput(Throughput::Elements(FLOWS as u64));
    let cases = [
        (1_000, false),
        (10_000, false),
        (100_000, false),
        (100_000, true),
    ];
    for (count, mixed_lengths) in cases {
        let rules = rules(count, mixed_lengths);
        let flows = flows(count / 4);
        let name = if mixed_lengths {
            format!("{count}_mixed_lengths")
        } else {
            count.to_string()
        };
        group.bench_function(name, |b| {
            b.iter(|| {
                let mut hits = 0;
                for flow in &flows {
                    rules.for_each_match(black_box(flow), |_| hits += 1);
                }
                hits
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
