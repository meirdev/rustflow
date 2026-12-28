//! IPFIX flow generator for testing collectors under load.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Args as ClapArgs;
use ipnet::IpNet;
use jiff::{SignedDuration, Timestamp};
use rand::Rng;
use rand::distr::uniform::SampleUniform;
use rand::seq::IndexedRandom;
use rustflow_core::duration;
use rustflow_core::information_element::{ElementId, Registry};
use rustflow_core::ipfix::{
    DataSet, FieldSpecifier, HEADER_LENGTH, Header, OptionsTemplate, Packet, SET_HEADER_LENGTH,
    Set, Template, VERSION, encode_packet,
};
use rustflow_core::net::{ip_protocol, tcp_flag};
use rustflow_core::value::Value;

const FLOW_TEMPLATE_ID: u16 = 256;
const OPTIONS_TEMPLATE_ID: u16 = 257;

const IPPROTO_TCP: u8 = 6;

/// Keeps a message within one Ethernet MTU, with room for IPv6 and UDP
/// headers.
const MAX_MESSAGE_SIZE: usize = 1400;
/// Less the set's header, and the up to 3 octets of padding the encoder may
/// add to end it on a 4-octet boundary.
const MAX_SET_BODY: usize =
    MAX_MESSAGE_SIZE - HEADER_LENGTH as usize - SET_HEADER_LENGTH as usize - 3;

fn random_ip_in_cidr(cidr: &IpNet, rng: &mut impl Rng) -> IpAddr {
    match cidr {
        IpNet::V4(cidr) => {
            let host_bits = rng.random::<u32>() & u32::from(cidr.hostmask());
            IpAddr::V4(Ipv4Addr::from(u32::from(cidr.network()) | host_bits))
        }
        IpNet::V6(cidr) => {
            let host_bits = rng.random::<u128>() & u128::from(cidr.hostmask());
            IpAddr::V6(Ipv6Addr::from(u128::from(cidr.network()) | host_bits))
        }
    }
}

fn parse_protocol(value: &str) -> Result<u8, String> {
    let value = value.trim();
    match ip_protocol(value) {
        Some(number) => Ok(number),
        None => value
            .parse()
            .map_err(|_| format!("invalid protocol '{value}'")),
    }
}

fn parse_tcp_flag(value: &str) -> Result<u16, String> {
    let value = value.trim();
    match tcp_flag(value) {
        Some(bit) => Ok(bit),
        None if value.is_empty() => Ok(0),
        None => value
            .parse()
            .map_err(|_| format!("invalid TCP flag '{value}'")),
    }
}

#[derive(Debug, Clone, Copy)]
struct InclusiveRange<T> {
    start: T,
    end: T,
}

impl<T> FromStr for InclusiveRange<T>
where
    T: FromStr + PartialOrd + fmt::Display,
    T::Err: fmt::Display,
{
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (start, end) = s
            .split_once('-')
            .ok_or_else(|| format!("invalid range '{s}' (expected start-end)"))?;
        let start = start
            .trim()
            .parse::<T>()
            .map_err(|e| format!("invalid range start: {e}"))?;
        let end = end
            .trim()
            .parse::<T>()
            .map_err(|e| format!("invalid range end: {e}"))?;
        if start > end {
            return Err(format!("range start {start} > end {end}"));
        }
        Ok(Self { start, end })
    }
}

impl<T: fmt::Display> fmt::Display for InclusiveRange<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

impl<T: SampleUniform + PartialOrd + Copy> InclusiveRange<T> {
    fn sample(&self, rng: &mut impl Rng) -> T {
        rng.random_range(self.start..=self.end)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressFamily {
    V4,
    V6,
}

impl AddressFamily {
    fn of(cidr: &IpNet) -> Self {
        match cidr {
            IpNet::V4(_) => Self::V4,
            IpNet::V6(_) => Self::V6,
        }
    }
}

/// Arguments for the `generate` subcommand.
#[derive(ClapArgs, Debug)]
pub struct GenerateArgs {
    /// Collector host address
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    collector_host: String,

    /// Collector port
    #[arg(short = 'p', long, default_value = "4739")]
    collector_port: u16,

    /// Packets per second (0 = unlimited)
    #[arg(short = 'r', long, default_value = "1000")]
    rate: u32,

    /// Number of flows per packet
    #[arg(short = 'f', long, default_value = "10")]
    flows_per_packet: u16,

    /// Total packets to send (0 = infinite)
    #[arg(short = 'n', long, default_value = "0")]
    count: u64,

    /// Observation domain ID
    #[arg(long, default_value = "1")]
    observation_domain_id: u32,

    /// Template refresh interval, in seconds or with a unit (e.g. `5m`)
    #[arg(long, default_value = "30", value_name = "DURATION", value_parser = duration::parse)]
    template_interval: Duration,

    /// Source IP CIDR range (e.g. 10.0.0.0/8 or 2001:db8::/32)
    #[arg(long, default_value = "10.0.0.0/8")]
    src_cidr: IpNet,

    /// Destination IP CIDR range (same address family as --src-cidr)
    #[arg(long, default_value = "192.168.0.0/16")]
    dst_cidr: IpNet,

    /// Comma-separated list of protocols, by name or number (e.g. tcp,udp or
    /// 6,17)
    #[arg(long, default_value = "6,17", value_delimiter = ',', value_parser = parse_protocol)]
    protocols: Vec<u8>,

    /// Source port range (e.g. 1024-65535)
    #[arg(long, default_value = "1024-65535")]
    src_port_range: InclusiveRange<u16>,

    /// Destination port range (e.g. 1-1024)
    #[arg(long, default_value = "1-1024")]
    dst_port_range: InclusiveRange<u16>,

    /// Comma-separated TCP flag choices (names or values, e.g. syn,ack,18)
    #[arg(long, default_value = "0", value_delimiter = ',', value_parser = parse_tcp_flag)]
    tcp_flags: Vec<u16>,

    /// Octet count range per flow (e.g. 64-65535)
    #[arg(long, default_value = "64-65535")]
    octet_range: InclusiveRange<u16>,

    /// Packet count range per flow (e.g. 1-99)
    #[arg(long, default_value = "1-99")]
    packet_range: InclusiveRange<u16>,
}

fn field(element: ElementId, field_length: u16) -> FieldSpecifier {
    FieldSpecifier {
        information_element_id: element.id(),
        field_length,
        enterprise_number: element.enterprise(),
    }
}

fn create_flow_template(family: AddressFamily) -> Arc<Template> {
    let (source_address, destination_address, address_length) = match family {
        AddressFamily::V4 => (
            ElementId::SOURCE_IPV4_ADDRESS,
            ElementId::DESTINATION_IPV4_ADDRESS,
            4,
        ),
        AddressFamily::V6 => (
            ElementId::SOURCE_IPV6_ADDRESS,
            ElementId::DESTINATION_IPV6_ADDRESS,
            16,
        ),
    };

    Arc::new(Template {
        template_id: FLOW_TEMPLATE_ID,
        fields: vec![
            field(source_address, address_length),
            field(destination_address, address_length),
            field(ElementId::PROTOCOL_IDENTIFIER, 1),
            field(ElementId::TCP_CONTROL_BITS, 2),
            field(ElementId::SOURCE_TRANSPORT_PORT, 2),
            field(ElementId::DESTINATION_TRANSPORT_PORT, 2),
            field(ElementId::OCTET_DELTA_COUNT, 8),
            field(ElementId::PACKET_DELTA_COUNT, 8),
            field(ElementId::FLOW_START_MILLISECONDS, 8),
            field(ElementId::FLOW_END_MILLISECONDS, 8),
        ],
    })
}

fn address(ip: IpAddr) -> Value {
    match ip {
        IpAddr::V4(addr) => Value::Ipv4Address(addr),
        IpAddr::V6(addr) => Value::Ipv6Address(addr),
    }
}

fn create_options_template() -> Arc<OptionsTemplate> {
    Arc::new(OptionsTemplate {
        template_id: OPTIONS_TEMPLATE_ID,
        scope_fields: vec![field(ElementId::OBSERVATION_DOMAIN_ID, 4)],
        option_fields: vec![field(ElementId::SAMPLING_PACKET_INTERVAL, 4)],
    })
}

/// A time before 1970 cannot be sent, so it is sent as 1970.
fn unix_millis(time: Timestamp) -> Value {
    Value::DateTimeMilliseconds(u64::try_from(time.as_millisecond()).unwrap_or(0))
}

fn create_options_record(observation_domain_id: u32, sampling_interval: u32) -> Vec<Value> {
    vec![
        Value::Unsigned32(observation_domain_id),
        Value::Unsigned32(sampling_interval),
    ]
}

struct IpfixGenerator {
    registry: Registry,
    socket: UdpSocket,
    target: SocketAddr,
    observation_domain_id: u32,
    sequence_number: u32,
    flows_per_packet: u16,
    flow_template: Arc<Template>,
    options_template: Arc<OptionsTemplate>,
    src_cidr: IpNet,
    dst_cidr: IpNet,
    protocols: Vec<u8>,
    tcp_flags: Vec<u16>,
    octet_range: InclusiveRange<u16>,
    packet_range: InclusiveRange<u16>,
    src_port_range: InclusiveRange<u16>,
    dst_port_range: InclusiveRange<u16>,
}

impl IpfixGenerator {
    fn new(args: &GenerateArgs) -> anyhow::Result<Self> {
        let family = AddressFamily::of(&args.src_cidr);
        if AddressFamily::of(&args.dst_cidr) != family {
            anyhow::bail!("--src-cidr and --dst-cidr must use the same IP address family");
        }
        if args.protocols.is_empty() {
            anyhow::bail!("--protocols must contain at least one protocol");
        }
        let flow_template = create_flow_template(family);
        let record_length: usize = (flow_template.fields.iter())
            .map(|field| usize::from(field.field_length))
            .sum();
        let max_flows = MAX_SET_BODY / record_length;
        if !(1..=max_flows).contains(&usize::from(args.flows_per_packet)) {
            anyhow::bail!(
                "--flows-per-packet must be between 1 and {max_flows}, \
                 which is what a message of {MAX_MESSAGE_SIZE} octets holds"
            );
        }

        // `--collector-host` may be an IP address or a hostname (e.g. a compose
        // service).
        let target: SocketAddr = (args.collector_host.as_str(), args.collector_port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot resolve collector address {}:{}",
                    args.collector_host,
                    args.collector_port
                )
            })?;
        let socket = UdpSocket::bind(if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })?;

        Ok(Self {
            registry: Registry::iana(),
            socket,
            target,
            observation_domain_id: args.observation_domain_id,
            sequence_number: 0,
            flows_per_packet: args.flows_per_packet,
            flow_template,
            options_template: create_options_template(),
            src_cidr: args.src_cidr,
            dst_cidr: args.dst_cidr,
            protocols: args.protocols.clone(),
            tcp_flags: args.tcp_flags.clone(),
            octet_range: args.octet_range,
            packet_range: args.packet_range,
            src_port_range: args.src_port_range,
            dst_port_range: args.dst_port_range,
        })
    }

    /// Sends one message with `sets`, stamped `export_time`.
    fn send_sets(&mut self, export_time: Timestamp, sets: Vec<Set>) -> anyhow::Result<()> {
        let packet = Packet {
            header: Header {
                version: VERSION,
                length: 0,
                export_time: export_time.as_second() as u32,
                sequence_number: self.sequence_number,
                observation_domain_id: self.observation_domain_id,
            },
            sets,
        };
        let mut buf = Vec::new();
        encode_packet(&mut buf, &packet, &self.registry)?;
        self.socket.send_to(&buf, self.target)?;
        Ok(())
    }

    fn send_templates(&mut self) -> anyhow::Result<()> {
        let sets = vec![
            Set::Templates(vec![Arc::clone(&self.flow_template)]),
            Set::OptionsTemplates(vec![Arc::clone(&self.options_template)]),
        ];
        self.send_sets(Timestamp::now(), sets)
    }

    fn send_options(&mut self) -> anyhow::Result<()> {
        let sets = vec![Set::OptionsData(DataSet {
            template: Arc::clone(&self.options_template),
            records: vec![create_options_record(self.observation_domain_id, 1)],
        })];
        self.send_sets(Timestamp::now(), sets)?;
        self.sequence_number = self.sequence_number.wrapping_add(1);
        Ok(())
    }

    fn send_data_packet(&mut self) -> anyhow::Result<()> {
        let mut rng = rand::rng();
        let now = Timestamp::now();

        let records = (0..self.flows_per_packet)
            .map(|_| self.random_record(now, &mut rng))
            .collect();
        let sets = vec![Set::Data(DataSet {
            template: Arc::clone(&self.flow_template),
            records,
        })];
        self.send_sets(now, sets)?;
        self.sequence_number = self
            .sequence_number
            .wrapping_add(u32::from(self.flows_per_packet));
        Ok(())
    }

    /// A random flow that ended within the last second before `now`, as a
    /// record of the flow template.
    fn random_record(&self, now: Timestamp, rng: &mut impl Rng) -> Vec<Value> {
        let protocol = *(self.protocols.choose(rng)).expect("there is a protocol");
        let tcp_flags = if protocol == IPPROTO_TCP {
            self.tcp_flags.choose(rng).copied().unwrap_or(0)
        } else {
            0
        };
        let flow_start = now - SignedDuration::from_millis(rng.random_range(1000..60000));
        let flow_end = now - SignedDuration::from_millis(rng.random_range(0..1000));

        vec![
            address(random_ip_in_cidr(&self.src_cidr, rng)),
            address(random_ip_in_cidr(&self.dst_cidr, rng)),
            Value::Unsigned8(protocol),
            Value::Unsigned16(tcp_flags),
            Value::Unsigned16(self.src_port_range.sample(rng)),
            Value::Unsigned16(self.dst_port_range.sample(rng)),
            Value::Unsigned64(u64::from(self.octet_range.sample(rng))),
            Value::Unsigned64(u64::from(self.packet_range.sample(rng))),
            unix_millis(flow_start),
            unix_millis(flow_end),
        ]
    }
}

fn join<T: fmt::Display>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Runs the IPFIX flow generator until it has sent `--count` packets or
/// `stop` is set, as on Ctrl-C or SIGTERM.
pub fn run(args: GenerateArgs, stop: Arc<AtomicBool>) -> anyhow::Result<()> {
    let mut generator = IpfixGenerator::new(&args)?;

    println!("IPFIX Generator");
    println!("  Target: {}:{}", args.collector_host, args.collector_port);
    println!(
        "  Rate: {} packets/sec",
        if args.rate == 0 {
            "unlimited".to_string()
        } else {
            args.rate.to_string()
        }
    );
    println!("  Flows per packet: {}", args.flows_per_packet);
    println!(
        "  Total packets: {}",
        if args.count == 0 {
            "infinite".to_string()
        } else {
            args.count.to_string()
        }
    );
    println!("  Source CIDR: {}", args.src_cidr);
    println!("  Destination CIDR: {}", args.dst_cidr);
    println!("  Protocols: {}", join(&args.protocols));
    println!("  Source port range: {}", args.src_port_range);
    println!("  Destination port range: {}", args.dst_port_range);
    println!("  TCP flag choices: {}", join(&args.tcp_flags));
    println!("  Octet range: {}", args.octet_range);
    println!("  Packet range: {}", args.packet_range);
    println!();

    generator.send_templates()?;
    generator.send_options()?;
    println!("Sent initial templates and options");

    let packet_interval = if args.rate > 0 {
        Duration::from_secs_f64(1.0 / args.rate as f64)
    } else {
        Duration::ZERO
    };

    let mut last_template = Instant::now();
    let mut packets_sent: u64 = 0;
    let mut total_flows: u64 = 0;
    let start_time = Instant::now();
    let mut last_report = Instant::now();

    let mut next_deadline = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        if last_template.elapsed() >= args.template_interval {
            generator.send_templates()?;
            generator.send_options()?;
            last_template = Instant::now();
        }

        generator.send_data_packet()?;
        packets_sent += 1;
        total_flows += args.flows_per_packet as u64;

        if last_report.elapsed() >= Duration::from_secs(1) {
            let elapsed = start_time.elapsed().as_secs_f64();
            let actual_rate = packets_sent as f64 / elapsed;
            let flow_rate = total_flows as f64 / elapsed;
            println!(
                "Sent {} packets ({} flows) | {:.0} pps | {:.0} flows/sec",
                packets_sent, total_flows, actual_rate, flow_rate
            );
            last_report = Instant::now();
        }

        if args.count > 0 && packets_sent >= args.count {
            break;
        }

        if args.rate > 0 {
            // Absolute-deadline pacing: thread::sleep overshoots by tens of
            // microseconds, which caps a naive per-packet sleep at ~10k pps.
            // Scheduling against an absolute deadline self-corrects (a late
            // packet shortens the next wait), and the final stretch before
            // the deadline is busy-spun for precision.
            next_deadline += packet_interval;
            loop {
                let now = Instant::now();
                if now >= next_deadline {
                    break;
                }
                let remaining = next_deadline - now;
                if remaining > Duration::from_micros(200) {
                    std::thread::sleep(remaining - Duration::from_micros(150));
                } else {
                    std::hint::spin_loop();
                }
            }
        }
    }

    let elapsed = start_time.elapsed().as_secs_f64();
    println!();
    println!(
        "Done! Sent {} packets ({} flows) in {:.2}s",
        packets_sent, total_flows, elapsed
    );
    println!(
        "Average rate: {:.0} packets/sec, {:.0} flows/sec",
        packets_sent as f64 / elapsed,
        total_flows as f64 / elapsed
    );

    Ok(())
}
