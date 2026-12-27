use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use anyhow::Result;
use clap::Args as ClapArgs;
use rustflow_core::duration;

use crate::capture::Backend;
use crate::meter::Mode;
use crate::sampler::Sampling;

#[cfg(target_os = "macos")]
const DEFAULT_INTERFACE: &str = "lo0";
#[cfg(not(target_os = "macos"))]
const DEFAULT_INTERFACE: &str = "lo";

/// Arguments for the `export` subcommand.
#[derive(ClapArgs, Debug, Clone)]
pub struct ExportArgs {
    /// Network interface to capture from
    #[arg(short, long, default_value = DEFAULT_INTERFACE)]
    pub interface: String,

    /// Capture backend
    #[arg(long, value_enum, default_value = "auto")]
    pub capture: Backend,

    /// What to export
    #[arg(long, value_enum, default_value = "flow")]
    pub mode: Mode,

    /// Bytes of each sampled packet to export (`--mode packet`)
    #[arg(long, default_value = "128", value_parser = clap::value_parser!(u16).range(1..=1024))]
    pub clip_length: u16,

    /// Collector host: an IP address or a hostname
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    pub collector_host: String,

    /// Collector port
    #[arg(short = 'p', long, default_value = "4739")]
    pub collector_port: u16,

    /// Observation domain ID
    #[arg(long, default_value = "1")]
    pub observation_domain_id: u32,

    /// Active flow timeout, in seconds or with a unit (e.g. `2m`)
    #[arg(long, default_value = "60", value_name = "DURATION", value_parser = duration::parse)]
    pub active_timeout: Duration,

    /// Inactive flow timeout, in seconds or with a unit (e.g. `30s`)
    #[arg(long, default_value = "15", value_name = "DURATION", value_parser = duration::parse)]
    pub inactive_timeout: Duration,

    /// Most flows kept at once; when the cache is full, the flows idle
    /// longest are exported early to make room
    #[arg(
        long,
        default_value = "262144",
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..)
    )]
    pub max_flows: usize,

    /// Template refresh interval, in seconds or with a unit (e.g. `5m`)
    #[arg(long, default_value = "60", value_name = "DURATION", value_parser = duration::parse)]
    pub template_interval: Duration,

    /// Sampling packet interval
    #[arg(long, default_value = "1", value_parser = clap::value_parser!(u32).range(1..))]
    pub sampling_packet_interval: u32,

    /// Enable promiscuous mode
    #[arg(long)]
    pub promiscuous: bool,

    /// Capture only the packets matching a tcpdump filter expression
    #[cfg(feature = "pcap")]
    #[arg(long, value_name = "EXPRESSION")]
    pub filter: Option<String>,
}

impl ExportArgs {
    pub(crate) fn filter(&self) -> Option<&str> {
        #[cfg(feature = "pcap")]
        {
            self.filter.as_deref()
        }
        #[cfg(not(feature = "pcap"))]
        {
            None
        }
    }

    pub(crate) fn sampling(&self) -> Sampling {
        Sampling::Count {
            interval: self.sampling_packet_interval,
        }
    }

    pub fn collector_addr(&self) -> Result<SocketAddr> {
        (self.collector_host.as_str(), self.collector_port)
            .to_socket_addrs()
            .map_err(|e| {
                anyhow::anyhow!(
                    "Cannot resolve collector address {}:{}: {e}",
                    self.collector_host,
                    self.collector_port
                )
            })?
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Collector address {}:{} resolved to nothing",
                    self.collector_host,
                    self.collector_port
                )
            })
    }
}
