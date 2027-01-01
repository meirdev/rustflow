//! An input, from the URL that names it to the datagrams it receives.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant};
use std::{io, thread};

use anyhow::{Context, Result};
use log::{error, info, warn};
use rustflow_core::reader::{PcapSource, ReadError, Recv, Source, UdpSource};

use crate::pipeline::CHUNK_TIMEOUT;

/// The protocol of an input, whatever its version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolFamily {
    Netflow,
    Sflow,
}

impl ProtocolFamily {
    pub fn name(self) -> &'static str {
        match self {
            Self::Netflow => "NetFlow",
            Self::Sflow => "sFlow",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub family: ProtocolFamily,
    pub source: InputSource,
    /// Tell exporters apart by their source port as well as their
    /// address.
    pub per_port: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputSource {
    /// A UDP socket to listen on.
    Listen(SocketAddr),
    /// A capture file to read.
    Pcap(PathBuf),
}

/// The value of `per_port`, the only parameter there is.
fn parse_query(query: &str) -> Result<bool, String> {
    let mut per_port = false;
    for parameter in query.split('&') {
        match parameter.split_once('=') {
            Some(("per_port", value)) => {
                per_port = value
                    .parse()
                    .map_err(|_| format!("invalid per_port '{value}', expected true or false"))?;
            }
            _ => {
                return Err(format!(
                    "unknown parameter '{parameter}', expected per_port"
                ));
            }
        }
    }
    Ok(per_port)
}

/// `:PORT` is that port on every IPv4 interface.
fn parse_address(address: &str) -> Option<SocketAddr> {
    match address.strip_prefix(':') {
        Some(port) => Some((Ipv4Addr::UNSPECIFIED, port.parse().ok()?).into()),
        None => address.parse().ok(),
    }
}

impl FromStr for Input {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (scheme, rest) = value.split_once("://").ok_or(
            "expected netflow://[host]:port, sflow://[host]:port or <protocol>+pcap://file",
        )?;
        let (protocol, pcap) = match scheme.split_once('+') {
            None => (scheme, false),
            Some((protocol, "pcap")) => (protocol, true),
            Some((_, other)) => return Err(format!("unknown input kind '{other}', expected pcap")),
        };
        let family = match protocol {
            "netflow" => ProtocolFamily::Netflow,
            "sflow" => ProtocolFamily::Sflow,
            other => {
                return Err(format!(
                    "unknown protocol '{other}', expected netflow or sflow"
                ));
            }
        };

        let (rest, per_port) = match rest.rsplit_once('?') {
            Some((rest, query)) => (rest, parse_query(query)?),
            None => (rest, false),
        };
        let source = if pcap {
            if rest.is_empty() {
                return Err("missing file path".into());
            }
            InputSource::Pcap(rest.into())
        } else {
            let addr = parse_address(rest).ok_or_else(|| {
                format!("invalid address '{rest}', expected :PORT, IPv4:PORT or [IPv6]:PORT")
            })?;
            InputSource::Listen(addr)
        };
        Ok(Self {
            family,
            source,
            per_port,
        })
    }
}

/// One input's datagrams.
pub struct Feed {
    pub input: Input,
    /// The capture file or the socket's address, for the log.
    pub name: String,
    source: Box<dyn Source + Send>,
    /// Whether the last receive failed.
    failing: bool,
    undecoded: Undecoded,
}

impl Feed {
    pub fn open(input: Input, recv_buffer: usize) -> Result<Self> {
        let (name, source): (_, Box<dyn Source + Send>) = match &input.source {
            InputSource::Pcap(path) => {
                let source = PcapSource::open(path)
                    .with_context(|| format!("Failed to open pcap file {}", path.display()))?;
                (path.display().to_string(), Box::new(source))
            }
            InputSource::Listen(addr) => {
                let source = UdpSource::bind(addr)
                    .with_context(|| format!("Failed to bind to {addr}"))?
                    .with_read_timeout(Some(CHUNK_TIMEOUT))
                    .and_then(|source| source.with_recv_buffer_size(recv_buffer))
                    .with_context(|| format!("Failed to set up the socket on {addr}"))?;
                let name = source.socket().local_addr()?.to_string();
                let reported = source.recv_buffer_size()?;
                // Linux reports twice what it grants: the other half is for
                // its own bookkeeping (socket(7)).
                let granted = if cfg!(target_os = "linux") {
                    reported / 2
                } else {
                    reported
                };
                if granted < recv_buffer {
                    warn!(
                        "Receive buffer limited to {granted} bytes by the system; raise its limit (net.core.rmem_max on Linux) to get {recv_buffer}"
                    );
                }
                info!(
                    "Listening for {} data on {name} (receive buffer {granted} bytes)",
                    input.family.name(),
                );
                (name, Box::new(source))
            }
        };
        Ok(Self::new(input, name, source))
    }

    pub fn new(input: Input, name: String, source: Box<dyn Source + Send>) -> Self {
        Self {
            input,
            name,
            source,
            failing: false,
            undecoded: Undecoded::default(),
        }
    }

    /// What the next receive turns up. An error is of a capture file, which
    /// cannot be read past it; a socket's is logged instead, and reads as a
    /// timeout.
    pub fn recv(&mut self) -> io::Result<Recv<'_>> {
        let received = self.source.recv();
        if self.failing && received.is_ok() {
            info!("Receiving on {} recovered", self.name);
            self.failing = false;
        }
        match received {
            Err(e) if matches!(self.input.source, InputSource::Listen(_)) => {
                if !self.failing {
                    error!("Failed to receive on {}: {e}", self.name);
                    self.failing = true;
                }
                // Unlike a timeout, an error returns at once; without a
                // pause, one that lasts would keep a core busy.
                thread::sleep(CHUNK_TIMEOUT);
                Ok(Recv::Timeout)
            }
            received => received,
        }
    }

    pub fn log_undecoded(&mut self, from: SocketAddr, error: &ReadError) {
        self.undecoded.log(&self.name, from, error);
    }

    /// Logs what was passed over, now that nothing more is read.
    pub fn log_rest(&mut self) {
        self.undecoded.log_rest(&self.name);
        let skipped = self.source.skipped();
        if skipped > 0 {
            warn!(
                "Skipped {skipped} packets of {}: their link type or pcapng block type is not supported",
                self.name
            );
        }
    }
}

/// Logs why datagrams could not be decoded: once a minute at most, so that a
/// flood of them does not fill the log.
#[derive(Default)]
struct Undecoded {
    logged: Option<Instant>,
    unlogged: u64,
}

impl Undecoded {
    const LOG_INTERVAL: Duration = Duration::from_secs(60);

    fn log(&mut self, input: &str, from: SocketAddr, error: &ReadError) {
        if self
            .logged
            .is_some_and(|logged| logged.elapsed() < Self::LOG_INTERVAL)
        {
            self.unlogged += 1;
            return;
        }
        self.log_rest(input);
        warn!("Failed to decode a datagram from {from} ({input}): {error}");
        self.logged = Some(Instant::now());
    }

    fn log_rest(&mut self, input: &str) {
        if self.unlogged > 0 {
            warn!(
                "Failed to decode {} more datagrams ({input})",
                self.unlogged
            );
            self.unlogged = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(family: ProtocolFamily, source: InputSource) -> Input {
        Input {
            family,
            source,
            per_port: false,
        }
    }

    fn listen(family: ProtocolFamily, addr: &str) -> Input {
        input(family, InputSource::Listen(addr.parse().unwrap()))
    }

    fn pcap(family: ProtocolFamily, path: &str) -> Input {
        input(family, InputSource::Pcap(path.into()))
    }

    #[test]
    fn a_url_names_the_protocol_and_the_socket_or_file() {
        use ProtocolFamily::{Netflow, Sflow};
        for (url, expected) in [
            ("netflow://:9995", listen(Netflow, "0.0.0.0:9995")),
            ("sflow://:6343", listen(Sflow, "0.0.0.0:6343")),
            ("sflow://[::1]:6343", listen(Sflow, "[::1]:6343")),
            (
                "netflow://192.0.2.1:2055",
                listen(Netflow, "192.0.2.1:2055"),
            ),
            (
                "sflow+pcap:///var/tmp/flows.pcap",
                pcap(Sflow, "/var/tmp/flows.pcap"),
            ),
            ("netflow+pcap://flows.pcap", pcap(Netflow, "flows.pcap")),
        ] {
            assert_eq!(url.parse(), Ok(expected.clone()), "{url}");
            let per_port = Input {
                per_port: true,
                ..expected.clone()
            };
            assert_eq!(format!("{url}?per_port=true").parse(), Ok(per_port));
            assert_eq!(format!("{url}?per_port=false").parse(), Ok(expected));
        }
    }

    #[test]
    fn malformed_urls_are_rejected() {
        for url in [
            "flows.pcap",
            "netflow",
            "netflow+pcap://",
            "netflow+file://flows.pcap",
            "http://:1",
            "netflow://:x",
            "netflow://router:1",
            "netflow://",
            "netflow://:9995?",
            "netflow://:9995?per_port",
            "netflow://:9995?per_port=yes",
            "netflow://:9995?strict=true",
        ] {
            assert!(url.parse::<Input>().is_err(), "{url}");
        }
    }
}
