//! NetFlow v5, NetFlow v9, IPFIX and sFlow v5: parsing, encoding, and
//! conversion to flows of one form.
//!
//! [`reader`] is where to start. It reads the datagrams of a socket or a
//! capture file, keeps the templates of each exporter, and gives
//! [`CommonFlow`](common_flow::CommonFlow)s, whatever the protocol:
//!
//! ```no_run
//! use rustflow_core::reader::NetflowReader;
//!
//! for flow in NetflowReader::bind("0.0.0.0:2055")?.flows() {
//!     println!("{:?}", flow?);
//! }
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! For the packets themselves, [`netflow_v5`], [`netflow_v9`], [`ipfix`] and
//! [`sflow_v5`] each parse and encode one protocol.
//!
//! # Features
//!
//! None is on by default.
//!
//! - `pcap`: read pcap and pcapng files.
//! - `serde`: serialize packets and flows.
//! - `tokio`: read sockets asynchronously.

pub mod common_flow;
pub mod duration;
pub mod information_element;
pub mod ipfix;
pub mod mac_address;
pub mod net;
pub mod netflow_v5;
pub mod netflow_v9;
mod parse_error;
pub mod reader;
pub mod set;
pub mod sflow_v5;
pub mod template;
mod timed_map;
pub mod value;

pub use self::parse_error::ParseError;

/// The examples of the library's guide, which `cargo test` compiles.
#[cfg(all(doctest, feature = "pcap", feature = "tokio"))]
#[doc = include_str!("../../../docs/library.md")]
struct Guide;
