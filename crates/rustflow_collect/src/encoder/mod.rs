mod arrow;
mod columns;
mod csv;
mod discard;
mod ndjson;
mod parquet;
mod protobuf;

use std::io::{self, Write};

pub use arrow::ArrowIpc;
pub use discard::Discard;
pub use ndjson::Ndjson;
pub use protobuf::Protobuf;
use rustflow_core::common_flow::CommonFlow;

pub use self::csv::Csv;
pub use self::parquet::Parquet;
use crate::field::Value;
use crate::schema::Schema;

// The variants' comments are their descriptions in `--help`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, strum::Display)]
#[strum(serialize_all = "kebab-case")]
pub enum Serialization {
    /// Newline-delimited JSON, one object per line.
    Ndjson,
    /// Comma-separated values under a header row.
    Csv,
    /// Snappy-compressed Apache Parquet; on stdout, an Arrow IPC stream.
    Parquet,
    /// Apache Arrow IPC stream, a batch per flush.
    ArrowIpc,
    /// Length-delimited protobuf, see `proto/rustflow.proto`.
    Protobuf,
    /// Decodes and counts flows but writes nothing, for load testing.
    Discard,
}

impl Serialization {
    /// File extension in the partitioned tree.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::Csv => "csv",
            Self::Parquet => "parquet",
            Self::ArrowIpc => "arrows",
            Self::Protobuf => "pb",
            Self::Discard => "discard",
        }
    }

    /// `--format raw` hands the sink records it serialized itself.
    pub(crate) fn takes_raw(self) -> bool {
        matches!(self, Self::Ndjson | Self::Discard)
    }

    /// Opens the encoder over `out`; the header is written right away.
    pub fn open(self, out: Writer, schema: &Schema) -> io::Result<Box<dyn Encoder>> {
        Ok(match self {
            Self::Ndjson => Box::new(Ndjson::open(out, schema)?),
            Self::Csv => Box::new(Csv::open(out, schema)?),
            Self::Parquet => Box::new(Parquet::open(out, schema)?),
            Self::ArrowIpc => Box::new(ArrowIpc::open(out, schema)?),
            Self::Protobuf => Box::new(Protobuf::open(out, schema)?),
            Self::Discard => Box::new(Discard::open(out, schema)?),
        })
    }
}

/// Records are not flushed individually; this bounds how often the
/// encoder calls into the kernel.
pub(crate) const WRITE_BUFFER_BYTES: usize = 256 * 1024;

pub type Writer = Box<dyn Write + Send>;

/// Turns records into bytes in one format. Knows nothing about files,
/// rotation, or threads. Every encoder's `open` writes its header right
/// away, so a rotated file is well-formed even when empty.
pub trait Encoder: Send {
    /// Writes `flow` with `added`, its value for each of the added fields.
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) -> io::Result<()>;

    /// Records the ingest thread already serialized as JSON lines
    /// (`--format raw`); only NDJSON and discard take them.
    fn write_raw(&mut self, _lines: &[u8]) -> io::Result<()> {
        Err(io::Error::other(
            "raw records need --serialization ndjson or discard",
        ))
    }

    fn flush(&mut self) -> io::Result<()>;

    /// Ends the stream (Parquet footer).
    fn finish(&mut self) -> io::Result<()>;
}
