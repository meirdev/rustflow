mod arrow;
mod columns;
mod csv;
mod discard;
mod ndjson;
mod parquet;
mod protobuf;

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

    /// An encoder for one output, which starts with what this appends to
    /// `out`.
    pub fn start(self, schema: &Schema, out: &mut Vec<u8>) -> Box<dyn Encoder> {
        match self {
            Self::Ndjson => Box::new(Ndjson::new(schema)),
            Self::Csv => Box::new(Csv::start(schema, out)),
            Self::Parquet => Box::new(Parquet::new(schema)),
            Self::ArrowIpc => Box::new(ArrowIpc::start(schema, out)),
            Self::Protobuf => Box::new(Protobuf::new(schema)),
            Self::Discard => Box::new(Discard),
        }
    }
}

/// Turns flows into the bytes of one format. Encoding is in memory and
/// cannot fail; what becomes of the bytes is the sink's business.
pub trait Encoder: Send {
    /// Appends `flow` with `added`, its value for each of the added fields,
    /// to `out`; or keeps it, for a format that encodes many flows at once.
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>], out: &mut Vec<u8>);

    /// Appends the flows kept, if the format can encode them early.
    fn flush(&mut self, _out: &mut Vec<u8>) {}

    /// Appends the flows kept, and what the format ends with.
    fn finish(&mut self, _out: &mut Vec<u8>) {}
}

const IN_MEMORY: &str = "encoding in memory cannot fail";

/// Moves what the writer of a format wrote to `out`. An empty `out` takes
/// the memory instead of a copy: a Parquet row group is many megabytes.
fn move_written(written: &mut Vec<u8>, out: &mut Vec<u8>) {
    if out.is_empty() {
        std::mem::swap(written, out);
    } else {
        out.append(written);
    }
}
