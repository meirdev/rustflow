pub mod destination;
pub mod encoder;
pub mod expire;
pub mod hook;
pub mod layout;
pub mod metrics;
pub mod pipeline;
pub mod rotating;

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use destination::Destination;
pub use encoder::{ArrowIpc, Csv, Discard, Encoder, Ndjson, Parquet, Protobuf, Writer};
pub use expire::{Expirer, Expiry};
pub use hook::{FileHook, Hook};
use jiff::Timestamp;
pub use layout::{LEVEL_3_MINUTES, Layout, MAX_PARTITION_LEVEL, Partitioning};
use log::warn;
pub use metrics::OutputMetrics;
pub use rotating::RotatingSink;

use crate::schema::Schema;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Each packet, in the structure of its protocol.
    Raw,
    /// Each flow, in one structure for every protocol.
    Common,
}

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

/// The sink-related CLI flags.
#[derive(Clone, Debug)]
pub struct SinkConfig {
    /// A file when `interval` is `None`, otherwise the root of the
    /// partitioned tree. `None` writes to stdout.
    pub path: Option<PathBuf>,
    pub serialization: Serialization,
    /// Start a new file every interval.
    pub interval: Option<Duration>,
    pub level: u8,
    pub partitioning: Partitioning,
    pub prefix: String,
    pub exec: Option<String>,
    /// Remove rotated files this long after their interval ended.
    pub expire: Option<Duration>,
    /// Run for every file `expire` removes.
    pub expire_exec: Option<String>,
}

impl SinkConfig {
    fn destination(&self) -> Destination {
        match (&self.path, self.interval) {
            (None, _) => Destination::Stdout,
            (Some(path), None) => Destination::File(path.clone()),
            (Some(root), Some(interval)) => Destination::Partitioned {
                layout: Layout {
                    root: root.clone(),
                    prefix: self.prefix.clone(),
                    extension: self.serialization.extension().into(),
                    level: self.level,
                    partitioning: self.partitioning,
                },
                interval_secs: interval.as_secs() as i64,
            },
        }
    }
}

/// The sink for the CLI flags.
pub fn build(
    config: &SinkConfig,
    schema: Schema,
    metrics: &OutputMetrics,
) -> io::Result<RotatingSink> {
    let serialization = config.serialization;
    let destination = match serialization {
        Serialization::Discard => Destination::Null,
        _ => config.destination(),
    };
    let serialization = match (serialization, &destination) {
        (Serialization::Parquet, Destination::Stdout) => {
            warn!("Parquet cannot stream to stdout; writing an Arrow IPC stream instead");
            Serialization::ArrowIpc
        }
        (serialization, _) => serialization,
    };
    let hook = |hook, command: Option<&str>| {
        let root = config.path.as_deref().unwrap_or(Path::new(""));
        command
            .map(|command| FileHook::spawn(hook, command, root, metrics))
            .transpose()
    };
    // Before the sink, so that a command that cannot run leaves no file.
    let exec = hook(Hook::Exec, config.exec.as_deref())?;
    let expiry = match (config.expire, config.interval, &destination) {
        (Some(max_age), Some(interval), Destination::Partitioned { layout, .. }) => Some(Expiry {
            layout: layout.clone(),
            interval,
            max_age,
            hook: hook(Hook::ExpireExec, config.expire_exec.as_deref())?,
        }),
        _ => None,
    };
    let mut sink = RotatingSink::open(
        serialization,
        destination,
        schema,
        metrics.clone(),
        Timestamp::now(),
    )?;
    if let Some(exec) = exec {
        sink = sink.with_hook(exec);
    }
    if let Some(expiry) = expiry {
        sink = sink.with_expirer(Expirer::spawn(expiry, metrics)?);
    }
    Ok(sink)
}
