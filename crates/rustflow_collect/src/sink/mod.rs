pub mod destination;
pub mod expire;
pub mod hook;
pub mod layout;
pub mod metrics;
pub mod rotating;

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use destination::Destination;
pub use expire::{Expirer, Expiry};
pub use hook::{FileHook, Hook};
use jiff::Timestamp;
pub use layout::{LEVEL_3_MINUTES, Layout, MAX_PARTITION_LEVEL, Partitioning};
use log::warn;
pub use metrics::OutputMetrics;
pub use rotating::RotatingSink;

use crate::encoder::Serialization;
use crate::schema::Schema;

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
