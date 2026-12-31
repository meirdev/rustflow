use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

use crate::metrics::register;

#[derive(Clone, Debug, Default)]
pub struct OutputMetrics {
    pub flows: Counter,
    /// After encoding and compression.
    pub bytes: Counter,
    pub files: Counter,
    pub write_errors: Counter,
    pub rotate_errors: Counter,
    /// The `hook` metrics are of `-x` and `--expire-exec` alike.
    pub hook_running: Gauge,
    pub hook_completed: Counter,
    pub hook_errors: Counter,
    pub expired_files: Counter,
    pub expire_errors: Counter,
}

impl OutputMetrics {
    pub fn new(registry: &mut Registry) -> Self {
        Self {
            flows: register(registry, "output_flows", "Flows handed to the output sink"),
            bytes: register(
                registry,
                "output_bytes",
                "Bytes written to the output destination",
            ),
            files: register(
                registry,
                "output_files",
                "Files written in the rotated output tree",
            ),
            write_errors: register(
                registry,
                "output_write_errors",
                "Failed output writes and flushes",
            ),
            rotate_errors: register(
                registry,
                "output_rotate_errors",
                "Failed output file rotations",
            ),
            hook_running: register(registry, "output_hook_running", "Running -x commands"),
            hook_completed: register(registry, "output_hook_completed", "Successful -x commands"),
            hook_errors: register(registry, "output_hook_errors", "Failed -x commands"),
            expired_files: register(
                registry,
                "output_expired_files",
                "Files removed by --expire",
            ),
            expire_errors: register(
                registry,
                "output_expire_errors",
                "Files --expire could not remove",
            ),
        }
    }
}
