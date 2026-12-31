use std::io;

use log::{error, info};

use super::OutputMetrics;

/// Counts every failure but logs only on a change of state, so a broken
/// disk produces two log lines and not one per record.
pub struct SinkErrors {
    metrics: OutputMetrics,
    /// While writing fails, how many bytes had been written by the last
    /// failure. A success after it may only have filled a buffer; writing
    /// has recovered once there are more bytes.
    write_failure: Option<u64>,
    rotate_failing: bool,
}

impl SinkErrors {
    pub fn new(metrics: &OutputMetrics) -> Self {
        Self {
            metrics: metrics.clone(),
            write_failure: None,
            rotate_failing: false,
        }
    }

    /// The result of a write or a flush.
    pub fn write(&mut self, result: io::Result<()>) {
        match (result, self.write_failure) {
            (Ok(()), None) => {}
            (Ok(()), Some(written)) => {
                if self.metrics.bytes.get() > written {
                    info!("output write recovered");
                    self.write_failure = None;
                }
            }
            (Err(e), failure) => {
                if failure.is_none() {
                    error!("output write failed: {e}");
                }
                self.write_failure = Some(self.metrics.bytes.get());
                self.metrics.write_errors.inc();
            }
        }
    }

    /// `Ok(false)` means no rotation was due: neither success nor failure.
    pub fn rotate(&mut self, result: io::Result<bool>) {
        match result {
            Ok(false) => {}
            Ok(true) => {
                if self.rotate_failing {
                    info!("output rotation recovered");
                    self.rotate_failing = false;
                }
            }
            Err(e) => {
                if !self.rotate_failing {
                    error!("output rotation failed: {e}");
                    self.rotate_failing = true;
                }
                self.metrics.rotate_errors.inc();
            }
        }
    }
}
