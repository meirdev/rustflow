use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use log::error;

use super::Group;
use super::config::{SourceConfig, TableConfig};
use super::metrics::{SourceMetrics, TableMetrics};
use super::source::Source;
use crate::reload::{ReloadDriver, ReloadGuard};

/// A source, loaded again as its configuration says, and what to look up in
/// it.
pub struct Table {
    pub groups: Vec<Group>,
    // Not in `Shared`, which the thread that reloads holds too.
    _reload: ReloadGuard,
    shared: Arc<Shared>,
}

struct Shared {
    config: SourceConfig,
    source: Mutex<Arc<Source>>,
    /// Set when the table goes away, to give up on a reload in progress.
    cancel: AtomicBool,
    metrics: SourceMetrics,
}

impl Table {
    /// Setting `stop` gives up on a command still running.
    pub fn load(config: TableConfig, metrics: &TableMetrics, stop: &AtomicBool) -> Result<Self> {
        let TableConfig { source, groups } = config;
        let reload = ReloadDriver::new(&source.path, source.reload)?;
        let loaded = Source::open(&source, stop)?;
        let metrics = metrics.for_source(&source.path.display().to_string());
        metrics.loaded(loaded.len());
        let shared = Arc::new(Shared {
            config: source,
            source: Mutex::new(Arc::new(loaded)),
            cancel: AtomicBool::new(false),
            metrics,
        });
        let reloaded = Arc::clone(&shared);
        Ok(Self {
            groups,
            _reload: reload.start("enrichment-reload", move || reloaded.reload())?,
            shared,
        })
    }

    pub fn source(&self) -> Arc<Source> {
        Arc::clone(&self.shared.source.lock().expect(NO_PANIC))
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        // The reload guard waits for its thread next; a command still
        // running would hold that up for as long as its timeout.
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}

const NO_PANIC: &str = "nothing panics while it holds the lock";

impl Shared {
    /// Loads the source again. The one in use stays when that fails.
    fn reload(&self) {
        match Source::open(&self.config, &self.cancel) {
            Ok(source) => {
                self.metrics.loaded(source.len());
                let new = Arc::new(source);
                // Named, so that it is freed after the lock is let go.
                let _previous = mem::replace(&mut *self.source.lock().expect(NO_PANIC), new);
            }
            Err(error) => {
                self.metrics.reload_failures.inc();
                error!(
                    "Failed to reload {}: {error}; keeping the rows in use",
                    self.config.path.display()
                );
            }
        }
    }
}
