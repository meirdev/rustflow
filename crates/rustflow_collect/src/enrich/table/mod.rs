use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use log::error;

pub mod metrics;
pub mod reload;

use metrics::{SourceMetrics, TableMetrics};
pub use reload::ReloadPolicy;
use reload::{ReloadDriver, ReloadEvent, ReloadGuard};

use crate::enrich::{Result, Source, SourceConfig, source};

struct Shared {
    config: SourceConfig,
    source: RwLock<Arc<dyn Source>>,
    /// Set when the table goes away, to give up on a reload in progress.
    cancel: AtomicBool,
    metrics: SourceMetrics,
}

impl Shared {
    fn source(&self) -> RwLockReadGuard<'_, Arc<dyn Source>> {
        self.source.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn source_mut(&self) -> RwLockWriteGuard<'_, Arc<dyn Source>> {
        self.source.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Loads the source again. The one in use stays when that fails.
    fn reload(&self) {
        match source::open(&self.config, &self.cancel) {
            Ok(source) => {
                let count = source.len();
                // Swap under the lock, but free the previous source only
                // after readers can proceed again.
                let previous = std::mem::replace(&mut *self.source_mut(), Arc::from(source));
                drop(previous);
                self.record_load(count);
            }
            Err(error) => {
                self.metrics.reload_failures_total.inc();
                error!(
                    "Failed to reload {}: {error}; keeping the rows in use",
                    self.config.source().display()
                );
            }
        }
    }

    fn record_load(&self, count: usize) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        self.metrics.loaded_rows.set(count as i64);
        self.metrics.last_load_timestamp_seconds.set(now);
        self.metrics.loads_total.inc();
    }
}

pub struct Table {
    // Guard is owned here, not by Shared: no reference cycle with the worker.
    _reload: ReloadGuard,
    shared: Arc<Shared>,
}

impl Table {
    /// Loads the table. Setting `stop` gives up on a command still running.
    pub fn new(config: SourceConfig, metrics: &TableMetrics, stop: &AtomicBool) -> Result<Self> {
        let driver = ReloadDriver::new(config.source(), config.reload())?;
        let source = source::open(&config, stop)?;
        let shared = Arc::new(Shared {
            metrics: metrics.for_source(&config.source().display().to_string()),
            config,
            source: RwLock::new(Arc::from(source)),
            cancel: AtomicBool::new(false),
        });
        shared.record_load(shared.source().len());
        let worker_shared = Arc::clone(&shared);
        let guard = driver.start("enrichment-reload", move |event| match event {
            ReloadEvent::Reload => worker_shared.reload(),
            ReloadEvent::WatcherError(message) => {
                worker_shared.metrics.watcher_failures_total.inc();
                error!(
                    "Watcher error on {}: {message}",
                    worker_shared.config.source().display()
                );
            }
        })?;
        Ok(Self {
            _reload: guard,
            shared,
        })
    }

    pub fn len(&self) -> usize {
        self.shared.source().len()
    }

    pub fn snapshot(&self) -> Arc<dyn Source> {
        Arc::clone(&self.shared.source())
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        // The reload guard waits for its worker next; a command still
        // running would hold that up for as long as its timeout.
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}
