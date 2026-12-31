//! `--detect`: detection by the rules of a file, which is loaded again when
//! it changes.

use std::path::Path;

use anyhow::{Context, Result};
use log::{error, info};
use rustflow_detect::{AlertCommand, Probe, Rules};

use crate::metrics::DetectMetrics;
use crate::reload::{ReloadDriver, ReloadEvent, ReloadGuard, ReloadPolicy};

pub struct Detection {
    detection: rustflow_detect::Detection,
    watch: ReloadGuard,
}

impl Detection {
    pub fn start(
        rules: &Path,
        alert_exec: Option<&AlertCommand>,
        metrics: &DetectMetrics,
    ) -> Result<Self> {
        let detection = rustflow_detect::Detection::spawn(load(rules)?, alert_exec)?;
        metrics.attach(detection.stats());

        let driver = ReloadDriver::new(rules, ReloadPolicy::Watch)
            .with_context(|| format!("Failed to watch {}", rules.display()))?;
        let reloader = detection.reloader();
        let failures = metrics.reload_failures.clone();
        let path = rules.to_path_buf();
        let watch = driver.start("rules-reload", move |event| match event {
            ReloadEvent::Reload => match load(&path) {
                Ok(rules) => reloader.reload(rules),
                Err(e) => {
                    failures.inc();
                    error!("{e:#}; keeping the rules in use");
                }
            },
            ReloadEvent::WatcherError(message) => {
                error!("Watcher error on {}: {message}", path.display());
            }
        })?;
        Ok(Self { detection, watch })
    }

    /// A probe for one ingest thread.
    pub fn probe(&self) -> Probe {
        self.detection.probe()
    }

    /// Waits for the last alerts to go out. Every probe must be gone by
    /// then.
    pub fn finish(self) -> Result<()> {
        // It holds a reloader, which keeps detection running.
        drop(self.watch);
        self.detection
            .finish()
            .context("Failed to finish detection")
    }
}

fn load(path: &Path) -> Result<Rules> {
    let rules = Rules::load(path)
        .with_context(|| format!("Failed to load rules from {}", path.display()))?;
    info!(
        "Loaded {} rules from {}",
        rules.rules().len(),
        path.display()
    );
    if rules.unindexed() > 0 {
        info!(
            "{} rules have neither dst_addr nor src_addr, so every flow is tested against them",
            rules.unindexed()
        );
    }
    Ok(rules)
}
