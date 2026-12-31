//! Loading a file again: at an interval, or when it changes.

use std::path::Path;
use std::str::FromStr;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Error, Result, anyhow, bail};
use notify_debouncer_full::notify::{RecommendedWatcher, RecursiveMode};
use notify_debouncer_full::{DebounceEventResult, Debouncer, RecommendedCache, new_debouncer};
use rustflow_core::duration;

const MIN_INTERVAL: Duration = Duration::from_secs(10);

/// Saving a file is several changes; they count as one once none has come
/// for this long.
const DEBOUNCE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadPolicy {
    Never,
    Interval(Duration),
    Watch,
}

impl FromStr for ReloadPolicy {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Ok(match value {
            "never" => Self::Never,
            "watch" => Self::Watch,
            _ => {
                let interval = duration::parse(value)
                    .map_err(|e| anyhow!("Invalid reload duration '{value}': {e}"))?;
                if interval < MIN_INTERVAL {
                    bail!("Reload interval '{value}' must be at least {MIN_INTERVAL:?}");
                }
                Self::Interval(interval)
            }
        })
    }
}

type Watcher = Debouncer<RecommendedWatcher, RecommendedCache>;

pub(crate) enum ReloadEvent {
    Reload,
    WatcherError(String),
}

/// Made before the first load and started after it: a file is watched from
/// `new` on, so a change during that load is not missed.
pub(crate) struct ReloadDriver {
    policy: ReloadPolicy,
    watcher: Option<Watcher>,
    tx: Sender<ReloadEvent>,
    rx: Receiver<ReloadEvent>,
}

impl ReloadDriver {
    pub fn new(path: &Path, policy: ReloadPolicy) -> Result<Self> {
        let (tx, rx) = mpsc::channel();

        let watcher = match policy {
            ReloadPolicy::Watch => Some(watcher(path, tx.clone())?),
            _ => None,
        };

        Ok(Self {
            policy,
            watcher,
            tx,
            rx,
        })
    }

    pub fn start(
        self,
        thread: &str,
        mut callback: impl FnMut(ReloadEvent) + Send + 'static,
    ) -> Result<ReloadGuard> {
        let Self {
            policy,
            watcher,
            tx,
            rx,
        } = self;

        let worker = if policy == ReloadPolicy::Never {
            None
        } else {
            Some(thread::Builder::new().name(thread.into()).spawn(move || {
                while let Some(event) = next(policy, &rx) {
                    callback(event);
                }
            })?)
        };

        Ok(ReloadGuard {
            watcher,
            tx: Some(tx),
            worker,
        })
    }
}

fn next(policy: ReloadPolicy, rx: &Receiver<ReloadEvent>) -> Option<ReloadEvent> {
    match policy {
        ReloadPolicy::Interval(duration) => match rx.recv_timeout(duration) {
            Ok(event) => Some(event),
            Err(RecvTimeoutError::Timeout) => Some(ReloadEvent::Reload),
            Err(RecvTimeoutError::Disconnected) => None,
        },
        _ => rx.recv().ok(),
    }
}

fn watcher(path: &Path, tx: Sender<ReloadEvent>) -> Result<Watcher> {
    let filename = path.file_name().context("Source must name a file")?;

    // Watch the parent to survive atomic replacement of the source file.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    let target = parent.join(filename);

    let mut watcher = new_debouncer(DEBOUNCE, None, move |result: DebounceEventResult| {
        let event = match result {
            Ok(events) => {
                let relevant = events.iter().any(|event| {
                    event.need_rescan()
                        || ((event.kind.is_create()
                            || event.kind.is_modify()
                            || event.kind.is_remove())
                            && event.paths.iter().any(|path| path == &target))
                });
                if !relevant {
                    return;
                }
                ReloadEvent::Reload
            }
            Err(errors) => ReloadEvent::WatcherError(
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
        };

        let _ = tx.send(event);
    })?;

    watcher.watch(&parent, RecursiveMode::NonRecursive)?;

    Ok(watcher)
}

pub(crate) struct ReloadGuard {
    watcher: Option<Watcher>,
    tx: Option<Sender<ReloadEvent>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for ReloadGuard {
    fn drop(&mut self) {
        // The worker ends when the last sender is gone; the watcher holds
        // one, so it goes first.
        self.watcher.take();
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
