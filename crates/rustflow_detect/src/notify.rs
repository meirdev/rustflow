use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use log::error;

use crate::Event;

/// Alerts waiting for a target before new ones are dropped.
const QUEUE: usize = 1024;

/// How long a command may run before it is killed, so that one stuck
/// command cannot hold up the alerts after it; and how long alerts still
/// waiting are given once detection stops.
const TIMEOUT: Duration = Duration::from_secs(30);

/// How often a running command is checked for completion.
const POLL: Duration = Duration::from_millis(20);

/// Where alerts go besides the log.
#[derive(Clone, Debug, PartialEq)]
pub enum AlertTarget {
    /// One JSON object per line.
    Stdout,
    /// A command run for each alert, with the alert as JSON on its
    /// standard input.
    Exec(Vec<String>),
}

/// `stdout`, or `exec://` and a command, which is split on whitespace and
/// run without a shell: `exec:///usr/local/bin/notify --to ops`.
impl FromStr for AlertTarget {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        if value == "stdout" {
            return Ok(Self::Stdout);
        }
        let command = value
            .strip_prefix("exec://")
            .with_context(|| format!("'{value}' is not stdout or exec://COMMAND"))?;
        let words: Vec<String> = command.split_whitespace().map(String::from).collect();
        ensure!(!words.is_empty(), "'{value}' has no command");
        Ok(Self::Exec(words))
    }
}

pub(crate) struct Notify {
    targets: Vec<Target>,
}

/// What a target tells about itself, for [`crate::Stats`] to read from
/// other threads.
#[derive(Debug)]
pub(crate) struct TargetCounters {
    pub name: String,
    /// Alerts dropped because the target was not keeping up.
    pub dropped: AtomicU64,
    /// Alerts the target took and failed to deliver.
    pub failed: AtomicU64,
}

impl Notify {
    pub fn new(targets: &[AlertTarget]) -> Result<Self> {
        let targets = targets
            .iter()
            .map(|target| match target {
                AlertTarget::Stdout => Target::spawn("alert-stdout", "stdout".into(), write),
                AlertTarget::Exec(words) => {
                    ensure!(
                        is_runnable(&words[0]),
                        "Alert command {} was not found, or is not executable",
                        words[0]
                    );
                    let words = words.clone();
                    Target::spawn("alert-exec", words[0].clone(), move |alert| {
                        run(&words, alert)
                    })
                }
            })
            .collect::<Result<_>>()?;
        Ok(Self { targets })
    }

    /// Alerts handed to `deliver` as they would be written to stdout.
    #[cfg(test)]
    pub fn to(mut deliver: impl FnMut(&str) + Send + 'static) -> Self {
        let deliver = move |alert: &str| {
            deliver(alert);
            true
        };
        let target = Target::spawn("alert-test", "test".into(), deliver).unwrap();
        Self {
            targets: vec![target],
        }
    }

    pub fn counters(&self) -> Vec<Arc<TargetCounters>> {
        let counters = self.targets.iter();
        counters
            .map(|target| Arc::clone(&target.counters))
            .collect()
    }

    pub fn send(&self, event: &Event) {
        let json = serde_json::to_string(event).expect("an event serializes");
        for target in &self.targets {
            target.send(json.clone());
        }
    }

    /// Waits for the alerts queued to be delivered, for `TIMEOUT` at most.
    pub fn finish(self) {
        self.finish_within(TIMEOUT);
    }

    fn finish_within(self, limit: Duration) {
        let deadline = Instant::now() + limit;
        let waiting: Vec<_> = self
            .targets
            .into_iter()
            .map(|target| (target.counters, target.pending, target.thread))
            .collect();
        for (counters, pending, thread) in waiting {
            let name = &counters.name;
            while !thread.is_finished() && Instant::now() < deadline {
                thread::sleep(POLL);
            }
            if !thread.is_finished() {
                error!(
                    "Gave up on {} alerts to {name}, undelivered {limit:?} after detection stopped",
                    pending.load(Ordering::Relaxed)
                );
            }
        }
    }
}

/// Delivers alerts one at a time and in order, from a thread of its own,
/// so a slow command or a reader that stopped never holds up detection.
struct Target {
    counters: Arc<TargetCounters>,
    tx: SyncSender<String>,
    /// Alerts sent and not delivered yet.
    pending: Arc<AtomicUsize>,
    thread: JoinHandle<()>,
}

impl Target {
    /// `deliver` tells whether it delivered the alert; it logs why not.
    fn spawn(
        thread: &str,
        name: String,
        mut deliver: impl FnMut(&str) -> bool + Send + 'static,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE);
        let counters = Arc::new(TargetCounters {
            name,
            dropped: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        });
        let pending = Arc::new(AtomicUsize::new(0));
        let (counted, delivered) = (Arc::clone(&counters), Arc::clone(&pending));
        let thread = thread::Builder::new()
            .name(thread.into())
            .spawn(move || {
                for alert in rx {
                    if !deliver(&alert) {
                        counted.failed.fetch_add(1, Ordering::Relaxed);
                    }
                    delivered.fetch_sub(1, Ordering::Relaxed);
                }
            })
            .context("Failed to start an alert thread")?;
        Ok(Self {
            counters,
            tx,
            pending,
            thread,
        })
    }

    fn send(&self, alert: String) {
        self.pending.fetch_add(1, Ordering::Relaxed);
        if let Err(TrySendError::Full(_)) = self.tx.try_send(alert) {
            self.pending.fetch_sub(1, Ordering::Relaxed);
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            error!(
                "Alerts to {} are not keeping up; one was dropped",
                self.counters.name
            );
        }
    }
}

/// Whether `program` is there to run, found the way running it finds it:
/// as a path when it has a slash, in `PATH` otherwise.
#[cfg(unix)]
fn is_runnable(program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let is_executable = |path: &Path| {
        path.metadata()
            .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
    };
    if program.contains('/') {
        return is_executable(Path::new(program));
    }
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| is_executable(&dir.join(program)))
    })
}

/// Not checked: what runs depends on more than the file being there.
#[cfg(not(unix))]
fn is_runnable(_program: &str) -> bool {
    true
}

fn write(alert: &str) -> bool {
    let mut out = io::stdout().lock();
    let written = writeln!(out, "{alert}").and_then(|()| out.flush());
    if let Err(e) = &written {
        error!("Failed to write an alert to stdout: {e}");
    }
    written.is_ok()
}

/// Runs the command for `alert`; false unless it ran and succeeded.
fn run(words: &[String], alert: &str) -> bool {
    let program = &words[0];
    // The command's output goes to stderr, where it cannot mix with flows
    // written to stdout.
    let spawned = Command::new(program)
        .args(&words[1..])
        .stdin(Stdio::piped())
        .stdout(io::stderr())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            error!("Alert command {program} could not run: {e}");
            return false;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        // A command may exit without reading it.
        let _ = writeln!(stdin, "{alert}");
    }
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    error!("Alert command {program} failed: {status}");
                }
                return status.success();
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                error!("Alert command {program} ran over {TIMEOUT:?} and was killed");
                return false;
            }
            Err(e) => {
                error!("Alert command {program} was lost: {e}");
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;

    #[test]
    fn parses_targets() {
        assert_eq!(
            "stdout".parse::<AlertTarget>().unwrap(),
            AlertTarget::Stdout
        );
        assert_eq!(
            "exec:///usr/local/bin/notify  --to ops "
                .parse::<AlertTarget>()
                .unwrap(),
            AlertTarget::Exec(vec![
                "/usr/local/bin/notify".into(),
                "--to".into(),
                "ops".into()
            ])
        );
        assert!("exec://  ".parse::<AlertTarget>().is_err());
        assert!("/usr/local/bin/notify".parse::<AlertTarget>().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_command_must_be_there_to_run() {
        assert!(is_runnable("sh"));
        assert!(is_runnable("/bin/sh"));
        assert!(!is_runnable("/no/such/program"));
        assert!(!is_runnable("no-such-program"));
        // There, and not executable.
        assert!(!is_runnable("/etc/passwd"));

        let missing = AlertTarget::Exec(vec!["/no/such/program".into()]);
        let error = Notify::new(&[missing]).err().unwrap();
        assert!(error.to_string().contains("/no/such/program"), "{error}");
    }

    #[test]
    fn finish_gives_up_on_a_target_that_is_stuck() {
        let (hold, stuck) = mpsc::channel::<()>();
        let notify = Notify::to(move |_| {
            let _ = stuck.recv();
        });
        for _ in 0..3 {
            notify.send(&Event::Cleared {
                id: "dns@0".into(),
                rule: "dns".into(),
                labels: Default::default(),
                start: Timestamp::UNIX_EPOCH,
                end: Timestamp::UNIX_EPOCH,
                detected: Timestamp::UNIX_EPOCH,
                peak: crate::Rates::default(),
                exceeded: Vec::new(),
            });
        }
        let started = Instant::now();
        notify.finish_within(Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(hold);
    }
}
