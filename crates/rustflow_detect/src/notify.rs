use std::io::{self, PipeReader, Write};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use log::{debug, error};
use process_wrap::std::CommandWrap;

use crate::event::Event;

/// Alerts waiting for a target before new ones are dropped.
const QUEUE: usize = 1024;

/// How long a command may run before it is killed, so that one stuck
/// command cannot hold up the alerts after it; and how long alerts still
/// waiting are given once detection stops.
const TIMEOUT: Duration = Duration::from_secs(30);

/// How often a running command is checked for completion.
const POLL: Duration = Duration::from_millis(20);

/// A command run for each alert, with the alert as JSON on its standard
/// input.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertCommand(Vec<String>);

/// Split on whitespace and run without a shell:
/// `/usr/local/bin/notify --to ops`.
impl FromStr for AlertCommand {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let words: Vec<String> = value.split_whitespace().map(String::from).collect();
        ensure!(!words.is_empty(), "the alert command is empty");
        Ok(Self(words))
    }
}

pub(crate) struct Notify {
    target: Option<Target>,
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
    pub fn new(command: Option<&AlertCommand>) -> Result<Self> {
        let target = command.map(|AlertCommand(words)| {
            ensure!(
                is_runnable(&words[0]),
                "Alert command {} was not found, or is not executable",
                words[0]
            );
            let words = words.clone();
            Target::spawn("alert-exec", words[0].clone(), move |alert| {
                run(&words, alert, TIMEOUT)
            })
        });
        Ok(Self {
            target: target.transpose()?,
        })
    }

    /// Alerts handed to `deliver` as they would be to a command.
    #[cfg(test)]
    pub fn to(mut deliver: impl FnMut(&str) + Send + 'static) -> Self {
        let deliver = move |alert: &str| {
            deliver(alert);
            Ok(())
        };
        let target = Target::spawn("alert-test", "test".into(), deliver).unwrap();
        Self {
            target: Some(target),
        }
    }

    pub fn counters(&self) -> Option<Arc<TargetCounters>> {
        let target = self.target.as_ref();
        target.map(|target| Arc::clone(&target.counters))
    }

    pub fn send(&self, event: &Event) {
        if let Some(target) = &self.target {
            target.send(serde_json::to_string(event).expect("an event serializes"));
        }
    }

    /// Waits for the alerts queued to be delivered, for `TIMEOUT` at most.
    pub fn finish(self) {
        self.finish_within(TIMEOUT);
    }

    fn finish_within(self, limit: Duration) {
        let Some(Target {
            counters,
            tx,
            pending,
            thread,
        }) = self.target
        else {
            return;
        };
        // The thread stops once the alerts sent are delivered.
        drop(tx);
        let deadline = Instant::now() + limit;
        while !thread.is_finished() && Instant::now() < deadline {
            thread::sleep(POLL);
        }
        if !thread.is_finished() {
            error!(
                "Gave up on {} alerts to {}, undelivered {limit:?} after detection stopped",
                pending.load(Ordering::Relaxed),
                counters.name
            );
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
    fn spawn(
        thread: &str,
        name: String,
        mut deliver: impl FnMut(&str) -> Result<()> + Send + 'static,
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
                    if let Err(e) = deliver(&alert) {
                        error!("Alert command {}: {e:#}", counted.name);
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

/// Runs the command for `alert`; an error unless it succeeds in time.
fn run(words: &[String], alert: &str, timeout: Duration) -> Result<()> {
    let program = &words[0];
    debug!("Running alert command {program} with {alert}");
    let deadline = Instant::now() + timeout;
    let input = input(alert)?;
    let mut command = CommandWrap::with_new(program, |command| {
        // The command's output goes to stderr, where it cannot mix with
        // flows written to stdout.
        command.args(&words[1..]).stdin(input).stdout(io::stderr());
    });
    // Killing the command then kills everything it started too
    #[cfg(unix)]
    command.wrap(process_wrap::std::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::std::JobObject);
    let mut child = command.spawn().context("could not run")?;
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "failed: {status}");
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.start_kill();
            let _ = child.wait();
            bail!("ran over {timeout:?} and was killed");
        }
        thread::sleep(POLL);
    }
}

/// A pipe to read `alert` from. A thread writes it: a full pipe blocks the
/// writer, so a command that does not read would hold up its own timeout.
/// The write ends, at the latest, once nothing has the pipe open to read.
fn input(alert: &str) -> Result<PipeReader> {
    let (reader, mut writer) = io::pipe()?;
    let line = format!("{alert}\n");
    thread::Builder::new()
        .name("alert-input".into())
        .spawn(move || writer.write_all(line.as_bytes()))?;
    Ok(reader)
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;
    use crate::Threshold;
    use crate::event::AlertInfo;

    #[test]
    fn parses_targets() {
        assert_eq!(
            "/usr/local/bin/notify  --to ops "
                .parse::<AlertCommand>()
                .unwrap(),
            AlertCommand(vec![
                "/usr/local/bin/notify".into(),
                "--to".into(),
                "ops".into()
            ])
        );
        assert!("  ".parse::<AlertCommand>().is_err());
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

        let missing = AlertCommand(vec!["/no/such/program".into()]);
        let error = Notify::new(Some(&missing)).err().unwrap();
        assert!(error.to_string().contains("/no/such/program"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_does_not_read_its_input_is_killed_in_time() {
        let more_than_a_pipe_holds = "x".repeat(1 << 20);
        let words = ["sleep".into(), "5".into()];
        let started = Instant::now();
        let error = run(&words, &more_than_a_pipe_holds, Duration::from_millis(200)).unwrap_err();
        assert!(error.to_string().contains("killed"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn a_command_is_killed_with_everything_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("survived");
        let script = format!("(sleep 0.5; touch '{}') & wait", marker.display());
        let words = ["sh".into(), "-c".into(), script];
        assert!(run(&words, "{}", Duration::from_millis(100)).is_err());
        thread::sleep(Duration::from_millis(800));
        assert!(!marker.exists());
    }

    #[test]
    fn finish_gives_up_on_a_target_that_is_stuck() {
        let (hold, stuck) = mpsc::channel::<()>();
        let notify = Notify::to(move |_| {
            let _ = stuck.recv();
        });
        for _ in 0..3 {
            notify.send(&Event::Cleared {
                alert: AlertInfo {
                    id: "dns@0".into(),
                    rule: "dns".into(),
                    labels: Default::default(),
                    r#match: Default::default(),
                    threshold: Threshold {
                        bps: None,
                        pps: None,
                        fps: None,
                    },
                    start: Timestamp::UNIX_EPOCH,
                },
                end: Timestamp::UNIX_EPOCH,
                detected: Timestamp::UNIX_EPOCH,
                peak: crate::Rates::default(),
                exceeded: Default::default(),
            });
        }
        let started = Instant::now();
        notify.finish_within(Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(hold);
    }
}
