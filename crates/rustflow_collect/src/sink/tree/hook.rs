use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use jiff::Timestamp;
use log::{error, info};
use rustflow_detect::is_runnable;

use super::layout::STAMP_FORMAT;
use crate::sink::OutputMetrics;

/// Commands running at once; the rest wait in order.
const MAX_RUNNING: usize = 8;

/// How long the last commands may take before the log says they are what
/// the collector is waiting for.
const QUIET: Duration = Duration::from_secs(1);

/// The option a command was given on; names it in messages.
#[derive(Clone, Copy, Debug, strum::Display)]
pub enum Hook {
    /// Runs for every completed file.
    #[strum(serialize = "-x")]
    Exec,
    /// Runs for every file expiry removed.
    #[strum(serialize = "--expire-exec")]
    ExpireExec,
}

/// A completed file: what the `-x` command is told about.
pub struct Job {
    pub path: PathBuf,
    /// Start of the file's window, as in its name.
    pub window: Timestamp,
}

/// Runs a command for every file handed to it: `-x` for completed files,
/// `--expire-exec` for removed ones.
pub struct FileHook {
    tx: Sender<Job>,
    runner: Arc<Runner>,
    workers: Vec<JoinHandle<()>>,
    /// Closes when the last worker stops; nothing is ever sent.
    stopped: Receiver<()>,
}

impl FileHook {
    /// `command` is split on whitespace. `%f` is the file, `%p` its path
    /// relative to `root`, `%t` the window start as in the file name, `%u`
    /// the same as Unix time, `%%` a percent sign. Without a placeholder
    /// the file is appended.
    pub fn spawn(
        hook: Hook,
        command: &str,
        root: &Path,
        metrics: &OutputMetrics,
    ) -> io::Result<Self> {
        let words: Vec<String> = command.split_whitespace().map(String::from).collect();
        check(hook, &words)?;
        let (tx, rx) = mpsc::channel();
        let runner = Arc::new(Runner {
            hook,
            words,
            root: root.to_path_buf(),
            metrics: metrics.clone(),
            queue: Mutex::new(rx),
            unfinished: AtomicUsize::new(0),
        });
        let (running, stopped) = mpsc::channel();
        let workers = (0..MAX_RUNNING)
            .map(|_| {
                let (runner, running) = (Arc::clone(&runner), running.clone());
                thread::Builder::new().name("exec".into()).spawn(move || {
                    runner.work();
                    drop(running);
                })
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            tx,
            runner,
            workers,
            stopped,
        })
    }

    pub fn run(&self, job: Job) {
        self.runner.unfinished.fetch_add(1, Ordering::Relaxed);
        // The runner holds the receiver, so this cannot fail.
        let _ = self.tx.send(job);
    }

    /// Waits for every queued and running command to complete, however long
    /// they take: an upload may be slow for a good reason.
    pub fn finish(self) {
        drop(self.tx);
        if self.stopped.recv_timeout(QUIET) == Err(RecvTimeoutError::Timeout) {
            info!(
                "Waiting for {} commands to finish, {} left; a second interrupt exits without them",
                self.runner.hook,
                self.runner.unfinished.load(Ordering::Relaxed)
            );
        }
        for worker in self.workers {
            let _ = worker.join();
        }
    }
}

/// Refuses what could not run for any file.
fn check(hook: Hook, words: &[String]) -> io::Result<()> {
    let Some(program) = words.first() else {
        return Err(io::Error::other(format!("{hook} command is empty")));
    };
    for word in words {
        check_placeholders(hook, word)?;
    }
    if !program.contains('%') && !is_runnable(program) {
        return Err(io::Error::other(format!(
            "{hook} command {program} was not found, or is not executable"
        )));
    }
    Ok(())
}

fn check_placeholders(hook: Hook, word: &str) -> io::Result<()> {
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c == '%' && !matches!(chars.next(), Some('f' | 'p' | 't' | 'u' | '%')) {
            return Err(io::Error::other(format!(
                "{hook}: unknown placeholder in '{word}', use %f, %p, %t, %u or %%"
            )));
        }
    }
    Ok(())
}

/// What the workers share.
struct Runner {
    hook: Hook,
    words: Vec<String>,
    root: PathBuf,
    metrics: OutputMetrics,
    queue: Mutex<Receiver<Job>>,
    /// Files queued, or with their command running.
    unfinished: AtomicUsize,
}

impl Runner {
    fn work(&self) {
        while let Some(job) = self.next() {
            self.run(&job);
            self.unfinished.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Waits for a file; `None` when there will be no more. Apart from
    /// `work`, whose loop would hold the lock while the command runs.
    fn next(&self) -> Option<Job> {
        let queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.recv().ok()
    }

    fn run(&self, job: &Job) {
        let args = self.arguments(job);
        let mut command = Command::new(&args[0]);
        command.args(&args[1..]).stdin(Stdio::null());
        // Ctrl-C reaches the whole process group in the foreground, and
        // would kill the commands the collector then waits for.
        #[cfg(unix)]
        command.process_group(0);

        self.metrics.hook_running.inc();
        let result = command.status();
        self.metrics.hook_running.dec();

        let (hook, path) = (self.hook, job.path.display());
        match result {
            Ok(status) if status.success() => {
                self.metrics.hook_completed.inc();
                return;
            }
            Ok(status) => error!("{hook} failed for {path}: {status}"),
            Err(e) => error!("{hook} {} could not run for {path}: {e}", args[0]),
        }
        self.metrics.hook_errors.inc();
    }

    fn arguments(&self, job: &Job) -> Vec<String> {
        let mut args: Vec<String> = self
            .words
            .iter()
            .map(|w| expand(w, job, &self.root))
            .collect();
        if !self.words.iter().any(|w| w.contains('%')) {
            args.push(job.path.display().to_string());
        }
        args
    }
}

fn expand(word: &str, job: &Job, root: &Path) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('f') => out.push_str(&job.path.display().to_string()),
            Some('p') => {
                let relative = job.path.strip_prefix(root).unwrap_or(&job.path);
                out.push_str(&relative.display().to_string());
            }
            Some('t') => out.push_str(&job.window.strftime(STAMP_FORMAT).to_string()),
            Some('u') => out.push_str(&job.window.as_second().to_string()),
            _ => out.push('%'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_expand_per_file() {
        let job = Job {
            path: PathBuf::from("out/2026/08/27/12/flows-20260827T120000Z.parquet"),
            window: Timestamp::from_second(1_787_832_000).unwrap(),
        };
        let root = Path::new("out");
        assert_eq!(
            expand("s3://bucket/flows/%p", &job, root),
            "s3://bucket/flows/2026/08/27/12/flows-20260827T120000Z.parquet"
        );
        assert_eq!(
            expand("%f", &job, root),
            "out/2026/08/27/12/flows-20260827T120000Z.parquet"
        );
        assert_eq!(
            expand("%t-%u-100%%", &job, root),
            "20260827T120000Z-1787832000-100%"
        );

        let flat = Job {
            path: PathBuf::from("out/flows-20260827T120000Z.parquet"),
            window: job.window,
        };
        assert_eq!(expand("%p", &flat, root), "flows-20260827T120000Z.parquet");
        assert_eq!(
            expand("%p", &flat, Path::new("elsewhere")),
            "out/flows-20260827T120000Z.parquet"
        );
    }

    #[test]
    fn unknown_placeholders_are_rejected() {
        assert!(check_placeholders(Hook::Exec, "%p").is_ok());
        assert!(check_placeholders(Hook::Exec, "%%").is_ok());
        assert!(check_placeholders(Hook::Exec, "%x").is_err());
        assert!(check_placeholders(Hook::Exec, "50%").is_err());
        assert_eq!(Hook::ExpireExec.to_string(), "--expire-exec");
    }
}
