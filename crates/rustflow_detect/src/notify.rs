use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use log::error;

use crate::Event;

/// Alerts waiting for a command before new ones are dropped.
const QUEUE: usize = 1024;

/// How long a command may run before it is killed, so that one stuck
/// command cannot hold up the alerts after it.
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
    stdout: bool,
    commands: Vec<Exec>,
}

impl Notify {
    pub fn new(targets: &[AlertTarget]) -> Result<Self> {
        let mut stdout = false;
        let mut commands = Vec::new();
        for target in targets {
            match target {
                AlertTarget::Stdout => stdout = true,
                AlertTarget::Exec(words) => commands.push(Exec::spawn(words.clone())?),
            }
        }
        Ok(Self { stdout, commands })
    }

    pub fn send(&self, event: &Event) {
        let json = serde_json::to_string(event).expect("an event serializes");
        if self.stdout {
            let mut out = io::stdout().lock();
            if let Err(e) = writeln!(out, "{json}").and_then(|()| out.flush()) {
                error!("Failed to write an alert to stdout: {e}");
            }
        }
        for command in &self.commands {
            command.send(json.clone());
        }
    }

    /// Waits for the commands to run for every alert queued.
    pub fn finish(self) {
        for command in self.commands {
            drop(command.tx);
            let _ = command.thread.join();
        }
    }
}

/// Runs a command for each alert, one at a time and in order, from a
/// thread of its own, so a slow command never holds up detection.
struct Exec {
    program: String,
    tx: SyncSender<String>,
    thread: JoinHandle<()>,
}

impl Exec {
    fn spawn(words: Vec<String>) -> Result<Self> {
        let program = words[0].clone();
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE);
        let thread = thread::Builder::new()
            .name("alert-exec".into())
            .spawn(move || {
                for alert in rx {
                    run(&words, &alert);
                }
            })
            .context("Failed to start the alert command thread")?;
        Ok(Self {
            program,
            tx,
            thread,
        })
    }

    fn send(&self, alert: String) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(alert) {
            error!(
                "Alert command {} is behind; an alert was dropped",
                self.program
            );
        }
    }
}

fn run(words: &[String], alert: &str) {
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
            return;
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
                return;
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                error!("Alert command {program} ran over {TIMEOUT:?} and was killed");
                return;
            }
            Err(e) => {
                error!("Alert command {program} was lost: {e}");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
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
}
