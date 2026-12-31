use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use process_wrap::std::{ChildWrapper, CommandWrap};

/// How often a wait looks at the limits.
const POLL: Duration = Duration::from_millis(20);

/// The standard output of `command`, which must exit successfully within
/// `timeout`: one that dies halfway leaves output that looks complete. The
/// command, along with everything it started, is killed when the time is up
/// or `cancel` is set. Its standard error is left as the collector's own.
pub fn output(mut command: Command, timeout: Duration, cancel: &AtomicBool) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let check = || {
        if cancel.load(Ordering::Relaxed) {
            bail!("Command cancelled");
        }
        if Instant::now() >= deadline {
            bail!("Command timed out after {timeout:?}");
        }
        Ok(())
    };

    command.stdin(Stdio::null()).stdout(Stdio::piped());
    let mut command = CommandWrap::from(command);
    #[cfg(unix)]
    command.wrap(process_wrap::std::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::std::JobObject);
    let mut process = Process(Some(command.spawn()?));

    // A pipe read cannot be interrupted, so a thread does the reading. It
    // outlives this function only if something escaped the kill and still
    // holds the pipe, and ends once that lets go.
    let mut stdout = process.child().stdout().take().expect("stdout is piped");
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("enrichment-command".into())
        .spawn(move || {
            let mut output = Vec::new();
            let _ = tx.send(stdout.read_to_end(&mut output).map(|_| output));
        })?;

    let output = loop {
        match rx.recv_timeout(POLL) {
            Ok(output) => break output?,
            Err(_) => check()?,
        }
    };
    let status = loop {
        if let Some(status) = process.child().try_wait()? {
            break status;
        }
        check()?;
        thread::sleep(POLL);
    };
    // Once the child is reaped its group ID may name someone else's group.
    process.0 = None;
    if !status.success() {
        bail!("Command failed: {status}");
    }
    Ok(output)
}

/// A child in a process group of its own, or a job on Windows: killed on
/// drop, together with everything it started, until it is taken out.
struct Process(Option<Box<dyn ChildWrapper>>);

impl Process {
    fn child(&mut self) -> &mut dyn ChildWrapper {
        self.0.as_deref_mut().expect("taken out once it exited")
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.start_kill();
            let _ = child.wait();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io;

    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    fn run(script: &str, timeout: Duration, cancel: bool) -> Result<Vec<u8>> {
        output(sh(script), timeout, &AtomicBool::new(cancel))
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn output_is_what_the_command_printed() {
        assert_eq!(
            run("printf 'a,b\\n1,2\\n'", LONG, false).unwrap(),
            b"a,b\n1,2\n"
        );
    }

    #[test]
    fn output_larger_than_a_pipe_arrives_whole() {
        let bytes = run("head -c 5000000 /dev/zero", LONG, false).unwrap();
        assert_eq!(bytes.len(), 5_000_000);
    }

    #[test]
    fn failed_command_discards_its_output() {
        let error = run("printf 'a,b\\n1,2\\n'; exit 3", LONG, false).unwrap_err();
        assert_eq!(error.to_string(), "Command failed: exit status: 3");
    }

    #[test]
    fn timeout_kills_the_command_and_what_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("survived");
        let script = format!("(sleep 0.5; touch '{}') & wait", marker.display());

        let error = run(&script, Duration::from_millis(100), false).unwrap_err();

        assert!(
            error.to_string().contains("timed out after 100ms"),
            "{error}"
        );
        std::thread::sleep(Duration::from_millis(800));
        assert!(!marker.exists());
    }

    #[test]
    fn timeout_covers_a_command_that_closed_its_output() {
        let error = run("exec >&-; sleep 30", Duration::from_millis(100), false).unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[test]
    fn cancel_stops_a_running_command() {
        let started = Instant::now();
        let error = run("sleep 30", LONG, true).unwrap_err();

        assert!(error.to_string().contains("cancelled"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn missing_executable_is_an_error() {
        let command = Command::new("/nonexistent/rustflow-command");
        let result = output(command, LONG, &AtomicBool::new(false));
        assert!(result.unwrap_err().is::<io::Error>());
    }
}
