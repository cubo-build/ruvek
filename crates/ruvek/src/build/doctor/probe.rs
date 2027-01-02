//! Helper programs with a wall-clock timeout and an output cap.
//!
//! Output normally goes to files in a [`PrivateDir`]. The stdout-only mode
//! uses a timed socket on Unix so disk probes can run without writing to disk.

use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::private::PrivateDir;

#[cfg(unix)]
mod stream;

/// How long and how loud one helper program may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Limits {
    pub(super) timeout: Duration,
    pub(super) max_bytes: u64,
    capture: Capture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Capture {
    #[cfg(all(test, unix))]
    Files,
    Stdout,
}

impl Limits {
    pub(super) const fn stdout(timeout: Duration, max_bytes: u64) -> Self {
        Self {
            timeout,
            max_bytes,
            capture: Capture::Stdout,
        }
    }

    #[cfg(all(test, unix))]
    pub(super) const fn files(timeout: Duration, max_bytes: u64) -> Self {
        Self {
            timeout,
            max_bytes,
            capture: Capture::Files,
        }
    }
}

/// How a bounded run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The program exited with `code`, which is `None` when a signal ended it.
    Exited {
        code: Option<i32>,
        stdout: Vec<u8>,
        #[cfg(all(test, unix))]
        stderr: Vec<u8>,
    },
    /// The program outlived its wall-clock deadline and was killed and reaped.
    TimedOut,
    /// The program could not start or wrote more than its output cap.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaitFailure {
    TimedOut,
    Failed,
}

/// Runs `command` with stdin closed, within `limits`.
pub(super) fn run(command: Command, limits: Limits) -> Outcome {
    #[cfg(unix)]
    if limits.capture == Capture::Stdout {
        return stream::run(command, limits);
    }
    run_in(&env::temp_dir(), command, limits)
}

/// [`run`], keeping the output files in a private directory under `parent`.
pub(super) fn run_in(parent: &Path, mut command: Command, limits: Limits) -> Outcome {
    let deadline = Instant::now() + limits.timeout;
    let Ok(dir) = PrivateDir::create(parent) else {
        return Outcome::Failed;
    };
    let files = (dir.create_file("stdout"), dir.create_file("stderr"));
    let (Ok(mut stdout), Ok(mut stderr)) = files else {
        return Outcome::Failed;
    };
    let (Ok(out), Ok(err)) = (stdout.try_clone(), stderr.try_clone()) else {
        return Outcome::Failed;
    };
    let spawned = command.stdin(Stdio::null()).stdout(out).stderr(err).spawn();
    let Ok(mut child) = spawned else {
        return Outcome::Failed;
    };
    let status = match wait_until(&mut child, deadline, &[&stdout, &stderr], limits) {
        Ok(status) => status,
        Err(WaitFailure::TimedOut) => {
            kill(&mut child);
            return Outcome::TimedOut;
        }
        Err(WaitFailure::Failed) => {
            kill(&mut child);
            return Outcome::Failed;
        }
    };
    match (
        read_capped(&mut stdout, limits),
        read_capped(&mut stderr, limits),
    ) {
        (Some(stdout), Some(stderr)) => {
            #[cfg(not(all(test, unix)))]
            let _ = stderr;
            Outcome::Exited {
                code: status.code(),
                stdout,
                #[cfg(all(test, unix))]
                stderr,
            }
        }
        _ => Outcome::Failed,
    }
}

/// Waits for the child to exit, polling until `deadline`; fails on timeout or
/// once an output file outgrows the cap.
pub(super) fn wait_until(
    child: &mut Child,
    deadline: Instant,
    outputs: &[&File],
    limits: Limits,
) -> Result<ExitStatus, WaitFailure> {
    let mut delay = match limits.capture {
        #[cfg(all(test, unix))]
        Capture::Files => Duration::from_millis(1),
        Capture::Stdout => Duration::from_micros(50),
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(_) => return Err(WaitFailure::Failed),
        }
        let flooding = outputs.iter().any(|file| {
            file.metadata()
                .map_or(true, |meta| meta.len() > limits.max_bytes)
        });
        if flooding {
            return Err(WaitFailure::Failed);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WaitFailure::TimedOut);
        }
        thread::sleep(delay.min(remaining));
        if limits.capture == Capture::Stdout {
            delay = (delay * 2).min(Duration::from_millis(8));
        }
    }
}

/// At most the cap from the start of `file`; `None` when it holds more.
fn read_capped(file: &mut File, limits: Limits) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut bytes = Vec::new();
    file.take(limits.max_bytes + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (u64::try_from(bytes.len()).ok()? <= limits.max_bytes).then_some(bytes)
}

pub(super) fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, unix))]
mod tests {
    use std::env;
    use std::fs;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{Limits, Outcome, run, run_in};
    use crate::build::doctor::private::PrivateDir;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    const QUICK: Limits = Limits::files(Duration::from_millis(300), 1024);

    #[test]
    fn output_and_status_are_reported() {
        let ok = run(sh("printf hi; printf oops >&2"), QUICK);
        assert_eq!(
            ok,
            Outcome::Exited {
                code: Some(0),
                stdout: b"hi".to_vec(),
                stderr: b"oops".to_vec(),
            }
        );
        let failed = run(sh("exit 4"), QUICK);
        assert!(matches!(failed, Outcome::Exited { code: Some(4), .. }));
        assert_eq!(
            run(Command::new("/nonexistent/helper"), QUICK),
            Outcome::Failed
        );
    }

    #[test]
    fn hung_helpers_are_killed_at_the_deadline() {
        let start = Instant::now();
        assert_eq!(run(sh("sleep 10"), QUICK), Outcome::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn background_children_holding_stdout_cannot_stall_us() {
        let scratch = PrivateDir::create(&env::temp_dir()).unwrap();
        let start = Instant::now();
        let timed_out = run_in(scratch.path(), sh("sleep 5 & sleep 10"), QUICK);
        assert_eq!(timed_out, Outcome::TimedOut);
        let exited = run_in(scratch.path(), sh("sleep 5 & printf done"), QUICK);
        assert!(
            matches!(exited, Outcome::Exited { code: Some(0), ref stdout, .. } if stdout == b"done")
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            fs::read_dir(scratch.path()).unwrap().count(),
            0,
            "no files left"
        );
    }

    #[test]
    fn noisy_helpers_are_cut_off() {
        let scratch = PrivateDir::create(&env::temp_dir()).unwrap();
        let start = Instant::now();
        let flood = sh("head -c 4096 /dev/zero; sleep 5");
        assert_eq!(run_in(scratch.path(), flood, QUICK), Outcome::Failed);
        let exact = run_in(scratch.path(), sh("head -c 1024 /dev/zero"), QUICK);
        assert!(
            matches!(exact, Outcome::Exited { code: Some(0), ref stdout, .. } if stdout.len() == 1024)
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
    }
}
