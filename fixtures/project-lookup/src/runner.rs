// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Subprocess runners and RAII in-memory session harness for comparing lookup lifetimes.
//!
//! All three executable modes (`fresh`, `disk`, `memory`) share identical timing milestones:
//! - `startup_us`: process spawn until `PING`/`PONG` readiness handshake completes.
//! - `wall_us`: `QUERY` write until response line is received (before process exit).
//! - `total_us`: `startup_us + wall_us` on cold/one-shot runs (measured pre-exit), and
//!   `wall_us` on warm in-memory queries.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::protocol::{WorkerResponse, decode_response, encode_query_request};

/// Query execution lifetime mode compared in `cubo-build/ruvek#79`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupMode {
    /// Control: spawn a fresh process per query with no retained state.
    FreshProcess,
    /// Candidate: spawn a process per query backed by a revision-checked disk cache.
    DiskBackedProcess,
    /// Candidate: short-lived local in-memory worker process scoped to the caller session.
    InMemoryProcess,
    /// Candidate: compatible `rust-analyzer` session on official stable Rust.
    RustAnalyzer,
}

impl LookupMode {
    /// Stable lowercase identifier for tables and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FreshProcess => "fresh-process",
            Self::DiskBackedProcess => "disk-backed",
            Self::InMemoryProcess => "in-memory",
            Self::RustAnalyzer => "rust-analyzer-stable",
        }
    }
}

/// Measured outcome of one symbol query execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryMeasurement {
    pub response: WorkerResponse,
    /// Process spawn until `PING`/`PONG` readiness handshake (`0` on warm in-memory hits).
    pub startup_us: u64,
    /// Query round-trip duration from `QUERY` write to response read (measured pre-exit).
    pub wall_us: u64,
    /// End-to-end time to answer measured pre-exit (`startup_us + wall_us` on cold/one-shot runs;
    /// `wall_us` on warm in-memory hits).
    pub total_us: u64,
    pub rss_bytes: Option<u64>,
}

struct SpawnedWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    startup_us: u64,
}

fn spawn_and_handshake(
    worker_bin: &Path,
    args: &[&OsStr],
    label: &str,
) -> Result<SpawnedWorker, String> {
    let start = Instant::now();
    let mut child = Command::new(worker_bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to spawn {label} lookup_worker: {err}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("{label} worker stdin unavailable"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{label} worker stdout unavailable"))?;
    let mut stdout = BufReader::new(stdout_pipe);

    stdin
        .write_all(b"PING\n")
        .and_then(|()| stdin.flush())
        .map_err(|err| format!("failed to send PING to {label} worker: {err}"))?;

    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .map_err(|err| format!("failed to read PONG from {label} worker: {err}"))?;
    if line.trim() != "PONG" {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("expected PONG from {label} worker, got '{line}'"));
    }

    let startup_us = duration_to_us(start.elapsed());
    Ok(SpawnedWorker {
        child,
        stdin,
        stdout,
        startup_us,
    })
}

fn run_one_shot_query(
    worker_bin: &Path,
    args: &[&OsStr],
    label: &str,
    workspace: &Path,
    symbol_query: &str,
) -> Result<QueryMeasurement, String> {
    let mut spawned = spawn_and_handshake(worker_bin, args, label)?;
    let root_str = workspace.to_string_lossy();
    let req = encode_query_request(&root_str, symbol_query);

    let query_start = Instant::now();
    writeln!(spawned.stdin, "{req}")
        .and_then(|()| spawned.stdin.flush())
        .map_err(|err| format!("failed to write QUERY to {label} worker: {err}"))?;

    let mut line = String::new();
    spawned
        .stdout
        .read_line(&mut line)
        .map_err(|err| format!("failed to read response from {label} worker: {err}"))?;
    let wall_us = duration_to_us(query_start.elapsed());
    let total_us = spawned.startup_us.saturating_add(wall_us);

    // Reap process strictly after timing milestones have been recorded.
    drop(spawned.stdin);
    let status = spawned
        .child
        .wait()
        .map_err(|err| format!("failed to reap {label} lookup_worker: {err}"))?;
    if !status.success() {
        return Err(format!("{label} lookup_worker exited with {status}"));
    }

    let response = decode_response(&line).map_err(|err| err.to_string())?;
    Ok(QueryMeasurement {
        response,
        startup_us: spawned.startup_us,
        wall_us,
        total_us,
        rss_bytes: None,
    })
}

/// Executes one query in a brand-new `fresh` worker subprocess.
pub fn run_fresh_query(
    worker_bin: &Path,
    workspace: &Path,
    symbol_query: &str,
) -> Result<QueryMeasurement, String> {
    let args = [OsStr::new("--mode"), OsStr::new("fresh")];
    run_one_shot_query(worker_bin, &args, "fresh", workspace, symbol_query)
}

/// Executes one query in a `disk`-backed worker subprocess using `cache_dir`.
pub fn run_disk_query(
    worker_bin: &Path,
    cache_dir: &Path,
    workspace: &Path,
    symbol_query: &str,
) -> Result<QueryMeasurement, String> {
    let args = [
        OsStr::new("--mode"),
        OsStr::new("disk"),
        OsStr::new("--cache-dir"),
        cache_dir.as_os_str(),
    ];
    run_one_shot_query(worker_bin, &args, "disk", workspace, symbol_query)
}

/// RAII-scoped local in-memory worker session (not a persistent service).
///
/// Terminates and reaps the child process on [`Drop`].
pub struct InMemorySession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    pending_startup_us: Option<u64>,
}

impl InMemorySession {
    /// Spawns a local `memory` worker and verifies readiness with a `PING`/`PONG` handshake.
    ///
    /// Returns `(session, startup_us)`.
    pub fn start(worker_bin: &Path) -> Result<(Self, u64), String> {
        let args = [OsStr::new("--mode"), OsStr::new("memory")];
        let spawned = spawn_and_handshake(worker_bin, &args, "memory")?;
        let startup_us = spawned.startup_us;
        Ok((
            Self {
                child: spawned.child,
                stdin: Some(spawned.stdin),
                stdout: spawned.stdout,
                pending_startup_us: Some(startup_us),
            },
            startup_us,
        ))
    }

    /// Sends one query to the live in-memory worker and returns its response and latency.
    pub fn query(
        &mut self,
        workspace: &Path,
        symbol_query: &str,
    ) -> Result<QueryMeasurement, String> {
        let root_str = workspace.to_string_lossy();
        let req = encode_query_request(&root_str, symbol_query);
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| "memory worker stdin already closed".to_owned())?;

        let start = Instant::now();
        writeln!(stdin, "{req}")
            .and_then(|()| stdin.flush())
            .map_err(|err| format!("failed to write QUERY to memory worker: {err}"))?;

        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .map_err(|err| format!("failed to read response from memory worker: {err}"))?;
        let wall_us = duration_to_us(start.elapsed());

        let response = decode_response(&line).map_err(|err| err.to_string())?;
        let rss_bytes = sample_process_rss_bytes(self.child.id());
        let startup_us = self.pending_startup_us.take().unwrap_or(0);
        let total_us = startup_us.saturating_add(wall_us);
        Ok(QueryMeasurement {
            response,
            startup_us,
            wall_us,
            total_us,
            rss_bytes,
        })
    }

    /// Samples current resident set size (RSS) in bytes on Unix platforms.
    #[must_use]
    pub fn sample_rss_bytes(&self) -> Option<u64> {
        sample_process_rss_bytes(self.child.id())
    }

    /// Measures CPU time consumed while the worker sits idle for `window` on Unix platforms.
    #[must_use]
    pub fn measure_idle_cpu_ms(&self, window: Duration) -> Option<u64> {
        let pid = self.child.id();
        let before = sample_process_cpu_ms(pid)?;
        thread::sleep(window);
        let after = sample_process_cpu_ms(pid)?;
        Some(after.saturating_sub(before))
    }

    /// Abruptly kills and reaps the worker process to simulate an interrupted session.
    pub fn kill_abruptly(mut self) -> Result<(), String> {
        self.stdin.take();
        self.child
            .kill()
            .map_err(|err| format!("failed to kill memory worker: {err}"))?;
        self.child
            .wait()
            .map_err(|err| format!("failed to reap killed memory worker: {err}"))?;
        Ok(())
    }
}

impl Drop for InMemorySession {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"QUIT\n");
            let _ = stdin.flush();
        }
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
}

fn duration_to_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(unix)]
fn sample_process_rss_bytes(pid: u32) -> Option<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let kib = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(kib.saturating_mul(1024))
}

#[cfg(not(unix))]
fn sample_process_rss_bytes(_pid: u32) -> Option<u64> {
    None
}

#[cfg(unix)]
fn sample_process_cpu_ms(pid: u32) -> Option<u64> {
    let output = Command::new("ps")
        .args(["-o", "cputime=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    parse_ps_cputime_ms(raw.trim())
}

#[cfg(not(unix))]
fn sample_process_cpu_ms(_pid: u32) -> Option<u64> {
    None
}

/// Parses `ps -o cputime=` formats such as `0:00.01`, `00:00:01`, or `1-02:03:04`.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_ps_cputime_ms(raw: &str) -> Option<u64> {
    let (days, rest) = match raw.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0, raw),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let (hours, minutes, sec_str) = match parts.as_slice() {
        [m, s] => (0u64, m.parse::<u64>().ok()?, *s),
        [h, m, s] => (h.parse::<u64>().ok()?, m.parse::<u64>().ok()?, *s),
        _ => return None,
    };
    let (secs, millis) = match sec_str.split_once('.') {
        Some((s, frac)) => {
            let secs = s.parse::<u64>().ok()?;
            let mut padded = frac.chars().take(3).collect::<String>();
            while padded.len() < 3 {
                padded.push('0');
            }
            let ms = padded.parse::<u64>().ok()?;
            (secs, ms)
        }
        None => (sec_str.parse::<u64>().ok()?, 0),
    };
    let total_secs = days
        .saturating_mul(86_400)
        .saturating_add(hours.saturating_mul(3_600))
        .saturating_add(minutes.saturating_mul(60))
        .saturating_add(secs);
    Some(total_secs.saturating_mul(1_000).saturating_add(millis))
}

#[cfg(test)]
mod tests {
    use super::parse_ps_cputime_ms;

    #[test]
    fn parses_unix_ps_cputime_formats() {
        assert_eq!(parse_ps_cputime_ms("0:00.01"), Some(10));
        assert_eq!(parse_ps_cputime_ms("0:01.25"), Some(1_250));
        assert_eq!(parse_ps_cputime_ms("00:02:03"), Some(123_000));
        assert_eq!(parse_ps_cputime_ms("1-00:00:01"), Some(86_401_000));
    }
}
