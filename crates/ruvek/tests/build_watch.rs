// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `ruvek::build::watch` covering bursts, overflow rescans,
//! structural ordinary Cargo rebuilds, long responses, shutdown during restart, and
//! post-failure control repetition.

#![cfg(feature = "build")]

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ruvek::build::cargo::Mode;
use ruvek::build::process::{
    CancellationToken, DescendantState, ProcessOutcome, ProcessPolicy, TerminationProof,
    run_supervised,
};
use ruvek::build::watch::{
    BuildExecution, CargoWatchRunner, FingerprintPolicy, GenerationStatus, RestartTrigger,
    SendOutcome, WatchError, WatchNotification, WatchPolicy, WatchRunner, WatchSession,
    WorkspaceFingerprint, WorkspaceSnapshot,
};

const FIXTURE_MODE_ENV: &str = "RUVEK_BUILD_WATCH_FIXTURE_MODE";
const FIXTURE_TAG_FILE_ENV: &str = "RUVEK_BUILD_WATCH_TAG_FILE";
const FIXTURE_PORT_FILE_ENV: &str = "RUVEK_BUILD_WATCH_PORT_FILE";
const FIXTURE_GRANDCHILD_PID_FILE_ENV: &str = "RUVEK_BUILD_WATCH_GC_PID_FILE";
const FIXTURE_SLOW_MS_ENV: &str = "RUVEK_BUILD_WATCH_SLOW_MS";
const FIXTURE_BUILD_DELAY_MS_ENV: &str = "RUVEK_BUILD_WATCH_BUILD_DELAY_MS";
const FIXTURE_BUILD_PID_FILE_ENV: &str = "RUVEK_BUILD_WATCH_BUILD_PID_FILE";

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);
static CARGO_TEST_SERIAL: Mutex<()> = Mutex::new(());

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "ruvek-build-watch-it-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(full, content).expect("write file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_command(mode: &str) -> Command {
    let exe = env::current_exe().expect("current test binary");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "watch_fixture_entrypoint", "--nocapture"])
        .env(FIXTURE_MODE_ENV, mode)
        .env_remove(FIXTURE_TAG_FILE_ENV)
        .env_remove(FIXTURE_PORT_FILE_ENV)
        .env_remove(FIXTURE_GRANDCHILD_PID_FILE_ENV)
        .env_remove(FIXTURE_SLOW_MS_ENV)
        .env_remove(FIXTURE_BUILD_DELAY_MS_ENV)
        .env_remove(FIXTURE_BUILD_PID_FILE_ENV);
    cmd
}

#[test]
fn watch_fixture_entrypoint() {
    let Ok(mode) = env::var(FIXTURE_MODE_ENV) else {
        return;
    };
    let code = run_fixture(&mode);
    std::process::exit(code);
}

fn run_fixture(mode: &str) -> i32 {
    match mode {
        "build-ok" => {
            if let Ok(pid_file) = env::var(FIXTURE_BUILD_PID_FILE_ENV) {
                let tmp = format!("{pid_file}.tmp.{}", std::process::id());
                if fs::write(&tmp, format!("{}\n", std::process::id())).is_ok() {
                    let _ = fs::rename(&tmp, &pid_file);
                }
            }
            if let Ok(delay_ms) = env::var(FIXTURE_BUILD_DELAY_MS_ENV)
                .ok()
                .and_then(|raw| raw.parse::<u64>().ok())
                .ok_or(())
                && delay_ms > 0
            {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            0
        }
        "build-fail" => 17,
        "run-exit-17" => 17,
        "grandchild-sleep" => {
            if let Ok(pid_file) = env::var(FIXTURE_GRANDCHILD_PID_FILE_ENV) {
                let tmp = format!("{pid_file}.tmp.{}", std::process::id());
                if fs::write(&tmp, format!("{}\n", std::process::id())).is_ok() {
                    let _ = fs::rename(&tmp, &pid_file);
                }
            }
            thread::sleep(Duration::from_secs(60));
            0
        }
        "serve" => run_fixture_server(),
        _ => 2,
    }
}

fn run_fixture_server() -> i32 {
    let tag = env::var(FIXTURE_TAG_FILE_ENV)
        .ok()
        .and_then(|path| fs::read_to_string(path).ok())
        .unwrap_or_else(|| "unknown".to_owned());
    let slow_ms: u64 = env::var(FIXTURE_SLOW_MS_ENV)
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(0);

    let mut _grandchild = None;
    if let Ok(gc_pid_file) = env::var(FIXTURE_GRANDCHILD_PID_FILE_ENV) {
        let mut gc = fixture_command("grandchild-sleep");
        gc.env(FIXTURE_GRANDCHILD_PID_FILE_ENV, gc_pid_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(child) = gc.spawn() {
            _grandchild = Some(child);
        }
    }

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return 3;
    };
    let Ok(addr) = listener.local_addr() else {
        return 4;
    };
    if let Ok(port_file) = env::var(FIXTURE_PORT_FILE_ENV) {
        let tmp = format!("{port_file}.tmp.{}", std::process::id());
        if fs::write(&tmp, format!("{}:{}\n", std::process::id(), addr.port())).is_ok() {
            let _ = fs::rename(&tmp, &port_file);
        }
    }

    for stream in listener.incoming().flatten() {
        let mut stream = stream;
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        if slow_ms > 0 {
            let _ = writeln!(stream, "START:{}:{}", std::process::id(), tag.trim());
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(slow_ms));
        }
        let _ = writeln!(stream, "PID={};TAG={}", std::process::id(), tag.trim());
        let _ = stream.flush();
    }
    0
}

fn wait_for_port_file(path: &Path, prev_pid: Option<u32>, timeout: Duration) -> (u32, u16) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            let trimmed = text.trim();
            if let Some((pid_s, port_s)) = trimmed.split_once(':')
                && let (Ok(pid), Ok(port)) = (pid_s.parse::<u32>(), port_s.parse::<u16>())
                && Some(pid) != prev_pid
            {
                return (pid, port);
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for new server port in {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(15));
    }
}

fn wait_for_pid_file(path: &Path, timeout: Duration) -> u32 {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for grandchild pid in {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(15));
    }
}

fn query_server(port: u16) -> String {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connect to local watch fixture server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read fixture response");
    response.trim().to_owned()
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    let output = Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    matches!(output, Ok(status) if status.success())
}

#[cfg(windows)]
fn pid_is_alive(pid: u32) -> bool {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    // SAFETY: Standard Win32 read-only process query API; handle is closed immediately.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            if err == ERROR_INVALID_PARAMETER {
                return false;
            }
            panic!("OpenProcess failed for pid {pid} with Win32 error {err}");
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        let err = if ok == 0 { GetLastError() } else { 0 };
        let _ = CloseHandle(handle);
        assert!(
            ok != 0,
            "GetExitCodeProcess failed for pid {pid} with Win32 error {err}"
        );
        code == STILL_ACTIVE
    }
}

#[cfg(not(any(unix, windows)))]
fn pid_is_alive(_pid: u32) -> bool {
    panic!("pid liveness verification is not implemented on this platform");
}

struct FixtureWatchRunner {
    tag_file: PathBuf,
    port_file: PathBuf,
    gc_pid_file: Option<PathBuf>,
    build_pid_file: Option<PathBuf>,
    slow_ms: u64,
    build_delay_ms: u64,
    fail_when_contains: Option<String>,
    run_mode: &'static str,
}

impl FixtureWatchRunner {
    fn new(tag_file: PathBuf, port_file: PathBuf) -> Self {
        Self {
            tag_file,
            port_file,
            gc_pid_file: None,
            build_pid_file: None,
            slow_ms: 0,
            build_delay_ms: 0,
            fail_when_contains: None,
            run_mode: "serve",
        }
    }
}

impl WatchRunner for FixtureWatchRunner {
    fn build(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError> {
        let should_fail = self.fail_when_contains.as_deref().is_some_and(|needle| {
            fs::read_to_string(&self.tag_file)
                .ok()
                .is_some_and(|text| text.contains(needle))
        });
        let mode = if should_fail {
            "build-fail"
        } else {
            "build-ok"
        };
        let mut cmd = fixture_command(mode);
        if self.build_delay_ms > 0 && !should_fail {
            cmd.env(FIXTURE_BUILD_DELAY_MS_ENV, self.build_delay_ms.to_string());
        }
        if let Some(pid_file) = &self.build_pid_file
            && !should_fail
        {
            cmd.env(FIXTURE_BUILD_PID_FILE_ENV, pid_file);
        }
        let outcome = run_supervised(cmd, policy, cancel)?;
        Ok(BuildExecution::from_process_outcome(&outcome))
    }

    fn run(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError> {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let mut cmd = fixture_command(self.run_mode);
        cmd.env(FIXTURE_TAG_FILE_ENV, &self.tag_file)
            .env(FIXTURE_PORT_FILE_ENV, &self.port_file);
        if self.slow_ms > 0 {
            cmd.env(FIXTURE_SLOW_MS_ENV, self.slow_ms.to_string());
        }
        if let Some(gc_file) = &self.gc_pid_file {
            cmd.env(FIXTURE_GRANDCHILD_PID_FILE_ENV, gc_file);
        }
        let outcome = run_supervised(cmd, policy, cancel)?;
        Ok(Some(outcome))
    }
}

#[test]
fn burst_converges_to_latest_generation_and_reaps_old_pid_before_serving() {
    let ws = TempDir::new("burst");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("burst-state");
    let port_file = state_dir.path.join("port.txt");

    let runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(80))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(150))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let (tx, rx) = mpsc::channel();
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        let _ = tx.send(note);
    });

    let handle = thread::spawn(move || session.run());

    let (old_pid, old_port) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    let old_response = query_server(old_port);
    assert_eq!(old_response, format!("PID={old_pid};TAG=v1"));

    // Rapid burst of 5 edits within one debounce window must coalesce into one rerun.
    for version in ["v2", "v3", "v4", "v5", "v6"] {
        ws.write("src/version.txt", &format!("{version}\n"));
        assert_eq!(
            sender.notify_changed("src/version.txt"),
            SendOutcome::Accepted
        );
    }

    // Confirm old generation finishes & is reaped before new generation starts.
    let mut saw_gen1_reaped = false;
    let mut saw_gen2_started = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !saw_gen2_started {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(WatchNotification::GenerationFinished {
                generation: 1,
                run_pid,
                proof,
                ..
            }) => {
                assert_eq!(run_pid, Some(old_pid));
                assert_eq!(proof, Some(TerminationProof::Complete));
                assert!(
                    !pid_is_alive(old_pid),
                    "old pid {old_pid} must be reaped before gen 2 starts"
                );
                saw_gen1_reaped = true;
            }
            Ok(WatchNotification::GenerationStarted { generation: 2, .. }) => {
                assert!(
                    saw_gen1_reaped,
                    "generation 2 started before generation 1 was reaped"
                );
                saw_gen2_started = true;
            }
            Ok(_) => {}
            Err(error) => panic!("timed out waiting for generation transition: {error}"),
        }
    }

    let (new_pid, new_port) =
        wait_for_port_file(&port_file, Some(old_pid), Duration::from_secs(10));
    assert_ne!(old_pid, new_pid);
    assert!(!pid_is_alive(old_pid), "old pid survived after replacement");
    let new_response = query_server(new_port);
    assert_eq!(new_response, format!("PID={new_pid};TAG=v6"));

    assert_eq!(sender.shutdown(), SendOutcome::Accepted);
    let report = handle.join().expect("join watch thread").expect("watch ok");

    assert_eq!(report.generations().len(), 2);
    assert_eq!(report.max_pending_observed(), 1);
    assert!(report.coalesced_events() >= 4);
    assert!(report.all_children_reaped());
    assert!(!pid_is_alive(new_pid));

    let gen1 = &report.generations()[0];
    let gen2 = &report.generations()[1];
    assert_eq!(gen1.generation(), 1);
    assert_eq!(gen1.run_pid(), Some(old_pid));
    assert_eq!(gen1.status(), GenerationStatus::Superseded);
    assert_eq!(gen2.generation(), 2);
    assert_eq!(gen2.trigger(), RestartTrigger::SourceChange);
    assert_eq!(gen2.run_pid(), Some(new_pid));
    assert_eq!(gen2.previous_generation(), Some(1));
    assert_eq!(gen2.previous_run_pid(), Some(old_pid));
    assert!(gen2.previous_reaped_before_start());
    assert_eq!(gen2.previous_reap_proof(), Some(TerminationProof::Complete));
    assert_eq!(gen2.status(), GenerationStatus::Shutdown);
}

#[test]
fn dropped_event_overflow_triggers_full_rescan_and_recovers_latest_source() {
    let ws = TempDir::new("overflow");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("overflow-state");
    let port_file = state_dir.path.join("port.txt");

    let runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(40))
        .with_max_event_queue(2)
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(150))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let handle = thread::spawn(move || session.run());

    let (old_pid, old_port) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    assert_eq!(query_server(old_port), format!("PID={old_pid};TAG=v1"));

    // Modify a file WITHOUT sending its Changed event (simulating a dropped event),
    // then trigger overflow so the watch loop must perform a full rescan.
    ws.write("src/version.txt", "v2-dropped-event\n");
    ws.write("src/nested/extra.rs", "pub const ADDED: u32 = 1;\n");
    assert_eq!(sender.notify_overflow(), SendOutcome::Accepted);

    let (new_pid, new_port) =
        wait_for_port_file(&port_file, Some(old_pid), Duration::from_secs(10));
    assert_ne!(old_pid, new_pid);
    assert!(!pid_is_alive(old_pid));
    assert_eq!(
        query_server(new_port),
        format!("PID={new_pid};TAG=v2-dropped-event")
    );

    assert_eq!(sender.shutdown(), SendOutcome::Accepted);
    let report = handle.join().expect("join watch thread").expect("watch ok");

    assert!(report.overflow_rescans() >= 1);
    assert!(report.all_children_reaped());
    let latest = report.latest_generation().expect("latest generation");
    assert_eq!(latest.generation(), 2);
    assert_eq!(latest.trigger(), RestartTrigger::OverflowRescan);
    assert!(latest.previous_reaped_before_start());
    assert!(!pid_is_alive(new_pid));
}

#[test]
fn long_response_and_shutdown_during_restart_reap_child_and_grandchild_and_control_repeats_after_failure()
 {
    let ws = TempDir::new("long-shutdown");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("long-shutdown-state");
    let port_file = state_dir.path.join("port.txt");
    let gc_pid_file = state_dir.path.join("gc.pid");
    let build_pid_file = state_dir.path.join("build.pid");

    let mut runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    runner.gc_pid_file = Some(gc_pid_file.clone());
    runner.build_pid_file = Some(build_pid_file.clone());
    runner.slow_ms = 4_000;
    runner.build_delay_ms = 2_000;
    runner.fail_when_contains = Some("BROKEN".to_owned());
    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(30))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(120))
                .with_reap_grace(Duration::from_millis(400)),
        );
    let (tx, rx) = mpsc::channel();
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        let _ = tx.send(note);
    });
    let handle = thread::spawn(move || session.run());

    let (pid1, port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    // Start a long in-flight HTTP/TCP response on generation 1.
    let inflight = TcpStream::connect(("127.0.0.1", port1)).expect("connect slow gen1");
    inflight
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut reader1 = BufReader::new(inflight);
    let mut start_line = String::new();
    reader1.read_line(&mut start_line).expect("read START line");
    assert!(
        start_line.starts_with(&format!("START:{pid1}:v1")),
        "unexpected start line: {start_line}"
    );
    let gc1_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(5));

    // Trigger a failing edit while the long response is in flight.
    ws.write("src/version.txt", "BROKEN\n");
    sender.notify_changed("src/version.txt");

    // Wait for generation 2 build failure.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(WatchNotification::GenerationFinished {
                generation: 2,
                status,
                ..
            }) => {
                assert_eq!(
                    status,
                    GenerationStatus::BuildFailed {
                        exit_code: Some(17)
                    }
                );
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("timed out waiting for gen 2 build failure: {error}"),
        }
    }
    assert!(
        !pid_is_alive(pid1),
        "gen1 child survived long-response restart"
    );
    assert!(
        !pid_is_alive(gc1_pid),
        "gen1 grandchild {gc1_pid} survived long-response restart"
    );
    drop(reader1);

    // Repeat the control after failure: recover with a valid edit to confirm no leaked state.
    let _ = fs::remove_file(&gc_pid_file);
    ws.write("src/version.txt", "v3-recovered\n");
    sender.notify_changed("src/version.txt");

    let (pid3, port3) = wait_for_port_file(&port_file, Some(pid1), Duration::from_secs(10));
    assert_ne!(pid1, pid3);
    let stream3 = TcpStream::connect(("127.0.0.1", port3)).expect("connect gen3");
    stream3
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut reader3 = BufReader::new(stream3);
    let mut line3 = String::new();
    reader3.read_line(&mut line3).expect("read gen3 START");
    assert!(
        line3.starts_with(&format!("START:{pid3}:v3-recovered")),
        "unexpected gen3 start line: {line3}"
    );
    let gc3_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(5));

    // Trigger a restart and wait until generation 3 is superseded AND generation 4's
    // build child process has actually spawned and published its PID before requesting shutdown.
    let _ = fs::remove_file(&build_pid_file);
    ws.write("src/version.txt", "v4-during-shutdown\n");
    sender.notify_changed("src/version.txt");

    let restart_deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_gen3_superseded = false;
    loop {
        let rem = restart_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(WatchNotification::GenerationFinished {
                generation: 3,
                status,
                ..
            }) => {
                assert_eq!(status, GenerationStatus::Superseded);
                saw_gen3_superseded = true;
            }
            Ok(WatchNotification::GenerationStarted { generation: 4, .. }) => {
                assert!(
                    saw_gen3_superseded,
                    "generation 4 started before generation 3 was superseded"
                );
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("timed out waiting for in-progress restart gen 4: {error}"),
        }
    }
    let gen4_build_pid = wait_for_pid_file(&build_pid_file, Duration::from_secs(5));
    assert!(
        pid_is_alive(gen4_build_pid),
        "gen4 build pid {gen4_build_pid} should be running before shutdown"
    );
    sender.shutdown();

    let report = handle.join().expect("join watch thread").expect("watch ok");
    drop(reader3);

    assert_eq!(report.generations().len(), 4);
    assert_eq!(
        report.generations()[2].status(),
        GenerationStatus::Superseded
    );
    assert_eq!(report.generations()[3].status(), GenerationStatus::Shutdown);
    assert_eq!(report.generations()[3].build_pid(), Some(gen4_build_pid));
    assert!(report.all_children_reaped());
    assert!(
        !pid_is_alive(pid3),
        "gen3 child survived shutdown during restart"
    );
    assert!(
        !pid_is_alive(gc3_pid),
        "gen3 grandchild {gc3_pid} survived shutdown during restart"
    );
    assert!(
        !pid_is_alive(gen4_build_pid),
        "gen4 build pid {gen4_build_pid} survived shutdown during restart"
    );
}

#[test]
fn ordinary_cargo_rebuild_handles_structural_edit_and_reaps_old_pid_before_new_serves() {
    let _cargo_guard = CARGO_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ws = TempDir::new("cargo-structural");
    let state_dir = TempDir::new("cargo-structural-state");
    let port_file = state_dir.path.join("port.txt");

    ws.write(
        "Cargo.toml",
        "[package]\nname = \"watch_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.write(
        "src/main.rs",
        r#"use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpListener;

struct Payload {
    tag: &'static str,
}

fn format_payload(p: &Payload) -> String {
    format!("PID={};STRUCT={}", std::process::id(), p.tag)
}

fn main() {
    let port_file = env::var("DEMO_PORT_FILE").expect("DEMO_PORT_FILE");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let tmp = format!("{port_file}.tmp.{}", std::process::id());
    fs::write(&tmp, format!("{}:{}\n", std::process::id(), addr.port())).expect("write tmp");
    fs::rename(&tmp, &port_file).expect("rename port file");
    let payload = Payload { tag: "v1-initial" };
    for mut stream in listener.incoming().flatten() {
        let _ = writeln!(stream, "{}", format_payload(&payload));
        let _ = stream.flush();
    }
}
"#,
    );

    let env_target = env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
    let target_dir = env_target.clone().unwrap_or_else(|| ws.path.join("target"));
    let bin_path = target_dir.join("debug").join(if cfg!(windows) {
        "watch_demo.exe"
    } else {
        "watch_demo"
    });
    let port_file_for_run = port_file.clone();
    let mut runner = CargoWatchRunner::new(&ws.path, Mode::Build).args(["--offline"]);
    if env_target.is_none() {
        runner = runner.args(["--target-dir"]).args([target_dir.as_os_str()]);
    }
    let runner = runner.with_run_command(move |_gen, _fp| {
        let mut cmd = Command::new(&bin_path);
        cmd.env("DEMO_PORT_FILE", &port_file_for_run);
        Ok(cmd)
    });

    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(50))
        .with_build_policy(ProcessPolicy::new().with_total_deadline(Duration::from_secs(120)))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(150))
                .with_reap_grace(Duration::from_millis(400)),
        );

    let transitions: Arc<Mutex<Vec<WatchNotification>>> = Arc::new(Mutex::new(Vec::new()));
    let transitions_obs = Arc::clone(&transitions);
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        transitions_obs.lock().expect("lock").push(note);
    });
    let handle = thread::spawn(move || session.run());

    let (old_pid, old_port) = wait_for_port_file(&port_file, None, Duration::from_secs(90));
    let old_resp = query_server(old_port);
    assert_eq!(old_resp, format!("PID={old_pid};STRUCT=v1-initial"));

    // Structural edit: add a new module, change struct layout & function signature.
    // No consumer reload adapter is used; ordinary Cargo rebuild handles it cleanly.
    ws.write(
        "src/extra.rs",
        "pub struct ExtraMeta { pub rev: u32, pub label: &'static str }\n",
    );
    ws.write(
        "src/main.rs",
        r#"mod extra;

use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpListener;

use extra::ExtraMeta;

struct Payload {
    tag: &'static str,
    meta: ExtraMeta,
}

fn format_payload(p: &Payload, prefix: &str) -> String {
    format!("{prefix}:PID={};STRUCT={};REV={}", std::process::id(), p.tag, p.meta.rev)
}

fn main() {
    let port_file = env::var("DEMO_PORT_FILE").expect("DEMO_PORT_FILE");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let tmp = format!("{port_file}.tmp.{}", std::process::id());
    fs::write(&tmp, format!("{}:{}\n", std::process::id(), addr.port())).expect("write tmp");
    fs::rename(&tmp, &port_file).expect("rename port file");
    let payload = Payload {
        tag: "v2-structural",
        meta: ExtraMeta { rev: 2, label: "ordinary-cargo" },
    };
    for mut stream in listener.incoming().flatten() {
        let _ = writeln!(stream, "{}", format_payload(&payload, payload.meta.label));
        let _ = stream.flush();
    }
}
"#,
    );
    sender.notify_changed("src/extra.rs");
    sender.notify_changed("src/main.rs");

    let (new_pid, new_port) =
        wait_for_port_file(&port_file, Some(old_pid), Duration::from_secs(90));
    assert_ne!(old_pid, new_pid);
    assert!(!pid_is_alive(old_pid), "old Cargo binary pid survived");
    let new_resp = query_server(new_port);
    assert_eq!(
        new_resp,
        format!("ordinary-cargo:PID={new_pid};STRUCT=v2-structural;REV=2")
    );

    sender.shutdown();
    let report = handle.join().expect("join watch thread").expect("watch ok");

    assert_eq!(report.generations().len(), 2);
    assert!(report.all_children_reaped());
    assert!(!pid_is_alive(new_pid));

    let gen1 = &report.generations()[0];
    let gen2 = &report.generations()[1];
    assert!(gen1.build_pid().is_some());
    assert!(gen2.build_pid().is_some());
    assert_eq!(gen1.run_pid(), Some(old_pid));
    assert_eq!(gen2.run_pid(), Some(new_pid));
    assert_eq!(gen2.previous_run_pid(), Some(old_pid));
    assert!(gen2.previous_reaped_before_start());
    assert_eq!(gen2.previous_reap_proof(), Some(TerminationProof::Complete));
    assert!(gen2.started_at() >= gen1.finished_at());
    assert_eq!(
        gen1.run_terminal()
            .expect("gen1 run terminal")
            .descendant_state(),
        DescendantState::AccountedFor
    );
    assert_eq!(
        gen2.run_terminal()
            .expect("gen2 run terminal")
            .descendant_state(),
        DescendantState::AccountedFor
    );
    println!(
        "cargo_structural_evidence: gen1_build_pid={:?} gen1_run_pid={} gen2_build_pid={:?} gen2_run_pid={} prev_reaped_before_start={} proof={:?}",
        gen1.build_pid(),
        old_pid,
        gen2.build_pid(),
        new_pid,
        gen2.previous_reaped_before_start(),
        gen2.previous_reap_proof()
    );
}

struct ReapBarrierRunner {
    inner: FixtureWatchRunner,
    gen1_reaping_tx: Option<mpsc::Sender<()>>,
    release_gen1_rx: Option<mpsc::Receiver<()>>,
}

impl WatchRunner for ReapBarrierRunner {
    fn build(
        &mut self,
        generation: u64,
        fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError> {
        self.inner.build(generation, fingerprint, policy, cancel)
    }

    fn run(
        &mut self,
        generation: u64,
        fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError> {
        let outcome = self.inner.run(generation, fingerprint, policy, cancel)?;
        if generation == 1
            && let (Some(tx), Some(rx)) = (self.gen1_reaping_tx.take(), self.release_gen1_rx.take())
        {
            let _ = tx.send(());
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        Ok(outcome)
    }
}

#[test]
fn a_b_a_during_reap_converges_to_a_and_accepts_subsequent_b() {
    let ws = TempDir::new("aba");
    ws.write("src/version.txt", "A\n");
    let fp_a = WorkspaceSnapshot::scan(&ws.path, &FingerprintPolicy::new())
        .expect("fp A")
        .fingerprint();
    let state_dir = TempDir::new("aba-state");
    let port_file = state_dir.path.join("port.txt");

    let (gen1_reaping_tx, gen1_reaping_rx) = mpsc::channel();
    let (release_gen1_tx, release_gen1_rx) = mpsc::channel();
    let runner = ReapBarrierRunner {
        inner: FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone()),
        gen1_reaping_tx: Some(gen1_reaping_tx),
        release_gen1_rx: Some(release_gen1_rx),
    };
    let policy = WatchPolicy::new()
        .with_debounce(Duration::ZERO)
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(150))
                .with_reap_grace(Duration::from_millis(400)),
        );
    let (tx, rx) = mpsc::channel();
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        let _ = tx.send(note);
    });
    let handle = thread::spawn(move || session.run());

    let (pid1, port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    assert_eq!(query_server(port1), format!("PID={pid1};TAG=A"));

    // Edit A -> B so generation 1 is cancelled and pauses at the deterministic reap barrier.
    ws.write("src/version.txt", "B\n");
    let fp_b = WorkspaceSnapshot::scan(&ws.path, &FingerprintPolicy::new())
        .expect("fp B")
        .fingerprint();
    assert_ne!(fp_a, fp_b);
    sender.notify_changed("src/version.txt");

    gen1_reaping_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("gen1 should reach reap barrier after A -> B");

    // While gen1 is held mid-reap (with pending = B), revert disk B -> A and trigger rescan.
    ws.write("src/version.txt", "A\n");
    sender.notify_overflow();

    let scan_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rem = scan_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(WatchNotification::OverflowRescan {
                fingerprint,
                changed,
            }) => {
                assert_eq!(fingerprint, fp_a);
                assert!(changed, "reverting pending B back to A must report changed");
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("timed out waiting for OverflowRescan(A): {error}"),
        }
    }

    // Release gen1 reap barrier; generation 2 must launch with true disk fingerprint A.
    release_gen1_tx.send(()).expect("release gen1 reap barrier");

    let (pid2, port2) = wait_for_port_file(&port_file, Some(pid1), Duration::from_secs(10));
    assert_ne!(pid1, pid2);
    assert!(!pid_is_alive(pid1));
    assert_eq!(query_server(port2), format!("PID={pid2};TAG=A"));

    // Subsequent edit A -> B must NOT be suppressed.
    ws.write("src/version.txt", "B\n");
    sender.notify_changed("src/version.txt");

    let (pid3, port3) = wait_for_port_file(&port_file, Some(pid2), Duration::from_secs(10));
    assert_ne!(pid2, pid3);
    assert!(!pid_is_alive(pid2));
    assert_eq!(query_server(port3), format!("PID={pid3};TAG=B"));

    sender.shutdown();
    let report = handle.join().expect("join watch thread").expect("watch ok");
    drop(rx);

    assert_eq!(report.generations().len(), 3);
    assert_eq!(report.generations()[0].fingerprint(), fp_a);
    assert_eq!(report.generations()[1].fingerprint(), fp_a);
    assert_eq!(report.generations()[2].fingerprint(), fp_b);
    assert!(report.all_children_reaped());
    assert!(!pid_is_alive(pid1));
    assert!(!pid_is_alive(pid2));
    assert!(!pid_is_alive(pid3));
}

#[test]
fn shutdown_from_generation_finished_observer_skips_pending_generation() {
    let ws = TempDir::new("shutdown-on-finish");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("shutdown-on-finish-state");
    let port_file = state_dir.path.join("port.txt");

    let runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(20))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(120))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let sender_in_observer = sender.clone();
    let session = session.with_observer(move |note| {
        if matches!(
            note,
            WatchNotification::GenerationFinished { generation: 1, .. }
        ) {
            let _ = sender_in_observer.shutdown();
        }
    });
    let handle = thread::spawn(move || session.run());

    let (pid1, port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    assert_eq!(query_server(port1), format!("PID={pid1};TAG=v1"));

    // Queue v2 so gen1 finishes with a pending generation ready, then observer calls shutdown().
    ws.write("src/version.txt", "v2\n");
    sender.notify_changed("src/version.txt");

    let report = handle.join().expect("join watch thread").expect("watch ok");
    assert_eq!(
        report.generations().len(),
        1,
        "pending generation 2 must not launch after shutdown from GenerationFinished"
    );
    assert!(report.all_children_reaped());
    assert!(!pid_is_alive(pid1));
}

#[test]
fn observer_panic_on_overflow_rescan_cancels_and_reaps_active_child() {
    let ws = TempDir::new("observer-panic");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("observer-panic-state");
    let port_file = state_dir.path.join("port.txt");
    let gc_pid_file = state_dir.path.join("gc.pid");

    let mut runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    runner.gc_pid_file = Some(gc_pid_file.clone());

    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(20))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(100))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(|note| {
        if matches!(note, WatchNotification::OverflowRescan { .. }) {
            panic!("simulated observer panic during OverflowRescan");
        }
    });
    let handle = thread::spawn(move || session.run());

    let (pid1, _port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    let gc1_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(5));

    sender.notify_overflow();

    assert!(
        handle.join().is_err(),
        "coordinator thread should unwind on observer panic"
    );
    assert!(
        !pid_is_alive(pid1),
        "active child {pid1} must be reaped when OverflowRescan observer panics"
    );
    assert!(
        !pid_is_alive(gc1_pid),
        "active grandchild {gc1_pid} must be reaped when OverflowRescan observer panics"
    );
}

#[test]
fn scan_failure_cancels_and_reaps_active_child_tree() {
    let ws = TempDir::new("scan-fail");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("scan-fail-state");
    let port_file = state_dir.path.join("port.txt");
    let gc_pid_file = state_dir.path.join("gc.pid");

    let mut runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    runner.gc_pid_file = Some(gc_pid_file.clone());

    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(30))
        .with_fingerprint_policy(FingerprintPolicy::new().with_max_file_bytes(32))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(100))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let handle = thread::spawn(move || session.run());

    let (pid1, _port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    let gc1_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(5));

    // Write a file exceeding max_file_bytes (32) to trigger a scan failure while gen1 is active.
    ws.write("src/version.txt", &"X".repeat(128));
    sender.notify_changed("src/version.txt");

    let err = handle
        .join()
        .expect("join watch thread")
        .expect_err("scan limit violation must return Err");
    assert!(matches!(err, WatchError::FingerprintLimit(_)));
    assert!(
        !pid_is_alive(pid1),
        "active child {pid1} must be reaped on scan failure"
    );
    assert!(
        !pid_is_alive(gc1_pid),
        "active grandchild {gc1_pid} must be reaped on scan failure"
    );
}

#[test]
fn nonzero_run_exit_reports_run_failed_not_succeeded() {
    let ws = TempDir::new("run-exit-17");
    ws.write("src/version.txt", "v1\n");
    let state_dir = TempDir::new("run-exit-17-state");
    let port_file = state_dir.path.join("port.txt");

    let mut runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file);
    runner.run_mode = "run-exit-17";

    let (tx, rx) = mpsc::channel();
    let (sender, session) =
        WatchSession::new(&ws.path, WatchPolicy::new(), runner).expect("create session");
    let session = session.with_observer(move |note| {
        let _ = tx.send(note);
    });
    let handle = thread::spawn(move || session.run());

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(WatchNotification::GenerationFinished {
                generation: 1,
                status,
                ..
            }) => {
                assert_eq!(
                    status,
                    GenerationStatus::RunFailed {
                        exit_code: Some(17)
                    }
                );
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("timed out waiting for gen1 finish: {error}"),
        }
    }

    sender.shutdown();
    let report = handle.join().expect("join watch thread").expect("watch ok");
    assert_eq!(report.generations().len(), 1);
    assert_eq!(
        report.generations()[0].status(),
        GenerationStatus::RunFailed {
            exit_code: Some(17)
        }
    );
    assert!(report.all_children_reaped());
}

struct PanickingRunner;

impl WatchRunner for PanickingRunner {
    fn build(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        _policy: &ProcessPolicy,
        _cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError> {
        panic!("simulated runner panic");
    }

    fn run(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        _policy: &ProcessPolicy,
        _cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError> {
        Ok(None)
    }
}

#[test]
fn runner_panic_wakes_coordinator_without_hanging_shutdown() {
    let ws = TempDir::new("runner-panic");
    ws.write("src/lib.rs", "pub fn a() {}\n");

    let (sender, session) =
        WatchSession::new(&ws.path, WatchPolicy::new(), PanickingRunner).expect("create session");
    let handle = thread::spawn(move || session.run());

    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = done_tx.send(handle.join());
    });

    let result = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("coordinator must wake promptly on runner panic without hanging")
        .expect("coordinator thread must not panic");
    assert!(matches!(result, Err(WatchError::InvalidPolicy(_))));
    assert_eq!(sender.shutdown(), SendOutcome::Closed);
}

#[test]
fn invalid_cargo_manifest_recovers_on_subsequent_valid_edit() {
    let _cargo_guard = CARGO_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ws = TempDir::new("invalid-manifest");
    let state_dir = TempDir::new("invalid-manifest-state");
    let port_file = state_dir.path.join("port.txt");

    // Start with an invalid Cargo.toml so Cargo discovery fails on generation 1.
    ws.write("Cargo.toml", "[package\nname = \"broken\"\n");
    ws.write("src/main.rs", "fn main() {}\n");

    let env_target = env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
    let target_dir = env_target.clone().unwrap_or_else(|| ws.path.join("target"));
    let bin_path = target_dir.join("debug").join(if cfg!(windows) {
        "manifest_recover.exe"
    } else {
        "manifest_recover"
    });
    let port_file_for_run = port_file.clone();
    let mut runner = CargoWatchRunner::new(&ws.path, Mode::Build).args(["--offline"]);
    if env_target.is_none() {
        runner = runner.args(["--target-dir"]).args([target_dir.as_os_str()]);
    }
    let runner = runner.with_run_command(move |_gen, _fp| {
        let mut cmd = Command::new(&bin_path);
        cmd.env("DEMO_PORT_FILE", &port_file_for_run);
        Ok(cmd)
    });

    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(40))
        .with_build_policy(ProcessPolicy::new().with_total_deadline(Duration::from_secs(120)))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(150))
                .with_reap_grace(Duration::from_millis(400)),
        );
    let (tx, rx) = mpsc::channel();
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        let _ = tx.send(note);
    });
    let handle = thread::spawn(move || session.run());

    // Wait for generation 1 to fail discovery without killing the watch session.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(WatchNotification::GenerationFinished {
                generation: 1,
                status,
                ..
            }) => {
                assert!(
                    matches!(status, GenerationStatus::BuildFailed { .. }),
                    "expected BuildFailed for invalid manifest, got {status:?}"
                );
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("timed out waiting for gen1 invalid-manifest failure: {error}"),
        }
    }

    // Repair Cargo.toml and src/main.rs; watch session must recover and serve generation 2.
    ws.write(
        "Cargo.toml",
        "[package]\nname = \"manifest_recover\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.write(
        "src/main.rs",
        r#"use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpListener;

fn main() {
    let port_file = env::var("DEMO_PORT_FILE").expect("DEMO_PORT_FILE");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let tmp = format!("{port_file}.tmp.{}", std::process::id());
    fs::write(&tmp, format!("{}:{}\n", std::process::id(), addr.port())).expect("write tmp");
    fs::rename(&tmp, &port_file).expect("rename port file");
    for mut stream in listener.incoming().flatten() {
        let _ = writeln!(stream, "RECOVERED:{}", std::process::id());
        let _ = stream.flush();
    }
}
"#,
    );
    sender.notify_changed("Cargo.toml");
    sender.notify_changed("src/main.rs");

    let (pid2, port2) = wait_for_port_file(&port_file, None, Duration::from_secs(90));
    assert_eq!(query_server(port2), format!("RECOVERED:{pid2}"));

    sender.shutdown();
    let report = handle.join().expect("join watch thread").expect("watch ok");
    assert_eq!(report.generations().len(), 2);
    assert!(matches!(
        report.generations()[0].status(),
        GenerationStatus::BuildFailed { .. }
    ));
    assert_eq!(report.generations()[1].run_pid(), Some(pid2));
    assert!(report.all_children_reaped());
    assert!(!pid_is_alive(pid2));
}

#[test]
fn rename_z_to_a_at_max_files_one_restarts_and_preserves_notification_order() {
    let ws = TempDir::new("rename-max1");
    ws.write("z.rs", "v1\n");
    let state_dir = TempDir::new("rename-max1-state");
    let port_file = state_dir.path.join("port.txt");

    let runner = FixtureWatchRunner::new(ws.path.join("a.rs"), port_file.clone());
    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(20))
        .with_fingerprint_policy(FingerprintPolicy::new().with_max_files(1))
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(120))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let events: Arc<Mutex<Vec<WatchNotification>>> = Arc::new(Mutex::new(Vec::new()));
    let events_obs = Arc::clone(&events);
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        events_obs.lock().expect("lock").push(note);
    });
    let handle = thread::spawn(move || session.run());

    let (pid1, _port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));

    // Rename z.rs -> a.rs with max_files=1; session must converge to gen 2, not fail.
    fs::remove_file(ws.path.join("z.rs")).expect("remove z.rs");
    ws.write("a.rs", "v2-renamed\n");
    assert_eq!(sender.notify_changed("a.rs"), SendOutcome::Accepted);
    assert_eq!(sender.notify_changed("z.rs"), SendOutcome::Accepted);

    let (pid2, port2) = wait_for_port_file(&port_file, Some(pid1), Duration::from_secs(10));
    assert_ne!(pid1, pid2);
    assert!(!pid_is_alive(pid1));
    assert_eq!(query_server(port2), format!("PID={pid2};TAG=v2-renamed"));

    assert_eq!(sender.shutdown(), SendOutcome::Accepted);
    assert_eq!(sender.notify_changed("a.rs"), SendOutcome::Closed);

    let report = handle.join().expect("join watch thread").expect("watch ok");
    assert_eq!(report.generations().len(), 2);
    assert!(report.all_children_reaped());
    assert!(!pid_is_alive(pid2));

    // Verify BuildFinished never precedes GenerationStarted for any generation.
    let recorded = events.lock().expect("lock");
    for generation in [1_u64, 2_u64] {
        let started_idx = recorded
            .iter()
            .position(|note| {
                matches!(
                    note,
                    WatchNotification::GenerationStarted { generation: g, .. } if *g == generation
                )
            })
            .expect("GenerationStarted recorded");
        let build_finished_idx = recorded
            .iter()
            .position(|note| {
                matches!(
                    note,
                    WatchNotification::BuildFinished { generation: g, .. } if *g == generation
                )
            })
            .expect("BuildFinished recorded");
        assert!(
            started_idx < build_finished_idx,
            "BuildFinished preceded GenerationStarted for generation {generation}"
        );
    }
}

#[test]
fn dir_to_file_batch_with_nested_children_rescans_without_ending_session_and_preserves_errors() {
    let ws = TempDir::new("dir-to-file-session");
    ws.write("src/version.txt", "v1\n");
    ws.write("sub/child.rs", "pub fn child() {}\n");
    ws.write("sub/mid/deep.rs", "pub fn deep() {}\n");
    let state_dir = TempDir::new("dir-to-file-session-state");
    let port_file = state_dir.path.join("port.txt");

    let runner = FixtureWatchRunner::new(ws.path.join("src/version.txt"), port_file.clone());
    let fp_policy = FingerprintPolicy::new().with_max_file_bytes(64);
    let policy = WatchPolicy::new()
        .with_debounce(Duration::from_millis(30))
        .with_fingerprint_policy(fp_policy.clone())
        .with_run_policy(
            ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(120))
                .with_reap_grace(Duration::from_millis(300)),
        );
    let notes: Arc<Mutex<Vec<WatchNotification>>> = Arc::new(Mutex::new(Vec::new()));
    let notes_obs = Arc::clone(&notes);
    let (sender, session) = WatchSession::new(&ws.path, policy, runner).expect("create session");
    let session = session.with_observer(move |note| {
        notes_obs.lock().expect("lock").push(note);
    });
    let handle = thread::spawn(move || session.run());

    let (pid1, port1) = wait_for_port_file(&port_file, None, Duration::from_secs(10));
    assert_eq!(query_server(port1), format!("PID={pid1};TAG=v1"));

    // Replace `sub` directory with a regular file and notify parent + direct/intermediate
    // children in the same coalesced batch; session must rescan and restart, not exit.
    fs::remove_dir_all(ws.path.join("sub")).expect("remove sub directory");
    ws.write("sub", "regular-file-v2\n");
    ws.write("src/version.txt", "v2-dir-to-file\n");
    let expected_fp = WorkspaceSnapshot::scan(&ws.path, &fp_policy)
        .expect("full scan after dir-to-file")
        .fingerprint();
    assert_eq!(
        sender.notify_changed("sub/mid/deep.rs"),
        SendOutcome::Accepted
    );
    assert_eq!(sender.notify_changed("sub/child.rs"), SendOutcome::Accepted);
    assert_eq!(sender.notify_changed("sub"), SendOutcome::Accepted);
    assert_eq!(
        sender.notify_changed("src/version.txt"),
        SendOutcome::Accepted
    );

    let (pid2, port2) = wait_for_port_file(&port_file, Some(pid1), Duration::from_secs(10));
    assert_ne!(pid1, pid2);
    assert!(!pid_is_alive(pid1));
    assert_eq!(
        query_server(port2),
        format!("PID={pid2};TAG=v2-dir-to-file")
    );
    assert!(
        notes.lock().expect("lock").iter().any(|note| matches!(
            note,
            WatchNotification::GenerationStarted {
                generation: 2,
                trigger: RestartTrigger::SourceChange,
                fingerprint,
            } if *fingerprint == expected_fp
        )),
        "generation 2 must launch with full-scan fingerprint after dir-to-file batch"
    );

    // Now replace `sub2/nested.rs` -> `sub2` file exceeding max_file_bytes (64)
    // to confirm independent scan errors still fail closed and reap the active process tree.
    ws.write("sub2/nested.rs", "ok\n");
    fs::remove_dir_all(ws.path.join("sub2")).expect("remove sub2");
    ws.write("sub2", &"X".repeat(128));
    assert_eq!(sender.notify_changed("sub2"), SendOutcome::Accepted);
    assert_eq!(
        sender.notify_changed("sub2/nested.rs"),
        SendOutcome::Accepted
    );

    let err = handle
        .join()
        .expect("join watch thread")
        .expect_err("independent max_file_bytes error must not be masked");
    assert!(matches!(err, WatchError::FingerprintLimit(_)));
    assert!(
        !pid_is_alive(pid2),
        "active child {pid2} must be reaped when independent scan error terminates session"
    );
}
