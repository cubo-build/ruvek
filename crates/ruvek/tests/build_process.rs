// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `ruvek::build::process` using an isolated self-invoking fixture.

#![cfg(feature = "build")]

use std::env;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ruvek::build::process::{
    CancellationToken, ContainmentMode, DescendantState, IncompleteReason, ProcessPhase,
    ProcessPolicy, TerminationProof, TerminationReason, run_supervised,
};

const FIXTURE_MODE_ENV: &str = "RUVEK_BUILD_PROCESS_FIXTURE_MODE";
const FIXTURE_ADDR_ENV: &str = "RUVEK_BUILD_PROCESS_FIXTURE_ADDR";
const FIXTURE_BREAKAWAY_ENV: &str = "RUVEK_BUILD_PROCESS_FIXTURE_BREAKAWAY";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

#[cfg(windows)]
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

fn fixture_command(mode: &str) -> Command {
    let exe = env::current_exe().expect("test binary path");
    let mut command = Command::new(exe);
    command
        .args(["--exact", "fixture_entrypoint", "--nocapture"])
        .env(FIXTURE_MODE_ENV, mode)
        .env_remove(FIXTURE_ADDR_ENV)
        .env_remove(FIXTURE_BREAKAWAY_ENV);
    command
}

#[test]
fn fixture_entrypoint() {
    let Ok(mode) = env::var(FIXTURE_MODE_ENV) else {
        return;
    };
    let code = run_fixture(&mode);
    std::process::exit(code);
}

fn run_fixture(mode: &str) -> i32 {
    match mode {
        "control-ok" => {
            let _ = io::stdout().write_all(b"control-stdout-line\n");
            let _ = io::stdout().flush();
            let _ = io::stderr().write_all(b"control-stderr-line\n");
            let _ = io::stderr().flush();
            0
        }
        "control-nonzero" => {
            let _ = io::stderr().write_all(b"control-error-line\n");
            let _ = io::stderr().flush();
            7
        }
        "heartbeat" => {
            for tick in 0..200_u32 {
                let _ = writeln!(io::stdout(), "heartbeat-{tick}");
                let _ = io::stdout().flush();
                thread::sleep(Duration::from_millis(25));
            }
            0
        }
        "idle" => {
            let _ = io::stdout().write_all(b"initial-output\n");
            let _ = io::stdout().flush();
            thread::sleep(Duration::from_secs(10));
            0
        }
        "truncate-after-success" => {
            let _ = io::stdout().write_all(b"test result: ok.\n");
            let _ = io::stdout().flush();
            let flood = vec![b'X'; 32 * 1024];
            let _ = io::stdout().write_all(&flood);
            let _ = io::stdout().flush();
            thread::sleep(Duration::from_millis(200));
            0
        }
        "spawn-grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            if let Err(error) = spawn_grandchild(&address) {
                let _ = writeln!(io::stderr(), "spawn_grandchild failed: {error}");
                return 4;
            }
            let mut buf = [0_u8; 1];
            match stream.read_exact(&mut buf) {
                Ok(()) if buf[0] == b'q' => 0,
                _ => 5,
            }
        }
        "grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"g").is_err() {
                return 3;
            }
            let mut buf = [0_u8; 1];
            loop {
                match stream.read_exact(&mut buf) {
                    Ok(()) if buf[0] == b'?' => {
                        if stream.write_all(b"?").is_err() {
                            return 6;
                        }
                    }
                    Ok(()) if buf[0] == b'x' => return 0,
                    _ => return 0,
                }
            }
        }
        "spawn-term-resistant-grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            let mut command = fixture_command("grandchild-ignore-term");
            command
                .env(FIXTURE_ADDR_ENV, &address)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if command.spawn().is_err() {
                return 4;
            }
            let mut buf = [0_u8; 1];
            match stream.read_exact(&mut buf) {
                Ok(()) if buf[0] == b'q' => 0,
                _ => 5,
            }
        }
        "grandchild-ignore-term" => {
            #[cfg(unix)]
            {
                unsafe extern "C" {
                    fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
                }
                // SAFETY: Setting standard POSIX `SIG_IGN` (1) for `SIGTERM` (15) inside the
                // short-lived isolated test fixture child.
                unsafe {
                    let _ = signal(15, 1);
                }
            }
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if stream.write_all(b"g").is_err() {
                return 3;
            }
            if stream.write_all(&std::process::id().to_be_bytes()).is_err() {
                return 3;
            }
            let mut buf = [0_u8; 1];
            if stream.read_exact(&mut buf).is_ok() && buf[0] == b'h' {
                #[cfg(unix)]
                {
                    unsafe extern "C" {
                        fn getpid() -> std::ffi::c_int;
                        fn getpgrp() -> std::ffi::c_int;
                        fn setpgid(pid: std::ffi::c_int, pgid: std::ffi::c_int) -> std::ffi::c_int;
                    }
                    // SAFETY: `getpid`, `getpgrp`, and `setpgid(0, 0)` are standard POSIX
                    // syscalls inspecting and updating this isolated fixture child's PGID.
                    let (before, rc, after, self_pid) = unsafe {
                        let before = getpgrp();
                        let rc = setpgid(0, 0);
                        let after = getpgrp();
                        let self_pid = getpid();
                        (before, rc, after, self_pid)
                    };
                    if rc != 0 || after != self_pid || after == before {
                        let _ = stream.write_all(b"E");
                        return 8;
                    }
                }
                if stream.write_all(b"!").is_err() {
                    return 9;
                }
                let _ = stream.read_exact(&mut buf);
            }
            0
        }
        #[cfg(unix)]
        "double-fork-hold-stdout" => {
            use std::os::unix::process::CommandExt as _;

            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let _ = io::stdout().write_all(b"leader-output\n");
            let _ = io::stdout().flush();
            let mut mid = fixture_command("double-fork-mid");
            mid.env(FIXTURE_ADDR_ENV, &address)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::null())
                .process_group(0);
            let Ok(mut child) = mid.spawn() else {
                return 4;
            };
            let _ = child.wait();
            0
        }
        #[cfg(unix)]
        "double-fork-mid" => {
            use std::os::unix::process::CommandExt as _;

            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let mut leaf = fixture_command("hold-stdout-leaf");
            leaf.env(FIXTURE_ADDR_ENV, &address)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::null())
                .process_group(0);
            if leaf.spawn().is_err() {
                return 4;
            }
            0
        }
        #[cfg(unix)]
        "hold-stdout-leaf" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if stream.write_all(&std::process::id().to_be_bytes()).is_err() {
                return 3;
            }
            let mut buf = [0_u8; 1];
            let _ = stream.read_exact(&mut buf);
            0
        }
        _ => 99,
    }
}

fn spawn_grandchild(address: &str) -> io::Result<()> {
    let mut command = fixture_command("grandchild");
    command
        .env(FIXTURE_ADDR_ENV, address)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    if env::var_os(FIXTURE_BREAKAWAY_ENV).is_some() {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(CREATE_BREAKAWAY_FROM_JOB);
    }
    command.spawn().map(drop)
}

fn accept_stream(listener: &TcpListener) -> io::Result<TcpStream> {
    let deadline = Instant::now() + ACCEPT_DEADLINE;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
                stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
                return Ok(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "fixture did not connect before deadline",
                    ));
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) => return Err(error),
        }
    }
}

fn accept_pair(listener: &TcpListener) -> io::Result<(TcpStream, TcpStream)> {
    let mut child = None;
    let mut grandchild = None;
    for _ in 0..2 {
        let mut stream = accept_stream(listener)?;
        let mut tag = [0_u8; 1];
        stream.read_exact(&mut tag)?;
        match tag[0] {
            b'c' => child = Some(stream),
            b'g' => grandchild = Some(stream),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected fixture role tag: {other}"),
                ));
            }
        }
    }
    match (child, grandchild) {
        (Some(child), Some(grandchild)) => Ok((child, grandchild)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing child or grandchild connection",
        )),
    }
}

fn assert_disconnected(mut stream: TcpStream) {
    match stream.read(&mut [0_u8; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("expected supervised descendant socket to disconnect, got {other:?}"),
    }
}

fn assert_control_passes() {
    let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(10));
    let cancel = CancellationToken::new();
    let outcome = run_supervised(fixture_command("control-ok"), &policy, &cancel).unwrap();

    assert!(outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::Exited);
    assert_eq!(outcome.exit_code(), Some(0));
    assert!(!outcome.stdout().truncated());
    assert!(!outcome.stderr().truncated());
    assert!(outcome.stdout().eof_reached());
    assert!(outcome.stderr().eof_reached());
    assert!(outcome.streams_complete());
    assert!(outcome.terminal_record().streams_complete());
    assert!(
        String::from_utf8_lossy(outcome.stdout().bytes()).contains("control-stdout-line"),
        "unexpected stdout: {:?}",
        String::from_utf8_lossy(outcome.stdout().bytes())
    );
    assert_eq!(outcome.stderr().bytes(), b"control-stderr-line\n");
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);
    assert_eq!(
        outcome.transitions().last().map(|t| t.to()),
        Some(ProcessPhase::Reaped)
    );
}

#[test]
fn control_preserves_both_streams_and_exit_status() {
    assert_control_passes();

    let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(10));
    let cancel = CancellationToken::new();
    let nonzero = run_supervised(fixture_command("control-nonzero"), &policy, &cancel).unwrap();

    assert!(!nonzero.is_success());
    assert_eq!(nonzero.reason(), TerminationReason::Exited);
    assert_eq!(nonzero.exit_code(), Some(7));
    assert_eq!(nonzero.stderr().bytes(), b"control-error-line\n");
    assert_eq!(nonzero.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(nonzero.proof(), TerminationProof::Complete);
}

#[test]
fn total_deadline_stops_heartbeating_child_and_accounts_for_tree() {
    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_millis(250))
        .with_grace_period(Duration::from_millis(150))
        .with_reap_grace(Duration::from_millis(500));
    let cancel = CancellationToken::new();

    let outcome = run_supervised(fixture_command("heartbeat"), &policy, &cancel).unwrap();

    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::TotalDeadline);
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);
    assert!(
        String::from_utf8_lossy(outcome.stdout().bytes()).contains("heartbeat-0"),
        "expected heartbeat prefix before total deadline"
    );

    assert_control_passes();
}

#[test]
fn idle_deadline_stops_silent_child_before_total_deadline() {
    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(10))
        .with_idle_deadline(Duration::from_millis(250))
        .with_grace_period(Duration::from_millis(150))
        .with_reap_grace(Duration::from_millis(500));
    let cancel = CancellationToken::new();

    let outcome = run_supervised(fixture_command("idle"), &policy, &cancel).unwrap();

    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::IdleDeadline);
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);
    assert!(
        String::from_utf8_lossy(outcome.stdout().bytes()).contains("initial-output"),
        "expected initial output before idle timeout"
    );

    assert_control_passes();
}

#[test]
fn output_limit_truncates_after_success_line_and_rejects_success() {
    let cap = 256;
    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(10))
        .with_max_stdout_bytes(cap)
        .with_grace_period(Duration::from_millis(150))
        .with_reap_grace(Duration::from_millis(500));
    let cancel = CancellationToken::new();

    let outcome =
        run_supervised(fixture_command("truncate-after-success"), &policy, &cancel).unwrap();

    assert!(!outcome.is_success());
    assert!(!outcome.terminal_record().is_complete_success());
    assert_eq!(outcome.reason(), TerminationReason::OutputLimitExceeded);
    assert!(outcome.stdout().truncated());
    assert!(outcome.terminal_record().stdout_truncated());
    assert!(outcome.stdout().bytes().len() <= cap);
    assert!(outcome.stdout().total_bytes() > u64::try_from(cap).unwrap());
    assert!(
        String::from_utf8_lossy(outcome.stdout().bytes()).contains("test result: ok."),
        "expected captured prefix to retain apparent success line"
    );
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);

    assert_control_passes();
}

#[test]
fn cancel_terminates_sleeping_grandchild_and_handles_repeated_cancellation() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(20))
        .with_grace_period(Duration::from_millis(150))
        .with_reap_grace(Duration::from_secs(2));
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();

    let worker = thread::spawn(move || run_supervised(command, &policy, &cancel));

    let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

    cancel_trigger.cancel();
    cancel_trigger.cancel();
    cancel_trigger.cancel();
    assert_eq!(cancel_trigger.cancel_count(), 3);

    let outcome = worker.join().unwrap().unwrap();

    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::Cancelled);
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
    assert_disconnected(grandchild_stream);

    assert_control_passes();
}

#[test]
fn uncontained_mode_reports_incomplete_cleanup_even_on_zero_exit() {
    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(10))
        .with_containment(ContainmentMode::Uncontained);
    let cancel = CancellationToken::new();

    let outcome = run_supervised(fixture_command("control-ok"), &policy, &cancel).unwrap();

    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::Exited);
    assert_eq!(outcome.exit_code(), Some(0));
    assert_eq!(outcome.descendant_state(), DescendantState::Unknown);
    assert_eq!(
        outcome.proof(),
        TerminationProof::Incomplete {
            reason: IncompleteReason::UnsupportedContainment,
        }
    );
}

struct LeftoverGuard {
    pid: Option<u32>,
}

impl Drop for LeftoverGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(raw_pid) = self.pid
            && let Ok(pid) = i32::try_from(raw_pid)
            && pid > 1
        {
            unsafe extern "C" {
                fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
            }
            // SAFETY: Best-effort `SIGKILL` (9) cleanup of an isolated test fixture PID > 1.
            unsafe {
                let _ = kill(pid, 9);
            }
        }
        #[cfg(not(unix))]
        let _ = self.pid;
    }
}

#[test]
fn coincident_cancel_and_leader_exit_preserves_descendant_grace_window() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-term-resistant-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let grace = Duration::from_millis(220);
    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(20))
        .with_grace_period(grace)
        .with_reap_grace(Duration::from_millis(500));
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();

    let worker = thread::spawn(move || run_supervised(command, &policy, &cancel));

    let (mut child_stream, mut grandchild_stream) = accept_pair(&listener).unwrap();
    let mut pid_bytes = [0_u8; 4];
    grandchild_stream.read_exact(&mut pid_bytes).unwrap();
    let mut leftover_guard = LeftoverGuard {
        pid: Some(u32::from_be_bytes(pid_bytes)),
    };

    // Trigger cancellation and immediate leader exit simultaneously without an artificial
    // delay so both the `verify_after_exit` and `terminate_and_reap` paths must preserve
    // the surviving grandchild's full grace window.
    let cancel_started = Instant::now();
    cancel_trigger.cancel();
    let _ = child_stream.write_all(b"q");

    let outcome = worker.join().unwrap().unwrap();
    let elapsed = cancel_started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(180),
        "descendant grace window cut short on coincident cancel and leader exit: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "monotonic cancellation/reap budget exceeded: {elapsed:?}"
    );
    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::Cancelled);
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);
    assert_disconnected(grandchild_stream);
    leftover_guard.pid = None;

    assert_control_passes();
}

#[cfg(unix)]
#[test]
fn cancel_reaps_grandchild_that_mutates_group_orphans_and_closes_streams() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-term-resistant-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(20))
        .with_grace_period(Duration::from_millis(350))
        .with_reap_grace(Duration::from_millis(500));
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();

    let worker = thread::spawn(move || run_supervised(command, &policy, &cancel));

    let (child_stream, mut grandchild_stream) = accept_pair(&listener).unwrap();
    let mut pid_bytes = [0_u8; 4];
    grandchild_stream.read_exact(&mut pid_bytes).unwrap();
    let mut leftover_guard = LeftoverGuard {
        pid: Some(u32::from_be_bytes(pid_bytes)),
    };

    // Request cancellation: `terminate_and_reap` captures the grandchild in the leader's
    // group first and then sends `SIGTERM`, killing the leader (`child_stream` closes)
    // while the `SIGTERM`-ignoring pipe-free grandchild becomes orphaned (`ppid = 1`) and
    // mutates its process group via `setpgid(0, 0)` during the grace window.
    cancel_trigger.cancel();
    assert_disconnected(child_stream);
    grandchild_stream.write_all(b"h").unwrap();
    let mut ack = [0_u8; 1];
    grandchild_stream.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"!");

    let outcome = worker.join().unwrap().unwrap();
    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::Cancelled);
    assert_eq!(outcome.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(outcome.proof(), TerminationProof::Complete);
    assert_disconnected(grandchild_stream);
    leftover_guard.pid = None;

    assert_control_passes();
}

#[cfg(unix)]
#[test]
fn unix_rejects_missing_eof_even_when_allow_breakaway_is_set() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("double-fork-hold-stdout");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(15))
        .with_reap_grace(Duration::from_millis(120))
        .with_allow_breakaway(true);
    let cancel = CancellationToken::new();

    let worker = thread::spawn(move || run_supervised(command, &policy, &cancel));

    let mut leaf_stream = accept_stream(&listener).unwrap();
    let mut pid_bytes = [0_u8; 4];
    leaf_stream.read_exact(&mut pid_bytes).unwrap();
    let mut leftover_guard = LeftoverGuard {
        pid: Some(u32::from_be_bytes(pid_bytes)),
    };

    let outcome = worker.join().unwrap().unwrap();
    assert!(!outcome.is_success());
    assert_eq!(outcome.reason(), TerminationReason::Exited);
    assert!(!outcome.stdout().eof_reached());
    assert!(!outcome.streams_complete());
    assert_eq!(outcome.descendant_state(), DescendantState::Unknown);
    assert_eq!(
        outcome.proof(),
        TerminationProof::Incomplete {
            reason: IncompleteReason::DescendantsRemaining,
        }
    );

    let _ = leaf_stream.write_all(b"x");
    assert_disconnected(leaf_stream);
    leftover_guard.pid = None;

    assert_control_passes();
}

#[cfg(windows)]
#[test]
fn breakaway_grandchild_survives_normal_exit_when_permitted() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-grandchild");
    command
        .env(FIXTURE_ADDR_ENV, &address)
        .env(FIXTURE_BREAKAWAY_ENV, "1");

    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(20))
        .with_allow_breakaway(true);
    let cancel = CancellationToken::new();

    let worker = thread::spawn(move || run_supervised(command, &policy, &cancel));

    let (mut child_stream, mut grandchild_stream) = accept_pair(&listener).unwrap();

    let exit_started = Instant::now();
    child_stream.write_all(b"q").unwrap();
    let outcome = worker.join().unwrap().unwrap();
    assert!(
        exit_started.elapsed() < Duration::from_secs(5),
        "supervision stalled waiting on breakaway grandchild streams: {:?}",
        exit_started.elapsed()
    );
    assert!(outcome.is_success());
    assert!(!outcome.stdout().eof_reached());
    assert!(!outcome.stderr().eof_reached());
    assert!(!outcome.streams_complete());
    assert!(!outcome.terminal_record().streams_complete());

    grandchild_stream.write_all(b"?").unwrap();
    let mut response = [0_u8; 1];
    grandchild_stream.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"?");

    grandchild_stream.write_all(b"x").unwrap();
    assert_disconnected(grandchild_stream);
    assert_control_passes();
}
