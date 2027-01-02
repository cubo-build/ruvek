// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `ruvek::build::admission` using isolated synthetic
//! child processes and a minimal stable Cargo compiler invocation.

#![cfg(feature = "build")]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ruvek::build::admission::{
    AdmissionGate, AdmissionGranularity, AdmissionRequest, Budget, Error,
};
use ruvek::build::process::{
    CancellationToken, ContainmentMode, DescendantState, ProcessPolicy, TerminationProof,
    TerminationReason,
};

const MIB: u64 = 1024 * 1024;
const FIXTURE_MODE_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_MODE";
const FIXTURE_ADDR_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_ADDR";
const FIXTURE_CHILD_ADDR_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_CHILD_ADDR";
const FIXTURE_STATE_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_STATE";
const FIXTURE_CPU_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_CPU";
const FIXTURE_MEM_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_MEM";
const FIXTURE_MARKER_ENV: &str = "RUVEK_BUILD_ADMISSION_FIXTURE_MARKER";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "ruvek-admission-it-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_command(mode: &str) -> Command {
    let exe = env::current_exe().expect("test binary path");
    let mut command = Command::new(exe);
    command
        .args(["--exact", "admission_fixture_entrypoint", "--nocapture"])
        .env(FIXTURE_MODE_ENV, mode)
        .env_remove(FIXTURE_ADDR_ENV)
        .env_remove(FIXTURE_CHILD_ADDR_ENV)
        .env_remove(FIXTURE_STATE_ENV)
        .env_remove(FIXTURE_CPU_ENV)
        .env_remove(FIXTURE_MEM_ENV)
        .env_remove(FIXTURE_MARKER_ENV);
    command
}

#[test]
fn admission_fixture_entrypoint() {
    let Ok(mode) = env::var(FIXTURE_MODE_ENV) else {
        return;
    };
    let code = run_fixture(&mode);
    std::process::exit(code);
}

fn run_fixture(mode: &str) -> i32 {
    match mode {
        "rendezvous" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if stream.write_all(b"R").is_err() {
                return 4;
            }
            loop {
                let mut go = [0_u8; 1];
                match stream.read_exact(&mut go) {
                    Ok(()) if go[0] == b'?' => {
                        if stream.write_all(b"!").is_err() {
                            return 4;
                        }
                    }
                    Ok(()) if go[0] == b'G' => {
                        let _ = io::stdout().write_all(b"admitted-child-ok\n");
                        let _ = io::stdout().flush();
                        return 0;
                    }
                    _ => return 5,
                }
            }
        }
        "touch-marker" => {
            if let Ok(marker) = env::var(FIXTURE_MARKER_ENV) {
                let _ = fs::write(marker, b"ran\n");
            }
            let _ = io::stdout().write_all(b"marker-written\n");
            let _ = io::stdout().flush();
            0
        }
        "hold-until-killed" => {
            let Ok(state_dir) = env::var(FIXTURE_STATE_ENV) else {
                return 2;
            };
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let cpu: u32 = env::var(FIXTURE_CPU_ENV)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(2);
            let mem: u64 = env::var(FIXTURE_MEM_ENV)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 * MIB);

            let Ok(budget) = Budget::new(cpu, mem, 1) else {
                return 3;
            };
            let Ok(gate) = AdmissionGate::open(state_dir, budget) else {
                return 4;
            };
            let Ok(req) = AdmissionRequest::new(cpu, mem) else {
                return 5;
            };
            let cancel = CancellationToken::new();
            let Ok(_reservation) = gate.acquire(req, &cancel) else {
                return 6;
            };

            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 7;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if stream.write_all(b"H").is_err() {
                return 8;
            }

            // Block until the parent crashes us with kill() or closes the socket.
            let mut buf = [0_u8; 1];
            let _ = stream.read(&mut buf);
            0
        }
        "spawn-grandchild-and-exit" => {
            let Ok(grandchild_addr) = env::var(FIXTURE_CHILD_ADDR_ENV) else {
                return 2;
            };
            let mut grandchild = fixture_command("rendezvous");
            grandchild
                .env(FIXTURE_ADDR_ENV, grandchild_addr)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if grandchild.spawn().is_err() {
                return 3;
            }
            // Wait until the parent signals us to exit while the grandchild stays alive.
            if let Ok(child_addr) = env::var(FIXTURE_ADDR_ENV)
                && let Ok(mut stream) = TcpStream::connect(&child_addr)
            {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = stream.write_all(b"C");
                let _ = stream.write_all(&std::process::id().to_be_bytes());
                let mut go = [0_u8; 1];
                let _ = stream.read_exact(&mut go);
            }
            0
        }
        "supervise-child-until-killed" => {
            let Ok(state_dir) = env::var(FIXTURE_STATE_ENV) else {
                return 2;
            };
            let Ok(child_addr) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(grandchild_addr) = env::var(FIXTURE_CHILD_ADDR_ENV) else {
                return 2;
            };
            let cpu: u32 = env::var(FIXTURE_CPU_ENV)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(2);
            let mem: u64 = env::var(FIXTURE_MEM_ENV)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 * MIB);

            let Ok(budget) = Budget::new(cpu, mem, 1) else {
                return 3;
            };
            let Ok(gate) = AdmissionGate::open(state_dir, budget) else {
                return 4;
            };
            let Ok(req) = AdmissionRequest::new(cpu, mem) else {
                return 5;
            };

            // Exercise the real supervisor path: `build::process::run_supervised`
            // spawns the child in its own distinct process group (`process_group(0)`),
            // and the child spawns a grandchild in that same separate PGID.
            let mut child_cmd = fixture_command("spawn-grandchild-and-exit");
            child_cmd
                .env(FIXTURE_ADDR_ENV, child_addr)
                .env(FIXTURE_CHILD_ADDR_ENV, grandchild_addr);
            let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(30));
            let cancel = CancellationToken::new();
            match gate.run_supervised(req, child_cmd, &policy, &cancel) {
                Ok(_) => 0,
                Err(_) => 6,
            }
        }
        _ => 1,
    }
}

fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> TcpStream {
    listener
        .set_nonblocking(true)
        .expect("set listener nonblocking");
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("set stream blocking");
                stream
                    .set_read_timeout(Some(timeout))
                    .expect("set stream read timeout");
                stream
                    .set_write_timeout(Some(timeout))
                    .expect("set stream write timeout");
                return stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for synthetic child rendezvous"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    }
}

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    predicate()
}

#[cfg(unix)]
fn unix_pid_has_exited(pid: u32) -> bool {
    use std::ffi::c_int;
    const ESRCH: c_int = 3;
    unsafe extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }

    let Ok(raw_pid) = c_int::try_from(pid) else {
        return false;
    };
    if raw_pid <= 1 {
        return false;
    }
    // SAFETY: `kill(raw_pid, 0)` probes process existence without delivering a signal.
    let rc = unsafe { kill(raw_pid, 0) };
    if rc != 0 {
        return io::Error::last_os_error().raw_os_error() == Some(ESRCH);
    }
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(") ")
                .is_some_and(|(_, fields)| fields.starts_with("Z ")),
            Err(error) => {
                error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Ok(out) = Command::new("/bin/ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        let stat = String::from_utf8_lossy(&out.stdout);
        let trimmed = stat.trim();
        if trimmed.is_empty() {
            // SAFETY: `kill(raw_pid, 0)` probes existence without delivering a signal.
            let recheck = unsafe { kill(raw_pid, 0) };
            recheck != 0 && io::Error::last_os_error().raw_os_error() == Some(ESRCH)
        } else {
            trimmed.starts_with('Z')
        }
    }
}

/// Shared control check: two fitting requests run concurrently under supervision,
/// overlap in execution, reap cleanly, and leave zero active reservations.
fn assert_two_fitting_requests_control(gate: &AdmissionGate) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rendezvous listener");
    let addr = listener.local_addr().expect("listener addr").to_string();
    let req = AdmissionRequest::new(1, 32 * MIB).expect("valid fitting request");
    let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(15));

    let gate_a = gate.clone();
    let addr_a = addr.clone();
    let handle_a = thread::spawn(move || {
        let mut cmd = fixture_command("rendezvous");
        cmd.env(FIXTURE_ADDR_ENV, addr_a);
        let cancel = CancellationToken::new();
        gate_a.run_supervised(req, cmd, &policy, &cancel)
    });

    let gate_b = gate.clone();
    let addr_b = addr;
    let handle_b = thread::spawn(move || {
        let mut cmd = fixture_command("rendezvous");
        cmd.env(FIXTURE_ADDR_ENV, addr_b);
        let cancel = CancellationToken::new();
        gate_b.run_supervised(req, cmd, &policy, &cancel)
    });

    // Both children must connect before either is released, proving concurrent admission.
    let mut stream_a = accept_with_timeout(&listener, Duration::from_secs(10));
    let mut stream_b = accept_with_timeout(&listener, Duration::from_secs(10));

    let mut ready_a = [0_u8; 1];
    let mut ready_b = [0_u8; 1];
    stream_a.read_exact(&mut ready_a).expect("child A ready");
    stream_b.read_exact(&mut ready_b).expect("child B ready");
    assert_eq!(ready_a, *b"R");
    assert_eq!(ready_b, *b"R");

    // While both are running, the pool must report both reservations active.
    let mid = gate.snapshot().expect("snapshot during concurrent run");
    assert_eq!(mid.active_holders(), 2);
    assert_eq!(mid.reserved_cpu(), 2);
    assert_eq!(mid.reserved_memory(), 64 * MIB);
    assert_eq!(mid.queued_waiters(), 0);

    stream_a.write_all(b"G").expect("release child A");
    stream_b.write_all(b"G").expect("release child B");

    let run_a = handle_a
        .join()
        .expect("join worker A")
        .expect("worker A admitted and ran");
    let run_b = handle_b
        .join()
        .expect("join worker B")
        .expect("worker B admitted and ran");

    assert!(run_a.reservation_released());
    assert!(run_b.reservation_released());
    assert!(run_a.outcome().is_success());
    assert!(run_b.outcome().is_success());
    assert_eq!(run_a.outcome().reason(), TerminationReason::Exited);
    assert_eq!(run_b.outcome().reason(), TerminationReason::Exited);
    assert_eq!(
        run_a.outcome().descendant_state(),
        DescendantState::AccountedFor
    );
    assert_eq!(
        run_b.outcome().descendant_state(),
        DescendantState::AccountedFor
    );
    assert_eq!(run_a.outcome().proof(), TerminationProof::Complete);
    assert_eq!(run_b.outcome().proof(), TerminationProof::Complete);
    assert_eq!(run_a.granularity(), AdmissionGranularity::CommandInvocation);
    assert_eq!(run_b.granularity(), AdmissionGranularity::CommandInvocation);

    let after = gate.snapshot().expect("snapshot after control");
    assert_eq!(after.active_holders(), 0);
    assert_eq!(after.reserved_cpu(), 0);
    assert_eq!(after.reserved_memory(), 0);
    assert_eq!(after.queued_waiters(), 0);
}

#[test]
fn control_two_fitting_requests_run_together_and_release() {
    let tmp = TempDir::new("control");
    let budget = Budget::new(2, 64 * MIB, 2)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();

    assert_two_fitting_requests_control(&gate);
}

#[test]
fn negative_over_capacity_and_saturated_queue_reject_excess_work() {
    let tmp = TempDir::new("saturation");
    let budget = Budget::new(2, 64 * MIB, 1)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();

    // 1. Over-capacity request fails explicitly before queueing.
    let oversized = AdmissionRequest::new(3, 32 * MIB).unwrap();
    let cancel = CancellationToken::new();
    assert!(matches!(
        gate.acquire(oversized, &cancel),
        Err(Error::ExceedsCapacity {
            requested_cpu: 3,
            max_cpu: 2,
            ..
        })
    ));

    // 2. Fill the budget with Holder A, enqueue Waiter B (queue limit = 1),
    //    and verify Request C is rejected with QueueFull and never runs.
    let full_req = AdmissionRequest::new(2, 64 * MIB).unwrap();
    let half_req = AdmissionRequest::new(1, 32 * MIB).unwrap();
    let holder_a = gate.acquire(full_req, &cancel).unwrap();

    let gate_b = gate.clone();
    let marker_b = tmp.path().join("b-ran.txt");
    let marker_b_child = marker_b.clone();
    let waiter_b = thread::spawn(move || {
        let mut cmd = fixture_command("touch-marker");
        cmd.env(FIXTURE_MARKER_ENV, marker_b_child);
        let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(15));
        let token = CancellationToken::new();
        gate_b.run_supervised(half_req, cmd, &policy, &token)
    });

    assert!(
        wait_until(Duration::from_secs(5), || {
            gate.snapshot()
                .map(|s| s.queued_waiters() == 1)
                .unwrap_or(false)
        }),
        "waiter B should enter the bounded queue"
    );

    let marker_c = tmp.path().join("c-must-not-run.txt");
    let mut cmd_c = fixture_command("touch-marker");
    cmd_c.env(FIXTURE_MARKER_ENV, &marker_c);
    let policy_c = ProcessPolicy::new().with_total_deadline(Duration::from_secs(10));
    let rejected_c = gate.run_supervised(half_req, cmd_c, &policy_c, &cancel);
    assert!(matches!(
        rejected_c,
        Err(Error::QueueFull {
            max_queue: 1,
            queued: 1
        })
    ));
    assert!(
        !marker_c.exists(),
        "rejected request C must never spawn its command"
    );

    // Release Holder A and verify Waiter B is admitted with wait telemetry.
    holder_a.release().unwrap();
    let run_b = waiter_b.join().unwrap().unwrap();
    assert!(run_b.reservation_released());
    assert!(run_b.outcome().is_success());
    assert!(run_b.wait_report().was_queued());
    assert!(run_b.wait_report().polls() >= 1);
    assert_eq!(run_b.wait_report().queue_position_on_entry(), Some(1));
    assert!(marker_b.exists());

    // Repeat the control after saturation to verify zero leaked state.
    assert_two_fitting_requests_control(&gate);
}

#[test]
fn regression_cancel_waiter_and_crash_holder_reclaim_after_ownership_resolved() {
    let tmp = TempDir::new("cancel-and-crash");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 1)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();

    // Part A: Spawn an external holder child process with a bounded TCP readiness signal.
    let holder_listener = TcpListener::bind("127.0.0.1:0").expect("bind holder listener");
    let holder_addr = holder_listener
        .local_addr()
        .expect("holder addr")
        .to_string();

    let mut holder_child: Child = fixture_command("hold-until-killed")
        .env(FIXTURE_STATE_ENV, &state_dir)
        .env(FIXTURE_ADDR_ENV, &holder_addr)
        .env(FIXTURE_CPU_ENV, "2")
        .env(FIXTURE_MEM_ENV, (64 * MIB).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn external holder child");

    let mut holder_stream = accept_with_timeout(&holder_listener, Duration::from_secs(10));
    let mut held_sig = [0_u8; 1];
    holder_stream
        .read_exact(&mut held_sig)
        .expect("read bounded HELD signal");
    assert_eq!(held_sig, *b"H");

    // While holder child is alive, reclamation must refuse to steal its reservation.
    let live_reclaim = gate.reclaim_stale().unwrap();
    assert_eq!(live_reclaim.reclaimed_holders(), 0);
    let snap_live = gate.snapshot().unwrap();
    assert_eq!(snap_live.active_holders(), 1);
    assert_eq!(snap_live.reserved_cpu(), 2);
    assert_eq!(snap_live.reserved_memory(), 64 * MIB);

    // Part B: Enqueue a waiting client and cancel it while the holder is live.
    let waiter_cancel = CancellationToken::new();
    let waiter_cancel_bg = waiter_cancel.clone();
    let gate_waiter = gate.clone();
    let marker_cancelled = tmp.path().join("cancelled-must-not-run.txt");
    let marker_cancelled_bg = marker_cancelled.clone();
    let waiter_req = AdmissionRequest::new(1, 32 * MIB).unwrap();

    let waiter_handle = thread::spawn(move || {
        let mut cmd = fixture_command("touch-marker");
        cmd.env(FIXTURE_MARKER_ENV, marker_cancelled_bg);
        let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(10));
        gate_waiter.run_supervised(waiter_req, cmd, &policy, &waiter_cancel_bg)
    });

    assert!(
        wait_until(Duration::from_secs(5), || {
            gate.snapshot()
                .map(|s| s.queued_waiters() == 1)
                .unwrap_or(false)
        }),
        "waiting client should be observable in queue before cancellation"
    );

    waiter_cancel.cancel();
    let waiter_result = waiter_handle.join().unwrap();
    assert!(matches!(waiter_result, Err(Error::Cancelled { .. })));
    assert!(
        !marker_cancelled.exists(),
        "cancelled waiter must never execute its command"
    );
    assert_eq!(
        gate.snapshot().unwrap().queued_waiters(),
        0,
        "cancelled waiter must release its queue slot"
    );

    // Part C: Crash the live holder abruptly and reap it so ownership is resolved.
    holder_child.kill().expect("crash holder child");
    let _ = holder_child.wait().expect("reap crashed holder child");
    drop(holder_stream);

    // Next admission must verify ownership is dead, reclaim the crashed holder, and admit.
    let recovery_cancel = CancellationToken::new();
    let recovered = gate.acquire(waiter_req, &recovery_cancel).unwrap();
    assert_eq!(recovered.wait_report().reclaimed_holders(), 1);
    assert!(!recovered.wait_report().was_queued());
    recovered.release().unwrap();

    // Part D: Repeat the two-fitting-requests control on the same gate to prove no leaked state.
    assert_two_fitting_requests_control(&gate);
}

#[test]
fn regression_incomplete_proof_retains_reservation_without_releasing() {
    let tmp = TempDir::new("incomplete-proof");
    let budget = Budget::new(2, 64 * MIB, 0)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();

    let marker = tmp.path().join("uncontained-ran.txt");
    let mut cmd = fixture_command("touch-marker");
    cmd.env(FIXTURE_MARKER_ENV, &marker);

    // Uncontained mode guarantees TerminationProof::Incomplete from build::process.
    let policy = ProcessPolicy::new()
        .with_containment(ContainmentMode::Uncontained)
        .with_total_deadline(Duration::from_secs(10));
    let cancel = CancellationToken::new();
    let full_req = AdmissionRequest::new(2, 64 * MIB).unwrap();

    let run = gate
        .run_supervised(full_req, cmd, &policy, &cancel)
        .unwrap();
    assert!(marker.exists());
    assert_ne!(run.outcome().proof(), TerminationProof::Complete);
    assert!(
        !run.reservation_released(),
        "reservation must not be released when termination proof is incomplete"
    );
    drop(run);

    // Even after dropping AdmittedRun, the gate fails closed and keeps capacity reserved.
    let reclaim = gate.reclaim_stale().unwrap();
    assert_eq!(reclaim.reclaimed_holders(), 0);
    assert_eq!(reclaim.unresolved_holders(), 1);

    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 1);
    assert_eq!(snap.reserved_cpu(), 2);
    assert_eq!(snap.reserved_memory(), 64 * MIB);
    assert!(
        gate.try_acquire(AdmissionRequest::new(1, 16 * MIB).unwrap())
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn regression_unix_supervisor_crash_preserves_reservation_for_reparented_separate_pgid_child() {
    let tmp = TempDir::new("unix-supervisor-crash");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 1)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();

    let child_listener = TcpListener::bind("127.0.0.1:0").expect("bind child listener");
    let child_addr = child_listener.local_addr().expect("child addr").to_string();
    let grandchild_listener = TcpListener::bind("127.0.0.1:0").expect("bind grandchild listener");
    let grandchild_addr = grandchild_listener
        .local_addr()
        .expect("grandchild addr")
        .to_string();

    // Spawn the real supervisor fixture WITHOUT forcing a shared process group:
    // `gate.run_supervised` spawns the child in its own separate process group (`process_group(0)`),
    // and the child spawns a grandchild in that same separate process group.
    let mut supervisor_child = fixture_command("supervise-child-until-killed")
        .env(FIXTURE_STATE_ENV, &state_dir)
        .env(FIXTURE_ADDR_ENV, &child_addr)
        .env(FIXTURE_CHILD_ADDR_ENV, &grandchild_addr)
        .env(FIXTURE_CPU_ENV, "2")
        .env(FIXTURE_MEM_ENV, (64 * MIB).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn external supervisor");

    let mut child_stream = accept_with_timeout(&child_listener, Duration::from_secs(10));
    let mut child_sig = [0_u8; 1];
    child_stream
        .read_exact(&mut child_sig)
        .expect("supervised child ready signal");
    assert_eq!(child_sig, *b"C");
    let mut child_pid_bytes = [0_u8; 4];
    child_stream
        .read_exact(&mut child_pid_bytes)
        .expect("supervised child pid");
    let direct_child_pid = u32::from_be_bytes(child_pid_bytes);
    assert!(direct_child_pid > 1);

    let mut grandchild_stream = accept_with_timeout(&grandchild_listener, Duration::from_secs(10));
    let mut grandchild_sig = [0_u8; 1];
    grandchild_stream
        .read_exact(&mut grandchild_sig)
        .expect("grandchild ready signal");
    assert_eq!(grandchild_sig, *b"R");

    let expected_child_pid_line = format!("child_pid={direct_child_pid}\n");
    let expected_child_pgid_line = format!("child_pgid={direct_child_pid}\n");
    let holders_dir = state_dir.join("holders");
    assert!(
        wait_until(Duration::from_secs(5), || {
            fs::read_dir(&holders_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".meta"))
                .any(|e| {
                    fs::read_to_string(e.path())
                        .map(|text| {
                            text.contains("launch_state=running\n")
                                && text.contains(&expected_child_pid_line)
                                && text.contains(&expected_child_pgid_line)
                        })
                        .unwrap_or(false)
                })
        }),
        "holder metadata must persist launch_state=running with linked child_pid and child_pgid before crash"
    );

    supervisor_child.kill().expect("crash supervisor");
    let _ = supervisor_child.wait().expect("reap supervisor");

    child_stream.write_all(b"G").expect("release direct child");
    drop(child_stream);

    assert!(
        wait_until(Duration::from_secs(10), || unix_pid_has_exited(
            direct_child_pid
        )),
        "direct child {direct_child_pid} must exit before verifying surviving grandchild retention"
    );

    grandchild_stream
        .write_all(b"?")
        .expect("ping surviving grandchild");
    let mut pong = [0_u8; 1];
    grandchild_stream
        .read_exact(&mut pong)
        .expect("read surviving grandchild pong");
    assert_eq!(pong, *b"!");

    let blocked_reclaim = gate.reclaim_stale().unwrap();
    assert_eq!(blocked_reclaim.reclaimed_holders(), 0);
    assert_eq!(blocked_reclaim.unresolved_holders(), 1);
    assert!(
        gate.try_acquire(AdmissionRequest::new(1, 32 * MIB).unwrap())
            .unwrap()
            .is_none(),
        "capacity must remain reserved while surviving grandchild in separate PGID is alive"
    );

    // Release the surviving grandchild so it exits cleanly and the linked PGID clears.
    grandchild_stream
        .write_all(b"G")
        .expect("release surviving grandchild");
    drop(grandchild_stream);

    assert!(
        wait_until(Duration::from_secs(5), || {
            gate.reclaim_stale()
                .map(|r| r.reclaimed_holders() == 1 || r.unresolved_holders() == 0)
                .unwrap_or(false)
        }),
        "reservation should reclaim once the surviving grandchild exits"
    );

    // Repeat the two-fitting-requests control on the same gate to prove clean recovery.
    assert_two_fitting_requests_control(&gate);
}

#[test]
fn real_stable_cargo_compiler_child_runs_under_admission_and_releases() {
    let tmp = TempDir::new("real-cargo");
    let crate_dir = tmp.path().join("mini");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(crate_dir.join("src")).unwrap();
    fs::write(
        crate_dir.join("Cargo.toml"),
        "[package]\nname = \"mini_admission_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        crate_dir.join("src/lib.rs"),
        "pub fn sum(a: u32, b: u32) -> u32 { a + b }\n",
    )
    .unwrap();

    let budget = Budget::new(2, 128 * MIB, 1)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();
    let req = AdmissionRequest::new(1, 64 * MIB).unwrap();

    let mut cmd = Command::new("cargo");
    cmd.args(["+stable", "check", "--offline", "-j", "1"])
        .arg("--manifest-path")
        .arg(crate_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("CARGO_BUILD_JOBS", "1")
        .env("CARGO_INCREMENTAL", "0");

    let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(60));
    let cancel = CancellationToken::new();

    let run = gate.run_supervised(req, cmd, &policy, &cancel).unwrap();
    assert!(run.reservation_released());
    assert!(
        run.outcome().is_success(),
        "stable cargo check failed: stderr={}",
        String::from_utf8_lossy(run.outcome().stderr().bytes())
    );
    assert_eq!(run.outcome().reason(), TerminationReason::Exited);
    assert_eq!(
        run.outcome().descendant_state(),
        DescendantState::AccountedFor
    );
    assert_eq!(run.outcome().proof(), TerminationProof::Complete);
    assert_eq!(run.granularity(), AdmissionGranularity::CommandInvocation);

    let after = gate.snapshot().unwrap();
    assert_eq!(after.active_holders(), 0);
    assert_eq!(after.reserved_cpu(), 0);
    assert_eq!(after.reserved_memory(), 0);
    assert_eq!(after.queued_waiters(), 0);
}

#[test]
fn negative_breakaway_policy_rejected_before_spawning_command() {
    let tmp = TempDir::new("breakaway-policy");
    let budget = Budget::new(2, 64 * MIB, 1)
        .unwrap()
        .with_poll_interval(Duration::from_millis(10));
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();

    let marker = tmp.path().join("breakaway-must-not-run.txt");
    let mut cmd = fixture_command("touch-marker");
    cmd.env(FIXTURE_MARKER_ENV, &marker);

    let policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(10))
        .with_allow_breakaway(true);
    let cancel = CancellationToken::new();
    let req = AdmissionRequest::new(2, 64 * MIB).unwrap();

    let result = gate.run_supervised(req, cmd, &policy, &cancel);
    assert!(matches!(result, Err(Error::InvalidPolicy { .. })));
    assert!(
        !marker.exists(),
        "breakaway policy must be rejected before spawning any child process"
    );

    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 0);
    assert_eq!(snap.reserved_cpu(), 0);
    assert_eq!(snap.reserved_memory(), 0);
    assert_eq!(snap.unresolved_holders(), 0);

    assert_two_fitting_requests_control(&gate);
}
