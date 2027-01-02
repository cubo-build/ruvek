// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `ruvek::sandbox::resources` covering overlapping concurrent
//! consumers, non-inherited sibling port FDs with effective release proof, stale-owner
//! rejection, allocation vs test failure, isolated interruption, effective loopback
//! listener handoff to synthetic children, CLI Ctrl+C cancellation, and CLI/SDK parity
//! using only loopback sockets and synthetic local directories.

#![cfg(feature = "sandbox")]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ruvek::build::process::{CancellationToken, DescendantState, ProcessPolicy, TerminationReason};
use ruvek::sandbox::resources::{
    AllocationRequest, ENV_GENERATION, ENV_ISOLATION, ENV_OWNER, ENV_PORTS, ENV_SCRATCH_DIR,
    ENV_TARGET_DIR, ErrorKind, Generation, IsolationNotice, MAX_PORTS_PER_LEASE, OwnerId,
    ResourceError, ResourcePool, RunConfig, RunStatus, execute_run, run_in_pool,
};

const FIXTURE_MODE_ENV: &str = "RUVEK_SANDBOX_RES_FIXTURE_MODE";
const FIXTURE_COORD_ADDR_ENV: &str = "RUVEK_SANDBOX_RES_COORD_ADDR";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

struct SyntheticRoot(PathBuf);

impl SyntheticRoot {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-sandbox-it-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create synthetic root {}: {error}", path.display()),
            }
        }
    }
}

impl Drop for SyntheticRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture_command(mode: &str) -> Command {
    let exe = env::current_exe().expect("test binary path");
    let mut command = Command::new(exe);
    command
        .args(["--exact", "fixture_entrypoint", "--nocapture"])
        .env(FIXTURE_MODE_ENV, mode)
        .env_remove(FIXTURE_COORD_ADDR_ENV);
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
        "verify-env-ok" => verify_env_and_optional_barrier(false),
        "overlap-barrier" => verify_env_and_optional_barrier(true),
        "test-failure" => {
            let _ = writeln!(io::stderr(), "synthetic test assertion failed");
            7
        }
        "hold-with-grandchild" => {
            let Ok(coord_addr) = env::var(FIXTURE_COORD_ADDR_ENV) else {
                return 20;
            };
            let Ok(scratch) = env::var(ENV_SCRATCH_DIR) else {
                return 21;
            };
            let Ok(owner) = env::var(ENV_OWNER) else {
                return 22;
            };
            if fs::write(PathBuf::from(&scratch).join("alive.txt"), &owner).is_err() {
                return 23;
            }
            let Ok(mut stream) = TcpStream::connect(&coord_addr) else {
                return 24;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
            if stream.write_all(b"c").is_err() {
                return 25;
            }

            let exe = match env::current_exe() {
                Ok(exe) => exe,
                Err(_) => return 26,
            };
            let mut grandchild = Command::new(exe);
            grandchild
                .args(["--exact", "fixture_entrypoint", "--nocapture"])
                .env(FIXTURE_MODE_ENV, "grandchild-sleep")
                .env(FIXTURE_COORD_ADDR_ENV, &coord_addr)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let Ok(mut child) = grandchild.spawn() else {
                return 27;
            };

            let mut buf = [0_u8; 1];
            let res = stream.read_exact(&mut buf);
            let _ = child.kill();
            let _ = child.wait();
            match res {
                Ok(()) if buf[0] == b'q' => {
                    let check = fs::read_to_string(PathBuf::from(&scratch).join("alive.txt"))
                        .unwrap_or_default();
                    if check == owner { 0 } else { 28 }
                }
                _ => 29,
            }
        }
        "grandchild-sleep" => {
            let Ok(coord_addr) = env::var(FIXTURE_COORD_ADDR_ENV) else {
                return 30;
            };
            let Ok(mut stream) = TcpStream::connect(&coord_addr) else {
                return 31;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
            if stream.write_all(b"g").is_err() {
                return 32;
            }
            let mut buf = [0_u8; 1];
            let _ = stream.read_exact(&mut buf);
            0
        }
        _ => 99,
    }
}

fn verify_env_and_optional_barrier(use_barrier: bool) -> i32 {
    let Ok(scratch) = env::var(ENV_SCRATCH_DIR) else {
        return 10;
    };
    let Ok(target) = env::var(ENV_TARGET_DIR) else {
        return 11;
    };
    let Ok(owner) = env::var(ENV_OWNER) else {
        return 12;
    };
    let Ok(generation) = env::var(ENV_GENERATION) else {
        return 13;
    };
    let Ok(isolation) = env::var(ENV_ISOLATION) else {
        return 14;
    };
    let Ok(ports) = env::var(ENV_PORTS) else {
        return 15;
    };
    if isolation != IsolationNotice::NonHermeticLocalResources.as_str() {
        return 16;
    }
    let marker = format!("{owner}:{generation}:{ports}");
    if fs::write(PathBuf::from(&scratch).join("marker.txt"), &marker).is_err() {
        return 17;
    }
    if fs::write(PathBuf::from(&target).join("artifact.txt"), &marker).is_err() {
        return 18;
    }

    // On Unix, inherited listener FD usage is mandatory whenever ports were requested.
    #[cfg(unix)]
    if !ports.is_empty() {
        let Ok(fd_str) = env::var("RUVEK_SANDBOX_PORT_FD_0") else {
            return 39;
        };
        if let Err(code) = exercise_inherited_listener(&fd_str) {
            return code;
        }
    }

    if use_barrier {
        let Ok(coord_addr) = env::var(FIXTURE_COORD_ADDR_ENV) else {
            return 55;
        };
        let Ok(mut stream) = TcpStream::connect(&coord_addr) else {
            return 56;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
        if stream.write_all(b"r").is_err() {
            return 57;
        }
        let mut go = [0_u8; 1];
        match stream.read_exact(&mut go) {
            Ok(()) if go[0] == b'q' => {}
            _ => return 58,
        }
    }

    let read_back =
        fs::read_to_string(PathBuf::from(&scratch).join("marker.txt")).unwrap_or_default();
    if read_back != marker {
        return 19;
    }
    let _ = writeln!(io::stdout(), "ok:{owner}:{generation}:{ports}");
    0
}

#[cfg(unix)]
fn exercise_inherited_listener(fd_str: &str) -> Result<(), i32> {
    use std::os::fd::FromRawFd;

    let fd: i32 = fd_str.parse().map_err(|_| 40)?;
    let expected_port: u16 = env::var("RUVEK_SANDBOX_PORT_0")
        .map_err(|_| 41)?
        .parse()
        .map_err(|_| 42)?;

    // SAFETY: `fd` was inherited from `run_in_pool`'s `pre_exec`-cleared TcpListener.
    let listener = unsafe { TcpListener::from_raw_fd(fd) };
    let local_addr = listener.local_addr().map_err(|_| 43)?;
    if !local_addr.ip().is_loopback() || local_addr.port() != expected_port {
        return Err(44);
    }

    let client_handle = thread::spawn(move || -> io::Result<()> {
        let mut client = TcpStream::connect(local_addr)?;
        client.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        client.set_write_timeout(Some(SOCKET_TIMEOUT))?;
        client.write_all(b"ping")?;
        let mut reply = [0_u8; 4];
        client.read_exact(&mut reply)?;
        if &reply != b"pong" {
            return Err(io::Error::other("unexpected loopback reply"));
        }
        Ok(())
    });

    let (mut server, peer) = accept_with_deadline(&listener, ACCEPT_DEADLINE).map_err(|_| 45)?;
    if !peer.ip().is_loopback() {
        return Err(46);
    }
    server
        .set_read_timeout(Some(SOCKET_TIMEOUT))
        .map_err(|_| 47)?;
    server
        .set_write_timeout(Some(SOCKET_TIMEOUT))
        .map_err(|_| 48)?;
    let mut req = [0_u8; 4];
    server.read_exact(&mut req).map_err(|_| 49)?;
    if &req != b"ping" {
        return Err(50);
    }
    server.write_all(b"pong").map_err(|_| 51)?;
    client_handle.join().map_err(|_| 52)?.map_err(|_| 53)?;
    Ok(())
}

fn bind_coordinator() -> TcpListener {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(addr).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn accept_with_deadline(
    listener: &TcpListener,
    deadline: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, addr)) => {
                stream.set_nonblocking(false)?;
                return Ok((stream, addr));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if start.elapsed() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for fixture loopback connection",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn accept_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let mut child_stream = None;
    let mut grandchild_stream = None;
    for _ in 0..2 {
        let (mut stream, _) = accept_with_deadline(listener, ACCEPT_DEADLINE)
            .expect("fixture child/grandchild should connect before deadline");
        stream.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
        let mut tag = [0_u8; 1];
        stream.read_exact(&mut tag).unwrap();
        match tag[0] {
            b'c' => child_stream = Some(stream),
            b'g' => grandchild_stream = Some(stream),
            other => panic!("unexpected tag byte {other}"),
        }
    }
    (child_stream.unwrap(), grandchild_stream.unwrap())
}

fn assert_stream_closed(stream: &mut TcpStream, label: &str) {
    stream.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    let mut buf = [0_u8; 1];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ) => {}
        Err(error) => panic!("{label}: expected EOF/reset after reap, got error: {error}"),
        Ok(n) => panic!("{label}: expected closed socket after reap, read {n} bytes"),
    }
}

#[test]
fn two_independent_consumers_overlap_concurrently_without_sharing_resources_or_leaking_fds() {
    let root = SyntheticRoot::new("concurrent-overlap");
    let pool = Arc::new(ResourcePool::open(&root.0).unwrap());

    let coord_a = bind_coordinator();
    let coord_a_addr = coord_a.local_addr().unwrap().to_string();
    let coord_b = bind_coordinator();
    let coord_b_addr = coord_b.local_addr().unwrap().to_string();

    let pool_a = Arc::clone(&pool);
    let thread_a = thread::spawn(move || {
        let mut cmd = fixture_command("overlap-barrier");
        cmd.env(FIXTURE_COORD_ADDR_ENV, coord_a_addr);
        run_in_pool(
            &pool_a,
            AllocationRequest::new(OwnerId::new("consumer-alpha").unwrap()).with_ports(2),
            cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
    });

    let pool_b = Arc::clone(&pool);
    let thread_b = thread::spawn(move || {
        let mut cmd = fixture_command("overlap-barrier");
        cmd.env(FIXTURE_COORD_ADDR_ENV, coord_b_addr);
        run_in_pool(
            &pool_b,
            AllocationRequest::new(OwnerId::new("consumer-beta").unwrap()).with_ports(2),
            cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
    });

    // Wait until BOTH children are simultaneously alive and have exercised their own
    // inherited loopback listeners and private scratch/target directories.
    let (mut stream_a, _) = accept_with_deadline(&coord_a, ACCEPT_DEADLINE).unwrap();
    let (mut stream_b, _) = accept_with_deadline(&coord_b, ACCEPT_DEADLINE).unwrap();
    let mut ready = [0_u8; 1];
    stream_a.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    stream_b.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    stream_a.read_exact(&mut ready).unwrap();
    assert_eq!(ready[0], b'r');
    stream_b.read_exact(&mut ready).unwrap();
    assert_eq!(ready[0], b'r');
    assert_eq!(
        pool.active_count(),
        2,
        "both consumers must be active simultaneously"
    );

    // Let consumer A exit and release its lease while consumer B is STILL running.
    stream_a.write_all(b"q").unwrap();
    let report_a = thread_a.join().unwrap();
    assert_eq!(report_a.status(), RunStatus::Passed, "{report_a:?}");
    assert_eq!(
        report_a.termination_reason(),
        Some(TerminationReason::Exited)
    );
    assert!(report_a.released());
    assert!(!report_a.scratch_dir().unwrap().exists());
    assert_eq!(pool.active_count(), 1);

    // Prove effective port release while consumer B is STILL alive:
    // if consumer B had inherited consumer A's listener FD, re-binding port_a would fail with AddrInUse.
    for &port_a in report_a.ports() {
        let rebind = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            port_a,
        )));
        assert!(
            rebind.is_ok(),
            "port {port_a} was not released while sibling consumer B remained alive: {rebind:?}"
        );
    }

    // Now let consumer B exit and verify disjoint dirs and ports.
    stream_b.write_all(b"q").unwrap();
    let report_b = thread_b.join().unwrap();
    assert_eq!(report_b.status(), RunStatus::Passed, "{report_b:?}");
    assert!(report_b.released());
    assert!(!report_b.scratch_dir().unwrap().exists());

    assert_ne!(report_a.scratch_dir(), report_b.scratch_dir());
    assert_ne!(report_a.target_dir(), report_b.target_dir());
    let all_ports: BTreeSet<u16> = report_a
        .ports()
        .iter()
        .chain(report_b.ports().iter())
        .copied()
        .collect();
    assert_eq!(
        all_ports.len(),
        4,
        "overlapping concurrent consumers must receive 4 distinct loopback ports"
    );
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn stale_owner_cannot_release_another_generation_and_preserves_active_lease() {
    let root = SyntheticRoot::new("stale-generation");
    let pool = ResourcePool::open(&root.0).unwrap();

    let owner_old = OwnerId::new("owner-old").unwrap();
    let owner_new = OwnerId::new("owner-new").unwrap();

    let gen1 = pool
        .allocate(AllocationRequest::new(owner_old).with_ports(1))
        .unwrap();
    let stale_token = gen1.token().clone();

    let gen2 = pool.handoff(&stale_token, owner_new.clone()).unwrap();
    assert_eq!(gen2.generation(), Generation::new(2).unwrap());

    assert!(matches!(
        pool.release(&stale_token),
        Err(ResourceError::StaleOwner { .. })
    ));
    assert!(matches!(
        pool.handoff_port(&stale_token, 0),
        Err(ResourceError::StaleOwner { .. })
    ));

    let marker = gen2.scratch_dir().join("gen2.txt");
    fs::write(&marker, "owned-by-gen2").unwrap();
    assert_eq!(fs::read_to_string(&marker).unwrap(), "owned-by-gen2");

    let port_handoff = pool.handoff_port(gen2.token(), 0).unwrap().unwrap();
    assert_eq!(port_handoff.owner(), &owner_new);
    assert_eq!(port_handoff.generation(), Generation::new(2).unwrap());
    let listener = port_handoff.into_listener();
    let _probe = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _ = accept_with_deadline(&listener, ACCEPT_DEADLINE).unwrap();

    let receipt = pool.release(gen2.token()).unwrap();
    assert_eq!(receipt.generation(), Generation::new(2).unwrap());
    assert!(receipt.released_ports().is_empty());
    assert_eq!(receipt.handed_off_ports(), &[gen2.ports()[0]]);
    assert!(!gen2.run_dir().exists());
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn distinguishes_allocation_failure_from_test_failure() {
    let root = SyntheticRoot::new("alloc-vs-test");
    let cancel = CancellationToken::new();

    let missing_root = root.0.join("missing");
    let alloc_cfg = RunConfig::new(&missing_root, "alloc-err", env::current_exe().unwrap())
        .with_args(["--exact", "fixture_entrypoint", "--nocapture"]);
    let alloc_report = execute_run(&alloc_cfg, &cancel);
    assert_eq!(alloc_report.status(), RunStatus::AllocationFailed);
    assert_eq!(alloc_report.exit_code(), 2);
    assert_eq!(alloc_report.child_exit_code(), None);
    assert_eq!(alloc_report.error_kind(), Some(ErrorKind::InvalidRoot));
    assert!(!alloc_report.released());

    let port_cfg = RunConfig::new(&root.0, "port-err", env::current_exe().unwrap())
        .with_ports(MAX_PORTS_PER_LEASE + 1)
        .with_args(["--exact", "fixture_entrypoint", "--nocapture"]);
    let port_report = execute_run(&port_cfg, &cancel);
    assert_eq!(port_report.status(), RunStatus::AllocationFailed);
    assert_eq!(port_report.exit_code(), 2);
    assert_eq!(port_report.child_exit_code(), None);
    assert_eq!(port_report.error_kind(), Some(ErrorKind::PortLimitExceeded));
    assert!(!port_report.released());

    let pool = ResourcePool::open(&root.0).unwrap();
    let owner = OwnerId::new("test-fail").unwrap();
    let fail_report = run_in_pool(
        &pool,
        AllocationRequest::new(owner).with_ports(1),
        fixture_command("test-failure"),
        &ProcessPolicy::new(),
        &cancel,
    );
    assert_eq!(fail_report.status(), RunStatus::CommandFailed);
    assert_eq!(fail_report.exit_code(), 1);
    assert_eq!(fail_report.child_exit_code(), Some(7));
    assert_eq!(fail_report.error_kind(), None);
    assert_eq!(
        fail_report.descendant_state(),
        Some(DescendantState::AccountedFor)
    );
    assert_eq!(
        fail_report.termination_reason(),
        Some(TerminationReason::Exited)
    );
    assert!(fail_report.released());
    assert!(!fail_report.scratch_dir().unwrap().exists());
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn interrupting_one_run_reaps_descendants_and_preserves_other_consumer() {
    let root = SyntheticRoot::new("interrupt-isolated");
    let pool = Arc::new(ResourcePool::open(&root.0).unwrap());

    let coord_a = bind_coordinator();
    let coord_a_addr = coord_a.local_addr().unwrap().to_string();
    let coord_b = bind_coordinator();
    let coord_b_addr = coord_b.local_addr().unwrap().to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

    let pool_a = Arc::clone(&pool);
    let cancel_a_worker = cancel_a.clone();
    let thread_a = thread::spawn(move || {
        let mut cmd = fixture_command("hold-with-grandchild");
        cmd.env(FIXTURE_COORD_ADDR_ENV, coord_a_addr);
        run_in_pool(
            &pool_a,
            AllocationRequest::new(OwnerId::new("victim-a").unwrap()).with_ports(1),
            cmd,
            &ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(200))
                .with_reap_grace(Duration::from_millis(500)),
            &cancel_a_worker,
        )
    });

    let pool_b = Arc::clone(&pool);
    let cancel_b_worker = cancel_b.clone();
    let thread_b = thread::spawn(move || {
        let mut cmd = fixture_command("hold-with-grandchild");
        cmd.env(FIXTURE_COORD_ADDR_ENV, coord_b_addr);
        run_in_pool(
            &pool_b,
            AllocationRequest::new(OwnerId::new("survivor-b").unwrap()).with_ports(1),
            cmd,
            &ProcessPolicy::new()
                .with_grace_period(Duration::from_millis(200))
                .with_reap_grace(Duration::from_millis(500)),
            &cancel_b_worker,
        )
    });

    let (mut child_a, mut grandchild_a) = accept_pair(&coord_a);
    let (mut child_b, _grandchild_b) = accept_pair(&coord_b);

    cancel_a.cancel();
    let report_a = thread_a.join().unwrap();
    assert_eq!(report_a.status(), RunStatus::Interrupted);
    assert_eq!(report_a.exit_code(), 2);
    assert_eq!(
        report_a.termination_reason(),
        Some(TerminationReason::Cancelled)
    );
    assert_eq!(
        report_a.descendant_state(),
        Some(DescendantState::AccountedFor)
    );
    assert!(report_a.released());
    assert!(!report_a.scratch_dir().unwrap().exists());

    assert_stream_closed(&mut child_a, "child_a");
    assert_stream_closed(&mut grandchild_a, "grandchild_a");

    assert_eq!(pool.active_count(), 1);
    child_b.write_all(b"q").unwrap();
    let report_b = thread_b.join().unwrap();
    assert_eq!(report_b.status(), RunStatus::Passed);
    assert_eq!(report_b.exit_code(), 0);
    assert_eq!(report_b.child_exit_code(), Some(0));
    assert_eq!(
        report_b.descendant_state(),
        Some(DescendantState::AccountedFor)
    );
    assert!(report_b.released());
    assert!(!report_b.scratch_dir().unwrap().exists());
    assert_eq!(pool.active_count(), 0);

    // Repeat clean control immediately after interruption to verify zero leaked state.
    let repeat_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("post-interrupt-control").unwrap()).with_ports(2),
        fixture_command("verify-env-ok"),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(repeat_report.status(), RunStatus::Passed);
    assert_eq!(repeat_report.exit_code(), 0);
    assert!(repeat_report.released());
    assert_eq!(pool.active_count(), 0);
}

#[cfg(feature = "check")]
#[test]
fn cli_and_sdk_results_agree_on_pass_command_failure_and_allocation_failure() {
    let root = SyntheticRoot::new("cli-sdk-parity");
    let exe = env::current_exe().unwrap();
    let ruvek_bin = env!("CARGO_BIN_EXE_ruvek");

    let pool = ResourcePool::open(&root.0).unwrap();
    let sdk_pass = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("parity-pass").unwrap()).with_ports(2),
        fixture_command("verify-env-ok"),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    let cli_pass = Command::new(ruvek_bin)
        .args([
            "sandbox",
            "run",
            "--root",
            root.0.to_str().unwrap(),
            "--owner",
            "parity-pass",
            "--ports",
            "2",
            "--json",
            "--",
            exe.to_str().unwrap(),
            "--exact",
            "fixture_entrypoint",
            "--nocapture",
        ])
        .env(FIXTURE_MODE_ENV, "verify-env-ok")
        .output()
        .unwrap();
    assert_eq!(
        cli_pass.status.code(),
        Some(i32::from(sdk_pass.exit_code()))
    );
    let cli_pass_json = String::from_utf8(cli_pass.stdout).unwrap();
    assert!(
        cli_pass_json.contains("\"schema_version\":1"),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"status\":\"passed\""),
        "{cli_pass_json}"
    );
    assert!(cli_pass_json.contains("\"exit_code\":0"), "{cli_pass_json}");
    assert!(
        cli_pass_json.contains("\"owner\":\"parity-pass\""),
        "{cli_pass_json}"
    );
    assert!(cli_pass_json.contains("\"lease_id\":1"), "{cli_pass_json}");
    assert!(
        cli_pass_json.contains("\"generation\":1"),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"isolation\":\"non_hermetic_local_resources\""),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"child_exit_code\":0"),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"descendant_state\":\"accounted_for\""),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"termination_reason\":\"exited\""),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"released\":true"),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"error_kind\":null"),
        "{cli_pass_json}"
    );

    let sdk_fail = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("parity-fail").unwrap()).with_ports(1),
        fixture_command("test-failure"),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    let cli_fail = Command::new(ruvek_bin)
        .args([
            "sandbox",
            "run",
            "--root",
            root.0.to_str().unwrap(),
            "--owner",
            "parity-fail",
            "--ports",
            "1",
            "--json",
            "--",
            exe.to_str().unwrap(),
            "--exact",
            "fixture_entrypoint",
            "--nocapture",
        ])
        .env(FIXTURE_MODE_ENV, "test-failure")
        .output()
        .unwrap();
    assert_eq!(
        cli_fail.status.code(),
        Some(i32::from(sdk_fail.exit_code()))
    );
    assert_eq!(cli_fail.status.code(), Some(1));
    let cli_fail_json = String::from_utf8(cli_fail.stdout).unwrap();
    assert!(
        cli_fail_json.contains("\"status\":\"command_failed\""),
        "{cli_fail_json}"
    );
    assert!(cli_fail_json.contains("\"exit_code\":1"), "{cli_fail_json}");
    assert!(cli_fail_json.contains("\"lease_id\":1"), "{cli_fail_json}");
    assert!(
        cli_fail_json.contains("\"child_exit_code\":7"),
        "{cli_fail_json}"
    );
    assert!(
        cli_fail_json.contains("\"termination_reason\":\"exited\""),
        "{cli_fail_json}"
    );
    assert!(
        cli_fail_json.contains("\"released\":true"),
        "{cli_fail_json}"
    );
    assert!(
        cli_fail_json.contains("\"error_kind\":null"),
        "{cli_fail_json}"
    );

    let missing_root = root.0.join("no-such-root");
    let sdk_alloc = execute_run(
        &RunConfig::new(&missing_root, "parity-alloc", &exe).with_args([
            "--exact",
            "fixture_entrypoint",
            "--nocapture",
        ]),
        &CancellationToken::new(),
    );
    let cli_alloc = Command::new(ruvek_bin)
        .args([
            "sandbox",
            "run",
            "--root",
            missing_root.to_str().unwrap(),
            "--owner",
            "parity-alloc",
            "--json",
            "--",
            exe.to_str().unwrap(),
            "--exact",
            "fixture_entrypoint",
            "--nocapture",
        ])
        .env(FIXTURE_MODE_ENV, "verify-env-ok")
        .output()
        .unwrap();
    assert_eq!(
        cli_alloc.status.code(),
        Some(i32::from(sdk_alloc.exit_code()))
    );
    assert_eq!(cli_alloc.status.code(), Some(2));
    let cli_alloc_json = String::from_utf8(cli_alloc.stdout).unwrap();
    assert!(
        cli_alloc_json.contains("\"lease_id\":null"),
        "{cli_alloc_json}"
    );
    assert!(
        cli_alloc_json.contains("\"termination_reason\":null"),
        "{cli_alloc_json}"
    );
    assert_eq!(sdk_alloc.to_json(), cli_alloc_json.trim());
}

#[test]
fn recovery_and_handoff_port_are_blocked_during_active_loopback_barrier_and_require_tree_proof() {
    let root = SyntheticRoot::new("loopback-supervision-guards");
    let pool = Arc::new(ResourcePool::open(&root.0).unwrap());

    let lease = pool
        .allocate(AllocationRequest::new(OwnerId::new("supervised-port").unwrap()).with_ports(1))
        .unwrap();
    let token = lease.token().clone();
    let port = lease.ports()[0];

    // Run A completes cleanly -> mints `proof_a` and a terminal `stale_recovery_a`.
    let (outcome_a, proof_a) = pool
        .supervise_lease(
            &token,
            fixture_command("verify-env-ok"),
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(outcome_a.exit_code(), Some(0));
    assert!(proof_a.is_complete());
    let stale_recovery_a = pool.lease_recovery(&token).unwrap();

    // Run B in the SAME generation blocks at the synthetic loopback barrier (`Running` state).
    let coord = bind_coordinator();
    let coord_addr = coord.local_addr().unwrap().to_string();

    let pool_worker = Arc::clone(&pool);
    let token_worker = token.clone();
    let worker = thread::spawn(move || {
        let mut cmd = fixture_command("overlap-barrier");
        cmd.env(FIXTURE_COORD_ADDR_ENV, coord_addr);
        pool_worker.supervise_lease(
            &token_worker,
            cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
    });

    // Wait until Run B's child has bound/exercised resources and reached the barrier.
    let (mut child_stream, _) = accept_with_deadline(&coord, ACCEPT_DEADLINE).unwrap();
    child_stream.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    let mut ready = [0_u8; 1];
    child_stream.read_exact(&mut ready).unwrap();
    assert_eq!(ready[0], b'r');

    // DURING THE BARRIER (`Running`): `lease_recovery`, `recover_after_external_collection`,
    // `retry_cleanup`, `release_with_proof(&proof_a)`, `handoff_port`, `handoff`, and `release`
    // MUST all fail closed without touching the active reservation.
    assert!(matches!(
        pool.lease_recovery(&token),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(matches!(
        stale_recovery_a.recover_after_external_collection_in(&pool),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(matches!(
        stale_recovery_a.retry_cleanup_in(&pool),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(matches!(
        pool.release_with_proof(&proof_a),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(matches!(
        pool.handoff_port(&token, 0),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(pool.is_port_held(&token, 0).unwrap());
    assert!(matches!(
        pool.handoff(&token, OwnerId::new("intruder").unwrap()),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(matches!(
        pool.release(&token),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert_eq!(pool.active_count(), 1);
    assert!(lease.scratch_dir().is_dir());

    // Release the loopback barrier so Run B exits cleanly and produces `proof_b`.
    child_stream.write_all(b"q").unwrap();
    let (outcome_b, proof_b) = worker.join().unwrap().unwrap();
    assert_eq!(outcome_b.exit_code(), Some(0));
    assert!(proof_b.is_complete());
    assert_ne!(proof_a.execution_id(), proof_b.execution_id());

    // `proof_a` from Run A still cannot release Run B in the same generation.
    assert_eq!(
        pool.release_with_proof(&proof_a).unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );

    // `proof_b` releases the lease and frees the bound loopback port cleanly.
    let receipt_b = pool.release_with_proof(&proof_b).unwrap();
    assert_eq!(receipt_b.released_ports(), &[port]);
    assert_eq!(pool.active_count(), 0);
    let rebound = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    assert!(
        rebound.is_ok(),
        "port {port} must be free after proof_b release"
    );
    drop(rebound);

    // Uncontained execution cannot bypass tree proof via `recover_after_external_collection`.
    let uncontained_lease = pool
        .allocate(AllocationRequest::new(
            OwnerId::new("uncontained-run").unwrap(),
        ))
        .unwrap();
    let (_, incomplete_proof) = pool
        .supervise_lease(
            uncontained_lease.token(),
            fixture_command("verify-env-ok"),
            &ruvek::build::process::ProcessPolicy::new()
                .with_containment(ruvek::build::process::ContainmentMode::Uncontained),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(!incomplete_proof.is_complete());
    let uncontained_recovery = pool.lease_recovery(uncontained_lease.token()).unwrap();
    assert!(!uncontained_recovery.tree_contained());
    assert_eq!(
        uncontained_recovery
            .recover_after_external_collection_in(&pool)
            .unwrap_err()
            .kind(),
        ErrorKind::ReleaseBlocked
    );
    assert_eq!(pool.active_count(), 1);

    // Clean post-failure control run on the same pool succeeds without interference.
    let control = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("post-guard-control").unwrap()).with_ports(1),
        fixture_command("verify-env-ok"),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(control.status(), RunStatus::Passed);
    assert!(control.released());
    assert_eq!(pool.active_count(), 1);
}

#[cfg(all(unix, feature = "check"))]
#[test]
fn cli_sigint_cancels_reaps_descendants_and_releases_resources() {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGINT: i32 = 2;

    let root = SyntheticRoot::new("cli-sigint");
    let coord = bind_coordinator();
    let coord_addr = coord.local_addr().unwrap().to_string();
    let exe = env::current_exe().unwrap();
    let ruvek_bin = env!("CARGO_BIN_EXE_ruvek");

    let child = Command::new(ruvek_bin)
        .args([
            "sandbox",
            "run",
            "--root",
            root.0.to_str().unwrap(),
            "--owner",
            "cli-sigint",
            "--ports",
            "1",
            "--json",
            "--",
            exe.to_str().unwrap(),
            "--exact",
            "fixture_entrypoint",
            "--nocapture",
        ])
        .env(FIXTURE_MODE_ENV, "hold-with-grandchild")
        .env(FIXTURE_COORD_ADDR_ENV, &coord_addr)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let (mut child_stream, mut grandchild_stream) = accept_pair(&coord);

    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY: `pid` is the live `ruvek` child process spawned above.
    assert_eq!(unsafe { kill(pid, SIGINT) }, 0);

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"status\":\"interrupted\""), "{json}");
    assert!(
        json.contains("\"termination_reason\":\"cancelled\""),
        "{json}"
    );
    assert!(
        json.contains("\"descendant_state\":\"accounted_for\""),
        "{json}"
    );
    assert!(json.contains("\"released\":true"), "{json}");

    assert_stream_closed(&mut child_stream, "cli_child");
    assert_stream_closed(&mut grandchild_stream, "cli_grandchild");

    let remaining = fs::read_dir(root.0.join("runs")).unwrap().count();
    assert_eq!(remaining, 0);
}
