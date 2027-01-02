// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `ruvek::sandbox::resources` covering concurrent consumers,
//! stale-owner rejection, allocation vs test failure, isolated interruption, and
//! CLI/SDK parity using only loopback sockets and synthetic local directories.

#![cfg(feature = "sandbox")]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ruvek::build::process::{CancellationToken, DescendantState, ProcessPolicy};
use ruvek::sandbox::resources::{
    AllocationRequest, ENV_GENERATION, ENV_ISOLATION, ENV_OWNER, ENV_PORTS, ENV_SCRATCH_DIR,
    ENV_TARGET_DIR, ErrorKind, Generation, IsolationNotice, MAX_PORTS_PER_LEASE, OwnerId,
    ResourceError, ResourcePool, RunConfig, RunStatus, execute_run, run_in_pool,
};

const FIXTURE_MODE_ENV: &str = "RUVEK_SANDBOX_RES_FIXTURE_MODE";
const FIXTURE_COORD_ADDR_ENV: &str = "RUVEK_SANDBOX_RES_COORD_ADDR";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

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
        "verify-env-ok" => {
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
            let read_back =
                fs::read_to_string(PathBuf::from(&scratch).join("marker.txt")).unwrap_or_default();
            if read_back != marker {
                return 19;
            }
            let _ = writeln!(io::stdout(), "ok:{owner}:{generation}:{ports}");
            0
        }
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

fn bind_coordinator() -> TcpListener {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(addr).unwrap();
    listener.set_nonblocking(false).unwrap();
    listener
}

#[test]
fn two_independent_consumers_run_concurrently_without_sharing_resources() {
    let root = SyntheticRoot::new("concurrent-consumers");
    let pool = Arc::new(ResourcePool::open(&root.0).unwrap());
    let barrier = Arc::new(Barrier::new(2));

    let handles: Vec<_> = ["consumer-alpha", "consumer-beta"]
        .into_iter()
        .map(|name| {
            let pool = Arc::clone(&pool);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let owner = OwnerId::new(name).unwrap();
                let lease = pool
                    .allocate(AllocationRequest::new(owner).with_ports(2))
                    .unwrap();

                // Synchronize while both consumers hold active resources simultaneously.
                barrier.wait();

                let mut cmd = fixture_command("verify-env-ok");
                ruvek::sandbox::resources::apply_lease_env(&mut cmd, &lease);
                let outcome = ruvek::build::process::run_supervised(
                    cmd,
                    &ProcessPolicy::new(),
                    &CancellationToken::new(),
                )
                .unwrap();
                assert!(outcome.is_success(), "stderr: {:?}", outcome.stderr());

                // Hold until both finishes so neither reuses the other's ports or dirs.
                barrier.wait();

                let scratch = lease.scratch_dir().to_path_buf();
                let target = lease.target_dir().to_path_buf();
                let ports = lease.ports().to_vec();
                let receipt = pool
                    .release_after_supervised(lease.token(), &outcome)
                    .unwrap();
                assert!(!receipt.removed_dir().exists());
                (scratch, target, ports)
            })
        })
        .collect();

    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.join().unwrap());
    }
    let (scratch_a, target_a, ports_a) = &results[0];
    let (scratch_b, target_b, ports_b) = &results[1];

    assert_ne!(scratch_a, scratch_b);
    assert_ne!(target_a, target_b);
    assert_ne!(scratch_a, target_a);
    assert_ne!(scratch_b, target_b);

    let all_ports: BTreeSet<u16> = ports_a.iter().chain(ports_b.iter()).copied().collect();
    assert_eq!(
        all_ports.len(),
        4,
        "concurrent consumers must receive 4 distinct loopback ports"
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

    // Stale owner cannot release, hand off, or take ports from generation 2.
    assert!(matches!(
        pool.release(&stale_token),
        Err(ResourceError::StaleOwner { .. })
    ));
    assert!(matches!(
        pool.handoff_port(&stale_token, 0),
        Err(ResourceError::StaleOwner { .. })
    ));

    // Generation 2's directories and loopback listener remain completely intact.
    let marker = gen2.scratch_dir().join("gen2.txt");
    fs::write(&marker, "owned-by-gen2").unwrap();
    assert_eq!(fs::read_to_string(&marker).unwrap(), "owned-by-gen2");

    let port_handoff = pool.handoff_port(gen2.token(), 0).unwrap().unwrap();
    assert_eq!(port_handoff.owner(), &owner_new);
    assert_eq!(port_handoff.generation(), Generation::new(2).unwrap());
    let listener = port_handoff.into_listener();
    let _probe = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _ = listener.accept().unwrap();

    let receipt = pool.release(gen2.token()).unwrap();
    assert_eq!(receipt.generation(), Generation::new(2).unwrap());
    assert!(!gen2.run_dir().exists());
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn distinguishes_allocation_failure_from_test_failure() {
    let root = SyntheticRoot::new("alloc-vs-test");
    let cancel = CancellationToken::new();

    // 1. Allocation failure (missing root) -> AllocationFailed, exit_code 2, no child exit code.
    let missing_root = root.0.join("missing");
    let alloc_cfg = RunConfig::new(&missing_root, "alloc-err", env::current_exe().unwrap())
        .with_args(["--exact", "fixture_entrypoint", "--nocapture"]);
    let alloc_report = execute_run(&alloc_cfg, &cancel);
    assert_eq!(alloc_report.status(), RunStatus::AllocationFailed);
    assert_eq!(alloc_report.exit_code(), 2);
    assert_eq!(alloc_report.child_exit_code(), None);
    assert_eq!(alloc_report.error_kind(), Some(ErrorKind::InvalidRoot));
    assert!(!alloc_report.released());

    // 2. Allocation failure (excessive ports) -> AllocationFailed, exit_code 2.
    let port_cfg = RunConfig::new(&root.0, "port-err", env::current_exe().unwrap())
        .with_ports(MAX_PORTS_PER_LEASE + 1)
        .with_args(["--exact", "fixture_entrypoint", "--nocapture"]);
    let port_report = execute_run(&port_cfg, &cancel);
    assert_eq!(port_report.status(), RunStatus::AllocationFailed);
    assert_eq!(port_report.exit_code(), 2);
    assert_eq!(port_report.child_exit_code(), None);
    assert_eq!(port_report.error_kind(), Some(ErrorKind::PortLimitExceeded));
    assert!(!port_report.released());

    // 3. Test/command failure -> CommandFailed, exit_code 1, child_exit_code Some(7), clean release.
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

    // Wait for both child+grandchild pairs to connect on loopback.
    let accept_pair = |listener: &TcpListener| -> (TcpStream, TcpStream) {
        let mut child_stream = None;
        let mut grandchild_stream = None;
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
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
    };

    let (mut child_a, mut grandchild_a) = accept_pair(&coord_a);
    let (mut child_b, _grandchild_b) = accept_pair(&coord_b);

    // Interrupt only run A.
    cancel_a.cancel();
    let report_a = thread_a.join().unwrap();
    assert_eq!(report_a.status(), RunStatus::Interrupted);
    assert_eq!(report_a.exit_code(), 2);
    assert_eq!(
        report_a.descendant_state(),
        Some(DescendantState::AccountedFor)
    );
    assert!(report_a.released());
    assert!(!report_a.scratch_dir().unwrap().exists());

    // Confirm run A's child and grandchild sockets closed (processes reaped).
    let mut eof = [0_u8; 1];
    assert_eq!(child_a.read(&mut eof).unwrap_or(0), 0);
    assert_eq!(grandchild_a.read(&mut eof).unwrap_or(0), 0);

    // Run B must still be alive with its own lease active; now release it cleanly.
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

    // 1. Passing run parity.
    let mut sdk_cmd = fixture_command("verify-env-ok");
    let pool = ResourcePool::open(&root.0).unwrap();
    let sdk_pass = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("parity-pass").unwrap()).with_ports(2),
        sdk_cmd,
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
        cli_pass_json.contains("\"released\":true"),
        "{cli_pass_json}"
    );
    assert!(
        cli_pass_json.contains("\"error_kind\":null"),
        "{cli_pass_json}"
    );

    // 2. Command failure parity (distinguished from allocation failure).
    sdk_cmd = fixture_command("test-failure");
    let sdk_fail = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("parity-fail").unwrap()).with_ports(1),
        sdk_cmd,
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
    assert!(
        cli_fail_json.contains("\"child_exit_code\":7"),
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

    // 3. Allocation failure parity (missing root -> exit 2, error_kind: invalid_root).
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
        cli_alloc_json.contains("\"status\":\"allocation_failed\""),
        "{cli_alloc_json}"
    );
    assert!(
        cli_alloc_json.contains("\"exit_code\":2"),
        "{cli_alloc_json}"
    );
    assert!(
        cli_alloc_json.contains("\"child_exit_code\":null"),
        "{cli_alloc_json}"
    );
    assert!(
        cli_alloc_json.contains("\"released\":false"),
        "{cli_alloc_json}"
    );
    assert!(
        cli_alloc_json.contains("\"error_kind\":\"invalid_root\""),
        "{cli_alloc_json}"
    );
    assert_eq!(sdk_alloc.to_json(), cli_alloc_json.trim());
}
