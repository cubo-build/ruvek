// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use crate::build::process::{CancellationToken, ContainmentMode, DescendantState, ProcessPolicy};

use super::runner::run_in_pool_with;
use super::*;

struct SyntheticRoot(PathBuf);

impl SyntheticRoot {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = base.join(format!(
                "ruvek-sandbox-unit-{label}-{}-{}",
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

#[test]
fn owner_validation_rejects_empty_traversal_and_invalid_chars() {
    assert!(OwnerId::new("worker-1_a.b").is_ok());
    assert!(matches!(
        OwnerId::new(""),
        Err(ResourceError::InvalidOwner { .. })
    ));
    assert!(matches!(
        OwnerId::new(".."),
        Err(ResourceError::InvalidOwner { .. })
    ));
    assert!(matches!(
        OwnerId::new("a..b"),
        Err(ResourceError::InvalidOwner { .. })
    ));
    assert!(matches!(
        OwnerId::new("a/b"),
        Err(ResourceError::InvalidOwner { .. })
    ));
    assert!(matches!(
        OwnerId::new("a".repeat(MAX_OWNER_LEN + 1)),
        Err(ResourceError::InvalidOwner { .. })
    ));
}

#[test]
fn pool_rejects_missing_and_non_directory_roots() {
    let temp = SyntheticRoot::new("bad-root");
    let missing = temp.0.join("does-not-exist");
    assert!(matches!(
        ResourcePool::open(&missing),
        Err(ResourceError::InvalidRoot { .. })
    ));

    let file_path = temp.0.join("plain-file");
    fs::write(&file_path, "not a dir").unwrap();
    assert!(matches!(
        ResourcePool::open(&file_path),
        Err(ResourceError::InvalidRoot { .. })
    ));

    #[cfg(unix)]
    {
        let link_path = temp.0.join("root-link");
        let real_dir = temp.0.join("real-dir");
        fs::create_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_path).unwrap();
        assert!(matches!(
            ResourcePool::open(&link_path),
            Err(ResourceError::InvalidRoot { .. })
        ));
    }
}

#[test]
fn concurrent_pool_open_on_same_root_does_not_race_on_runs_dir() {
    let temp = SyntheticRoot::new("concurrent-open");
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let root = temp.0.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                ResourcePool::open(&root).unwrap().pool_id()
            })
        })
        .collect();

    let mut ids = Vec::new();
    for handle in handles {
        ids.push(handle.join().unwrap());
    }
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 8);
}

#[test]
fn allocate_creates_private_dirs_metadata_and_loopback_ports_and_releases_cleanly() {
    let temp = SyntheticRoot::new("alloc-release");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner = OwnerId::new("unit-owner").unwrap();

    let lease = pool
        .allocate(AllocationRequest::new(owner).with_ports(2))
        .unwrap();
    assert_eq!(lease.pool_id(), pool.pool_id());
    assert_eq!(lease.generation(), Generation::INITIAL);
    assert_eq!(
        lease.isolation(),
        IsolationNotice::NonHermeticLocalResources
    );
    assert!(lease.scratch_dir().is_dir());
    assert!(lease.target_dir().is_dir());
    assert_ne!(lease.scratch_dir(), lease.target_dir());
    assert_eq!(lease.ports().len(), 2);
    assert_ne!(lease.ports()[0], lease.ports()[1]);
    assert_ne!(lease.ports()[0], 0);
    assert_ne!(lease.ports()[1], 0);

    let meta = fs::read_to_string(lease.run_dir().join("lease.meta")).unwrap();
    assert!(meta.contains(&format!("pool_id={}", pool.pool_id().get())));
    assert!(meta.contains("owner=unit-owner"));
    assert!(meta.contains("generation=1"));
    assert!(meta.contains("isolation=non_hermetic_local_resources"));
    assert_eq!(pool.active_count(), 1);

    // Idle lease (no child ever launched) may be released directly.
    let receipt = pool.release(lease.token()).unwrap();
    assert_eq!(receipt.pool_id(), pool.pool_id());
    assert_eq!(receipt.lease_id(), lease.lease_id());
    assert_eq!(receipt.generation(), Generation::INITIAL);
    assert_eq!(receipt.released_ports(), lease.ports());
    assert!(receipt.handed_off_ports().is_empty());
    assert!(!lease.run_dir().exists());
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn tokens_are_isolated_across_pools_even_with_identical_owner_and_root() {
    let temp = SyntheticRoot::new("pool-isolation");
    let pool_a = ResourcePool::open(&temp.0).unwrap();
    let pool_b = ResourcePool::open(&temp.0).unwrap();
    assert_ne!(pool_a.pool_id(), pool_b.pool_id());

    let same_owner = OwnerId::new("identical-owner").unwrap();
    let lease_a = pool_a
        .allocate(AllocationRequest::new(same_owner.clone()).with_ports(1))
        .unwrap();
    let lease_b = pool_b
        .allocate(AllocationRequest::new(same_owner.clone()).with_ports(1))
        .unwrap();
    assert_eq!(lease_a.lease_id(), lease_b.lease_id());
    assert_eq!(lease_a.generation(), lease_b.generation());
    assert_ne!(lease_a.run_dir(), lease_b.run_dir());

    assert!(matches!(
        pool_b.inspect(lease_a.token()),
        Err(ResourceError::ForeignPool { expected_pool, actual_pool, .. })
            if expected_pool == pool_b.pool_id() && actual_pool == pool_a.pool_id()
    ));
    assert!(matches!(
        pool_b.handoff(lease_a.token(), OwnerId::new("other").unwrap()),
        Err(ResourceError::ForeignPool { .. })
    ));
    assert!(matches!(
        pool_b.handoff_port(lease_a.token(), 0),
        Err(ResourceError::ForeignPool { .. })
    ));
    assert!(matches!(
        pool_b.release(lease_a.token()),
        Err(ResourceError::ForeignPool { .. })
    ));

    assert_eq!(pool_b.active_count(), 1);
    assert!(lease_b.run_dir().is_dir());

    pool_a.release(lease_a.token()).unwrap();
    pool_b.release(lease_b.token()).unwrap();
}

#[test]
fn stale_owner_cannot_inspect_handoff_or_release_after_handoff() {
    let temp = SyntheticRoot::new("stale-owner");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner_a = OwnerId::new("owner-a").unwrap();
    let owner_b = OwnerId::new("owner-b").unwrap();

    let lease_a = pool
        .allocate(AllocationRequest::new(owner_a.clone()).with_ports(1))
        .unwrap();
    let stale_token = lease_a.token().clone();

    let lease_b = pool.handoff(&stale_token, owner_b.clone()).unwrap();
    assert_eq!(lease_b.lease_id(), lease_a.lease_id());
    assert_eq!(lease_b.owner(), &owner_b);
    assert_eq!(lease_b.generation(), Generation::new(2).unwrap());

    assert!(matches!(
        pool.release(&stale_token),
        Err(ResourceError::StaleOwner {
            expected_generation,
            actual_generation,
            ..
        }) if expected_generation == Generation::new(2).unwrap()
            && actual_generation == Generation::INITIAL
    ));
    assert!(matches!(
        pool.inspect(&stale_token),
        Err(ResourceError::StaleOwner { .. })
    ));
    assert!(matches!(
        pool.handoff(&stale_token, owner_a),
        Err(ResourceError::StaleOwner { .. })
    ));
    assert!(lease_b.scratch_dir().is_dir());
    assert_eq!(pool.active_count(), 1);

    pool.release(lease_b.token()).unwrap();
    assert!(!lease_b.run_dir().exists());
    assert!(matches!(
        pool.release(lease_b.token()),
        Err(ResourceError::UnknownLease { .. })
    ));
}

#[test]
fn taken_listener_preserves_slot_indices_blocks_handoff_and_avoids_false_release() {
    let temp = SyntheticRoot::new("port-handoff");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner = OwnerId::new("port-owner").unwrap();

    let lease = pool
        .allocate(AllocationRequest::new(owner).with_ports(2))
        .unwrap();
    let port0 = lease.ports()[0];
    let port1 = lease.ports()[1];
    assert!(pool.is_port_held(lease.token(), 0).unwrap());
    assert!(pool.is_port_held(lease.token(), 1).unwrap());

    let handoff = pool.handoff_port(lease.token(), 0).unwrap().unwrap();
    assert_eq!(handoff.port(), port0);
    assert!(handoff.socket_addr().ip().is_loopback());
    assert!(!pool.is_port_held(lease.token(), 0).unwrap());
    assert!(pool.is_port_held(lease.token(), 1).unwrap());
    assert!(pool.handoff_port(lease.token(), 0).unwrap().is_none());

    let inspected = pool.inspect(lease.token()).unwrap();
    assert_eq!(inspected.ports(), &[port0, port1]);
    assert_eq!(
        inspected.port_states(),
        &[
            PortLeaseState::HandedOff(port0),
            PortLeaseState::Held(port1),
        ]
    );

    assert!(matches!(
        pool.handoff(lease.token(), OwnerId::new("next-gen").unwrap()),
        Err(ResourceError::PortAlreadyHandedOff { port, .. }) if port == port0
    ));

    let listener = handoff.into_listener();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).unwrap();
    let (_accepted, peer) = listener.accept().unwrap();
    assert!(peer.ip().is_loopback());

    let receipt = pool.release(lease.token()).unwrap();
    assert_eq!(receipt.released_ports(), &[port1]);
    assert_eq!(receipt.handed_off_ports(), &[port0]);
}

#[test]
fn port_limit_exceeded_fails_closed_without_creating_dirs() {
    let temp = SyntheticRoot::new("port-limit");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner = OwnerId::new("too-many-ports").unwrap();

    let err = pool
        .allocate(AllocationRequest::new(owner).with_ports(MAX_PORTS_PER_LEASE + 1))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PortLimitExceeded);
    assert_eq!(err.exit_code(), 2);
    assert_eq!(pool.active_count(), 0);
    let runs_entries = fs::read_dir(pool.root().join("runs")).unwrap().count();
    assert_eq!(runs_entries, 0);
}

#[test]
fn direct_token_release_and_childless_cancel_are_blocked_when_awaiting_proof() {
    let temp = SyntheticRoot::new("awaiting-proof-gate");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let lease_1 = pool
        .allocate(AllocationRequest::new(OwnerId::new("uncontained-1").unwrap()).with_ports(1))
        .unwrap();
    let lease_2 = pool
        .allocate(AllocationRequest::new(OwnerId::new("clean-2").unwrap()))
        .unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut cmd_1 = Command::new(&exe);
    cmd_1.arg("--list");
    let (_, incomplete_proof) = pool
        .supervise_lease(
            lease_1.token(),
            cmd_1,
            &ProcessPolicy::new().with_containment(ContainmentMode::Uncontained),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(!incomplete_proof.is_complete());

    // Incomplete proof, direct token release, generation handoff, and childless pre-cancelled
    // re-supervision must all fail closed on lease_1.
    assert_eq!(
        pool.release_with_proof(&incomplete_proof)
            .unwrap_err()
            .kind(),
        ErrorKind::ReleaseBlocked
    );
    assert_eq!(
        pool.release(lease_1.token()).unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );
    assert_eq!(
        pool.handoff(lease_1.token(), OwnerId::new("next").unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::ReleaseBlocked
    );

    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let mut dummy_cmd = Command::new(&exe);
    dummy_cmd.arg("--list");
    assert_eq!(
        pool.supervise_lease(
            lease_1.token(),
            dummy_cmd,
            &ProcessPolicy::new(),
            &pre_cancelled,
        )
        .unwrap_err()
        .kind(),
        ErrorKind::ReleaseBlocked
    );

    // A complete proof from lease_2 only releases lease_2 and leaves lease_1 untouched.
    let mut cmd_2 = Command::new(&exe);
    cmd_2.arg("--list");
    let (_, proof_2) = pool
        .supervise_lease(
            lease_2.token(),
            cmd_2,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(proof_2.is_complete());
    pool.release_with_proof(&proof_2).unwrap();

    assert_eq!(pool.active_count(), 1);
    assert!(lease_1.run_dir().is_dir());
}

#[test]
fn execute_run_retains_pool_sockets_and_lock_in_cleanup_incomplete() {
    let temp = SyntheticRoot::new("retain-incomplete");
    let exe = std::env::current_exe().unwrap();

    let cfg = RunConfig::new(&temp.0, "retained-owner", &exe)
        .with_ports(1)
        .with_args(["--list"])
        .with_policy(ProcessPolicy::new().with_containment(ContainmentMode::Uncontained));

    let report = execute_run(&cfg, &CancellationToken::new());
    assert_eq!(report.status(), RunStatus::CleanupIncomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(!report.released());
    let recovery = report.recovery().expect("recovery handle retained");
    assert!(recovery.holds_pool());
    assert!(recovery.run_dir().is_dir());

    // Bound loopback socket must still be held open by the retained pool while `report` lives.
    let port = report.ports()[0];
    let rebind = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    assert!(
        rebind.is_err(),
        "port {port} must remain bound while CleanupIncomplete report retains the pool"
    );
}

#[test]
fn distinguishes_missing_path_and_non_executable_pre_spawn_from_post_spawn() {
    let temp = SyntheticRoot::new("pre-vs-post-spawn");
    let pool = ResourcePool::open(&temp.0).unwrap();

    // 1. Bare program missing from PATH -> pre-spawn AllocationFailed, 0 active leases.
    let missing_in_path = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("missing-path").unwrap()).with_ports(1),
        Command::new("ruvek-nonexistent-program-xyz-99999"),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(missing_in_path.status(), RunStatus::AllocationFailed);
    assert_eq!(missing_in_path.exit_code(), 2);
    assert_eq!(missing_in_path.error_kind(), Some(ErrorKind::SpawnFailed));
    assert!(missing_in_path.recovery().is_none());
    assert_eq!(pool.active_count(), 0);

    // 2. Non-existent explicit path -> pre-spawn AllocationFailed, 0 active leases.
    let missing_explicit = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("missing-explicit").unwrap()).with_ports(1),
        Command::new(temp.0.join("no-such-binary")),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(missing_explicit.status(), RunStatus::AllocationFailed);
    assert_eq!(missing_explicit.error_kind(), Some(ErrorKind::SpawnFailed));
    assert_eq!(pool.active_count(), 0);

    // 3. Non-executable file on Unix -> pre-spawn AllocationFailed, 0 active leases.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let non_exec = temp.0.join("not-executable");
        fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        let perm_report = run_in_pool(
            &pool,
            AllocationRequest::new(OwnerId::new("no-exec-perm").unwrap()).with_ports(1),
            Command::new(&non_exec),
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        );
        assert_eq!(perm_report.status(), RunStatus::AllocationFailed);
        assert_eq!(perm_report.error_kind(), Some(ErrorKind::SpawnFailed));
        assert_eq!(pool.active_count(), 0);
    }

    // 4. Post-spawn error (after valid executable resolved) -> CleanupIncomplete, lease + socket retained.
    let exe = std::env::current_exe().unwrap();
    let post_report = run_in_pool_with(
        &pool,
        None,
        AllocationRequest::new(OwnerId::new("post-spawn").unwrap()).with_ports(1),
        Command::new(&exe),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
        |_cmd, _policy, _cancel| Err(io::Error::other("simulated post-spawn wait failure")),
    );
    assert_eq!(post_report.status(), RunStatus::CleanupIncomplete);
    assert_eq!(post_report.exit_code(), 2);
    assert_eq!(post_report.error_kind(), Some(ErrorKind::SpawnFailed));
    assert_eq!(
        post_report.descendant_state(),
        Some(DescendantState::Unknown)
    );
    assert!(!post_report.released());
    assert_eq!(pool.active_count(), 1);
    assert!(post_report.scratch_dir().unwrap().is_dir());

    let port = post_report.ports()[0];
    let rebind = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    assert!(
        rebind.is_err(),
        "port {port} must remain bound after post-spawn error without termination proof"
    );
}

#[test]
fn shared_root_orphan_recovery_requires_bound_proof_with_pid_and_unlocked_lease() {
    let temp = SyntheticRoot::new("shared-recovery");
    let exe = std::env::current_exe().unwrap();

    let pool_a = ResourcePool::open(&temp.0).unwrap();
    let pool_b = ResourcePool::open(&temp.0).unwrap();

    let lease_a = pool_a
        .allocate(AllocationRequest::new(OwnerId::new("owner-a").unwrap()).with_ports(1))
        .unwrap();

    // Supervise a real child bound to lease_a so we obtain a genuine ExecutionProof with a PID.
    let mut cmd_a = Command::new(&exe);
    cmd_a.arg("--list");
    let (_, proof_a) = pool_a
        .supervise_lease(
            lease_a.token(),
            cmd_a,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(proof_a.is_complete());
    assert!(proof_a.pid().is_some());

    // Also mint a childless pre-cancelled proof on a separate lease to verify it is rejected for orphan recovery.
    let lease_cancel = pool_a
        .allocate(AllocationRequest::new(OwnerId::new("pre-cancel").unwrap()))
        .unwrap();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let mut cmd_c = Command::new(&exe);
    cmd_c.arg("--list");
    let (_, childless_proof) = pool_a
        .supervise_lease(
            lease_cancel.token(),
            cmd_c,
            &ProcessPolicy::new(),
            &cancelled,
        )
        .unwrap();
    assert!(childless_proof.pid().is_none());

    // While pool_a is still alive and holds `lease.lock`, pool_b CANNOT remove lease_a's directory.
    assert!(matches!(
        pool_b.recover_orphaned_run(&proof_a),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(lease_a.run_dir().is_dir());

    // Drop pool_a without releasing (simulating crash leaving orphan run directories on disk).
    let orphan_dir = lease_a.run_dir().to_path_buf();
    drop(pool_a);
    assert!(orphan_dir.is_dir());

    // Childless pre-cancelled proof is still refused for orphan recovery.
    assert!(matches!(
        pool_b.recover_orphaned_run(&childless_proof),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));

    // Bound execution proof with real PID recovers the unlocked orphan directory cleanly.
    let recovered = pool_b.recover_orphaned_run(&proof_a).unwrap();
    assert_eq!(recovered, orphan_dir);
    assert!(!orphan_dir.exists());
}
