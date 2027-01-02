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
fn execute_run_retains_pool_beyond_report_drop_and_recovers_after_error() {
    let temp = SyntheticRoot::new("retain-beyond-report");
    let exe = std::env::current_exe().unwrap();

    let cfg = RunConfig::new(&temp.0, "retained-owner", &exe)
        .with_ports(1)
        .with_args(["--list"])
        .with_policy(ProcessPolicy::new().with_containment(ContainmentMode::Uncontained));

    let report = execute_run(&cfg, &CancellationToken::new());
    assert_eq!(report.status(), RunStatus::CleanupIncomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(!report.released());
    let lease_id = report.lease_id().expect("allocated lease_id");
    let port = report.ports()[0];
    let recovery_meta = report.recovery().expect("recovery handle retained");
    let pool_id = recovery_meta.pool_id();
    let run_dir = recovery_meta.run_dir().to_path_buf();
    assert!(recovery_meta.holds_pool());
    assert!(run_dir.is_dir());

    // Drop the entire `RunReport` (including its embedded `LeaseRecovery`) without cloning it.
    drop(report);

    // Bound loopback socket and `lease.lock` MUST remain retained beyond `RunReport`'s lifetime.
    assert!(
        run_dir.is_dir(),
        "run_dir must remain on disk after RunReport drop"
    );
    let rebind_after_drop =
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    assert!(
        rebind_after_drop.is_err(),
        "port {port} must remain bound even after CleanupIncomplete RunReport is dropped"
    );
    assert!(
        super::pool::probe_lease_locked(&run_dir),
        "lease.lock must remain exclusively locked after CleanupIncomplete RunReport is dropped"
    );

    // Look up the pinned recovery handle from the process-wide retained registry.
    let retained = retained_recoveries()
        .into_iter()
        .find(|item| item.pool_id() == pool_id && item.lease_id() == lease_id)
        .expect("retained recovery registered beyond RunReport drop");
    assert!(retained.holds_pool());

    // Unproved descendants cannot be released via `retry_cleanup`.
    assert_eq!(
        retained.retry_cleanup().unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );
    assert!(
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))).is_err()
    );

    // Explicit external-collection recovery verifies the direct `--list` child has exited,
    // atomically removes `run_dir`, drops sockets + `lease.lock`, and purges the registry entry.
    let receipt = retained.recover_after_external_collection().unwrap();
    assert_eq!(receipt.pool_id(), pool_id);
    assert_eq!(receipt.lease_id(), lease_id);
    assert_eq!(receipt.released_ports(), &[port]);
    assert!(!run_dir.exists());
    assert!(
        !retained_recoveries()
            .iter()
            .any(|item| item.pool_id() == pool_id && item.lease_id() == lease_id)
    );

    let rebind_after_recovery =
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    assert!(
        rebind_after_recovery.is_ok(),
        "port {port} must be released after explicit recovery: {rebind_after_recovery:?}"
    );
    drop(rebind_after_recovery);

    // Post-error clean control on the same root succeeds without leaked state.
    let control_cfg = RunConfig::new(&temp.0, "post-recovery-control", &exe)
        .with_ports(1)
        .with_args(["--list"]);
    let control_report = execute_run(&control_cfg, &CancellationToken::new());
    assert_eq!(control_report.status(), RunStatus::Passed);
    assert!(control_report.released());
}

#[test]
fn proof_a_cannot_release_or_recover_run_b_in_same_generation_and_proofs_are_single_use() {
    let temp = SyntheticRoot::new("same-gen-exec-id");
    let exe = std::env::current_exe().unwrap();
    let pool_a = ResourcePool::open(&temp.0).unwrap();
    let pool_b = ResourcePool::open(&temp.0).unwrap();

    let lease = pool_a
        .allocate(AllocationRequest::new(OwnerId::new("same-gen").unwrap()).with_ports(1))
        .unwrap();
    let port = lease.ports()[0];

    // Run A in generation 1 completes cleanly -> `proof_a`.
    let mut cmd_a = Command::new(&exe);
    cmd_a.arg("--list");
    let (_, proof_a) = pool_a
        .supervise_lease(
            lease.token(),
            cmd_a,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(proof_a.is_complete());
    assert!(!proof_a.is_consumed());

    // Direct `release(token)` without proof is blocked once a supervised run has executed.
    assert_eq!(
        pool_a.release(lease.token()).unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );
    let stale_recovery_a = pool_a.lease_recovery(lease.token()).unwrap();

    // Run B in the SAME generation (generation 1) ends without complete proof (`Uncontained`).
    let mut cmd_b = Command::new(&exe);
    cmd_b.arg("--list");
    let (_, proof_b) = pool_a
        .supervise_lease(
            lease.token(),
            cmd_b,
            &ProcessPolicy::new().with_containment(ContainmentMode::Uncontained),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(!proof_b.is_complete());
    assert_ne!(proof_a.execution_id(), proof_b.execution_id());

    // Proof A (from Run A) MUST NOT release Run B in the same generation, and must not be burned.
    assert_eq!(
        pool_a.release_with_proof(&proof_a).unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );
    // `handoff_port` MUST also fail closed while awaiting proof for Run B.
    assert_eq!(
        pool_a.handoff_port(lease.token(), 0).unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );
    // Stale recovery handle from Run A MUST NOT recover Run B either.
    assert_eq!(
        stale_recovery_a
            .recover_after_external_collection_in(&pool_a)
            .unwrap_err()
            .kind(),
        ErrorKind::ReleaseBlocked
    );
    assert_eq!(pool_a.active_count(), 1);
    assert!(lease.run_dir().is_dir());
    assert!(
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))).is_err()
    );

    // Current execution's recovery handle recovers Run B cleanly once `--list` exited.
    let recovery_b = pool_a.lease_recovery(lease.token()).unwrap();
    assert_eq!(recovery_b.execution_id(), Some(proof_b.execution_id()));
    let receipt_b = recovery_b
        .recover_after_external_collection_in(&pool_a)
        .unwrap();
    assert_eq!(receipt_b.released_ports(), &[port]);
    assert_eq!(pool_a.active_count(), 0);

    // Cross-pool orphan check: if pool_a crashes during Run B in the same generation,
    // `lease.meta` records Run B's `execution_id`, so `pool_b.recover_orphaned_run(&proof_2a)`
    // MUST also fail closed.
    let lease_2 = pool_a
        .allocate(AllocationRequest::new(
            OwnerId::new("orphan-same-gen").unwrap(),
        ))
        .unwrap();
    let orphan_dir_2 = lease_2.run_dir().to_path_buf();
    let mut cmd_2a = Command::new(&exe);
    cmd_2a.arg("--list");
    let (_, proof_2a) = pool_a
        .supervise_lease(
            lease_2.token(),
            cmd_2a,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(proof_2a.is_complete());

    let mut cmd_2b = Command::new(&exe);
    cmd_2b.arg("--list");
    let (_, proof_2b) = pool_a
        .supervise_lease(
            lease_2.token(),
            cmd_2b,
            &ProcessPolicy::new().with_containment(ContainmentMode::Uncontained),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(!proof_2b.is_complete());

    // Also create a clean single-run orphan `lease_3` to test single-use proof consumption.
    let lease_3 = pool_a
        .allocate(AllocationRequest::new(
            OwnerId::new("orphan-single-use").unwrap(),
        ))
        .unwrap();
    let orphan_dir_3 = lease_3.run_dir().to_path_buf();
    let mut cmd_3 = Command::new(&exe);
    cmd_3.arg("--list");
    let (_, proof_3) = pool_a
        .supervise_lease(
            lease_3.token(),
            cmd_3,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    let proof_3_clone = proof_3.clone();

    drop(pool_a);

    // Proof 2A from Run A cannot delete Run B's orphan directory in the same generation.
    assert_eq!(
        pool_b.recover_orphaned_run(&proof_2a).unwrap_err().kind(),
        ErrorKind::ReleaseBlocked
    );
    assert!(orphan_dir_2.is_dir());

    // Proof 3 recovers `lease_3` once, marks itself and all clones consumed, and rejects replay.
    let recovered_3 = pool_b.recover_orphaned_run(&proof_3).unwrap();
    assert_eq!(recovered_3, orphan_dir_3);
    assert!(proof_3.is_consumed());
    assert!(proof_3_clone.is_consumed());
    assert_eq!(
        pool_b
            .recover_orphaned_run(&proof_3_clone)
            .unwrap_err()
            .kind(),
        ErrorKind::ReleaseBlocked
    );
}

#[test]
fn atomic_cleanup_failure_preserves_lease_and_recovers_via_retry_cleanup() {
    let temp = SyntheticRoot::new("atomic-cleanup-retry");
    let exe = std::env::current_exe().unwrap();
    let pool = ResourcePool::open(&temp.0).unwrap();

    let lease = pool
        .allocate(AllocationRequest::new(OwnerId::new("cleanup-retry").unwrap()).with_ports(1))
        .unwrap();
    let port = lease.ports()[0];
    let run_dir = lease.run_dir().to_path_buf();

    let mut cmd = Command::new(&exe);
    cmd.arg("--list");
    let (_, proof) = pool
        .supervise_lease(
            lease.token(),
            cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(proof.is_complete());

    // Induce deterministic `CleanupFailed` using OS-native obstacles:
    // - On Unix, `flock` stays bound to the open inode across `rename`, so parking `run_dir`
    //   aside and placing a regular file at `run_dir` triggers `CleanupFailed` even under root.
    // - On Windows, an open file handle inside `scratch/` blocks directory rename/removal
    //   in `atomic_remove_run_dir` and exercises `LeaseLock` re-acquisition on rollback.
    #[cfg(not(windows))]
    let aside = {
        let parked = temp.0.join("parked-run-dir");
        fs::rename(&run_dir, &parked).unwrap();
        fs::write(&run_dir, "obstacle").unwrap();
        parked
    };
    #[cfg(windows)]
    let busy_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lease.scratch_dir().join("busy.bin"))
        .unwrap();

    let err = pool.release_with_proof(&proof).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::CleanupFailed);
    // Rollback invariants: proof remains unconsumed, lease remains active, socket remains bound.
    assert!(!proof.is_consumed());
    assert_eq!(pool.active_count(), 1);
    #[cfg(windows)]
    assert!(
        super::pool::probe_lease_locked(&run_dir),
        "Windows LeaseLock must be re-acquired when directory cleanup rolls back"
    );
    assert!(
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))).is_err()
    );

    // Repair the filesystem obstacle and recover via `retry_cleanup_in`.
    #[cfg(not(windows))]
    {
        fs::remove_file(&run_dir).unwrap();
        fs::rename(&aside, &run_dir).unwrap();
    }
    #[cfg(windows)]
    drop(busy_file);

    let recovery = pool.lease_recovery(lease.token()).unwrap();
    let receipt = recovery.retry_cleanup_in(&pool).unwrap();
    assert_eq!(receipt.released_ports(), &[port]);
    assert_eq!(pool.active_count(), 0);
    assert!(!run_dir.exists());

    // Consuming `proof` after lease removal returns `UnknownLease`.
    assert_eq!(
        pool.release_with_proof(&proof).unwrap_err().kind(),
        ErrorKind::UnknownLease
    );
    assert!(
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))).is_ok()
    );
}

#[test]
fn classifies_real_spawn_failures_respecting_env_path_and_current_dir() {
    let temp = SyntheticRoot::new("spawn-env-path-cwd");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let exe = std::env::current_exe().unwrap();

    let custom_bin = temp.0.join("custom-bin");
    let empty_bin = temp.0.join("empty-bin");
    let valid_cwd = temp.0.join("valid-cwd");
    fs::create_dir(&custom_bin).unwrap();
    fs::create_dir(&empty_bin).unwrap();
    fs::create_dir(&valid_cwd).unwrap();

    let synth_name = "ruvek_synth_path_probe";
    let synth_bin = custom_bin.join(format!("{synth_name}{}", std::env::consts::EXE_SUFFIX));
    fs::hard_link(&exe, &synth_bin)
        .or_else(|_| fs::copy(&exe, &synth_bin).map(|_| ()))
        .unwrap();

    // 1. Without `PATH` override, `ruvek_synth_path_probe` is absent -> pre-spawn failure,
    //    `supervise_lease` leaves the lease `Idle` (releasable via `pool.release(token)`).
    let idle_lease = pool
        .allocate(AllocationRequest::new(OwnerId::new("direct-supervise").unwrap()).with_ports(1))
        .unwrap();
    let mut no_path_cmd = Command::new(synth_name);
    no_path_cmd.arg("--list");
    assert_eq!(
        pool.supervise_lease(
            idle_lease.token(),
            no_path_cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::SpawnFailed
    );
    // Lease was NOT poisoned into `AwaitingProof`; direct `env("PATH", &custom_bin)` now succeeds!
    let mut custom_path_cmd = Command::new(synth_name);
    custom_path_cmd
        .arg("--list")
        .env("PATH", &custom_bin)
        .current_dir(&valid_cwd);
    let (outcome, proof) = pool
        .supervise_lease(
            idle_lease.token(),
            custom_path_cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(outcome.exit_code(), Some(0));
    pool.release_with_proof(&proof).unwrap();
    assert_eq!(pool.active_count(), 0);

    // 2. `run_in_pool` respects `Command` `env("PATH", &custom_bin)` -> `Passed`.
    let mut pool_ok_cmd = Command::new(synth_name);
    pool_ok_cmd
        .arg("--list")
        .env("PATH", &custom_bin)
        .current_dir(&valid_cwd);
    let ok_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("env-path-ok").unwrap()).with_ports(1),
        pool_ok_cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(ok_report.status(), RunStatus::Passed);
    assert!(ok_report.released());
    assert_eq!(pool.active_count(), 0);

    // 3. Overriding `PATH` to `empty_bin`, `env_remove("PATH")`, or `env_clear()` on a
    //    program that DOES exist in the parent process's `PATH` must still fail pre-spawn
    //    (`AllocationFailed`, 0 retained leases, `Idle` preserved in `supervise_lease`).
    #[cfg(unix)]
    let host_prog = "sh";
    #[cfg(windows)]
    let host_prog = "cmd";
    #[cfg(not(any(unix, windows)))]
    let host_prog = synth_name;

    let mut empty_path_cmd = Command::new(host_prog);
    empty_path_cmd.env("PATH", &empty_bin);
    let empty_path_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("empty-path").unwrap()).with_ports(1),
        empty_path_cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(empty_path_report.status(), RunStatus::AllocationFailed);
    assert_eq!(empty_path_report.error_kind(), Some(ErrorKind::SpawnFailed));
    assert!(empty_path_report.recovery().is_none());
    assert_eq!(pool.active_count(), 0);

    let mut removed_path_cmd = Command::new(host_prog);
    removed_path_cmd.env_remove("PATH");
    let removed_path_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("removed-path").unwrap()).with_ports(1),
        removed_path_cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(removed_path_report.status(), RunStatus::AllocationFailed);
    assert_eq!(
        removed_path_report.error_kind(),
        Some(ErrorKind::SpawnFailed)
    );
    assert_eq!(pool.active_count(), 0);

    let mut cleared_env_cmd = Command::new(synth_name);
    cleared_env_cmd.arg("--list").env_clear();
    let cleared_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("cleared-env").unwrap()).with_ports(1),
        cleared_env_cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(cleared_report.status(), RunStatus::AllocationFailed);
    assert_eq!(cleared_report.error_kind(), Some(ErrorKind::SpawnFailed));
    assert!(cleared_report.recovery().is_none());
    assert_eq!(pool.active_count(), 0);

    // 4. Invalid `current_dir` (missing directory or regular file) with a valid executable
    //    is classified as pre-spawn `AllocationFailed` (and leaves `supervise_lease` `Idle`).
    let missing_cwd = temp.0.join("missing-cwd");
    let file_cwd = temp.0.join("file-cwd");
    fs::write(&file_cwd, "not a directory").unwrap();

    let cwd_lease = pool
        .allocate(AllocationRequest::new(
            OwnerId::new("bad-cwd-lease").unwrap(),
        ))
        .unwrap();
    let mut bad_cwd_direct = Command::new(&exe);
    bad_cwd_direct.arg("--list").current_dir(&missing_cwd);
    assert_eq!(
        pool.supervise_lease(
            cwd_lease.token(),
            bad_cwd_direct,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::SpawnFailed
    );
    // Lease stayed `Idle`, so `pool.release` succeeds cleanly.
    pool.release(cwd_lease.token()).unwrap();
    assert_eq!(pool.active_count(), 0);

    let mut file_cwd_cmd = Command::new(&exe);
    file_cwd_cmd.arg("--list").current_dir(&file_cwd);
    let file_cwd_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("file-cwd").unwrap()).with_ports(1),
        file_cwd_cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(file_cwd_report.status(), RunStatus::AllocationFailed);
    assert_eq!(file_cwd_report.error_kind(), Some(ErrorKind::SpawnFailed));
    assert_eq!(pool.active_count(), 0);

    // 5. Unix relative program/PATH against `current_dir` and kernel `execve` broken-shebang rollback.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let sub_dir = valid_cwd.join("relbin");
        fs::create_dir(&sub_dir).unwrap();
        let rel_target = sub_dir.join("ruvek_rel_probe");
        fs::hard_link(&exe, &rel_target)
            .or_else(|_| fs::copy(&exe, &rel_target).map(|_| ()))
            .unwrap();

        let mut rel_ok = Command::new("./relbin/ruvek_rel_probe");
        rel_ok.arg("--list").current_dir(&valid_cwd);
        let rel_ok_report = run_in_pool(
            &pool,
            AllocationRequest::new(OwnerId::new("rel-cwd-ok").unwrap()),
            rel_ok,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        );
        assert_eq!(rel_ok_report.status(), RunStatus::Passed);

        let mut rel_wrong_cwd = Command::new("./relbin/ruvek_rel_probe");
        rel_wrong_cwd.arg("--list").current_dir(&empty_bin);
        let rel_wrong_report = run_in_pool(
            &pool,
            AllocationRequest::new(OwnerId::new("rel-cwd-miss").unwrap()),
            rel_wrong_cwd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        );
        assert_eq!(rel_wrong_report.status(), RunStatus::AllocationFailed);
        assert_eq!(pool.active_count(), 0);

        let bad_shebang = temp.0.join("broken-shebang.sh");
        fs::write(&bad_shebang, "#!/nonexistent/ruvek-interp-99999\nexit 0\n").unwrap();
        fs::set_permissions(&bad_shebang, fs::Permissions::from_mode(0o755)).unwrap();

        let shebang_lease = pool
            .allocate(AllocationRequest::new(
                OwnerId::new("broken-shebang").unwrap(),
            ))
            .unwrap();
        assert_eq!(
            pool.supervise_lease(
                shebang_lease.token(),
                Command::new(&bad_shebang),
                &ProcessPolicy::new(),
                &CancellationToken::new(),
            )
            .unwrap_err()
            .kind(),
            ErrorKind::SpawnFailed
        );
        // Real kernel `execve` failure restored the lease to `Idle`.
        pool.release(shebang_lease.token()).unwrap();
        assert_eq!(pool.active_count(), 0);

        let shebang_report = run_in_pool(
            &pool,
            AllocationRequest::new(OwnerId::new("shebang-pool").unwrap()).with_ports(1),
            Command::new(&bad_shebang),
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        );
        assert_eq!(shebang_report.status(), RunStatus::AllocationFailed);
        assert_eq!(shebang_report.error_kind(), Some(ErrorKind::SpawnFailed));
        assert_eq!(pool.active_count(), 0);
    }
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

    // 4. Real `Command::spawn` launch `NotFound` failure after pre-check rolls back cleanly
    //    to `AllocationFailed` with 0 retained leases on both Unix and Windows.
    let exe = std::env::current_exe().unwrap();
    let launch_fail_report = run_in_pool_with(
        &pool,
        None,
        AllocationRequest::new(OwnerId::new("launch-not-found").unwrap()).with_ports(1),
        Command::new(&exe),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
        |_cmd, _policy, _cancel| {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "simulated kernel spawn ENOENT/ERROR_FILE_NOT_FOUND",
            ))
        },
    );
    assert_eq!(launch_fail_report.status(), RunStatus::AllocationFailed);
    assert_eq!(launch_fail_report.exit_code(), 2);
    assert_eq!(
        launch_fail_report.error_kind(),
        Some(ErrorKind::SpawnFailed)
    );
    assert!(launch_fail_report.recovery().is_none());
    assert_eq!(pool.active_count(), 0);

    // 5. Post-spawn error (after valid executable launched) -> CleanupIncomplete, lease + socket retained.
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

    // Live PID check: external-collection recovery refuses release while an observed PID is alive.
    let post_recovery = post_report.recovery().expect("post-spawn recovery handle");
    let live_pid_recovery = LeaseRecovery::new(
        post_recovery.token().clone(),
        post_recovery.execution_id(),
        Some(std::process::id()),
        post_recovery.run_dir().to_path_buf(),
        None,
        None,
    );
    assert_eq!(
        live_pid_recovery
            .recover_after_external_collection_in(&pool)
            .unwrap_err()
            .kind(),
        ErrorKind::ReleaseBlocked
    );
    assert_eq!(pool.active_count(), 1);

    // Once external collection is confirmed (no live child PID), recovery releases the lease and port.
    let recovered = post_recovery
        .recover_after_external_collection_in(&pool)
        .unwrap();
    assert_eq!(recovered.released_ports(), &[port]);
    assert_eq!(pool.active_count(), 0);
    assert!(
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))).is_ok()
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
