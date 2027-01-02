// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use crate::build::process::{
    CancellationToken, ContainmentMode, DescendantState, ProcessPolicy, run_supervised,
};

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

    // Inspect preserves slot indices 0 and 1 while marking slot 0 as HandedOff.
    let inspected = pool.inspect(lease.token()).unwrap();
    assert_eq!(inspected.ports(), &[port0, port1]);
    assert_eq!(
        inspected.port_states(),
        &[
            PortLeaseState::HandedOff(port0),
            PortLeaseState::Held(port1),
        ]
    );

    // Attempting to hand off the lease to a new generation fails closed while a listener is detached.
    assert!(matches!(
        pool.handoff(lease.token(), OwnerId::new("next-gen").unwrap()),
        Err(ResourceError::PortAlreadyHandedOff { port, .. }) if port == port0
    ));

    // The extracted listener remains usable over loopback.
    let listener = handoff.into_listener();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).unwrap();
    let (_accepted, peer) = listener.accept().unwrap();
    assert!(peer.ip().is_loopback());

    // Releasing the lease only reports port1 in `released_ports` and records port0 in `handed_off_ports`.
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
fn release_after_supervised_blocks_when_termination_proof_is_incomplete() {
    let temp = SyntheticRoot::new("incomplete-proof");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner = OwnerId::new("uncontained").unwrap();
    let lease = pool.allocate(AllocationRequest::new(owner)).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut cmd = Command::new(exe);
    cmd.arg("--list");
    let policy = ProcessPolicy::new().with_containment(ContainmentMode::Uncontained);
    let outcome = run_supervised(cmd, &policy, &CancellationToken::new()).unwrap();

    let err = pool
        .release_after_supervised(lease.token(), &outcome)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ReleaseBlocked);
    assert!(lease.run_dir().is_dir());
    assert_eq!(pool.active_count(), 1);

    pool.release(lease.token()).unwrap();
    assert!(!lease.run_dir().exists());
}

#[test]
fn separates_pre_spawn_and_post_spawn_failures_and_supports_local_recovery() {
    let temp = SyntheticRoot::new("pre-vs-post-spawn");
    let pool = ResourcePool::open(&temp.0).unwrap();

    // 1. Pre-spawn failure (non-existent explicit binary path) -> AllocationFailed, 0 active leases.
    let missing_bin = temp.0.join("no-such-binary");
    let pre_report = run_in_pool(
        &pool,
        AllocationRequest::new(OwnerId::new("pre-spawn").unwrap()).with_ports(1),
        Command::new(&missing_bin),
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    assert_eq!(pre_report.status(), RunStatus::AllocationFailed);
    assert_eq!(pre_report.exit_code(), 2);
    assert_eq!(pre_report.error_kind(), Some(ErrorKind::SpawnFailed));
    assert!(pre_report.recovery().is_none());
    assert_eq!(pool.active_count(), 0);

    // 2. Post-spawn failure -> CleanupIncomplete, lease + sockets retained, recovery handle usable locally.
    let post_report = run_in_pool_with(
        &pool,
        AllocationRequest::new(OwnerId::new("post-spawn").unwrap()).with_ports(1),
        Command::new("unused-command"),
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
    let recovery = post_report.recovery().expect("recovery handle present");
    assert!(recovery.run_dir().is_dir());

    // Local recovery blocks on incomplete proof and succeeds on complete post-allocation proof.
    let exe = std::env::current_exe().unwrap();
    let mut uncontained_cmd = Command::new(&exe);
    uncontained_cmd.arg("--list");
    let incomplete = run_supervised(
        uncontained_cmd,
        &ProcessPolicy::new().with_containment(ContainmentMode::Uncontained),
        &CancellationToken::new(),
    )
    .unwrap();
    assert!(matches!(
        pool.recover_lease(recovery, &incomplete),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert_eq!(pool.active_count(), 1);

    let mut complete_cmd = Command::new(&exe);
    complete_cmd.arg("--list");
    let complete = run_supervised(
        complete_cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .unwrap();
    let receipt = pool.recover_lease(recovery, &complete).unwrap();
    assert_eq!(receipt.lease_id(), recovery.lease_id());
    assert_eq!(receipt.released_ports(), post_report.ports());
    assert!(!recovery.run_dir().exists());
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn shared_root_recovery_enforces_inter_pool_lock_and_binds_lease_identity() {
    let temp = SyntheticRoot::new("shared-recovery");
    let exe = std::env::current_exe().unwrap();

    // Capture an unrelated outcome BEFORE pool_a allocates.
    let mut early_cmd = Command::new(&exe);
    early_cmd.arg("--list");
    let predating_outcome =
        run_supervised(early_cmd, &ProcessPolicy::new(), &CancellationToken::new()).unwrap();

    let pool_a = ResourcePool::open(&temp.0).unwrap();
    let pool_b = ResourcePool::open(&temp.0).unwrap();

    let lease_a = pool_a
        .allocate(AllocationRequest::new(OwnerId::new("owner-a").unwrap()).with_ports(1))
        .unwrap();
    let stale_recovery = lease_a.recovery_handle();
    let lease_a_gen2 = pool_a
        .handoff(lease_a.token(), OwnerId::new("owner-a-gen2").unwrap())
        .unwrap();
    let current_recovery = lease_a_gen2.recovery_handle();

    let mut later_cmd = Command::new(&exe);
    later_cmd.arg("--list");
    let complete_outcome =
        run_supervised(later_cmd, &ProcessPolicy::new(), &CancellationToken::new()).unwrap();

    // While pool_a is still alive and holds `lease.lock`, pool_b CANNOT delete pool_a's active dir.
    assert!(matches!(
        pool_b.recover_orphaned_run(&current_recovery, &complete_outcome),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));
    assert!(current_recovery.run_dir().is_dir());

    // Drop pool_a without releasing (simulating crash leaving an orphan run directory).
    drop(pool_a);
    assert!(current_recovery.run_dir().is_dir());

    // 1. Predating outcome fails closed.
    assert!(matches!(
        pool_b.recover_orphaned_run(&current_recovery, &predating_outcome),
        Err(ResourceError::ReleaseBlockedByDescendants { .. })
    ));

    // 2. Stale owner/generation handle fails closed against lease.meta.
    assert!(matches!(
        pool_b.recover_orphaned_run(&stale_recovery, &complete_outcome),
        Err(ResourceError::StaleOwner { .. })
    ));
    assert!(current_recovery.run_dir().is_dir());

    // 3. Matching handle + post-allocation complete proof recovers the orphan directory cleanly.
    let recovered = pool_b
        .recover_orphaned_run(&current_recovery, &complete_outcome)
        .unwrap();
    assert_eq!(recovered, current_recovery.run_dir());
    assert!(!current_recovery.run_dir().exists());
}
