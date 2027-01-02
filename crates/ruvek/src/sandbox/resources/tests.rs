// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::build::process::{CancellationToken, ContainmentMode, ProcessPolicy, run_supervised};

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
fn allocate_creates_private_dirs_metadata_and_loopback_ports_and_releases_cleanly() {
    let temp = SyntheticRoot::new("alloc-release");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner = OwnerId::new("unit-owner").unwrap();

    let lease = pool
        .allocate(AllocationRequest::new(owner).with_ports(2))
        .unwrap();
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
    assert!(meta.contains("owner=unit-owner"));
    assert!(meta.contains("generation=1"));
    assert!(meta.contains("isolation=non_hermetic_local_resources"));
    assert_eq!(pool.active_count(), 1);

    let receipt = pool.release(lease.token()).unwrap();
    assert_eq!(receipt.lease_id(), lease.lease_id());
    assert_eq!(receipt.generation(), Generation::INITIAL);
    assert_eq!(receipt.released_ports(), lease.ports());
    assert!(!lease.run_dir().exists());
    assert_eq!(pool.active_count(), 0);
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
fn port_handoff_transfers_bound_loopback_listener_once() {
    let temp = SyntheticRoot::new("port-handoff");
    let pool = ResourcePool::open(&temp.0).unwrap();
    let owner = OwnerId::new("port-owner").unwrap();

    let lease = pool
        .allocate(AllocationRequest::new(owner).with_ports(1))
        .unwrap();
    assert!(pool.is_port_held(lease.token(), 0).unwrap());

    let handoff = pool.handoff_port(lease.token(), 0).unwrap().unwrap();
    assert_eq!(handoff.port(), lease.ports()[0]);
    assert!(handoff.socket_addr().ip().is_loopback());
    assert!(!pool.is_port_held(lease.token(), 0).unwrap());
    assert!(pool.handoff_port(lease.token(), 0).unwrap().is_none());

    let listener = handoff.into_listener();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).unwrap();
    let (_accepted, peer) = listener.accept().unwrap();
    assert!(peer.ip().is_loopback());

    pool.release(lease.token()).unwrap();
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

    // Uncontained mode in build::process always produces Incomplete proof.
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

    // Explicit release still cleans up once caller acknowledges.
    pool.release(lease.token()).unwrap();
    assert!(!lease.run_dir().exists());
}
