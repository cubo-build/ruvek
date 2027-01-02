// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "cache")]

//! Focused integration tests for `ruvek::cache::leases` (#31).
//!
//! Every test runs exclusively inside a fresh synthetic temporary directory
//! created by the test itself; no real caches, worktrees, or host directories
//! are ever scanned or modified.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ruvek::build::process::CancellationToken;
use ruvek::cache::leases::{
    EntryPath, FailureKind, LeaseError, LeaseRequest, LeaseStore, OwnerId, ReclaimBudget,
    ReclaimCandidate, ReclaimHooks, SkipReason,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct SyntheticSandbox {
    path: PathBuf,
}

impl SyntheticSandbox {
    fn new(label: &str) -> Self {
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        loop {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "ruvek-cache-leases-it-{label}-{}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create synthetic sandbox: {error}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SyntheticSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_payload(root: &Path, rel: &str, bytes: usize) -> PathBuf {
    let dir = root.join(rel);
    fs::create_dir_all(&dir).expect("create payload dir");
    fs::write(dir.join("artifact.bin"), vec![b'x'; bytes]).expect("write payload file");
    dir
}

fn base_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(10_000)
}

/// Control check reusable before and after failure regressions to verify no
/// state leaked across sweeps.
fn assert_control_expired_reclaimed_while_active_protected(
    store: &LeaseStore,
    root: &Path,
    tag: &str,
    now: SystemTime,
) {
    let expired_rel = format!("wt-expired-{tag}");
    let active_rel = format!("wt-active-{tag}");
    let expired_dir = write_payload(root, &expired_rel, 1_200);
    let active_dir = write_payload(root, &active_rel, 800);

    let expired_entry = EntryPath::new(&expired_rel).unwrap();
    let active_entry = EntryPath::new(&active_rel).unwrap();

    store
        .acquire_at(
            &LeaseRequest::new(
                expired_entry.clone(),
                OwnerId::new(format!("owner-expired-{tag}")).unwrap(),
                Duration::from_secs(10),
                1_200,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();
    store
        .acquire_at(
            &LeaseRequest::new(
                active_entry.clone(),
                OwnerId::new(format!("owner-active-{tag}")).unwrap(),
                Duration::from_secs(300),
                800,
            ),
            now - Duration::from_secs(10),
        )
        .unwrap();

    // Dry-run preview must select only the expired entry and mutate nothing.
    let plan = store.preview_at(now, ReclaimBudget::bytes(1_000)).unwrap();
    assert_eq!(plan.candidates().len(), 1);
    assert_eq!(plan.candidates()[0].entry(), &expired_entry);
    assert_eq!(plan.protected_active_count(), 1);
    assert_eq!(plan.protected_active_bytes(), 800);
    assert!(plan.budget_met());
    assert!(
        expired_dir.exists(),
        "dry-run preview must not delete files"
    );
    assert!(active_dir.exists(), "active checkout must remain intact");

    // Reclaim must delete only the expired entry and preserve the active one.
    let report = store
        .reclaim_at(now, ReclaimBudget::bytes(1_000), None)
        .unwrap();
    assert_eq!(report.reclaimed_entries(), &[expired_entry.clone()]);
    assert_eq!(report.reclaimed_bytes(), 1_200);
    assert_eq!(report.unreclaimed_bytes(), 0);
    assert_eq!(report.protected_active_count(), 1);
    assert_eq!(report.protected_active_bytes(), 800);
    assert!(report.budget_met());
    assert!(!report.interrupted());
    assert!(!report.disk_exhausted());
    assert!(!expired_dir.exists(), "expired entry must be removed");
    assert!(
        active_dir.join("artifact.bin").is_file(),
        "active entry must survive"
    );
    assert!(store.get(&expired_entry).unwrap().is_none());
    assert!(store.get(&active_entry).unwrap().is_some());
}

#[test]
fn control_expired_unused_entry_is_reclaimed_while_active_checkout_remains() {
    let sandbox = SyntheticSandbox::new("control");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    assert_control_expired_reclaimed_while_active_protected(&store, sandbox.path(), "initial", now);
}

#[test]
fn budget_cap_stops_reclamation_once_declared_budget_is_met() {
    let sandbox = SyntheticSandbox::new("budget");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    let e1_dir = write_payload(sandbox.path(), "wt-oldest", 600);
    let e2_dir = write_payload(sandbox.path(), "wt-middle", 600);
    let e3_dir = write_payload(sandbox.path(), "wt-newest", 600);

    for (name, age_secs) in [("wt-oldest", 180), ("wt-middle", 120), ("wt-newest", 60)] {
        store
            .acquire_at(
                &LeaseRequest::new(
                    EntryPath::new(name).unwrap(),
                    OwnerId::new(format!("owner-{name}")).unwrap(),
                    Duration::from_secs(10),
                    600,
                ),
                now - Duration::from_secs(age_secs),
            )
            .unwrap();
    }

    let plan = store.preview_at(now, ReclaimBudget::bytes(1_000)).unwrap();
    assert_eq!(plan.candidates().len(), 2);
    assert_eq!(
        plan.candidates()[0].entry().as_path(),
        Path::new("wt-oldest")
    );
    assert_eq!(
        plan.candidates()[1].entry().as_path(),
        Path::new("wt-middle")
    );
    assert_eq!(plan.planned_bytes(), 1_200);
    assert!(plan.budget_met());

    let report = store
        .reclaim_at(now, ReclaimBudget::bytes(1_000), None)
        .unwrap();
    assert_eq!(report.reclaimed_entries().len(), 2);
    assert_eq!(report.reclaimed_bytes(), 1_200);
    assert!(report.budget_met());
    assert!(!e1_dir.exists());
    assert!(!e2_dir.exists());
    assert!(
        e3_dir.join("artifact.bin").is_file(),
        "third entry must be spared once declared budget is met"
    );
}

#[test]
fn negative_new_lease_between_enumeration_and_deletion_prevents_collection() {
    let sandbox = SyntheticSandbox::new("race-reacquire");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    let raced_dir = write_payload(sandbox.path(), "wt-raced", 1_500);
    let raced_entry = EntryPath::new("wt-raced").unwrap();

    store
        .acquire_at(
            &LeaseRequest::new(
                raced_entry.clone(),
                OwnerId::new("old-checkout").unwrap(),
                Duration::from_secs(10),
                1_500,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();

    // 1) Separate preview -> concurrent new lease -> reclaim_plan_at.
    let plan = store.preview_at(now, ReclaimBudget::bytes(1_500)).unwrap();
    assert_eq!(plan.candidates().len(), 1);
    assert_eq!(plan.candidates()[0].generation(), 1);

    let new_lease = store
        .acquire_at(
            &LeaseRequest::new(
                raced_entry.clone(),
                OwnerId::new("new-checkout").unwrap(),
                Duration::from_secs(300),
                1_500,
            ),
            now,
        )
        .unwrap();
    assert_eq!(new_lease.generation(), 2);

    let report = store
        .reclaim_plan_at(&plan, now, ReclaimBudget::bytes(1_500), None)
        .unwrap();
    assert!(report.reclaimed_entries().is_empty());
    assert_eq!(report.reclaimed_bytes(), 0);
    assert_eq!(report.unreclaimed_bytes(), 1_500);
    assert_eq!(report.skipped().len(), 1);
    assert_eq!(report.skipped()[0].reason(), SkipReason::ActiveLease);
    assert!(
        raced_dir.join("artifact.bin").is_file(),
        "newly leased entry must not be deleted"
    );

    // 2) Same race injected mid-sweep via ReclaimHooks::before_revalidate.
    let hook_dir = write_payload(sandbox.path(), "wt-hook-raced", 900);
    let hook_entry = EntryPath::new("wt-hook-raced").unwrap();
    store
        .acquire_at(
            &LeaseRequest::new(
                hook_entry.clone(),
                OwnerId::new("old-hook-owner").unwrap(),
                Duration::from_secs(5),
                900,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();

    struct AcquireBeforeRevalidate<'a> {
        store: &'a LeaseStore,
        target: EntryPath,
        now: SystemTime,
    }

    impl ReclaimHooks for AcquireBeforeRevalidate<'_> {
        fn before_revalidate(&mut self, candidate: &ReclaimCandidate) {
            if candidate.entry() == &self.target {
                // Re-acquire an already-expired lease with a bumped generation
                // to prove generation revalidation also blocks stale plans.
                self.store
                    .acquire_at(
                        &LeaseRequest::new(
                            self.target.clone(),
                            OwnerId::new("concurrent-owner").unwrap(),
                            Duration::from_secs(0),
                            900,
                        ),
                        self.now,
                    )
                    .unwrap();
            }
        }
    }

    let mut hooks = AcquireBeforeRevalidate {
        store: &store,
        target: hook_entry.clone(),
        now,
    };
    let hook_report = store
        .reclaim_with_hooks_at(now, ReclaimBudget::bytes(900), None, &mut hooks)
        .unwrap();
    assert!(hook_report.reclaimed_entries().is_empty());
    assert_eq!(hook_report.reclaimed_bytes(), 0);
    assert_eq!(hook_report.unreclaimed_bytes(), 900);
    assert_eq!(hook_report.skipped().len(), 1);
    assert_eq!(
        hook_report.skipped()[0].reason(),
        SkipReason::GenerationChanged
    );
    assert!(hook_dir.join("artifact.bin").is_file());
}

#[test]
fn regression_enospc_interrupted_cleanup_unrecognized_dir_and_post_failure_control() {
    let sandbox = SyntheticSandbox::new("regressions");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    // Unrecognized directory inside root (never registered in private store).
    let unknown_dir = write_payload(sandbox.path(), "foreign-unknown-dir", 2_048);

    // Expired entry for simulated ENOSPC without filling the disk.
    let enospc_dir = write_payload(sandbox.path(), "wt-enospc", 1_024);
    let enospc_entry = EntryPath::new("wt-enospc").unwrap();
    store
        .acquire_at(
            &LeaseRequest::new(
                enospc_entry.clone(),
                OwnerId::new("owner-enospc").unwrap(),
                Duration::from_secs(5),
                1_024,
            ),
            now - Duration::from_secs(120),
        )
        .unwrap();

    // 1) Simulate ENOSPC during stash without writing large files to disk.
    struct SimulateEnospc;
    impl ReclaimHooks for SimulateEnospc {
        fn before_stash(&mut self, _entry: &EntryPath) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "simulated ENOSPC during stash",
            ))
        }
    }

    let enospc_report = store
        .reclaim_with_hooks_at(now, ReclaimBudget::bytes(4_096), None, &mut SimulateEnospc)
        .unwrap();
    assert!(enospc_report.disk_exhausted());
    assert_eq!(enospc_report.reclaimed_bytes(), 0);
    assert_eq!(enospc_report.failed_bytes(), 1_024);
    assert_eq!(enospc_report.unrecognized_bytes(), 2_048);
    assert_eq!(enospc_report.unreclaimed_bytes(), 3_072);
    assert_eq!(enospc_report.unrecognized_entries().len(), 1);
    assert_eq!(
        enospc_report.unrecognized_entries()[0].relative_path(),
        Path::new("foreign-unknown-dir")
    );
    assert_eq!(enospc_report.failures().len(), 1);
    assert_eq!(enospc_report.failures()[0].kind(), FailureKind::NoSpace);
    assert!(
        enospc_dir.join("artifact.bin").is_file(),
        "entry must remain intact on failed stash"
    );
    assert!(
        unknown_dir.join("artifact.bin").is_file(),
        "unrecognized directory must never be deleted"
    );

    // 2) Simulate interrupted cleanup right after stashing the first entry,
    // leaving a second expired entry untouched and the first stranded in trash.
    let second_dir = write_payload(sandbox.path(), "wt-second", 768);
    let second_entry = EntryPath::new("wt-second").unwrap();
    store
        .acquire_at(
            &LeaseRequest::new(
                second_entry.clone(),
                OwnerId::new("owner-second").unwrap(),
                Duration::from_secs(5),
                768,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();

    let cancel = CancellationToken::new();
    struct InterruptAfterFirstStash {
        cancel: CancellationToken,
    }
    impl ReclaimHooks for InterruptAfterFirstStash {
        fn before_stash(&mut self, _entry: &EntryPath) -> io::Result<()> {
            // Cancel right as the first entry is stashed so purge is skipped
            // and the remaining candidate is interrupted.
            self.cancel.cancel();
            Ok(())
        }
    }

    let mut interrupt_hooks = InterruptAfterFirstStash {
        cancel: cancel.clone(),
    };
    let interrupted_report = store
        .reclaim_with_hooks_at(
            now,
            ReclaimBudget::unbounded(),
            Some(&cancel),
            &mut interrupt_hooks,
        )
        .unwrap();
    assert!(interrupted_report.interrupted());
    assert_eq!(interrupted_report.reclaimed_bytes(), 0);
    assert_eq!(interrupted_report.stranded_bytes(), 1_024);
    assert_eq!(interrupted_report.unrecognized_bytes(), 2_048);
    assert_eq!(interrupted_report.unreclaimed_bytes(), 1_024 + 768 + 2_048);
    assert!(
        !enospc_dir.exists(),
        "stashed entry moved atomically out of live path"
    );
    assert!(
        second_dir.join("artifact.bin").is_file(),
        "second entry remains whole after interruption"
    );
    assert!(
        unknown_dir.join("artifact.bin").is_file(),
        "unrecognized directory remains untouched after interruption"
    );

    // 3) Next sweep recovers the stranded trash AND reclaims the remaining
    // expired entry while still preserving the unrecognized directory.
    let recovery_report = store
        .reclaim_at(now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(!recovery_report.interrupted());
    assert_eq!(recovery_report.reclaimed_trash_entries(), 1);
    assert_eq!(recovery_report.reclaimed_entries(), &[second_entry]);
    assert_eq!(recovery_report.reclaimed_bytes(), 1_024 + 768);
    assert_eq!(recovery_report.stranded_bytes(), 0);
    assert_eq!(recovery_report.unrecognized_bytes(), 2_048);
    assert_eq!(recovery_report.unreclaimed_bytes(), 2_048);
    assert!(!second_dir.exists());
    assert!(
        unknown_dir.join("artifact.bin").is_file(),
        "unrecognized directory must survive recovery sweep"
    );

    // Remove the synthetic unrecognized dir so the post-failure control runs
    // on a clean state and detects any leaked store locks or leftover trash.
    fs::remove_dir_all(&unknown_dir).unwrap();

    // 4) Repeat control after failure regressions to prove zero leaked state.
    assert_control_expired_reclaimed_while_active_protected(
        &store,
        sandbox.path(),
        "post-failure",
        now + Duration::from_secs(10),
    );
}

#[test]
fn rejects_path_traversal_and_escape_attempts_on_all_platforms() {
    let sandbox = SyntheticSandbox::new("escapes");
    assert!(matches!(
        LeaseStore::open(sandbox.path().join("nonexistent-root")),
        Err(LeaseError::PathEscape { .. })
    ));
    assert!(matches!(
        LeaseStore::open(sandbox.path().join("child/..")),
        Err(LeaseError::PathEscape { .. })
    ));
    for bad in [
        "../outside-secret",
        "nested/../escape",
        "/absolute/path",
        ".ruvek-leases/entries",
    ] {
        assert!(
            matches!(EntryPath::new(bad), Err(LeaseError::PathEscape { .. })),
            "expected PathEscape for {bad:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn path_escape_via_symlink_swap_is_rejected_under_lock_without_deleting_outside_target() {
    use std::os::unix::fs::symlink;

    let sandbox = SyntheticSandbox::new("symlink-swap");
    let root = sandbox.path().join("managed-root");
    let outside = sandbox.path().join("outside-secret");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("precious.txt"), b"must-survive").unwrap();

    let store = LeaseStore::open(&root).unwrap();
    let now = base_time();
    let entry_dir = write_payload(&root, "wt-swap", 512);
    let entry = EntryPath::new("wt-swap").unwrap();
    store
        .acquire_at(
            &LeaseRequest::new(
                entry.clone(),
                OwnerId::new("owner-swap").unwrap(),
                Duration::from_secs(5),
                512,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();

    // Enumerate while it is a real directory, then swap it for a symlink to outside.
    let plan = store.preview_at(now, ReclaimBudget::bytes(512)).unwrap();
    assert_eq!(plan.candidates().len(), 1);
    fs::remove_dir_all(&entry_dir).unwrap();
    symlink(&outside, &entry_dir).unwrap();

    let report = store
        .reclaim_plan_at(&plan, now, ReclaimBudget::bytes(512), None)
        .unwrap();
    assert!(report.reclaimed_entries().is_empty());
    assert_eq!(report.reclaimed_bytes(), 0);
    assert_eq!(report.skipped().len(), 1);
    assert_eq!(report.skipped()[0].reason(), SkipReason::PathEscape);
    assert_eq!(report.failures().len(), 1);
    assert_eq!(report.failures()[0].kind(), FailureKind::PathEscape);
    assert!(
        outside.join("precious.txt").is_file(),
        "external symlink target must never be deleted"
    );

    // Verify invalid entry path API directly rejects traversal.
    assert!(matches!(
        EntryPath::new("../outside-secret"),
        Err(LeaseError::PathEscape { .. })
    ));
}
