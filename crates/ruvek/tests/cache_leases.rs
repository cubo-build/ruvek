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
use std::path::{Component, Path, PathBuf};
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
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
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
/// state leaked across sweeps. `prior_active_count` and `prior_active_bytes`
/// account for any intentionally active checkouts already present in `store`.
fn assert_control_expired_reclaimed_while_active_protected(
    store: &LeaseStore,
    root: &Path,
    tag: &str,
    now: SystemTime,
    prior_active_count: usize,
    prior_active_bytes: u64,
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

    let expected_active_count = prior_active_count + 1;
    let expected_active_bytes = prior_active_bytes + 800;

    // Dry-run preview must select only the expired entry and mutate nothing.
    let plan = store.preview_at(now, ReclaimBudget::bytes(1_000)).unwrap();
    assert_eq!(plan.candidates().len(), 1);
    assert_eq!(plan.candidates()[0].entry(), &expired_entry);
    assert_eq!(plan.protected_active_count(), expected_active_count);
    assert_eq!(plan.protected_active_bytes(), expected_active_bytes);
    assert!(plan.budget_met());
    assert!(
        expired_dir.exists(),
        "dry-run preview must not delete files"
    );
    assert!(active_dir.exists(), "active checkout must remain intact");

    // Reclaim must delete only the expired entry and preserve active ones.
    let report = store
        .reclaim_at(now, ReclaimBudget::bytes(1_000), None)
        .unwrap();
    assert_eq!(
        report.reclaimed_entries(),
        std::slice::from_ref(&expired_entry)
    );
    assert_eq!(report.reclaimed_bytes(), 1_200);
    assert_eq!(report.unreclaimed_bytes(), 0);
    assert_eq!(report.protected_active_count(), expected_active_count);
    assert_eq!(report.protected_active_bytes(), expected_active_bytes);
    assert!(report.budget_met());
    assert!(!report.interrupted());
    assert!(!report.stopped_on_uncertainty());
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

    assert_control_expired_reclaimed_while_active_protected(
        &store,
        sandbox.path(),
        "initial",
        now,
        0,
        0,
    );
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
fn negative_active_lease_exclusivity_ancestors_descendants_and_post_preview_child() {
    let sandbox = SyntheticSandbox::new("exclusivity");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    let parent_dir = write_payload(sandbox.path(), "ws/parent", 1_000);
    let child_dir = write_payload(sandbox.path(), "ws/parent/child", 500);
    let parent_entry = EntryPath::new("ws/parent").unwrap();
    let child_entry = EntryPath::new("ws/parent/child").unwrap();

    // 1) Active lease cannot be overwritten, nor overlapped by child or ancestor.
    store
        .acquire_at(
            &LeaseRequest::new(
                parent_entry.clone(),
                OwnerId::new("owner-parent").unwrap(),
                Duration::from_secs(120),
                1_000,
            ),
            now,
        )
        .unwrap();

    assert!(matches!(
        store.acquire_at(
            &LeaseRequest::new(
                parent_entry.clone(),
                OwnerId::new("other-owner").unwrap(),
                Duration::from_secs(60),
                1_000,
            ),
            now + Duration::from_secs(5),
        ),
        Err(LeaseError::ActiveLease { .. })
    ));
    assert!(matches!(
        store.acquire_at(
            &LeaseRequest::new(
                child_entry.clone(),
                OwnerId::new("owner-child").unwrap(),
                Duration::from_secs(60),
                500,
            ),
            now + Duration::from_secs(5),
        ),
        Err(LeaseError::ActiveLease { .. })
    ));
    assert!(matches!(
        store.acquire_at(
            &LeaseRequest::new(
                EntryPath::new("ws").unwrap(),
                OwnerId::new("owner-root").unwrap(),
                Duration::from_secs(60),
                1_500,
            ),
            now + Duration::from_secs(5),
        ),
        Err(LeaseError::ActiveLease { .. })
    ));

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    assert!(matches!(
        store.acquire_at(
            &LeaseRequest::new(
                EntryPath::new("WS/PARENT").unwrap(),
                OwnerId::new("owner-alias").unwrap(),
                Duration::from_secs(60),
                1_000,
            ),
            now + Duration::from_secs(5),
        ),
        Err(LeaseError::ActiveLease { .. })
    ));

    // 2) Once parent expires, preview selects parent. If a child is leased
    // AFTER preview and BEFORE deletion, under-lock revalidation must refuse
    // to collect the parent and preserve both parent and active child.
    let later = now + Duration::from_secs(300);
    let plan = store.preview_at(later, ReclaimBudget::unbounded()).unwrap();
    assert_eq!(plan.candidates().len(), 1);
    assert_eq!(plan.candidates()[0].entry(), &parent_entry);

    store
        .acquire_at(
            &LeaseRequest::new(
                child_entry.clone(),
                OwnerId::new("owner-child-late").unwrap(),
                Duration::from_secs(300),
                500,
            ),
            later,
        )
        .unwrap();

    let report = store
        .reclaim_plan_at(&plan, later, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(report.reclaimed_entries().is_empty());
    assert_eq!(report.reclaimed_bytes(), 0);
    assert_eq!(report.skipped().len(), 1);
    assert_eq!(report.skipped()[0].reason(), SkipReason::ActiveLease);
    assert!(parent_dir.join("artifact.bin").is_file());
    assert!(child_dir.join("artifact.bin").is_file());

    // Repeat control on the same store where `ws/parent/child` (500 B) remains
    // active: expects 2 active leases totaling 1,300 B.
    assert_control_expired_reclaimed_while_active_protected(
        &store,
        sandbox.path(),
        "excl-ok",
        later,
        1,
        500,
    );
}

#[test]
fn negative_plan_binding_generation_monotonicity_recreation_and_deterministic_swap() {
    let sandbox_a = SyntheticSandbox::new("plan-a");
    let sandbox_b = SyntheticSandbox::new("plan-b");
    let store_a = LeaseStore::open(sandbox_a.path()).unwrap();
    let store_b = LeaseStore::open(sandbox_b.path()).unwrap();
    let now = base_time();

    let entry = EntryPath::new("wt-reused").unwrap();
    let dir_a = write_payload(sandbox_a.path(), "wt-reused", 1_000);
    let _dir_b = write_payload(sandbox_b.path(), "wt-reused", 1_000);

    let first = store_a
        .acquire_at(
            &LeaseRequest::new(
                entry.clone(),
                OwnerId::new("owner-1").unwrap(),
                Duration::from_secs(10),
                1_000,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(first.generation(), 1);

    let plan_a = store_a
        .preview_at(now, ReclaimBudget::bytes(1_000))
        .unwrap();
    assert_eq!(plan_a.store_id(), store_a.store_id());

    // 1) Plan from store_a must be rejected by store_b.
    assert!(matches!(
        store_b.reclaim_plan_at(&plan_a, now, ReclaimBudget::bytes(1_000), None),
        Err(LeaseError::PlanMismatch { .. })
    ));

    // 2) Reclaim wt-reused in store_a, then recreate and re-acquire it:
    // generation must strictly increase (never reuse generation 1), so the
    // stale plan_a cannot delete the new entry.
    let reclaimed = store_a
        .reclaim_plan_at(&plan_a, now, ReclaimBudget::bytes(1_000), None)
        .unwrap();
    assert_eq!(reclaimed.reclaimed_entries(), std::slice::from_ref(&entry));
    assert!(!dir_a.exists());

    let recreated_dir = write_payload(sandbox_a.path(), "wt-reused", 1_000);
    let second = store_a
        .acquire_at(
            &LeaseRequest::new(
                entry.clone(),
                OwnerId::new("owner-2").unwrap(),
                Duration::from_secs(0),
                1_000,
            ),
            now,
        )
        .unwrap();
    assert!(
        second.generation() > first.generation(),
        "generation must never be reused after reclamation"
    );

    let stale_replay = store_a
        .reclaim_plan_at(&plan_a, now, ReclaimBudget::bytes(1_000), None)
        .unwrap();
    assert!(stale_replay.reclaimed_entries().is_empty());
    assert_eq!(stale_replay.reclaimed_bytes(), 0);
    assert_eq!(stale_replay.skipped().len(), 1);
    assert_eq!(
        stale_replay.skipped()[0].reason(),
        SkipReason::GenerationChanged
    );
    assert!(recreated_dir.join("artifact.bin").is_file());

    // 3) Recreation regression (all platforms, including Linux inode reuse and
    // Windows): removing and recreating the directory after enumeration loses
    // the non-reusable ownership marker and must be preserved.
    let plan_before_recreate = store_a
        .preview_at(now, ReclaimBudget::bytes(1_000))
        .unwrap();
    assert_eq!(plan_before_recreate.candidates().len(), 1);
    fs::remove_dir_all(&recreated_dir).unwrap();
    let replacement = write_payload(sandbox_a.path(), "wt-reused", 1_000);
    let recreate_report = store_a
        .reclaim_plan_at(
            &plan_before_recreate,
            now,
            ReclaimBudget::bytes(1_000),
            None,
        )
        .unwrap();
    assert!(recreate_report.reclaimed_entries().is_empty());
    assert_eq!(recreate_report.reclaimed_bytes(), 0);
    assert_eq!(recreate_report.unreclaimed_bytes(), 1_000);
    assert_eq!(recreate_report.skipped().len(), 1);
    assert_eq!(
        recreate_report.skipped()[0].reason(),
        SkipReason::IdentityChanged
    );
    assert!(
        replacement.join("artifact.bin").is_file(),
        "recreated replacement directory must never be collected"
    );

    // 4) Deterministic swap regression (all platforms): swap a newly leased
    // directory with another directory holding a different ownership marker;
    // under-lock revalidation must reject the swapped directory and preserve it.
    let swap_entry = EntryPath::new("wt-swap-target").unwrap();
    let swap_dir = write_payload(sandbox_a.path(), "wt-swap-target", 900);
    let donor_dir = write_payload(sandbox_b.path(), "donor-other-store", 900);
    store_a
        .acquire_at(
            &LeaseRequest::new(
                swap_entry.clone(),
                OwnerId::new("owner-swap").unwrap(),
                Duration::from_secs(0),
                900,
            ),
            now,
        )
        .unwrap();
    // Give donor_dir a valid marker from store_b (wrong store_id & token).
    store_b
        .acquire_at(
            &LeaseRequest::new(
                EntryPath::new("donor-other-store").unwrap(),
                OwnerId::new("owner-b").unwrap(),
                Duration::from_secs(60),
                900,
            ),
            now,
        )
        .unwrap();

    let plan_before_swap = store_a.preview_at(now, ReclaimBudget::unbounded()).unwrap();
    let moved_aside = sandbox_a.path().join("aside-temp");
    fs::rename(&swap_dir, &moved_aside).unwrap();
    fs::rename(&donor_dir, &swap_dir).unwrap();

    let swap_report = store_a
        .reclaim_plan_at(&plan_before_swap, now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(swap_report.reclaimed_entries().is_empty());
    assert_eq!(swap_report.reclaimed_bytes(), 0);
    assert!(
        swap_report
            .skipped()
            .iter()
            .any(|s| s.entry() == &swap_entry && s.reason() == SkipReason::IdentityChanged)
    );
    assert!(
        swap_dir.join("artifact.bin").is_file(),
        "swapped directory must never be deleted"
    );
    let _ = fs::remove_dir_all(&moved_aside);

    // 5) Swap -> renew -> expiry regression: swapping a leased directory before
    // `renew_at` must cause renewal to fail closed without overwriting the
    // substitute's marker, and once the original lease expires, reclamation
    // must preserve the substitute directory without collecting it.
    let renew_entry = EntryPath::new("wt-renew-swap").unwrap();
    let renew_dir = write_payload(sandbox_a.path(), "wt-renew-swap", 800);
    let renew_owner = OwnerId::new("owner-renew-swap").unwrap();
    let active_rec = store_a
        .acquire_at(
            &LeaseRequest::new(
                renew_entry.clone(),
                renew_owner.clone(),
                Duration::from_secs(60),
                800,
            ),
            now,
        )
        .unwrap();

    // Swap `wt-renew-swap` with a fresh unleased substitute directory.
    let sub_aside = sandbox_a.path().join("renew-orig-aside");
    fs::rename(&renew_dir, &sub_aside).unwrap();
    let substitute_dir = write_payload(sandbox_a.path(), "wt-renew-swap", 800);

    // Renewal must validate prior identity & marker and fail closed.
    assert!(matches!(
        store_a.renew_at(
            &renew_entry,
            &renew_owner,
            active_rec.generation(),
            Duration::from_secs(120),
            800,
            now + Duration::from_secs(10),
        ),
        Err(LeaseError::PathEscape { .. })
    ));

    // After the original lease expires, reclamation must NOT collect the
    // substitute directory.
    let after_expiry = now + Duration::from_secs(120);
    let expiry_report = store_a
        .reclaim_at(after_expiry, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(expiry_report.reclaimed_entries().is_empty());
    assert_eq!(expiry_report.reclaimed_bytes(), 0);
    assert!(
        expiry_report
            .skipped()
            .iter()
            .any(|s| s.entry() == &renew_entry && s.reason() == SkipReason::IdentityChanged)
    );
    assert!(
        substitute_dir.join("artifact.bin").is_file(),
        "substitute directory must survive failed renewal and subsequent expiry"
    );
    let _ = fs::remove_dir_all(&sub_aside);

    // 6) Preexisting foreign `.ruvek-lease-marker` must be preserved on acquire.
    let foreign_entry = EntryPath::new("wt-foreign-marker").unwrap();
    let foreign_dir = write_payload(sandbox_a.path(), "wt-foreign-marker", 400);
    let foreign_marker = foreign_dir.join(".ruvek-lease-marker");
    fs::write(&foreign_marker, "foreign-marker-contents\n").unwrap();
    assert!(matches!(
        store_a.acquire_at(
            &LeaseRequest::new(
                foreign_entry,
                OwnerId::new("owner-foreign").unwrap(),
                Duration::from_secs(60),
                400,
            ),
            after_expiry,
        ),
        Err(LeaseError::PathEscape { .. })
    ));
    assert_eq!(
        fs::read_to_string(&foreign_marker).unwrap(),
        "foreign-marker-contents\n",
        "preexisting foreign marker must be preserved untouched"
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
fn regression_untrusted_trash_unknown_siblings_and_zero_or_per_item_budget_recovery() {
    let sandbox = SyntheticSandbox::new("trash-provenance");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    let e1_dir = write_payload(sandbox.path(), "wt-t1", 600);
    let e2_dir = write_payload(sandbox.path(), "wt-t2", 600);
    for (name, age) in [("wt-t1", 120), ("wt-t2", 60)] {
        store
            .acquire_at(
                &LeaseRequest::new(
                    EntryPath::new(name).unwrap(),
                    OwnerId::new(format!("owner-{name}")).unwrap(),
                    Duration::from_secs(5),
                    600,
                ),
                now - Duration::from_secs(age),
            )
            .unwrap();
    }

    struct CancelOnStash(CancellationToken);
    impl ReclaimHooks for CancelOnStash {
        fn before_stash(&mut self, _entry: &EntryPath) -> io::Result<()> {
            self.0.cancel();
            Ok(())
        }
    }

    let c1 = CancellationToken::new();
    let r1 = store
        .reclaim_with_hooks_at(
            now,
            ReclaimBudget::unbounded(),
            Some(&c1),
            &mut CancelOnStash(c1.clone()),
        )
        .unwrap();
    assert!(r1.interrupted());
    assert!(!e1_dir.exists());
    assert!(e2_dir.exists());

    // 1) Zero budget must NOT purge leftover trash or any candidate, AND must
    // still account the retained valid trash in stranded_bytes / unreclaimed_bytes.
    let zero_report = store
        .reclaim_at(now, ReclaimBudget::bytes(0), None)
        .unwrap();
    assert_eq!(zero_report.reclaimed_bytes(), 0);
    assert_eq!(zero_report.reclaimed_trash_entries(), 0);
    assert_eq!(zero_report.stranded_bytes(), 600);
    assert_eq!(zero_report.unreclaimed_bytes(), 600);
    assert!(zero_report.reclaimed_entries().is_empty());
    assert!(zero_report.budget_met());
    assert!(e2_dir.join("artifact.bin").is_file());

    // 2) Drop a forged `trash-forged` directory without an `.origin` receipt.
    // Sweep must NEVER delete it and must stop conservatively without deleting e2.
    let forged = sandbox.path().join(".ruvek-leases/trash/trash-forged");
    fs::create_dir_all(&forged).unwrap();
    fs::write(forged.join("secret.bin"), vec![b'z'; 333]).unwrap();

    let untrusted_report = store
        .reclaim_at(now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(untrusted_report.stopped_on_uncertainty());
    assert_eq!(untrusted_report.reclaimed_bytes(), 0);
    assert_eq!(untrusted_report.reclaimed_trash_entries(), 0);
    assert_eq!(untrusted_report.stranded_bytes(), 600);
    assert!(untrusted_report.reclaimed_entries().is_empty());
    assert!(
        untrusted_report
            .failures()
            .iter()
            .any(|f| f.kind() == FailureKind::UntrustedTrash)
    );
    assert!(
        forged.join("secret.bin").is_file(),
        "untrusted trash-* directory must never be deleted"
    );
    assert!(
        e2_dir.join("artifact.bin").is_file(),
        "sweep must stop conservatively on untrusted trash"
    );
    fs::remove_dir_all(&forged).unwrap();

    // 3) Per-item budget recovery control: budget 500 B purges the 600 B
    // verified trash item and stops with budget met, sparing e2.
    let budgeted_recovery = store
        .reclaim_at(now, ReclaimBudget::bytes(500), None)
        .unwrap();
    assert!(!budgeted_recovery.stopped_on_uncertainty());
    assert_eq!(budgeted_recovery.reclaimed_trash_entries(), 1);
    assert_eq!(budgeted_recovery.reclaimed_bytes(), 600);
    assert_eq!(budgeted_recovery.stranded_bytes(), 0);
    assert!(budgeted_recovery.budget_met());
    assert!(budgeted_recovery.reclaimed_entries().is_empty());
    assert!(
        e2_dir.join("artifact.bin").is_file(),
        "second entry must be spared once trash recovery satisfies 500 B budget"
    );

    // 4) Stash e2 and interrupt before purge, then drop an unknown sibling
    // inside the valid trash container alongside `payload`: recovery must purge
    // ONLY `payload`, preserve the unknown sibling intact, and halt conservatively.
    let e3_dir = write_payload(sandbox.path(), "wt-t3", 500);
    store
        .acquire_at(
            &LeaseRequest::new(
                EntryPath::new("wt-t3").unwrap(),
                OwnerId::new("owner-wt-t3").unwrap(),
                Duration::from_secs(5),
                500,
            ),
            now - Duration::from_secs(30),
        )
        .unwrap();
    let c2 = CancellationToken::new();
    let r2 = store
        .reclaim_with_hooks_at(
            now,
            ReclaimBudget::unbounded(),
            Some(&c2),
            &mut CancelOnStash(c2.clone()),
        )
        .unwrap();
    assert!(r2.interrupted());
    assert!(!e2_dir.exists());
    assert!(e3_dir.exists());

    let trash_root = sandbox.path().join(".ruvek-leases/trash");
    let valid_trash_dir = fs::read_dir(&trash_root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("verified trash dir must exist");
    let unknown_sibling = valid_trash_dir.join("foreign-sibling.txt");
    fs::write(&unknown_sibling, vec![b'k'; 111]).unwrap();

    let sibling_report = store
        .reclaim_at(now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(sibling_report.stopped_on_uncertainty());
    assert_eq!(sibling_report.reclaimed_trash_entries(), 1);
    assert_eq!(sibling_report.reclaimed_bytes(), 600);
    assert!(!valid_trash_dir.join("payload").exists());
    assert!(
        unknown_sibling.is_file(),
        "unknown sibling inside trash container must be preserved"
    );
    assert!(
        e3_dir.join("artifact.bin").is_file(),
        "sweep must stop conservatively after discovering unknown trash sibling"
    );
    fs::remove_dir_all(&valid_trash_dir).unwrap();

    // 5) Clean up e3 and run post-failure control.
    let finish = store
        .reclaim_at(now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert_eq!(finish.reclaimed_bytes(), 500);
    assert_control_expired_reclaimed_while_active_protected(
        &store,
        sandbox.path(),
        "trash-ok",
        now + Duration::from_secs(10),
        0,
        0,
    );
}

#[test]
fn regression_missing_entry_post_rename_failure_and_partial_purge_stop_conservatively() {
    let sandbox = SyntheticSandbox::new("conservative");
    let store = LeaseStore::open(sandbox.path()).unwrap();
    let now = base_time();

    // 1) Missing entry on disk must never inflate reclaimed_bytes.
    let missing_entry = EntryPath::new("wt-missing").unwrap();
    store
        .acquire_at(
            &LeaseRequest::new(
                missing_entry.clone(),
                OwnerId::new("owner-missing").unwrap(),
                Duration::from_secs(5),
                4_096,
            ),
            now - Duration::from_secs(60),
        )
        .unwrap();
    let missing_report = store
        .reclaim_at(now, ReclaimBudget::bytes(4_096), None)
        .unwrap();
    assert_eq!(missing_report.reclaimed_bytes(), 0);
    assert!(missing_report.reclaimed_entries().is_empty());
    assert!(!missing_report.budget_met());
    assert_eq!(missing_report.skipped().len(), 1);
    assert_eq!(
        missing_report.skipped()[0].reason(),
        SkipReason::MissingOnDisk
    );

    // 2) Post-rename failure (error right after rename into trash before
    // removing the live record) must account stranded_bytes conservatively and
    // halt without touching the second expired entry.
    let first_dir = write_payload(sandbox.path(), "wt-post-rename", 1_000);
    let second_dir = write_payload(sandbox.path(), "wt-spared-after-err", 700);
    for (name, age, size) in [
        ("wt-post-rename", 120, 1_000),
        ("wt-spared-after-err", 60, 700),
    ] {
        store
            .acquire_at(
                &LeaseRequest::new(
                    EntryPath::new(name).unwrap(),
                    OwnerId::new(format!("owner-{name}")).unwrap(),
                    Duration::from_secs(5),
                    size,
                ),
                now - Duration::from_secs(age),
            )
            .unwrap();
    }

    struct FailAfterRename;
    impl ReclaimHooks for FailAfterRename {
        fn before_remove_record(&mut self, _entry: &EntryPath) -> io::Result<()> {
            Err(io::Error::other("simulated failure after rename"))
        }
    }

    let post_rename_report = store
        .reclaim_with_hooks_at(now, ReclaimBudget::unbounded(), None, &mut FailAfterRename)
        .unwrap();
    assert!(post_rename_report.stopped_on_uncertainty());
    assert_eq!(post_rename_report.reclaimed_bytes(), 0);
    assert_eq!(post_rename_report.stranded_bytes(), 1_000);
    assert_eq!(post_rename_report.unreclaimed_bytes(), 1_700);
    assert!(!first_dir.exists());
    assert!(
        second_dir.join("artifact.bin").is_file(),
        "second entry must not be touched after post-rename uncertainty"
    );

    // Next sweep recovers the stranded trash, cleans up its stale record, and
    // reclaims the second entry cleanly.
    let recovered = store
        .reclaim_at(now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(!recovered.stopped_on_uncertainty());
    assert_eq!(recovered.reclaimed_trash_entries(), 1);
    assert_eq!(recovered.reclaimed_bytes(), 1_700);
    assert!(!second_dir.exists());

    // 3) Purge failure (simulating partial/failed purge) must credit 0
    // reclaimed bytes, stop conservatively without removing subsequent entries,
    // and recover cleanly on retry.
    let p1_dir = write_payload(sandbox.path(), "wt-purge-fail", 900);
    let p2_dir = write_payload(sandbox.path(), "wt-purge-after", 500);
    for (name, age, size) in [("wt-purge-fail", 120, 900), ("wt-purge-after", 60, 500)] {
        store
            .acquire_at(
                &LeaseRequest::new(
                    EntryPath::new(name).unwrap(),
                    OwnerId::new(format!("owner-{name}")).unwrap(),
                    Duration::from_secs(5),
                    size,
                ),
                now - Duration::from_secs(age),
            )
            .unwrap();
    }

    struct FailOnPurge;
    impl ReclaimHooks for FailOnPurge {
        fn before_purge(&mut self, _entry: &EntryPath) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "simulated ENOSPC during purge",
            ))
        }
    }

    let purge_fail_report = store
        .reclaim_with_hooks_at(now, ReclaimBudget::unbounded(), None, &mut FailOnPurge)
        .unwrap();
    assert!(purge_fail_report.stopped_on_uncertainty());
    assert!(purge_fail_report.disk_exhausted());
    assert_eq!(purge_fail_report.reclaimed_bytes(), 0);
    assert_eq!(purge_fail_report.stranded_bytes(), 900);
    assert!(!p1_dir.exists());
    assert!(
        p2_dir.join("artifact.bin").is_file(),
        "subsequent entry must remain untouched after purge failure"
    );

    let retry = store
        .reclaim_at(now, ReclaimBudget::unbounded(), None)
        .unwrap();
    assert!(!retry.stopped_on_uncertainty());
    assert_eq!(retry.reclaimed_trash_entries(), 1);
    assert_eq!(retry.reclaimed_bytes(), 1_400);
    assert!(!p2_dir.exists());

    assert_control_expired_reclaimed_while_active_protected(
        &store,
        sandbox.path(),
        "conservative-ok",
        now + Duration::from_secs(10),
        0,
        0,
    );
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
    assert_eq!(
        recovery_report.reclaimed_entries(),
        std::slice::from_ref(&second_entry)
    );
    assert_eq!(recovery_report.reclaimed_bytes(), 1_024 + 768);
    assert_eq!(recovery_report.stranded_bytes(), 0);
    assert_eq!(recovery_report.unrecognized_bytes(), 2_048);
    assert_eq!(recovery_report.unreclaimed_bytes(), 2_048);
    assert!(!second_dir.exists());
    assert!(
        unknown_dir.join("artifact.bin").is_file(),
        "unrecognized directory must survive recovery sweep"
    );

    fs::remove_dir_all(&unknown_dir).unwrap();

    // 4) Repeat control after failure regressions to prove zero leaked state.
    assert_control_expired_reclaimed_while_active_protected(
        &store,
        sandbox.path(),
        "post-failure",
        now + Duration::from_secs(10),
        0,
        0,
    );
}

#[test]
fn rejects_path_traversal_and_escape_attempts_on_all_platforms() {
    let sandbox = SyntheticSandbox::new("escapes");
    assert!(matches!(
        LeaseStore::open(sandbox.path().join("nonexistent-root")),
        Err(LeaseError::PathEscape { .. })
    ));
    let traversal = sandbox.path().join("child").join("..");
    assert!(
        traversal
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "traversal test path must contain a ParentDir component: {}",
        traversal.display()
    );
    assert!(matches!(
        LeaseStore::open(&traversal),
        Err(LeaseError::PathEscape { .. })
    ));
    for bad in [
        "../outside-secret",
        "nested/../escape",
        "/absolute/path",
        ".ruvek-leases/entries",
        ".RUVEK-LEASES/entries",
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

    assert!(matches!(
        EntryPath::new("../outside-secret"),
        Err(LeaseError::PathEscape { .. })
    ));
}
