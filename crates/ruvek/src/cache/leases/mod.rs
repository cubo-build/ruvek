// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Lease-protected build directory reclamation.
//!
//! Concurrent worktrees and checkouts can lose active build artifacts if disk
//! reclamation sweeps directories blindly. This module limits collection to
//! owned, expired entries tracked in a private metadata store under the managed
//! root:
//!
//! - **Private lease metadata**: records owner, store-wide monotonic
//!   generation (never reused), expiry timestamp, byte size, on-disk object
//!   identity, and a non-reusable ownership marker inside the directory under
//!   `<root>/.ruvek-leases/`.
//! - **Exclusive active coverage**: refuses to overwrite an active lease or to
//!   acquire an overlapping ancestor, descendant, or alias while an active
//!   lease exists.
//! - **Dry-run preview**: [`LeaseStore::preview`] and [`LeaseStore::preview_at`]
//!   enumerate reclaimable entries up to a declared [`ReclaimBudget`] without
//!   mutating the filesystem, binding the plan to the store's persistent root
//!   and object identities.
//! - **Under-lock revalidation**: before and after moving any candidate,
//!   reclamation verifies store identity, record presence, matching generation,
//!   expired state, absence of active descendants/ancestors/aliases, matching
//!   object identity and non-reusable ownership marker, and symlink-free
//!   containment.
//! - **Provenance-verified crash-safe removal**: removals write a private
//!   trash provenance receipt before atomically renaming the live entry into
//!   trash, purge strictly the proven payload serialized under lock while
//!   preserving any unknown siblings, recover only provenance-verified trash
//!   within the per-item budget (including `0`), leave unrecognized directories
//!   untouched, and halt conservatively on uncertainty while reporting
//!   unreclaimed bytes.

mod error;
mod fs_safe;
mod reclaim;
mod store;

use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::build::process::CancellationToken;

pub use error::LeaseError;
pub use reclaim::{
    FailureKind, ReclaimBudget, ReclaimCandidate, ReclaimFailure, ReclaimHooks, ReclaimPlan,
    ReclaimReport, SkipReason, SkippedEntry, UnrecognizedEntry,
};
pub use store::{EntryPath, LeaseRecord, OwnerId};

use fs_safe::{
    inspect_object_identity, paths_overlap_or_alias, resolve_contained_path, validate_existing_dir,
};
use reclaim::{NoopHooks, build_plan, execute_plan};
use store::PrivateStoreLayout;

/// Parameters for acquiring or updating a lease on a managed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRequest {
    entry: EntryPath,
    owner: OwnerId,
    ttl: Duration,
    size_bytes: u64,
}

impl LeaseRequest {
    /// Creates a new [`LeaseRequest`] for `entry` owned by `owner`.
    #[must_use]
    pub const fn new(entry: EntryPath, owner: OwnerId, ttl: Duration, size_bytes: u64) -> Self {
        Self {
            entry,
            owner,
            ttl,
            size_bytes,
        }
    }

    /// Relative path of the managed entry.
    #[must_use]
    pub fn entry(&self) -> &EntryPath {
        &self.entry
    }

    /// Owner requesting the lease.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Requested lease duration from acquisition time.
    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Declared size of the entry in bytes.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

/// Private lease store rooted at a single validated directory.
#[derive(Clone, Debug)]
pub struct LeaseStore {
    layout: PrivateStoreLayout,
}

impl LeaseStore {
    /// Opens or initializes a private lease store inside `root`.
    ///
    /// `root` must already exist as a real directory with no `..` components
    /// and no symlinks along any component.
    ///
    /// # Errors
    /// Returns [`LeaseError::PathEscape`] if `root` does not exist, is not a
    /// directory, contains `..`, or traverses a symlink, or [`LeaseError::Io`]
    /// if the private metadata subdirectories cannot be created.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, LeaseError> {
        let validated = validate_existing_dir(root.as_ref())?;
        let layout = PrivateStoreLayout::ensure(validated)?;
        Ok(Self { layout })
    }

    /// Validated managed root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.layout.root.path
    }

    /// Persistent unique identifier of this store.
    #[must_use]
    pub fn store_id(&self) -> &str {
        &self.layout.store_id
    }

    /// Acquires a lease at `SystemTime::now()`.
    ///
    /// # Errors
    /// See [`Self::acquire_at`].
    pub fn acquire(&self, request: &LeaseRequest) -> Result<LeaseRecord, LeaseError> {
        self.acquire_at(request, SystemTime::now())
    }

    /// Acquires a lease at an explicit timestamp `now`, allocating a strictly
    /// increasing generation number that is never reused.
    ///
    /// Refuses to overwrite an existing active lease or to overlap any active
    /// ancestor, descendant, or filesystem alias. When the target entry exists
    /// as a directory on disk, writes a non-reusable ownership marker inside it
    /// so later recreation or swaps cannot spoof ownership.
    ///
    /// # Errors
    /// Returns [`LeaseError::ActiveLease`] if an active lease already covers
    /// the entry, an ancestor, a descendant, or an alias;
    /// [`LeaseError::PathEscape`] if the entry escapes the root or traverses a
    /// symlink; [`LeaseError::InvalidInput`] on timestamp overflow;
    /// [`LeaseError::NoSpace`] on disk exhaustion; or [`LeaseError::Io`] on
    /// filesystem failures.
    pub fn acquire_at(
        &self,
        request: &LeaseRequest,
        now: SystemTime,
    ) -> Result<LeaseRecord, LeaseError> {
        let _guard = self.layout.lock_exclusive()?;
        self.layout.verify_store_state()?;
        let contained = resolve_contained_path(&self.layout.root, request.entry.as_path(), true)?;
        let expires_at = now.checked_add(request.ttl).ok_or_else(|| {
            LeaseError::invalid_input("ttl", "lease expiry timestamp overflowed SystemTime")
        })?;

        for existing in self.layout.list_records()? {
            if existing.is_active_at(now)
                && paths_overlap_or_alias(
                    &self.layout.root.path,
                    existing.entry().as_path(),
                    request.entry.as_path(),
                )?
            {
                return Err(LeaseError::ActiveLease {
                    entry: existing.entry().as_path().to_path_buf(),
                    owner: existing.owner().as_str().to_owned(),
                    expires_at: existing.expires_at(),
                });
            }
        }

        let generation = self.layout.allocate_generation()?;
        let object_identity = inspect_object_identity(&contained)?;
        let had_preexisting_marker = object_identity.is_some_and(|id| id.is_dir)
            && std::fs::symlink_metadata(contained.join(fs_safe::LEASE_MARKER_NAME)).is_ok();
        let marker_token = if object_identity.is_some_and(|id| id.is_dir) {
            Some(self.layout.write_ownership_marker(
                &contained,
                &request.entry,
                generation,
                None,
            )?)
        } else {
            None
        };
        let record = LeaseRecord {
            entry: request.entry.clone(),
            owner: request.owner.clone(),
            generation,
            expires_at,
            size_bytes: request.size_bytes,
            active: true,
            object_identity,
            marker_token,
        };
        if let Err(err) = self.layout.write_record(&record) {
            if record.marker_token.is_some() && !had_preexisting_marker {
                let _ = std::fs::remove_file(contained.join(fs_safe::LEASE_MARKER_NAME));
            }
            return Err(err);
        }
        Ok(record)
    }

    /// Renews an existing lease matching `owner` and `expected_generation`,
    /// advancing its generation, ownership marker, and expiry timestamp.
    ///
    /// If writing the updated lease record fails (for example due to `ENOSPC`)
    /// after updating the directory ownership marker, the marker retains
    /// provenance from `expected_generation` so a retry with
    /// `expected_generation` recovers cleanly once space is available.
    ///
    /// # Errors
    /// Returns [`LeaseError::UnknownEntry`], [`LeaseError::OwnerMismatch`],
    /// [`LeaseError::GenerationMismatch`], [`LeaseError::ActiveLease`],
    /// [`LeaseError::PathEscape`], [`LeaseError::NoSpace`], or
    /// [`LeaseError::Io`] if validation or persistence fails.
    pub fn renew_at(
        &self,
        entry: &EntryPath,
        owner: &OwnerId,
        expected_generation: u64,
        ttl: Duration,
        size_bytes: u64,
        now: SystemTime,
    ) -> Result<LeaseRecord, LeaseError> {
        let _guard = self.layout.lock_exclusive()?;
        self.layout.verify_store_state()?;
        let contained = resolve_contained_path(&self.layout.root, entry.as_path(), true)?;
        let all_records = self.layout.list_records()?;
        let Some(existing) = all_records.iter().find(|rec| rec.entry() == entry) else {
            return Err(LeaseError::UnknownEntry {
                entry: entry.as_path().to_path_buf(),
            });
        };
        if existing.owner() != owner {
            return Err(LeaseError::OwnerMismatch {
                entry: entry.as_path().to_path_buf(),
                expected: owner.as_str().to_owned(),
                actual: existing.owner().as_str().to_owned(),
            });
        }
        if existing.generation() != expected_generation {
            return Err(LeaseError::GenerationMismatch {
                entry: entry.as_path().to_path_buf(),
                expected: expected_generation,
                actual: existing.generation(),
            });
        }
        for other in &all_records {
            if other.entry() != entry
                && other.is_active_at(now)
                && paths_overlap_or_alias(
                    &self.layout.root.path,
                    other.entry().as_path(),
                    entry.as_path(),
                )?
            {
                return Err(LeaseError::ActiveLease {
                    entry: other.entry().as_path().to_path_buf(),
                    owner: other.owner().as_str().to_owned(),
                    expires_at: other.expires_at(),
                });
            }
        }

        let expires_at = now.checked_add(ttl).ok_or_else(|| {
            LeaseError::invalid_input("ttl", "lease expiry timestamp overflowed SystemTime")
        })?;
        let object_identity = inspect_object_identity(&contained)?;
        // Validate previous object identity and ownership marker before
        // renewing so a swapped or recreated substitute directory can never be
        // blessed with a fresh ownership marker.
        let prior_proof_ok = match (
            existing.object_identity,
            existing.marker_token.as_deref(),
            object_identity,
        ) {
            (Some(prev_id), Some(prev_tok), Some(curr_id))
                if prev_id == curr_id && curr_id.is_dir =>
            {
                self.layout.verify_ownership_marker(
                    &contained,
                    entry,
                    existing.generation(),
                    prev_tok,
                )?
            }
            (None, None, None) => true,
            _ => false,
        };
        if !prior_proof_ok {
            return Err(LeaseError::path_escape(
                &contained,
                "entry identity or ownership marker changed before renewal",
            ));
        }

        let generation = self.layout.allocate_generation()?;
        let marker_token = if let (Some(id), Some(prev_tok)) =
            (object_identity, existing.marker_token.as_deref())
            && id.is_dir
        {
            Some(self.layout.write_ownership_marker(
                &contained,
                entry,
                generation,
                Some((existing.generation(), prev_tok)),
            )?)
        } else {
            None
        };
        let record = LeaseRecord {
            entry: entry.clone(),
            owner: owner.clone(),
            generation,
            expires_at,
            size_bytes,
            active: true,
            object_identity,
            marker_token,
        };
        self.layout.write_record(&record)?;
        Ok(record)
    }

    /// Explicitly marks an active lease as released so it becomes eligible for
    /// reclamation without waiting for its TTL.
    ///
    /// # Errors
    /// Returns [`LeaseError::UnknownEntry`], [`LeaseError::OwnerMismatch`], or
    /// [`LeaseError::GenerationMismatch`] if the stored lease does not match.
    pub fn release(
        &self,
        entry: &EntryPath,
        owner: &OwnerId,
        expected_generation: u64,
    ) -> Result<LeaseRecord, LeaseError> {
        let _guard = self.layout.lock_exclusive()?;
        self.layout.verify_store_state()?;
        let Some(existing) = self.layout.read_record(entry)? else {
            return Err(LeaseError::UnknownEntry {
                entry: entry.as_path().to_path_buf(),
            });
        };
        if existing.owner() != owner {
            return Err(LeaseError::OwnerMismatch {
                entry: entry.as_path().to_path_buf(),
                expected: owner.as_str().to_owned(),
                actual: existing.owner().as_str().to_owned(),
            });
        }
        if existing.generation() != expected_generation {
            return Err(LeaseError::GenerationMismatch {
                entry: entry.as_path().to_path_buf(),
                expected: expected_generation,
                actual: existing.generation(),
            });
        }
        let generation = self.layout.allocate_generation()?;
        let contained = resolve_contained_path(&self.layout.root, entry.as_path(), true)?;
        let object_identity = inspect_object_identity(&contained)?;
        let marker_token = if let (Some(id), Some(prev_tok)) =
            (object_identity, existing.marker_token.as_deref())
            && id.is_dir
            && existing.object_identity == object_identity
            && self.layout.verify_ownership_marker(
                &contained,
                entry,
                existing.generation(),
                prev_tok,
            )? {
            Some(self.layout.write_ownership_marker(
                &contained,
                entry,
                generation,
                Some((existing.generation(), prev_tok)),
            )?)
        } else {
            None
        };
        let record = LeaseRecord {
            entry: existing.entry,
            owner: existing.owner,
            generation,
            expires_at: existing.expires_at,
            size_bytes: existing.size_bytes,
            active: false,
            object_identity,
            marker_token,
        };
        self.layout.write_record(&record)?;
        Ok(record)
    }

    /// Reads the stored lease record for `entry`, if any.
    ///
    /// # Errors
    /// Returns [`LeaseError::CorruptRecord`] or [`LeaseError::Io`] if the
    /// record cannot be read or decoded safely.
    pub fn get(&self, entry: &EntryPath) -> Result<Option<LeaseRecord>, LeaseError> {
        let _guard = self.layout.lock_exclusive()?;
        self.layout.read_record(entry)
    }

    /// Lists all stored lease records sorted by entry path.
    ///
    /// # Errors
    /// Returns [`LeaseError::CorruptRecord`] or [`LeaseError::Io`] if any
    /// stored record is unreadable or malformed.
    pub fn list(&self) -> Result<Vec<LeaseRecord>, LeaseError> {
        let _guard = self.layout.lock_exclusive()?;
        self.layout.list_records()
    }

    /// Produces a read-only dry-run reclamation preview at `SystemTime::now()`.
    ///
    /// # Errors
    /// See [`Self::preview_at`].
    pub fn preview(&self, budget: ReclaimBudget) -> Result<ReclaimPlan, LeaseError> {
        self.preview_at(SystemTime::now(), budget)
    }

    /// Produces a read-only dry-run reclamation preview at `now` without
    /// modifying any directory or metadata.
    ///
    /// # Errors
    /// Returns [`LeaseError::PathEscape`], [`LeaseError::CorruptRecord`], or
    /// [`LeaseError::Io`] if the store or root cannot be inspected safely.
    pub fn preview_at(
        &self,
        now: SystemTime,
        budget: ReclaimBudget,
    ) -> Result<ReclaimPlan, LeaseError> {
        build_plan(&self.layout, now, budget)
    }

    /// Enumerates and reclaims expired owned entries at `SystemTime::now()`
    /// until `budget` is met.
    ///
    /// # Errors
    /// See [`Self::reclaim_at`].
    pub fn reclaim(
        &self,
        budget: ReclaimBudget,
        cancel: Option<&CancellationToken>,
    ) -> Result<ReclaimReport, LeaseError> {
        self.reclaim_at(SystemTime::now(), budget, cancel)
    }

    /// Enumerates and reclaims expired owned entries at `now` until `budget` is
    /// met, revalidating every candidate under lock before removal.
    ///
    /// # Errors
    /// Returns [`LeaseError`] if the store itself cannot be validated or locked.
    /// Per-entry removal failures (such as `ENOSPC`) are recorded in
    /// [`ReclaimReport::failures`] alongside [`ReclaimReport::unreclaimed_bytes`].
    pub fn reclaim_at(
        &self,
        now: SystemTime,
        budget: ReclaimBudget,
        cancel: Option<&CancellationToken>,
    ) -> Result<ReclaimReport, LeaseError> {
        let plan = build_plan(&self.layout, now, budget)?;
        let mut hooks = NoopHooks;
        execute_plan(&self.layout, &plan, now, budget, cancel, &mut hooks)
    }

    /// Executes a previously enumerated [`ReclaimPlan`], verifying that the
    /// plan belongs to this store's persistent root identity and revalidating
    /// every candidate under lock before removal.
    ///
    /// # Errors
    /// Returns [`LeaseError::PlanMismatch`] if `plan` was created for a
    /// different store, or another [`LeaseError`] if the store cannot be
    /// validated or locked.
    pub fn reclaim_plan_at(
        &self,
        plan: &ReclaimPlan,
        now: SystemTime,
        budget: ReclaimBudget,
        cancel: Option<&CancellationToken>,
    ) -> Result<ReclaimReport, LeaseError> {
        let mut hooks = NoopHooks;
        execute_plan(&self.layout, plan, now, budget, cancel, &mut hooks)
    }

    /// Enumerates and reclaims expired owned entries with custom
    /// [`ReclaimHooks`] for deterministic fault or concurrency testing.
    ///
    /// # Errors
    /// Returns [`LeaseError`] if the store itself cannot be validated or locked.
    pub fn reclaim_with_hooks_at(
        &self,
        now: SystemTime,
        budget: ReclaimBudget,
        cancel: Option<&CancellationToken>,
        hooks: &mut impl ReclaimHooks,
    ) -> Result<ReclaimReport, LeaseError> {
        let plan = build_plan(&self.layout, now, budget)?;
        execute_plan(&self.layout, &plan, now, budget, cancel, hooks)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Component, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    use super::{EntryPath, LeaseError, LeaseRequest, LeaseStore, OwnerId, ReclaimBudget};

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(0);

    struct SyntheticRoot {
        path: PathBuf,
    }

    impl SyntheticRoot {
        fn new(label: &str) -> Self {
            #[cfg(unix)]
            let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
            #[cfg(not(unix))]
            let base = std::env::temp_dir();
            loop {
                let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!(
                    "ruvek-cache-leases-unit-{label}-{}-{seq}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("failed to create synthetic dir: {error}"),
                }
            }
        }
    }

    impl Drop for SyntheticRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn rejects_path_escapes_and_private_store_targets() {
        for bad in [
            "",
            "..",
            "../escape",
            "a/../b",
            "/abs/path",
            ".",
            ".ruvek-leases/x",
            ".RUVEK-LEASES/entries",
            ".Ruvek-Leases",
        ] {
            assert!(
                matches!(EntryPath::new(bad), Err(LeaseError::PathEscape { .. })),
                "expected PathEscape for {bad:?}"
            );
        }
        assert!(matches!(
            OwnerId::new("   "),
            Err(LeaseError::InvalidInput { .. })
        ));
        assert!(matches!(
            OwnerId::new("owner\nbad"),
            Err(LeaseError::InvalidInput { .. })
        ));
    }

    #[test]
    fn rejects_nonexistent_and_traversal_root() {
        let dir = SyntheticRoot::new("bad-root");
        assert!(matches!(
            LeaseStore::open(dir.path.join("missing")),
            Err(LeaseError::PathEscape { .. })
        ));
        let traversal = dir.path.join("sub").join("..");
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
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_root_and_symlinked_entry() {
        use std::os::unix::fs::symlink;

        let holder = SyntheticRoot::new("symlink");
        let real = holder.path.join("real");
        let outside = holder.path.join("outside");
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"do-not-delete").unwrap();

        let root_link = holder.path.join("link");
        symlink(&outside, &root_link).unwrap();
        assert!(matches!(
            LeaseStore::open(&root_link),
            Err(LeaseError::PathEscape { .. })
        ));

        let store = LeaseStore::open(&real).unwrap();
        symlink(&outside, real.join("escaped-entry")).unwrap();
        let entry = EntryPath::new("escaped-entry").unwrap();
        let owner = OwnerId::new("wt-1").unwrap();
        let req = LeaseRequest::new(entry, owner, Duration::from_secs(60), 100);
        assert!(matches!(
            store.acquire_at(&req, UNIX_EPOCH + Duration::from_secs(1000)),
            Err(LeaseError::PathEscape { .. })
        ));
        assert!(outside.join("keep.txt").is_file());
    }

    #[test]
    fn generation_increments_and_corrupt_record_fails_closed() {
        let dir = SyntheticRoot::new("gen");
        let store = LeaseStore::open(&dir.path).unwrap();
        let t0 = UNIX_EPOCH + Duration::from_secs(1_000);
        let entry = EntryPath::new("wt-alpha").unwrap();
        let owner = OwnerId::new("checkout-a").unwrap();

        let first = store
            .acquire_at(
                &LeaseRequest::new(entry.clone(), owner.clone(), Duration::from_secs(30), 256),
                t0,
            )
            .unwrap();
        assert_eq!(first.generation(), 1);
        assert!(first.is_active_at(t0 + Duration::from_secs(10)));
        assert!(first.is_expired_at(t0 + Duration::from_secs(30)));

        // Overwriting an active lease must fail closed.
        assert!(matches!(
            store.acquire_at(
                &LeaseRequest::new(
                    entry.clone(),
                    OwnerId::new("checkout-b").unwrap(),
                    Duration::from_secs(30),
                    256,
                ),
                t0 + Duration::from_secs(5),
            ),
            Err(LeaseError::ActiveLease { .. })
        ));

        let renewed = store
            .renew_at(
                &entry,
                &owner,
                1,
                Duration::from_secs(60),
                512,
                t0 + Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(renewed.generation(), 2);
        assert_eq!(renewed.size_bytes(), 512);

        // Truncate the stored lease file to simulate corruption.
        let entries_dir = dir.path.join(".ruvek-leases/entries");
        let lease_file = fs::read_dir(&entries_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::write(&lease_file, "ruvek-cache-lease-v1\nentry=wt-alpha\n").unwrap();

        assert!(matches!(
            store.preview_at(t0 + Duration::from_secs(100), ReclaimBudget::unbounded()),
            Err(LeaseError::CorruptRecord { .. })
        ));
    }

    #[test]
    fn renew_recovers_after_simulated_enospc_between_marker_and_record() {
        let dir = SyntheticRoot::new("renew-enospc");
        let store = LeaseStore::open(&dir.path).unwrap();
        let t0 = UNIX_EPOCH + Duration::from_secs(2_000);

        let entry_dir = dir.path.join("wt-renew-enospc");
        fs::create_dir_all(&entry_dir).unwrap();
        fs::write(entry_dir.join("artifact.bin"), vec![b'a'; 512]).unwrap();

        let entry = EntryPath::new("wt-renew-enospc").unwrap();
        let owner = OwnerId::new("checkout-renew").unwrap();
        let acquired = store
            .acquire_at(
                &LeaseRequest::new(entry.clone(), owner.clone(), Duration::from_secs(30), 512),
                t0,
            )
            .unwrap();
        assert_eq!(acquired.generation(), 1);

        // Simulate two consecutive ENOSPC failures while writing the updated
        // `.lease` record AFTER `.ruvek-lease-marker` has already been updated.
        for step in [5_u64, 8_u64] {
            super::store::fail_next_atomic_write_with_no_space("write lease record");
            assert!(matches!(
                store.renew_at(
                    &entry,
                    &owner,
                    1,
                    Duration::from_secs(60),
                    512,
                    t0 + Duration::from_secs(step),
                ),
                Err(LeaseError::NoSpace { .. })
            ));
            assert_eq!(store.get(&entry).unwrap().unwrap().generation(), 1);
        }

        let marker_raw = fs::read_to_string(entry_dir.join(".ruvek-lease-marker")).unwrap();
        assert!(marker_raw.contains("generation=3\n"));
        assert!(marker_raw.contains("prev_generation=1\n"));

        // Once space is available, retrying `renew_at` with expected_generation = 1 recovers.
        let recovered = store
            .renew_at(
                &entry,
                &owner,
                1,
                Duration::from_secs(60),
                640,
                t0 + Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(recovered.generation(), 4);
        assert_eq!(recovered.size_bytes(), 640);

        let follow_up = store
            .renew_at(
                &entry,
                &owner,
                4,
                Duration::from_secs(60),
                640,
                t0 + Duration::from_secs(15),
            )
            .unwrap();
        assert_eq!(follow_up.generation(), 5);

        // Also verify that if a renewal fails with ENOSPC after marker write
        // and is never retried before expiry, reclamation still verifies
        // ownership provenance and collects the expired directory cleanly.
        let unretried_dir = dir.path.join("wt-unretried-enospc");
        fs::create_dir_all(&unretried_dir).unwrap();
        fs::write(unretried_dir.join("artifact.bin"), vec![b'b'; 256]).unwrap();
        let unretried_entry = EntryPath::new("wt-unretried-enospc").unwrap();
        let unretried_owner = OwnerId::new("checkout-unretried").unwrap();
        let unretried = store
            .acquire_at(
                &LeaseRequest::new(
                    unretried_entry.clone(),
                    unretried_owner.clone(),
                    Duration::from_secs(20),
                    256,
                ),
                t0,
            )
            .unwrap();

        super::store::fail_next_atomic_write_with_no_space("write lease record");
        assert!(matches!(
            store.renew_at(
                &unretried_entry,
                &unretried_owner,
                unretried.generation(),
                Duration::from_secs(120),
                256,
                t0 + Duration::from_secs(5),
            ),
            Err(LeaseError::NoSpace { .. })
        ));

        let reclaim_report = store
            .reclaim_at(
                t0 + Duration::from_secs(25),
                ReclaimBudget::unbounded(),
                None,
            )
            .unwrap();
        assert_eq!(
            reclaim_report.reclaimed_entries(),
            std::slice::from_ref(&unretried_entry)
        );
        assert_eq!(reclaim_report.reclaimed_bytes(), 256);
        assert!(!unretried_dir.exists());
        assert!(entry_dir.join("artifact.bin").is_file());
    }
}
