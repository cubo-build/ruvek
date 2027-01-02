// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Dry-run preview, budget-bounded reclamation, and crash-safe eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use crate::build::process::CancellationToken;

use super::error::{LeaseError, is_no_space};
use super::fs_safe::{
    DirIdentity, ObjectIdentity, inspect_object_identity, measure_tree_bytes,
    paths_overlap_or_alias, resolve_contained_path,
};
use super::store::{
    EntryPath, LeaseRecord, OwnerId, PRIVATE_STORE_DIR, PrivateStoreLayout, TrashOrigin,
};

static TRASH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Target reclamation budget for a preview or sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimBudget {
    target_bytes: Option<u64>,
}

impl ReclaimBudget {
    /// Stop reclaiming once at least `target_bytes` have been freed.
    #[must_use]
    pub const fn bytes(target_bytes: u64) -> Self {
        Self {
            target_bytes: Some(target_bytes),
        }
    }

    /// Reclaim all eligible expired owned entries without a byte cap.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self { target_bytes: None }
    }

    /// Configured byte target, or `None` when unbounded.
    #[must_use]
    pub const fn target_bytes(self) -> Option<u64> {
        self.target_bytes
    }

    pub(crate) const fn is_met(self, reclaimed_bytes: u64) -> bool {
        match self.target_bytes {
            Some(target) => reclaimed_bytes >= target,
            None => false,
        }
    }

    pub(crate) const fn shortfall(self, reclaimed_bytes: u64) -> u64 {
        match self.target_bytes {
            Some(target) => target.saturating_sub(reclaimed_bytes),
            None => 0,
        }
    }
}

/// An owned, expired entry selected during enumeration for reclamation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimCandidate {
    entry: EntryPath,
    owner: OwnerId,
    generation: u64,
    expires_at: SystemTime,
    size_bytes: u64,
    object_identity: Option<ObjectIdentity>,
    marker_token: Option<String>,
}

impl ReclaimCandidate {
    /// Relative entry path inside the managed root.
    #[must_use]
    pub fn entry(&self) -> &EntryPath {
        &self.entry
    }

    /// Owner recorded at enumeration time.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Lease generation observed at enumeration time.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Expiry timestamp observed at enumeration time.
    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    /// Measured reclaimable size on disk in bytes (0 if absent on disk).
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

/// An unregistered directory or file discovered under the managed root.
///
/// Unrecognized entries are never deleted; they are reported so callers can
/// see unreclaimed disk usage without risking broad deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnrecognizedEntry {
    relative_path: PathBuf,
    size_bytes: u64,
}

impl UnrecognizedEntry {
    /// Relative path from the managed root.
    #[must_use]
    pub fn relative_path(&self) -> &Path {
        &self.relative_path
    }

    /// Measured size on disk in bytes (without following symlinks).
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

/// Dry-run reclamation preview bound to the store's persistent root identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimPlan {
    store_id: String,
    root_dir_id: DirIdentity,
    candidates: Vec<ReclaimCandidate>,
    leftover_trash_bytes: u64,
    protected_active_count: usize,
    protected_active_bytes: u64,
    unrecognized_entries: Vec<UnrecognizedEntry>,
    unrecognized_bytes: u64,
    planned_bytes: u64,
    budget: ReclaimBudget,
}

impl ReclaimPlan {
    /// Persistent identifier of the store that produced this plan.
    #[must_use]
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    /// Ordered dry-run list of expired owned entries selected up to the budget.
    #[must_use]
    pub fn candidates(&self) -> &[ReclaimCandidate] {
        &self.candidates
    }

    /// Bytes sitting in provenance-verified leftover trash from an earlier sweep.
    #[must_use]
    pub const fn leftover_trash_bytes(&self) -> u64 {
        self.leftover_trash_bytes
    }

    /// Number of active leased entries protected from collection.
    #[must_use]
    pub const fn protected_active_count(&self) -> usize {
        self.protected_active_count
    }

    /// Total bytes held by active leased entries.
    #[must_use]
    pub const fn protected_active_bytes(&self) -> u64 {
        self.protected_active_bytes
    }

    /// Unrecognized entries under the managed root that will not be deleted.
    #[must_use]
    pub fn unrecognized_entries(&self) -> &[UnrecognizedEntry] {
        &self.unrecognized_entries
    }

    /// Total bytes occupied by unrecognized entries.
    #[must_use]
    pub const fn unrecognized_bytes(&self) -> u64 {
        self.unrecognized_bytes
    }

    /// Total bytes planned for reclamation (up to the declared budget).
    #[must_use]
    pub const fn planned_bytes(&self) -> u64 {
        self.planned_bytes
    }

    /// Whether the planned bytes satisfy the declared budget.
    #[must_use]
    pub const fn budget_met(&self) -> bool {
        self.budget.is_met(self.planned_bytes)
    }

    /// Target budget used to build this plan.
    #[must_use]
    pub const fn budget(&self) -> ReclaimBudget {
        self.budget
    }
}

/// Reason a candidate was skipped during reclamation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// A lease covering this entry, an ancestor, a descendant, or an alias was
    /// active when revalidated under lock.
    ActiveLease,
    /// The lease generation changed between enumeration and lock revalidation.
    GenerationChanged,
    /// The on-disk object identity or ownership marker did not match or was
    /// missing, so the directory was preserved.
    IdentityChanged,
    /// The lease record disappeared before lock revalidation.
    RecordMissing,
    /// The entry vanished from disk before removal; 0 bytes were reclaimed.
    MissingOnDisk,
    /// The entry path failed containment or symlink checks under lock.
    PathEscape,
    /// The declared reclamation budget was already satisfied.
    BudgetMet,
    /// Cleanup was interrupted before this candidate could be reclaimed.
    Interrupted,
    /// Sweep stopped conservatively after an uncertain or incomplete failure.
    StoppedOnUncertainty,
}

/// Record of a candidate skipped during reclamation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedEntry {
    entry: EntryPath,
    size_bytes: u64,
    reason: SkipReason,
}

impl SkippedEntry {
    /// Relative entry path that was skipped.
    #[must_use]
    pub fn entry(&self) -> &EntryPath {
        &self.entry
    }

    /// Bytes associated with the skipped entry.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Why the entry was skipped.
    #[must_use]
    pub const fn reason(&self) -> SkipReason {
        self.reason
    }
}

/// Classification of an error encountered while reclaiming a single entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    /// Filesystem reported no space left on device (`ENOSPC`).
    NoSpace,
    /// Operation was interrupted.
    Interrupted,
    /// Entry escaped containment or traversed a symlink.
    PathEscape,
    /// An entry inside private trash lacked valid store/object provenance or
    /// contained unknown sibling entries.
    UntrustedTrash,
    /// Other filesystem I/O failure.
    Io,
}

/// Failure encountered while reclaiming a specific path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimFailure {
    path: PathBuf,
    size_bytes: u64,
    kind: FailureKind,
    detail: String,
}

impl ReclaimFailure {
    /// Path that failed to be reclaimed.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bytes that could not be reclaimed because of this failure.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Classified failure kind.
    #[must_use]
    pub const fn kind(&self) -> FailureKind {
        self.kind
    }

    /// Human-readable error detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Outcome of a reclamation sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimReport {
    reclaimed_entries: Vec<EntryPath>,
    reclaimed_bytes: u64,
    reclaimed_trash_entries: usize,
    stranded_bytes: u64,
    failed_bytes: u64,
    interrupted_bytes: u64,
    revalidation_skipped_bytes: u64,
    skipped: Vec<SkippedEntry>,
    failures: Vec<ReclaimFailure>,
    unrecognized_entries: Vec<UnrecognizedEntry>,
    unrecognized_bytes: u64,
    protected_active_count: usize,
    protected_active_bytes: u64,
    budget: ReclaimBudget,
    interrupted: bool,
    stopped_on_uncertainty: bool,
}

impl ReclaimReport {
    /// Entries whose live directories were completely reclaimed.
    #[must_use]
    pub fn reclaimed_entries(&self) -> &[EntryPath] {
        &self.reclaimed_entries
    }

    /// Total bytes verified as freed from disk (0 for missing or partially
    /// purged entries).
    #[must_use]
    pub const fn reclaimed_bytes(&self) -> u64 {
        self.reclaimed_bytes
    }

    /// Number of provenance-verified leftover trash directories completely
    /// purged during this sweep.
    #[must_use]
    pub const fn reclaimed_trash_entries(&self) -> usize {
        self.reclaimed_trash_entries
    }

    /// Total bytes that could not be reclaimed (failed, stranded/retained in
    /// trash, interrupted, skipped at revalidation, or residing in unrecognized
    /// directories).
    #[must_use]
    pub const fn unreclaimed_bytes(&self) -> u64 {
        self.failed_bytes
            .saturating_add(self.stranded_bytes)
            .saturating_add(self.interrupted_bytes)
            .saturating_add(self.revalidation_skipped_bytes)
            .saturating_add(self.unrecognized_bytes)
    }

    /// Bytes sitting in private trash (stranded on error/interruption or
    /// retained due to budget limits).
    #[must_use]
    pub const fn stranded_bytes(&self) -> u64 {
        self.stranded_bytes
    }

    /// Bytes from entries that failed before moving to trash.
    #[must_use]
    pub const fn failed_bytes(&self) -> u64 {
        self.failed_bytes
    }

    /// Candidates skipped during execution.
    #[must_use]
    pub fn skipped(&self) -> &[SkippedEntry] {
        &self.skipped
    }

    /// Failures encountered during execution.
    #[must_use]
    pub fn failures(&self) -> &[ReclaimFailure] {
        &self.failures
    }

    /// Unrecognized directories/files left untouched under the managed root.
    #[must_use]
    pub fn unrecognized_entries(&self) -> &[UnrecognizedEntry] {
        &self.unrecognized_entries
    }

    /// Total bytes occupied by unrecognized entries.
    #[must_use]
    pub const fn unrecognized_bytes(&self) -> u64 {
        self.unrecognized_bytes
    }

    /// Number of active leased entries protected from collection.
    #[must_use]
    pub const fn protected_active_count(&self) -> usize {
        self.protected_active_count
    }

    /// Total bytes held by active leased entries.
    #[must_use]
    pub const fn protected_active_bytes(&self) -> u64 {
        self.protected_active_bytes
    }

    /// Whether the declared reclamation budget was met.
    #[must_use]
    pub const fn budget_met(&self) -> bool {
        self.budget.is_met(self.reclaimed_bytes)
    }

    /// Remaining bytes needed to satisfy the declared budget (0 if met or unbounded).
    #[must_use]
    pub const fn budget_shortfall_bytes(&self) -> u64 {
        self.budget.shortfall(self.reclaimed_bytes)
    }

    /// Whether cleanup stopped early due to cancellation.
    #[must_use]
    pub const fn interrupted(&self) -> bool {
        self.interrupted
    }

    /// Whether cleanup halted conservatively after an uncertain state
    /// (untrusted trash, unknown trash siblings, post-rename failure, or
    /// partial purge).
    #[must_use]
    pub const fn stopped_on_uncertainty(&self) -> bool {
        self.stopped_on_uncertainty
    }

    /// Whether any operation failed with disk exhaustion (`ENOSPC`).
    #[must_use]
    pub fn disk_exhausted(&self) -> bool {
        self.failures
            .iter()
            .any(|failure| failure.kind == FailureKind::NoSpace)
    }
}

/// Optional lifecycle hooks invoked during reclamation.
///
/// Default implementations are no-ops. Callers and tests can use these hooks
/// to inject deterministic faults (such as simulated `ENOSPC` without filling
/// the disk, post-rename failures, mid-sweep cancellation, or concurrent lease
/// acquisitions between enumeration and lock revalidation).
pub trait ReclaimHooks {
    /// Invoked after enumeration and before acquiring the store lock to
    /// revalidate `candidate`.
    fn before_revalidate(&mut self, _candidate: &ReclaimCandidate) {}

    /// Invoked under the store lock immediately before renaming `entry` into
    /// private trash. Returning an error aborts stashing that entry.
    fn before_stash(&mut self, _entry: &EntryPath) -> io::Result<()> {
        Ok(())
    }

    /// Invoked under the store lock after `entry` has been renamed into private
    /// trash and immediately before removing its live lease record.
    fn before_remove_record(&mut self, _entry: &EntryPath) -> io::Result<()> {
        Ok(())
    }

    /// Invoked under the store lock immediately before purging `entry`'s proven
    /// payload from private trash. Returning an error leaves the entry stranded
    /// in trash.
    fn before_purge(&mut self, _entry: &EntryPath) -> io::Result<()> {
        Ok(())
    }

    /// Invoked under the store lock immediately before purging a
    /// provenance-verified leftover trash directory from an earlier sweep.
    fn before_purge_leftover_trash(&mut self, _trash_name: &str) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct NoopHooks;

impl ReclaimHooks for NoopHooks {}

struct VerifiedTrashItem {
    trash_name: String,
    trash_path: PathBuf,
    origin: TrashOrigin,
    measured_bytes: u64,
}

struct TrashScan {
    verified: Vec<VerifiedTrashItem>,
    untrusted: Vec<(PathBuf, u64, String)>,
}

struct StashedEntry {
    trash_name: String,
    trash_path: PathBuf,
    origin: TrashOrigin,
    actual_bytes: u64,
}

enum PurgeOutcome {
    Complete,
    PreservedUnknownSiblings { siblings: Vec<(PathBuf, u64)> },
    Untrusted(String),
}

pub(crate) fn build_plan(
    layout: &PrivateStoreLayout,
    now: SystemTime,
    budget: ReclaimBudget,
) -> Result<ReclaimPlan, LeaseError> {
    let _guard = layout.lock_exclusive()?;
    layout.verify_store_state()?;
    let records = layout.list_records()?;
    let trash_scan = scan_trash_under_lock(layout)?;
    let leftover_trash_bytes = trash_scan
        .verified
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.measured_bytes));

    let mut unrecognized_entries = scan_unrecognized_entries(&layout.root.path, &records)?;
    for (path, bytes, _) in &trash_scan.untrusted {
        let rel = path
            .strip_prefix(&layout.root.path)
            .unwrap_or(path)
            .to_path_buf();
        unrecognized_entries.push(UnrecognizedEntry {
            relative_path: rel,
            size_bytes: *bytes,
        });
    }
    unrecognized_entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let unrecognized_bytes = unrecognized_entries
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let active_records: Vec<&LeaseRecord> = records
        .iter()
        .filter(|record| record.is_active_at(now))
        .collect();

    let mut protected_active_count = 0usize;
    let mut protected_active_bytes = 0u64;
    let mut eligible = Vec::new();

    for record in &records {
        if record.is_active_at(now) {
            protected_active_count += 1;
            protected_active_bytes = protected_active_bytes.saturating_add(record.size_bytes());
            continue;
        }
        // Protect expired parents/ancestors/aliases whenever any overlapping
        // active lease exists.
        if has_overlapping_active_record(&layout.root.path, record.entry(), &active_records)? {
            continue;
        }

        let live_path = resolve_contained_path(&layout.root, record.entry().as_path(), true)?;
        let object_identity = inspect_object_identity(&live_path)?;
        let disk_bytes = if object_identity.is_some() {
            measure_tree_bytes(&live_path)
                .map_err(|error| LeaseError::io("measure leased entry", error))?
        } else {
            0
        };
        eligible.push(ReclaimCandidate {
            entry: record.entry().clone(),
            owner: record.owner().clone(),
            generation: record.generation(),
            expires_at: record.expires_at(),
            size_bytes: disk_bytes,
            object_identity,
            marker_token: record.marker_token.clone(),
        });
    }

    eligible.sort_by(|a, b| {
        a.expires_at
            .cmp(&b.expires_at)
            .then_with(|| a.entry.cmp(&b.entry))
    });

    let mut selected = Vec::new();
    let mut planned_bytes = 0u64;
    if !budget.is_met(0) {
        for item in &trash_scan.verified {
            if budget.is_met(planned_bytes) {
                break;
            }
            planned_bytes = planned_bytes.saturating_add(item.measured_bytes);
        }
        for candidate in eligible {
            if budget.is_met(planned_bytes) {
                break;
            }
            planned_bytes = planned_bytes.saturating_add(candidate.size_bytes);
            selected.push(candidate);
        }
    }

    Ok(ReclaimPlan {
        store_id: layout.store_id.clone(),
        root_dir_id: layout.root.id,
        candidates: selected,
        leftover_trash_bytes,
        protected_active_count,
        protected_active_bytes,
        unrecognized_entries,
        unrecognized_bytes,
        planned_bytes,
        budget,
    })
}

pub(crate) fn execute_plan(
    layout: &PrivateStoreLayout,
    plan: &ReclaimPlan,
    now: SystemTime,
    budget: ReclaimBudget,
    cancel: Option<&CancellationToken>,
    hooks: &mut impl ReclaimHooks,
) -> Result<ReclaimReport, LeaseError> {
    {
        let _guard = layout.lock_exclusive()?;
        layout.verify_store_state()?;
        if plan.store_id != layout.store_id || plan.root_dir_id != layout.root.id {
            return Err(LeaseError::PlanMismatch {
                detail: format!(
                    "plan store '{}' does not match target store '{}'",
                    plan.store_id, layout.store_id
                ),
            });
        }
    }

    let mut report = ReclaimReport {
        reclaimed_entries: Vec::new(),
        reclaimed_bytes: 0,
        reclaimed_trash_entries: 0,
        stranded_bytes: 0,
        failed_bytes: 0,
        interrupted_bytes: 0,
        revalidation_skipped_bytes: 0,
        skipped: Vec::new(),
        failures: Vec::new(),
        unrecognized_entries: plan.unrecognized_entries.clone(),
        unrecognized_bytes: plan.unrecognized_bytes,
        protected_active_count: plan.protected_active_count,
        protected_active_bytes: plan.protected_active_bytes,
        budget,
        interrupted: false,
        stopped_on_uncertainty: false,
    };

    // Phase 1: transactional, provenance-verified trash recovery under lock
    // respecting per-item budget (including budget == 0) and accounting any
    // retained valid trash.
    recover_leftover_trash(layout, budget, cancel, hooks, &mut report)?;
    if report.stopped_on_uncertainty {
        record_stopped_remaining(&plan.candidates, &mut report);
        return Ok(report);
    }
    if report.interrupted {
        record_interrupted_remaining(&plan.candidates, &mut report);
        return Ok(report);
    }

    // Phase 2: revalidate each candidate under lock, stash atomically with
    // provenance receipt and post-move verification, and purge strictly the
    // proven payload serialized under lock.
    for (idx, candidate) in plan.candidates.iter().enumerate() {
        if is_cancelled(cancel) {
            report.interrupted = true;
            record_interrupted_remaining(&plan.candidates[idx..], &mut report);
            break;
        }
        if budget.is_met(report.reclaimed_bytes) {
            report.skipped.push(SkippedEntry {
                entry: candidate.entry.clone(),
                size_bytes: candidate.size_bytes,
                reason: SkipReason::BudgetMet,
            });
            continue;
        }

        hooks.before_revalidate(candidate);

        if is_cancelled(cancel) {
            report.interrupted = true;
            record_interrupted_remaining(&plan.candidates[idx..], &mut report);
            break;
        }

        let stashed = {
            let _guard = layout.lock_exclusive()?;
            revalidate_and_stash(layout, candidate, now, hooks, &mut report)?
        };

        if report.stopped_on_uncertainty {
            if idx + 1 < plan.candidates.len() {
                record_stopped_remaining(&plan.candidates[idx + 1..], &mut report);
            }
            break;
        }

        let Some(stashed) = stashed else {
            continue;
        };

        // Check interruption after atomic rename into trash: entry is safely
        // out of live paths and remains whole in trash with its `.origin`
        // receipt for transactional recovery on the next sweep.
        if is_cancelled(cancel) {
            report.interrupted = true;
            report.stranded_bytes = report.stranded_bytes.saturating_add(stashed.actual_bytes);
            if idx + 1 < plan.candidates.len() {
                record_interrupted_remaining(&plan.candidates[idx + 1..], &mut report);
            }
            break;
        }

        // Serialized purge under exclusive store lock, restricted strictly to
        // the proven `payload` child.
        let _guard = layout.lock_exclusive()?;
        if let Err(error) = hooks.before_purge(&candidate.entry) {
            let remaining =
                measure_remaining_conservatively(&stashed.trash_path, stashed.actual_bytes);
            report.stranded_bytes = report.stranded_bytes.saturating_add(remaining);
            report
                .failures
                .push(classify_io_failure(&stashed.trash_path, remaining, &error));
            report.stopped_on_uncertainty = true;
            if idx + 1 < plan.candidates.len() {
                record_stopped_remaining(&plan.candidates[idx + 1..], &mut report);
            }
            break;
        }

        match purge_proven_payload_under_lock(layout, &stashed.trash_path, &stashed.origin) {
            Ok(PurgeOutcome::Complete) => {
                if let Err(err) = layout.remove_trash_origin(&stashed.trash_name) {
                    report.failures.push(classify_lease_failure(
                        &layout.trash_origin_path(&stashed.trash_name),
                        0,
                        &err,
                    ));
                    report.stopped_on_uncertainty = true;
                    if idx + 1 < plan.candidates.len() {
                        record_stopped_remaining(&plan.candidates[idx + 1..], &mut report);
                    }
                    break;
                }
                report.reclaimed_bytes =
                    report.reclaimed_bytes.saturating_add(stashed.actual_bytes);
                report.reclaimed_entries.push(candidate.entry.clone());
            }
            Ok(PurgeOutcome::PreservedUnknownSiblings { siblings }) => {
                if let Err(err) = layout.remove_trash_origin(&stashed.trash_name) {
                    report.failures.push(classify_lease_failure(
                        &layout.trash_origin_path(&stashed.trash_name),
                        0,
                        &err,
                    ));
                }
                report.reclaimed_bytes =
                    report.reclaimed_bytes.saturating_add(stashed.actual_bytes);
                report.reclaimed_entries.push(candidate.entry.clone());
                record_unknown_trash_siblings(layout, siblings, &mut report);
                report.stopped_on_uncertainty = true;
                if idx + 1 < plan.candidates.len() {
                    record_stopped_remaining(&plan.candidates[idx + 1..], &mut report);
                }
                break;
            }
            Ok(PurgeOutcome::Untrusted(detail)) => {
                let remaining =
                    measure_remaining_conservatively(&stashed.trash_path, stashed.actual_bytes);
                report.stranded_bytes = report.stranded_bytes.saturating_add(remaining);
                report.failures.push(ReclaimFailure {
                    path: stashed.trash_path,
                    size_bytes: remaining,
                    kind: FailureKind::UntrustedTrash,
                    detail,
                });
                report.stopped_on_uncertainty = true;
                if idx + 1 < plan.candidates.len() {
                    record_stopped_remaining(&plan.candidates[idx + 1..], &mut report);
                }
                break;
            }
            Err(error) => {
                // Partial or failed purge: credit 0 bytes as reclaimed,
                // conservatively account remaining (or full) bytes as stranded,
                // keep the `.origin` receipt, and stop without removing more.
                let remaining =
                    measure_remaining_conservatively(&stashed.trash_path, stashed.actual_bytes);
                report.stranded_bytes = report.stranded_bytes.saturating_add(remaining);
                report
                    .failures
                    .push(classify_io_failure(&stashed.trash_path, remaining, &error));
                report.stopped_on_uncertainty = true;
                if idx + 1 < plan.candidates.len() {
                    record_stopped_remaining(&plan.candidates[idx + 1..], &mut report);
                }
                break;
            }
        }
    }

    Ok(report)
}

fn revalidate_and_stash(
    layout: &PrivateStoreLayout,
    candidate: &ReclaimCandidate,
    now: SystemTime,
    hooks: &mut impl ReclaimHooks,
    report: &mut ReclaimReport,
) -> Result<Option<StashedEntry>, LeaseError> {
    layout.verify_store_state()?;
    let all_records = layout.list_records()?;
    let Some(current) = all_records
        .iter()
        .find(|record| record.entry() == &candidate.entry)
    else {
        report.revalidation_skipped_bytes = report
            .revalidation_skipped_bytes
            .saturating_add(candidate.size_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: candidate.size_bytes,
            reason: SkipReason::RecordMissing,
        });
        return Ok(None);
    };

    if current.is_active_at(now) {
        report.revalidation_skipped_bytes = report
            .revalidation_skipped_bytes
            .saturating_add(candidate.size_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: candidate.size_bytes,
            reason: SkipReason::ActiveLease,
        });
        return Ok(None);
    }

    if current.generation() != candidate.generation {
        report.revalidation_skipped_bytes = report
            .revalidation_skipped_bytes
            .saturating_add(candidate.size_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: candidate.size_bytes,
            reason: SkipReason::GenerationChanged,
        });
        return Ok(None);
    }

    // Revalidate under lock that NO active child, ancestor, or alias was
    // acquired after enumeration.
    let other_active: Vec<&LeaseRecord> = all_records
        .iter()
        .filter(|other| other.entry() != &candidate.entry && other.is_active_at(now))
        .collect();
    if has_overlapping_active_record(&layout.root.path, &candidate.entry, &other_active)? {
        report.revalidation_skipped_bytes = report
            .revalidation_skipped_bytes
            .saturating_add(candidate.size_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: candidate.size_bytes,
            reason: SkipReason::ActiveLease,
        });
        return Ok(None);
    }

    let live_path = match resolve_contained_path(&layout.root, candidate.entry.as_path(), true) {
        Ok(path) => path,
        Err(LeaseError::PathEscape { path, reason }) => {
            report.revalidation_skipped_bytes = report
                .revalidation_skipped_bytes
                .saturating_add(candidate.size_bytes);
            report.skipped.push(SkippedEntry {
                entry: candidate.entry.clone(),
                size_bytes: candidate.size_bytes,
                reason: SkipReason::PathEscape,
            });
            report.failures.push(ReclaimFailure {
                path,
                size_bytes: candidate.size_bytes,
                kind: FailureKind::PathEscape,
                detail: reason,
            });
            return Ok(None);
        }
        Err(other) => return Err(other),
    };

    let live_id = match inspect_object_identity(&live_path) {
        Ok(id) => id,
        Err(LeaseError::PathEscape { path, reason }) => {
            report.revalidation_skipped_bytes = report
                .revalidation_skipped_bytes
                .saturating_add(candidate.size_bytes);
            report.skipped.push(SkippedEntry {
                entry: candidate.entry.clone(),
                size_bytes: candidate.size_bytes,
                reason: SkipReason::PathEscape,
            });
            report.failures.push(ReclaimFailure {
                path,
                size_bytes: candidate.size_bytes,
                kind: FailureKind::PathEscape,
                detail: reason,
            });
            return Ok(None);
        }
        Err(other) => return Err(other),
    };

    // Conservative handling of missing live entries: never invent reclaimed bytes.
    let Some(live_id) = live_id else {
        if candidate.object_identity.is_some() || candidate.size_bytes > 0 {
            report.revalidation_skipped_bytes = report
                .revalidation_skipped_bytes
                .saturating_add(candidate.size_bytes);
            report.skipped.push(SkippedEntry {
                entry: candidate.entry.clone(),
                size_bytes: candidate.size_bytes,
                reason: SkipReason::MissingOnDisk,
            });
        } else {
            layout.remove_record(&candidate.entry)?;
            report.skipped.push(SkippedEntry {
                entry: candidate.entry.clone(),
                size_bytes: 0,
                reason: SkipReason::MissingOnDisk,
            });
        }
        return Ok(None);
    };

    let actual_bytes = match measure_tree_bytes(&live_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            report.failed_bytes = report.failed_bytes.saturating_add(candidate.size_bytes);
            report.failures.push(classify_io_failure(
                &live_path,
                candidate.size_bytes,
                &error,
            ));
            report.stopped_on_uncertainty = true;
            return Ok(None);
        }
    };

    // Require complete, non-reusable ownership proof BEFORE moving:
    // 1) live entry must be a real directory matching both plan and stored
    //    metadata identity;
    // 2) non-reusable ownership marker inside the directory must exist and
    //    match store_id, entry, generation, and marker_token.
    let proven_token = match (
        live_id.is_dir,
        candidate.object_identity,
        current.object_identity,
        candidate.marker_token.as_deref(),
        current.marker_token.as_deref(),
    ) {
        (true, Some(plan_id), Some(rec_id), Some(plan_tok), Some(rec_tok))
            if plan_id == live_id && rec_id == live_id && plan_tok == rec_tok =>
        {
            if layout.verify_ownership_marker(
                &live_path,
                &candidate.entry,
                current.generation(),
                rec_tok,
            )? {
                Some(rec_tok.to_owned())
            } else {
                None
            }
        }
        _ => None,
    };

    let Some(marker_token) = proven_token else {
        report.revalidation_skipped_bytes = report
            .revalidation_skipped_bytes
            .saturating_add(actual_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: actual_bytes,
            reason: SkipReason::IdentityChanged,
        });
        return Ok(None);
    };

    if let Err(error) = hooks.before_stash(&candidate.entry) {
        report.failed_bytes = report.failed_bytes.saturating_add(actual_bytes);
        report
            .failures
            .push(classify_io_failure(&live_path, actual_bytes, &error));
        return Ok(None);
    }

    let (trash_name, trash_path) = match create_trash_dir(layout) {
        Ok(pair) => pair,
        Err(error) => {
            report.failed_bytes = report.failed_bytes.saturating_add(actual_bytes);
            report
                .failures
                .push(classify_io_failure(&live_path, actual_bytes, &error));
            return Ok(None);
        }
    };

    let origin = TrashOrigin {
        store_id: layout.store_id.clone(),
        trash_name: trash_name.clone(),
        entry: candidate.entry.clone(),
        owner: current.owner().clone(),
        generation: current.generation(),
        size_bytes: actual_bytes,
        object_identity: Some(live_id),
        marker_token: Some(marker_token.clone()),
    };
    if let Err(err) = layout.write_trash_origin(&origin) {
        let _ = fs::remove_dir(&trash_path);
        report.failed_bytes = report.failed_bytes.saturating_add(actual_bytes);
        report
            .failures
            .push(classify_lease_failure(&live_path, actual_bytes, &err));
        return Ok(None);
    }

    let dest = trash_path.join("payload");
    if let Err(error) = fs::rename(&live_path, &dest) {
        let _ = layout.remove_trash_origin(&trash_name);
        let _ = fs::remove_dir(&trash_path);
        report.failed_bytes = report.failed_bytes.saturating_add(actual_bytes);
        report
            .failures
            .push(classify_io_failure(&live_path, actual_bytes, &error));
        return Ok(None);
    }

    // Revalidate the moved object AFTER rename under lock before removing the
    // live record or allowing purge. Without complete post-move proof (or on
    // any verification error), conservatively account stranded bytes, preserve
    // the moved payload, and stop without continuing.
    let post_move_check = match inspect_object_identity(&dest) {
        Ok(Some(moved_id)) if moved_id == live_id => layout.verify_ownership_marker(
            &dest,
            &candidate.entry,
            current.generation(),
            &marker_token,
        ),
        Ok(_) => Ok(false),
        Err(err) => Err(err),
    };
    match post_move_check {
        Ok(true) => {}
        Ok(false) => {
            report.stranded_bytes = report.stranded_bytes.saturating_add(actual_bytes);
            report.failures.push(ReclaimFailure {
                path: dest,
                size_bytes: actual_bytes,
                kind: FailureKind::UntrustedTrash,
                detail: "moved payload failed post-rename ownership proof".to_owned(),
            });
            report.stopped_on_uncertainty = true;
            return Ok(None);
        }
        Err(err) => {
            report.stranded_bytes = report.stranded_bytes.saturating_add(actual_bytes);
            report
                .failures
                .push(classify_lease_failure(&dest, actual_bytes, &err));
            report.stopped_on_uncertainty = true;
            return Ok(None);
        }
    }

    // Post-rename failure handling: the live entry is now in trash with its
    // `.origin` receipt. If removing the live record fails, do NOT lose track
    // of the bytes and stop conservatively without removing any more entries.
    if let Err(error) = hooks.before_remove_record(&candidate.entry) {
        report.stranded_bytes = report.stranded_bytes.saturating_add(actual_bytes);
        report
            .failures
            .push(classify_io_failure(&trash_path, actual_bytes, &error));
        report.stopped_on_uncertainty = true;
        return Ok(None);
    }

    if let Err(err) = layout.remove_record(&candidate.entry) {
        report.stranded_bytes = report.stranded_bytes.saturating_add(actual_bytes);
        report
            .failures
            .push(classify_lease_failure(&trash_path, actual_bytes, &err));
        report.stopped_on_uncertainty = true;
        return Ok(None);
    }

    Ok(Some(StashedEntry {
        trash_name,
        trash_path,
        origin,
        actual_bytes,
    }))
}

fn recover_leftover_trash(
    layout: &PrivateStoreLayout,
    budget: ReclaimBudget,
    cancel: Option<&CancellationToken>,
    hooks: &mut impl ReclaimHooks,
    report: &mut ReclaimReport,
) -> Result<(), LeaseError> {
    let scan = {
        let _guard = layout.lock_exclusive()?;
        layout.verify_store_state()?;
        scan_trash_under_lock(layout)?
    };

    // Never trust or delete any entry in private trash lacking valid store and
    // object provenance. Report it and halt conservatively.
    if !scan.untrusted.is_empty() {
        for (path, bytes, detail) in scan.untrusted {
            report.failures.push(ReclaimFailure {
                path,
                size_bytes: bytes,
                kind: FailureKind::UntrustedTrash,
                detail,
            });
        }
        for item in scan.verified {
            report.stranded_bytes = report.stranded_bytes.saturating_add(item.measured_bytes);
        }
        report.stopped_on_uncertainty = true;
        return Ok(());
    }

    for (idx, item) in scan.verified.iter().enumerate() {
        // Respect per-item budget, including ReclaimBudget::bytes(0), and
        // conservatively account all retained valid trash bytes.
        if budget.is_met(report.reclaimed_bytes) {
            for retained in &scan.verified[idx..] {
                report.stranded_bytes = report
                    .stranded_bytes
                    .saturating_add(retained.measured_bytes);
            }
            break;
        }
        if is_cancelled(cancel) {
            report.interrupted = true;
            for remaining in &scan.verified[idx..] {
                report.stranded_bytes = report
                    .stranded_bytes
                    .saturating_add(remaining.measured_bytes);
            }
            break;
        }

        // Transactional recovery serialized under exclusive store lock.
        let _guard = layout.lock_exclusive()?;
        layout.verify_store_state()?;

        // Re-verify provenance receipt (must include store_id, object_identity,
        // and marker_token) under lock.
        let origin_path = layout.trash_origin_path(&item.trash_name);
        let current_origin = match layout.read_trash_origin(&origin_path) {
            Ok(origin)
                if origin == item.origin
                    && origin.store_id == layout.store_id
                    && origin.object_identity.is_some()
                    && origin.marker_token.is_some() =>
            {
                origin
            }
            Ok(_) => {
                for remaining in &scan.verified[idx..] {
                    report.stranded_bytes = report
                        .stranded_bytes
                        .saturating_add(remaining.measured_bytes);
                }
                report.failures.push(ReclaimFailure {
                    path: item.trash_path.clone(),
                    size_bytes: item.measured_bytes,
                    kind: FailureKind::UntrustedTrash,
                    detail: "trash origin provenance or identity mismatch under lock".to_owned(),
                });
                report.stopped_on_uncertainty = true;
                break;
            }
            Err(err) => {
                for remaining in &scan.verified[idx..] {
                    report.stranded_bytes = report
                        .stranded_bytes
                        .saturating_add(remaining.measured_bytes);
                }
                report.failures.push(ReclaimFailure {
                    path: origin_path,
                    size_bytes: item.measured_bytes,
                    kind: FailureKind::UntrustedTrash,
                    detail: err.to_string(),
                });
                report.stopped_on_uncertainty = true;
                break;
            }
        };

        if let Err(error) = hooks.before_purge_leftover_trash(&item.trash_name) {
            for remaining in &scan.verified[idx..] {
                report.stranded_bytes = report
                    .stranded_bytes
                    .saturating_add(remaining.measured_bytes);
            }
            report.failures.push(classify_io_failure(
                &item.trash_path,
                item.measured_bytes,
                &error,
            ));
            report.stopped_on_uncertainty = true;
            break;
        }

        match purge_proven_payload_under_lock(layout, &item.trash_path, &current_origin) {
            Ok(PurgeOutcome::Complete) => {
                // Propagate live-record cleanup failure (e.g. recovering from a
                // post-rename failure); never ignore cleanup errors.
                match layout.read_record(&current_origin.entry) {
                    Ok(Some(live)) if live.generation() == current_origin.generation => {
                        if let Err(err) = layout.remove_record(&current_origin.entry) {
                            report.failures.push(classify_lease_failure(
                                &layout.record_path(&current_origin.entry),
                                0,
                                &err,
                            ));
                            report.stopped_on_uncertainty = true;
                            for remaining in &scan.verified[idx + 1..] {
                                report.stranded_bytes = report
                                    .stranded_bytes
                                    .saturating_add(remaining.measured_bytes);
                            }
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        report.failures.push(classify_lease_failure(
                            &layout.record_path(&current_origin.entry),
                            0,
                            &err,
                        ));
                        report.stopped_on_uncertainty = true;
                        for remaining in &scan.verified[idx + 1..] {
                            report.stranded_bytes = report
                                .stranded_bytes
                                .saturating_add(remaining.measured_bytes);
                        }
                        break;
                    }
                }
                if let Err(err) = layout.remove_trash_origin(&item.trash_name) {
                    report
                        .failures
                        .push(classify_lease_failure(&origin_path, 0, &err));
                    report.stopped_on_uncertainty = true;
                    for remaining in &scan.verified[idx + 1..] {
                        report.stranded_bytes = report
                            .stranded_bytes
                            .saturating_add(remaining.measured_bytes);
                    }
                    break;
                }
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.measured_bytes);
                report.reclaimed_trash_entries += 1;
            }
            Ok(PurgeOutcome::PreservedUnknownSiblings { siblings }) => {
                if let Err(err) = layout.remove_trash_origin(&item.trash_name) {
                    report
                        .failures
                        .push(classify_lease_failure(&origin_path, 0, &err));
                }
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.measured_bytes);
                report.reclaimed_trash_entries += 1;
                record_unknown_trash_siblings(layout, siblings, report);
                for remaining in &scan.verified[idx + 1..] {
                    report.stranded_bytes = report
                        .stranded_bytes
                        .saturating_add(remaining.measured_bytes);
                }
                report.stopped_on_uncertainty = true;
                break;
            }
            Ok(PurgeOutcome::Untrusted(detail)) => {
                for remaining in &scan.verified[idx..] {
                    report.stranded_bytes = report
                        .stranded_bytes
                        .saturating_add(remaining.measured_bytes);
                }
                report.failures.push(ReclaimFailure {
                    path: item.trash_path.clone(),
                    size_bytes: item.measured_bytes,
                    kind: FailureKind::UntrustedTrash,
                    detail,
                });
                report.stopped_on_uncertainty = true;
                break;
            }
            Err(error) => {
                let remaining =
                    measure_remaining_conservatively(&item.trash_path, item.measured_bytes);
                report.stranded_bytes = report.stranded_bytes.saturating_add(remaining);
                for other in &scan.verified[idx + 1..] {
                    report.stranded_bytes =
                        report.stranded_bytes.saturating_add(other.measured_bytes);
                }
                report
                    .failures
                    .push(classify_io_failure(&item.trash_path, remaining, &error));
                report.stopped_on_uncertainty = true;
                break;
            }
        }
    }
    Ok(())
}

/// Purges ONLY the proven `payload` child inside `trash_path` under lock.
/// Unknown sibling entries inside `trash_path` are never deleted and are
/// returned so the caller preserves them and halts conservatively.
fn purge_proven_payload_under_lock(
    layout: &PrivateStoreLayout,
    trash_path: &Path,
    origin: &TrashOrigin,
) -> io::Result<PurgeOutcome> {
    layout
        .verify_store_state()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    if trash_path.parent() != Some(layout.trash_dir.path.as_path()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trash directory is not directly inside private trash root",
        ));
    }
    let meta = fs::symlink_metadata(trash_path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Ok(PurgeOutcome::Untrusted(
            "trash container is not a real directory".to_owned(),
        ));
    }

    let (Some(expected_id), Some(expected_token)) =
        (origin.object_identity, origin.marker_token.as_deref())
    else {
        return Ok(PurgeOutcome::Untrusted(
            "trash origin receipt is missing object identity or ownership token".to_owned(),
        ));
    };

    let mut unknown_siblings = Vec::new();
    let mut saw_payload = false;
    for entry in fs::read_dir(trash_path)? {
        let entry = entry?;
        let child_path = entry.path();
        if entry.file_name() == "payload" {
            saw_payload = true;
        } else {
            let bytes = measure_tree_bytes(&child_path)?;
            unknown_siblings.push((child_path, bytes));
        }
    }

    if !saw_payload {
        return Ok(PurgeOutcome::Untrusted(
            "trash container is missing proven payload directory".to_owned(),
        ));
    }

    let payload_path = trash_path.join("payload");
    let payload_ok = match inspect_object_identity(&payload_path) {
        Ok(Some(actual_id)) if actual_id == expected_id => layout
            .verify_ownership_marker(
                &payload_path,
                &origin.entry,
                origin.generation,
                expected_token,
            )
            .map_err(|err| io::Error::other(err.to_string()))?,
        Ok(_) => false,
        Err(err) => return Err(io::Error::other(err.to_string())),
    };
    if !payload_ok {
        return Ok(PurgeOutcome::Untrusted(
            "trash payload failed ownership marker or identity proof".to_owned(),
        ));
    }

    // Remove ONLY the proven `payload` subtree; never remove `trash_path`
    // recursively so unknown siblings can never be deleted.
    fs::remove_dir_all(&payload_path)?;

    if !unknown_siblings.is_empty() {
        return Ok(PurgeOutcome::PreservedUnknownSiblings {
            siblings: unknown_siblings,
        });
    }

    // `fs::remove_dir` removes only an empty directory.
    fs::remove_dir(trash_path)?;
    Ok(PurgeOutcome::Complete)
}

fn record_unknown_trash_siblings(
    layout: &PrivateStoreLayout,
    siblings: Vec<(PathBuf, u64)>,
    report: &mut ReclaimReport,
) {
    for (path, bytes) in siblings {
        let rel = path
            .strip_prefix(&layout.root.path)
            .unwrap_or(&path)
            .to_path_buf();
        report.unrecognized_bytes = report.unrecognized_bytes.saturating_add(bytes);
        report.unrecognized_entries.push(UnrecognizedEntry {
            relative_path: rel,
            size_bytes: bytes,
        });
        report.failures.push(ReclaimFailure {
            path,
            size_bytes: bytes,
            kind: FailureKind::UntrustedTrash,
            detail: "unknown sibling inside trash container preserved".to_owned(),
        });
    }
    report
        .unrecognized_entries
        .sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
}

fn scan_trash_under_lock(layout: &PrivateStoreLayout) -> Result<TrashScan, LeaseError> {
    layout.verify()?;
    let mut origins: BTreeMap<String, (PathBuf, TrashOrigin)> = BTreeMap::new();
    let mut dir_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut untrusted: Vec<(PathBuf, u64, String)> = Vec::new();

    let read_dir = fs::read_dir(&layout.trash_dir.path)
        .map_err(|error| LeaseError::io("read private trash directory", error))?;
    for entry in read_dir {
        let entry = entry.map_err(|error| LeaseError::io("iterate private trash", error))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(".tmp-") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| LeaseError::io("inspect trash entry", error))?;
        if meta.file_type().is_symlink() {
            untrusted.push((path, 0, "symlink inside private trash directory".to_owned()));
            continue;
        }
        if let Some(stem) = name.strip_suffix(".origin") {
            match layout.read_trash_origin(&path) {
                Ok(origin)
                    if origin.store_id == layout.store_id
                        && origin.trash_name == stem
                        && origin.object_identity.is_some()
                        && origin.marker_token.is_some() =>
                {
                    origins.insert(stem.to_owned(), (path, origin));
                }
                Ok(_) => {
                    untrusted.push((
                        path,
                        meta.len(),
                        "trash origin receipt is missing identity proof or store match".to_owned(),
                    ));
                }
                Err(err) => {
                    untrusted.push((path, meta.len(), err.to_string()));
                }
            }
        } else {
            dir_entries.push((name.to_owned(), path));
        }
    }

    dir_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut verified = Vec::new();
    for (name, path) in dir_entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| LeaseError::io("inspect trash entry", error))?;
        if !meta.file_type().is_dir() {
            let bytes = measure_tree_bytes(&path)
                .map_err(|error| LeaseError::io("measure trash entry", error))?;
            untrusted.push((
                path,
                bytes,
                "unexpected non-directory inside private trash".to_owned(),
            ));
            continue;
        }
        let Some((_, origin)) = origins.remove(&name) else {
            let bytes = measure_tree_bytes(&path)
                .map_err(|error| LeaseError::io("measure trash entry", error))?;
            untrusted.push((
                path,
                bytes,
                "trash directory has no valid provenance origin receipt".to_owned(),
            ));
            continue;
        };
        let payload_bytes = measure_tree_bytes(&path.join("payload"))
            .map_err(|error| LeaseError::io("measure trash payload", error))?;
        verified.push(VerifiedTrashItem {
            trash_name: name,
            trash_path: path,
            origin,
            measured_bytes: payload_bytes,
        });
    }

    Ok(TrashScan {
        verified,
        untrusted,
    })
}

fn has_overlapping_active_record(
    root: &Path,
    entry: &EntryPath,
    active_records: &[&LeaseRecord],
) -> Result<bool, LeaseError> {
    for active in active_records {
        if paths_overlap_or_alias(root, active.entry().as_path(), entry.as_path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn create_trash_dir(layout: &PrivateStoreLayout) -> io::Result<(String, PathBuf)> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TRASH_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("trash-{pid}-{seq}");
        let path = layout.trash_dir.path.join(&name);
        match fs::create_dir(&path) {
            Ok(()) => return Ok((name, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted private trash directory names",
    ))
}

fn measure_remaining_conservatively(trash_path: &Path, fallback_bytes: u64) -> u64 {
    match measure_tree_bytes(&trash_path.join("payload")) {
        Ok(remaining) if remaining > 0 => remaining,
        _ => fallback_bytes,
    }
}

fn scan_unrecognized_entries(
    root: &Path,
    records: &[LeaseRecord],
) -> Result<Vec<UnrecognizedEntry>, LeaseError> {
    let owned: BTreeSet<PathBuf> = records
        .iter()
        .map(|record| record.entry().as_path().to_path_buf())
        .collect();
    let mut ancestor_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for path in &owned {
        let mut cursor = path.parent();
        while let Some(parent) = cursor {
            if parent.as_os_str().is_empty() {
                break;
            }
            ancestor_dirs.insert(parent.to_path_buf());
            cursor = parent.parent();
        }
    }

    let mut unrecognized = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        let abs_dir = if rel_dir.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(&rel_dir)
        };
        let read_dir = fs::read_dir(&abs_dir)
            .map_err(|error| LeaseError::io("scan managed root for unrecognized entries", error))?;
        for entry in read_dir {
            let entry =
                entry.map_err(|error| LeaseError::io("iterate managed root entries", error))?;
            let file_name = entry.file_name();
            if rel_dir.as_os_str().is_empty()
                && file_name
                    .to_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(PRIVATE_STORE_DIR))
            {
                continue;
            }
            let child_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&file_name)
            } else {
                rel_dir.join(&file_name)
            };
            if owned.contains(&child_rel) {
                continue;
            }
            let child_abs = entry.path();
            let meta = fs::symlink_metadata(&child_abs)
                .map_err(|error| LeaseError::io("inspect managed root child", error))?;
            if ancestor_dirs.contains(&child_rel)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_dir()
            {
                stack.push(child_rel);
                continue;
            }
            let size_bytes = measure_tree_bytes(&child_abs)
                .map_err(|error| LeaseError::io("measure unrecognized entry", error))?;
            unrecognized.push(UnrecognizedEntry {
                relative_path: child_rel,
                size_bytes,
            });
        }
    }
    unrecognized.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(unrecognized)
}

fn record_interrupted_remaining(remaining: &[ReclaimCandidate], report: &mut ReclaimReport) {
    for candidate in remaining {
        report.interrupted_bytes = report
            .interrupted_bytes
            .saturating_add(candidate.size_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: candidate.size_bytes,
            reason: SkipReason::Interrupted,
        });
    }
}

fn record_stopped_remaining(remaining: &[ReclaimCandidate], report: &mut ReclaimReport) {
    for candidate in remaining {
        report.interrupted_bytes = report
            .interrupted_bytes
            .saturating_add(candidate.size_bytes);
        report.skipped.push(SkippedEntry {
            entry: candidate.entry.clone(),
            size_bytes: candidate.size_bytes,
            reason: SkipReason::StoppedOnUncertainty,
        });
    }
}

fn classify_io_failure(path: &Path, size_bytes: u64, error: &io::Error) -> ReclaimFailure {
    let kind = if is_no_space(error) {
        FailureKind::NoSpace
    } else if error.kind() == io::ErrorKind::Interrupted {
        FailureKind::Interrupted
    } else {
        FailureKind::Io
    };
    ReclaimFailure {
        path: path.to_path_buf(),
        size_bytes,
        kind,
        detail: error.to_string(),
    }
}

fn classify_lease_failure(path: &Path, size_bytes: u64, error: &LeaseError) -> ReclaimFailure {
    let kind = match error {
        LeaseError::NoSpace { .. } => FailureKind::NoSpace,
        LeaseError::PathEscape { .. } => FailureKind::PathEscape,
        _ => FailureKind::Io,
    };
    ReclaimFailure {
        path: path.to_path_buf(),
        size_bytes,
        kind,
        detail: error.to_string(),
    }
}

fn is_cancelled(cancel: Option<&CancellationToken>) -> bool {
    cancel.is_some_and(CancellationToken::is_cancelled)
}
