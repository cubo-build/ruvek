// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Dry-run preview, budget-bounded reclamation, and crash-safe eviction.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use crate::build::process::CancellationToken;

use super::error::{LeaseError, is_no_space};
use super::fs_safe::{measure_tree_bytes, resolve_contained_path};
use super::store::{EntryPath, LeaseRecord, OwnerId, PRIVATE_STORE_DIR, PrivateStoreLayout};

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

    /// Estimated reclaimable size in bytes.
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

/// Dry-run reclamation preview produced without modifying the filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimPlan {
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
    /// Ordered dry-run list of expired owned entries selected up to the budget.
    #[must_use]
    pub fn candidates(&self) -> &[ReclaimCandidate] {
        &self.candidates
    }

    /// Bytes sitting in leftover trash from an earlier interrupted sweep.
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

    /// Total bytes planned for reclamation (leftover trash + selected candidates).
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
    /// A lease was active when revalidated under lock.
    ActiveLease,
    /// The lease generation changed between enumeration and lock revalidation.
    GenerationChanged,
    /// The lease record disappeared before lock revalidation.
    RecordMissing,
    /// The entry path failed containment or symlink checks under lock.
    PathEscape,
    /// The declared reclamation budget was already satisfied.
    BudgetMet,
    /// Cleanup was interrupted before this candidate could be reclaimed.
    Interrupted,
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
}

impl ReclaimReport {
    /// Entries whose live directories were successfully reclaimed.
    #[must_use]
    pub fn reclaimed_entries(&self) -> &[EntryPath] {
        &self.reclaimed_entries
    }

    /// Total bytes actually freed from disk (including recovered leftover trash).
    #[must_use]
    pub const fn reclaimed_bytes(&self) -> u64 {
        self.reclaimed_bytes
    }

    /// Number of leftover trash directories purged during this sweep.
    #[must_use]
    pub const fn reclaimed_trash_entries(&self) -> usize {
        self.reclaimed_trash_entries
    }

    /// Total bytes that could not be reclaimed (failed, stranded in trash,
    /// interrupted, skipped at revalidation, or residing in unrecognized
    /// directories).
    #[must_use]
    pub const fn unreclaimed_bytes(&self) -> u64 {
        self.failed_bytes
            .saturating_add(self.stranded_bytes)
            .saturating_add(self.interrupted_bytes)
            .saturating_add(self.revalidation_skipped_bytes)
            .saturating_add(self.unrecognized_bytes)
    }

    /// Bytes moved to private trash whose purge did not complete.
    #[must_use]
    pub const fn stranded_bytes(&self) -> u64 {
        self.stranded_bytes
    }

    /// Bytes from entries that failed before or during removal (excluding
    /// double-counting stranded bytes).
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

    /// Whether cleanup stopped early due to interruption/cancellation.
    #[must_use]
    pub const fn interrupted(&self) -> bool {
        self.interrupted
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
/// the disk, mid-sweep cancellation, or concurrent lease acquisitions between
/// enumeration and lock revalidation).
pub trait ReclaimHooks {
    /// Invoked after enumeration and before acquiring the store lock to
    /// revalidate `candidate`.
    fn before_revalidate(&mut self, _candidate: &ReclaimCandidate) {}

    /// Invoked under the store lock immediately before renaming `entry` into
    /// private trash. Returning an error aborts stashing that entry.
    fn before_stash(&mut self, _entry: &EntryPath) -> io::Result<()> {
        Ok(())
    }

    /// Invoked outside the store lock immediately before purging `entry` from
    /// private trash. Returning an error leaves the entry stranded in trash.
    fn before_purge(&mut self, _entry: &EntryPath) -> io::Result<()> {
        Ok(())
    }

    /// Invoked immediately before purging a leftover trash directory from an
    /// earlier interrupted sweep.
    fn before_purge_leftover_trash(&mut self, _trash_name: &str) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct NoopHooks;

impl ReclaimHooks for NoopHooks {}

pub(crate) fn build_plan(
    layout: &PrivateStoreLayout,
    now: SystemTime,
    budget: ReclaimBudget,
) -> Result<ReclaimPlan, LeaseError> {
    let _guard = layout.lock_exclusive()?;
    let records = layout.list_records()?;
    let leftover_trash_bytes = measure_leftover_trash(layout)?;
    let unrecognized_entries = scan_unrecognized_entries(&layout.root.path, &records)?;
    let unrecognized_bytes = unrecognized_entries
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut protected_active_count = 0usize;
    let mut protected_active_bytes = 0u64;
    let mut eligible = Vec::new();

    for record in &records {
        if record.is_active_at(now) {
            protected_active_count += 1;
            protected_active_bytes = protected_active_bytes.saturating_add(record.size_bytes());
        } else {
            let effective_bytes = effective_entry_bytes(&layout.root.path, record)?;
            eligible.push(ReclaimCandidate {
                entry: record.entry().clone(),
                owner: record.owner().clone(),
                generation: record.generation(),
                expires_at: record.expires_at(),
                size_bytes: effective_bytes,
            });
        }
    }

    eligible.sort_by(|a, b| {
        a.expires_at
            .cmp(&b.expires_at)
            .then_with(|| a.entry.cmp(&b.entry))
    });

    let mut selected = Vec::new();
    let mut planned_bytes = leftover_trash_bytes;
    for candidate in eligible {
        if budget.is_met(planned_bytes) {
            break;
        }
        planned_bytes = planned_bytes.saturating_add(candidate.size_bytes);
        selected.push(candidate);
    }

    Ok(ReclaimPlan {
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
    layout.verify()?;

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
    };

    // Phase 1: recover leftover trash from any prior interrupted sweep.
    recover_leftover_trash(layout, cancel, hooks, &mut report)?;

    // Phase 2: revalidate each candidate under lock, stash atomically, purge.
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

        let Some((trash_path, effective_bytes)) = stashed else {
            continue;
        };

        // Check interruption after atomic rename into trash: entry is safely
        // out of live paths and remains whole in trash for the next sweep.
        if is_cancelled(cancel) {
            report.interrupted = true;
            report.stranded_bytes = report.stranded_bytes.saturating_add(effective_bytes);
            if idx + 1 < plan.candidates.len() {
                record_interrupted_remaining(&plan.candidates[idx + 1..], &mut report);
            }
            break;
        }

        if let Err(error) = hooks.before_purge(&candidate.entry) {
            report.stranded_bytes = report.stranded_bytes.saturating_add(effective_bytes);
            report
                .failures
                .push(classify_io_failure(&trash_path, effective_bytes, &error));
            continue;
        }

        match purge_trash_dir(layout, &trash_path) {
            Ok(()) => {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(effective_bytes);
                report.reclaimed_entries.push(candidate.entry.clone());
            }
            Err(error) => {
                report.stranded_bytes = report.stranded_bytes.saturating_add(effective_bytes);
                report
                    .failures
                    .push(classify_io_failure(&trash_path, effective_bytes, &error));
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
) -> Result<Option<(PathBuf, u64)>, LeaseError> {
    let Some(current) = layout.read_record(&candidate.entry)? else {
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

    let effective_bytes = effective_entry_bytes(&layout.root.path, &current)?;

    if let Err(error) = hooks.before_stash(&candidate.entry) {
        report.failed_bytes = report.failed_bytes.saturating_add(effective_bytes);
        report
            .failures
            .push(classify_io_failure(&live_path, effective_bytes, &error));
        return Ok(None);
    }

    let trash_dir = match create_trash_dir(layout) {
        Ok(dir) => dir,
        Err(error) => {
            report.failed_bytes = report.failed_bytes.saturating_add(effective_bytes);
            report
                .failures
                .push(classify_io_failure(&live_path, effective_bytes, &error));
            return Ok(None);
        }
    };

    if fs::symlink_metadata(&live_path).is_ok() {
        let dest = trash_dir.join("payload");
        if let Err(error) = fs::rename(&live_path, &dest) {
            let _ = fs::remove_dir(&trash_dir);
            report.failed_bytes = report.failed_bytes.saturating_add(effective_bytes);
            report
                .failures
                .push(classify_io_failure(&live_path, effective_bytes, &error));
            return Ok(None);
        }
    }

    layout.remove_record(&candidate.entry)?;
    Ok(Some((trash_dir, effective_bytes)))
}

fn recover_leftover_trash(
    layout: &PrivateStoreLayout,
    cancel: Option<&CancellationToken>,
    hooks: &mut impl ReclaimHooks,
    report: &mut ReclaimReport,
) -> Result<(), LeaseError> {
    let entries = list_trash_dirs(layout)?;
    for (name, path, bytes) in entries {
        if is_cancelled(cancel) {
            report.interrupted = true;
            report.stranded_bytes = report.stranded_bytes.saturating_add(bytes);
            continue;
        }
        if let Err(error) = hooks.before_purge_leftover_trash(&name) {
            report.stranded_bytes = report.stranded_bytes.saturating_add(bytes);
            report
                .failures
                .push(classify_io_failure(&path, bytes, &error));
            continue;
        }
        match purge_trash_dir(layout, &path) {
            Ok(()) => {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                report.reclaimed_trash_entries += 1;
            }
            Err(error) => {
                report.stranded_bytes = report.stranded_bytes.saturating_add(bytes);
                report
                    .failures
                    .push(classify_io_failure(&path, bytes, &error));
            }
        }
    }
    Ok(())
}

fn measure_leftover_trash(layout: &PrivateStoreLayout) -> Result<u64, LeaseError> {
    let mut total = 0u64;
    for (_, _, bytes) in list_trash_dirs(layout)? {
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

fn list_trash_dirs(layout: &PrivateStoreLayout) -> Result<Vec<(String, PathBuf, u64)>, LeaseError> {
    layout.verify()?;
    let mut items = Vec::new();
    let read_dir = fs::read_dir(&layout.trash_dir.path)
        .map_err(|error| LeaseError::io("read private trash directory", error))?;
    for entry in read_dir {
        let entry = entry.map_err(|error| LeaseError::io("iterate private trash", error))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("trash-") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| LeaseError::io("inspect trash entry", error))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let bytes = measure_tree_bytes(&path)
            .map_err(|error| LeaseError::io("measure leftover trash", error))?;
        items.push((name.to_owned(), path, bytes));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(items)
}

fn create_trash_dir(layout: &PrivateStoreLayout) -> io::Result<PathBuf> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TRASH_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = layout.trash_dir.path.join(format!("trash-{pid}-{seq}"));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted private trash directory names",
    ))
}

fn purge_trash_dir(layout: &PrivateStoreLayout, trash_path: &Path) -> io::Result<()> {
    layout
        .verify()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    if trash_path.parent() != Some(layout.trash_dir.path.as_path()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trash directory is not directly inside private trash root",
        ));
    }
    let meta = fs::symlink_metadata(trash_path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trash target is not a real directory",
        ));
    }
    fs::remove_dir_all(trash_path)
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
            if rel_dir.as_os_str().is_empty() && file_name == PRIVATE_STORE_DIR {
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

fn effective_entry_bytes(root: &Path, record: &LeaseRecord) -> Result<u64, LeaseError> {
    let abs = root.join(record.entry().as_path());
    let measured =
        measure_tree_bytes(&abs).map_err(|error| LeaseError::io("measure leased entry", error))?;
    Ok(if measured > 0 {
        measured
    } else {
        record.size_bytes()
    })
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

fn is_cancelled(cancel: Option<&CancellationToken>) -> bool {
    cancel.is_some_and(CancellationToken::is_cancelled)
}
