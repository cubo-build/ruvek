// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Independent paged inventory reconciliation for pull request files and commits.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::adapter::{AdapterError, InventoryAdapter, LocalGitOracle};
use super::model::{
    CommitRecord, Cursor, FileChange, Page, ProtectedPolicyIdentity, PullRequestScope, Revision,
};

const DEFAULT_MAX_PAGES: usize = 64;
const DEFAULT_FILE_SERVICE_CAP: usize = 3_000;
const DEFAULT_COMMIT_SERVICE_CAP: usize = 250;

/// Bounds and service caps applied while paging inventories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconcileLimits {
    max_pages: usize,
    file_service_cap: Option<usize>,
    commit_service_cap: Option<usize>,
}

impl Default for ReconcileLimits {
    fn default() -> Self {
        Self {
            max_pages: DEFAULT_MAX_PAGES,
            file_service_cap: Some(DEFAULT_FILE_SERVICE_CAP),
            commit_service_cap: Some(DEFAULT_COMMIT_SERVICE_CAP),
        }
    }
}

impl ReconcileLimits {
    /// Creates limits with safe defaults (`max_pages = 64`, `file_service_cap = 3000`,
    /// `commit_service_cap = 250`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_pages: DEFAULT_MAX_PAGES,
            file_service_cap: Some(DEFAULT_FILE_SERVICE_CAP),
            commit_service_cap: Some(DEFAULT_COMMIT_SERVICE_CAP),
        }
    }

    /// Sets the maximum number of pages fetched per inventory (clamped to at least 1).
    #[must_use]
    pub const fn with_max_pages(mut self, max_pages: usize) -> Self {
        self.max_pages = if max_pages == 0 { 1 } else { max_pages };
        self
    }

    /// Sets the remote file listing cap, or `None` to disable implicit cap detection.
    #[must_use]
    pub const fn with_file_service_cap(mut self, cap: Option<usize>) -> Self {
        self.file_service_cap = cap;
        self
    }

    /// Sets the remote commit listing cap, or `None` to disable implicit cap detection.
    #[must_use]
    pub const fn with_commit_service_cap(mut self, cap: Option<usize>) -> Self {
        self.commit_service_cap = cap;
        self
    }

    /// Returns the maximum number of pages fetched per inventory.
    #[must_use]
    pub const fn max_pages(&self) -> usize {
        self.max_pages
    }

    /// Returns the configured file service cap, if any.
    #[must_use]
    pub const fn file_service_cap(&self) -> Option<usize> {
        self.file_service_cap
    }

    /// Returns the configured commit service cap, if any.
    #[must_use]
    pub const fn commit_service_cap(&self) -> Option<usize> {
        self.commit_service_cap
    }
}

/// Identifies which independent pull request inventory a finding belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum InventoryKind {
    /// Changed file inventory.
    Files,
    /// Commit inventory.
    Commits,
}

impl fmt::Display for InventoryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files => f.write_str("files"),
            Self::Commits => f.write_str("commits"),
        }
    }
}

/// Specific reason an inventory could not be proven complete.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncompleteReason {
    /// Event metadata declared zero commits for a non-empty revision range.
    EmptyInventory {
        /// Declared total from the pull request scope.
        declared_total: usize,
    },
    /// Unique observed records did not match the declared total.
    CountMismatch {
        /// Unique records observed across fetched pages.
        observed_unique: usize,
        /// Total declared by the pull request event.
        declared_total: usize,
        /// Exact missing count (`declared_total.saturating_sub(observed_unique)`).
        missing_count: usize,
    },
    /// A page declared a different total than the pinned pull request scope.
    DeclaredTotalDrift {
        /// Total declared on the pinned scope.
        expected: usize,
        /// Conflicting total reported on a fetched page.
        page_declared: usize,
    },
    /// A fetched page observed a different base or head revision than pinned.
    RevisionChanged {
        /// Pinned base revision.
        expected_base: Revision,
        /// Pinned head revision.
        expected_head: Revision,
        /// Base revision observed on the page.
        observed_base: Revision,
        /// Head revision observed on the page.
        observed_head: Revision,
    },
    /// The commit inventory did not include the pinned head commit.
    HeadCommitMissing {
        /// Pinned head revision absent from the commit set.
        expected_head: Revision,
    },
    /// The commit inventory included the pinned base commit, which is excluded from `base..head`.
    BaseCommitIncluded {
        /// Pinned base revision that appeared in the commit set.
        base: Revision,
    },
    /// Event metadata declared positive changes for an identical base and head revision.
    EmptyRangeDeclaredNonEmpty {
        /// Identical base and head revision.
        revision: Revision,
        /// Positive total declared by the pull request event.
        declared_total: usize,
    },
    /// Pagination emitted a continuation cursor that was already visited.
    RepeatedCursor {
        /// Repeated cursor token.
        cursor: String,
        /// 1-based page index where the repetition occurred.
        page_index: usize,
    },
    /// Pagination exceeded the configured page bound.
    PageLimitExceeded {
        /// Configured upper bound on fetched pages.
        max_pages: usize,
    },
    /// Remote endpoint reached its service cap before returning all records.
    ServiceCapReached {
        /// Unique records observed before stopping.
        observed_unique: usize,
        /// Service cap that was reached.
        cap: usize,
        /// Declared total, when known.
        declared_total: Option<usize>,
    },
    /// Remote page explicitly flagged truncation.
    PageMarkedTruncated {
        /// Unique records observed before stopping.
        observed_unique: usize,
        /// Declared total, when known.
        declared_total: Option<usize>,
    },
    /// Two records shared the same unique key with conflicting metadata.
    ConflictingRecord {
        /// Unique key (file path or commit revision) that conflicted.
        key: String,
    },
    /// The read-only adapter returned an error.
    AdapterFailure {
        /// Diagnostic message from the adapter.
        message: String,
    },
    /// Local Git comparison disagreed with the paged inventory.
    LocalGitMismatch {
        /// Unique records observed from the adapter.
        observed_unique: usize,
        /// Unique records observed from local Git.
        local_unique: usize,
        /// Keys present locally but absent from the adapter set.
        missing_from_adapter: Vec<String>,
        /// Keys present in the adapter set but absent locally.
        extra_in_adapter: Vec<String>,
    },
    /// Local Git verification was requested or configured, but failed.
    LocalGitUnavailable {
        /// Diagnostic message from the local Git oracle.
        message: String,
    },
}

/// Detailed diagnostic for an incomplete file or commit inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncompleteInventory {
    kind: InventoryKind,
    pages_fetched: usize,
    observed_unique: usize,
    declared_total: usize,
    reasons: Vec<IncompleteReason>,
    requires_local_comparison: bool,
}

impl IncompleteInventory {
    /// Returns which inventory (`Files` or `Commits`) is incomplete.
    #[must_use]
    pub const fn kind(&self) -> InventoryKind {
        self.kind
    }

    /// Returns the number of pages fetched before stopping.
    #[must_use]
    pub const fn pages_fetched(&self) -> usize {
        self.pages_fetched
    }

    /// Returns the number of unique items observed before stopping.
    #[must_use]
    pub const fn observed_unique(&self) -> usize {
        self.observed_unique
    }

    /// Returns the declared total expected for this inventory.
    #[must_use]
    pub const fn declared_total(&self) -> usize {
        self.declared_total
    }

    /// Returns the exact count of missing unique items (`declared_total.saturating_sub(observed_unique)`).
    #[must_use]
    pub const fn missing_count(&self) -> usize {
        self.declared_total.saturating_sub(self.observed_unique)
    }

    /// Returns all recorded reasons explaining why this inventory is incomplete.
    #[must_use]
    pub fn reasons(&self) -> &[IncompleteReason] {
        &self.reasons
    }

    /// Returns whether truncation or a service cap requires a complete local Git comparison.
    #[must_use]
    pub const fn requires_local_comparison(&self) -> bool {
        self.requires_local_comparison
    }
}

/// Complete, deduplicated file inventory reconciled against declared totals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledFiles {
    files: Vec<FileChange>,
    pages_fetched: usize,
    declared_total: usize,
    verified_with_local_git: bool,
}

impl ReconciledFiles {
    /// Returns the reconciled file changes in deterministic path order.
    #[must_use]
    pub fn files(&self) -> &[FileChange] {
        &self.files
    }

    /// Returns the number of adapter pages fetched.
    #[must_use]
    pub const fn pages_fetched(&self) -> usize {
        self.pages_fetched
    }

    /// Returns the declared total reconciled against.
    #[must_use]
    pub const fn declared_total(&self) -> usize {
        self.declared_total
    }

    /// Returns whether the reconciled set was verified or completed with local Git.
    #[must_use]
    pub const fn verified_with_local_git(&self) -> bool {
        self.verified_with_local_git
    }
}

/// Complete, deduplicated commit inventory reconciled against declared totals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledCommits {
    commits: Vec<CommitRecord>,
    pages_fetched: usize,
    declared_total: usize,
    verified_with_local_git: bool,
}

impl ReconciledCommits {
    /// Returns the reconciled commits in deterministic order.
    #[must_use]
    pub fn commits(&self) -> &[CommitRecord] {
        &self.commits
    }

    /// Returns the number of adapter pages fetched.
    #[must_use]
    pub const fn pages_fetched(&self) -> usize {
        self.pages_fetched
    }

    /// Returns the declared total reconciled against.
    #[must_use]
    pub const fn declared_total(&self) -> usize {
        self.declared_total
    }

    /// Returns whether the reconciled set was verified or completed with local Git.
    #[must_use]
    pub const fn verified_with_local_git(&self) -> bool {
        self.verified_with_local_git
    }
}

/// Per-inventory reconciliation outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InventoryStatus<T> {
    /// Inventory was proven complete.
    Complete(T),
    /// Inventory was incomplete and must block clean content decisions.
    Incomplete(IncompleteInventory),
}

impl<T> InventoryStatus<T> {
    /// Returns the reconciled value when complete.
    #[must_use]
    pub fn complete(&self) -> Option<&T> {
        match self {
            Self::Complete(value) => Some(value),
            Self::Incomplete(_) => None,
        }
    }

    /// Returns the incomplete diagnostic when incomplete.
    #[must_use]
    pub fn incomplete(&self) -> Option<&IncompleteInventory> {
        match self {
            Self::Complete(_) => None,
            Self::Incomplete(detail) => Some(detail),
        }
    }
}

/// Output contract forwarded to downstream event validation once both inventories reconcile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedInventory {
    base: Revision,
    head: Revision,
    policy: ProtectedPolicyIdentity,
    files: ReconciledFiles,
    commits: ReconciledCommits,
}

impl VerifiedInventory {
    /// Returns the pinned base revision.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the pinned head revision.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns the protected-base policy identity forwarded untouched.
    #[must_use]
    pub fn policy(&self) -> &ProtectedPolicyIdentity {
        &self.policy
    }

    /// Returns the reconciled file inventory.
    #[must_use]
    pub fn files(&self) -> &ReconciledFiles {
        &self.files
    }

    /// Returns the reconciled commit inventory.
    #[must_use]
    pub fn commits(&self) -> &ReconciledCommits {
        &self.commits
    }
}

/// Report emitted when one or both inventories are incomplete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncompleteReport {
    base: Revision,
    head: Revision,
    policy: ProtectedPolicyIdentity,
    files_status: InventoryStatus<ReconciledFiles>,
    commits_status: InventoryStatus<ReconciledCommits>,
}

impl IncompleteReport {
    /// Returns the pinned base revision.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the pinned head revision.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns the protected-base policy identity bound to the event.
    #[must_use]
    pub fn policy(&self) -> &ProtectedPolicyIdentity {
        &self.policy
    }

    /// Returns the independent status of the file inventory.
    #[must_use]
    pub fn files_status(&self) -> &InventoryStatus<ReconciledFiles> {
        &self.files_status
    }

    /// Returns the independent status of the commit inventory.
    #[must_use]
    pub fn commits_status(&self) -> &InventoryStatus<ReconciledCommits> {
        &self.commits_status
    }

    /// Returns the incomplete file diagnostic if the file inventory failed.
    #[must_use]
    pub fn files_incomplete(&self) -> Option<&IncompleteInventory> {
        self.files_status.incomplete()
    }

    /// Returns the incomplete commit diagnostic if the commit inventory failed.
    #[must_use]
    pub fn commits_incomplete(&self) -> Option<&IncompleteInventory> {
        self.commits_status.incomplete()
    }

    /// Returns the reconciled files if the file inventory succeeded independently.
    #[must_use]
    pub fn files_complete(&self) -> Option<&ReconciledFiles> {
        self.files_status.complete()
    }

    /// Returns the reconciled commits if the commit inventory succeeded independently.
    #[must_use]
    pub fn commits_complete(&self) -> Option<&ReconciledCommits> {
        self.commits_status.complete()
    }

    /// Returns the list of incomplete inventory kinds in canonical order (`Files`, then `Commits`).
    #[must_use]
    pub fn incomplete_kinds(&self) -> Vec<InventoryKind> {
        let mut kinds = Vec::new();
        if self.files_incomplete().is_some() {
            kinds.push(InventoryKind::Files);
        }
        if self.commits_incomplete().is_some() {
            kinds.push(InventoryKind::Commits);
        }
        kinds
    }

    /// Always returns `true`: downstream content decisions must be skipped when any inventory is incomplete.
    #[must_use]
    pub const fn skip_content_decisions(&self) -> bool {
        true
    }

    /// Returns `true` if either incomplete inventory hit truncation and requires a local comparison.
    #[must_use]
    pub fn requires_local_comparison(&self) -> bool {
        self.files_incomplete()
            .is_some_and(IncompleteInventory::requires_local_comparison)
            || self
                .commits_incomplete()
                .is_some_and(IncompleteInventory::requires_local_comparison)
    }
}

/// Top-level reconciliation outcome for a pull request event.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InventoryDecision {
    /// Both file and commit inventories reconciled completely.
    Complete(VerifiedInventory),
    /// One or both inventories are incomplete; downstream content decisions must be skipped.
    Incomplete(IncompleteReport),
}

impl InventoryDecision {
    /// Returns the verified inventory when both sets reconciled completely.
    #[must_use]
    pub fn verified(&self) -> Option<&VerifiedInventory> {
        match self {
            Self::Complete(verified) => Some(verified),
            Self::Incomplete(_) => None,
        }
    }

    /// Returns the incomplete report when either set failed to reconcile.
    #[must_use]
    pub fn incomplete(&self) -> Option<&IncompleteReport> {
        match self {
            Self::Complete(_) => None,
            Self::Incomplete(report) => Some(report),
        }
    }

    /// Returns `true` when downstream content decisions must be skipped.
    #[must_use]
    pub const fn should_skip_content_decisions(&self) -> bool {
        matches!(self, Self::Incomplete(_))
    }
}

/// Stateless reconciler for paged pull request file and commit inventories.
#[derive(Clone, Copy, Debug, Default)]
pub struct Reconciler {
    limits: ReconcileLimits,
}

impl Reconciler {
    /// Creates a reconciler with [`ReconcileLimits::default()`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: ReconcileLimits::new(),
        }
    }

    /// Creates a reconciler with explicit pagination limits and service caps.
    #[must_use]
    pub const fn with_limits(limits: ReconcileLimits) -> Self {
        Self { limits }
    }

    /// Returns the active reconciliation limits.
    #[must_use]
    pub const fn limits(&self) -> ReconcileLimits {
        self.limits
    }

    /// Independently reconciles both file and commit inventories without a local Git oracle.
    #[must_use]
    pub fn reconcile(
        &self,
        scope: &PullRequestScope,
        adapter: &dyn InventoryAdapter,
    ) -> InventoryDecision {
        self.reconcile_inner(scope, adapter, None)
    }

    /// Independently reconciles both file and commit inventories, verifying against (and on
    /// truncation completing from) `git`.
    #[must_use]
    pub fn reconcile_with_local_git(
        &self,
        scope: &PullRequestScope,
        adapter: &dyn InventoryAdapter,
        git: &dyn LocalGitOracle,
    ) -> InventoryDecision {
        self.reconcile_inner(scope, adapter, Some(git))
    }

    fn reconcile_inner(
        &self,
        scope: &PullRequestScope,
        adapter: &dyn InventoryAdapter,
        git: Option<&dyn LocalGitOracle>,
    ) -> InventoryDecision {
        let files_status = self.reconcile_files(scope, adapter, git);
        let commits_status = self.reconcile_commits(scope, adapter, git);

        match (files_status, commits_status) {
            (InventoryStatus::Complete(files), InventoryStatus::Complete(commits)) => {
                InventoryDecision::Complete(VerifiedInventory {
                    base: scope.base().clone(),
                    head: scope.head().clone(),
                    policy: scope.policy().clone(),
                    files,
                    commits,
                })
            }
            (files_status, commits_status) => InventoryDecision::Incomplete(IncompleteReport {
                base: scope.base().clone(),
                head: scope.head().clone(),
                policy: scope.policy().clone(),
                files_status,
                commits_status,
            }),
        }
    }

    /// Independently reconciles the paged file inventory for `scope`.
    #[must_use]
    pub fn reconcile_files(
        &self,
        scope: &PullRequestScope,
        adapter: &dyn InventoryAdapter,
        git: Option<&dyn LocalGitOracle>,
    ) -> InventoryStatus<ReconciledFiles> {
        let declared_total = scope.declared_files();
        if scope.base() == scope.head() && declared_total > 0 {
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Files,
                pages_fetched: 0,
                observed_unique: 0,
                declared_total,
                reasons: vec![IncompleteReason::EmptyRangeDeclaredNonEmpty {
                    revision: scope.base().clone(),
                    declared_total,
                }],
                requires_local_comparison: false,
            });
        }

        let paged = page_inventory(
            scope,
            declared_total,
            self.limits.max_pages(),
            self.limits.file_service_cap(),
            |cursor| adapter.fetch_files_page(scope, cursor),
            |item| item.path().to_owned(),
        );

        let mut reasons = paged.reasons;
        let observed_unique = paged.items.len();

        if observed_unique != declared_total && !paged.truncated && !paged.hard_stopped {
            reasons.push(IncompleteReason::CountMismatch {
                observed_unique,
                declared_total,
                missing_count: declared_total.saturating_sub(observed_unique),
            });
        }

        if paged.truncated && !paged.corrupted {
            if let Some(oracle) = git {
                return self.complete_files_with_local_git(
                    scope,
                    oracle,
                    paged.pages_fetched,
                    &paged.items,
                    reasons,
                );
            }
            if observed_unique != declared_total {
                reasons.push(IncompleteReason::CountMismatch {
                    observed_unique,
                    declared_total,
                    missing_count: declared_total.saturating_sub(observed_unique),
                });
            }
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Files,
                pages_fetched: paged.pages_fetched,
                observed_unique,
                declared_total,
                reasons,
                requires_local_comparison: true,
            });
        }

        if !reasons.is_empty() {
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Files,
                pages_fetched: paged.pages_fetched,
                observed_unique,
                declared_total,
                reasons,
                requires_local_comparison: paged.truncated,
            });
        }

        if let Some(oracle) = git {
            return self.verify_files_with_local_git(
                scope,
                oracle,
                paged.pages_fetched,
                paged.items,
            );
        }

        InventoryStatus::Complete(ReconciledFiles {
            files: paged.items.into_values().collect(),
            pages_fetched: paged.pages_fetched,
            declared_total,
            verified_with_local_git: false,
        })
    }

    /// Independently reconciles the paged commit inventory for `scope`.
    #[must_use]
    pub fn reconcile_commits(
        &self,
        scope: &PullRequestScope,
        adapter: &dyn InventoryAdapter,
        git: Option<&dyn LocalGitOracle>,
    ) -> InventoryStatus<ReconciledCommits> {
        let declared_total = scope.declared_commits();
        if scope.base() == scope.head() && declared_total > 0 {
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Commits,
                pages_fetched: 0,
                observed_unique: 0,
                declared_total,
                reasons: vec![IncompleteReason::EmptyRangeDeclaredNonEmpty {
                    revision: scope.base().clone(),
                    declared_total,
                }],
                requires_local_comparison: false,
            });
        }
        if declared_total == 0 && scope.base() != scope.head() {
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Commits,
                pages_fetched: 0,
                observed_unique: 0,
                declared_total,
                reasons: vec![
                    IncompleteReason::EmptyInventory { declared_total },
                    IncompleteReason::HeadCommitMissing {
                        expected_head: scope.head().clone(),
                    },
                ],
                requires_local_comparison: false,
            });
        }

        let paged = page_inventory(
            scope,
            declared_total,
            self.limits.max_pages(),
            self.limits.commit_service_cap(),
            |cursor| adapter.fetch_commits_page(scope, cursor),
            |item| item.revision().as_str().to_owned(),
        );

        let mut reasons = paged.reasons;
        let observed_unique = paged.items.len();
        let base_included = paged.items.contains_key(scope.base().as_str());
        if base_included {
            reasons.push(IncompleteReason::BaseCommitIncluded {
                base: scope.base().clone(),
            });
        }
        let corrupted = paged.corrupted || base_included;

        if observed_unique != declared_total && !paged.truncated && !paged.hard_stopped {
            reasons.push(IncompleteReason::CountMismatch {
                observed_unique,
                declared_total,
                missing_count: declared_total.saturating_sub(observed_unique),
            });
        }

        let head_present =
            scope.base() == scope.head() || paged.items.contains_key(scope.head().as_str());
        if !head_present && !paged.truncated && !paged.hard_stopped {
            reasons.push(IncompleteReason::HeadCommitMissing {
                expected_head: scope.head().clone(),
            });
        }

        if paged.truncated && !corrupted {
            if let Some(oracle) = git {
                return self.complete_commits_with_local_git(
                    scope,
                    oracle,
                    paged.pages_fetched,
                    &paged.items,
                    reasons,
                );
            }
            if observed_unique != declared_total {
                reasons.push(IncompleteReason::CountMismatch {
                    observed_unique,
                    declared_total,
                    missing_count: declared_total.saturating_sub(observed_unique),
                });
            }
            if !head_present {
                reasons.push(IncompleteReason::HeadCommitMissing {
                    expected_head: scope.head().clone(),
                });
            }
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Commits,
                pages_fetched: paged.pages_fetched,
                observed_unique,
                declared_total,
                reasons,
                requires_local_comparison: true,
            });
        }

        if !reasons.is_empty() {
            return InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Commits,
                pages_fetched: paged.pages_fetched,
                observed_unique,
                declared_total,
                reasons,
                requires_local_comparison: paged.truncated,
            });
        }

        if let Some(oracle) = git {
            return self.verify_commits_with_local_git(
                scope,
                oracle,
                paged.pages_fetched,
                paged.items,
                paged.order,
            );
        }

        let commits = ordered_records(&paged.items, &paged.order);
        InventoryStatus::Complete(ReconciledCommits {
            commits,
            pages_fetched: paged.pages_fetched,
            declared_total,
            verified_with_local_git: false,
        })
    }

    fn verify_files_with_local_git(
        &self,
        scope: &PullRequestScope,
        oracle: &dyn LocalGitOracle,
        pages_fetched: usize,
        adapter_items: BTreeMap<String, FileChange>,
    ) -> InventoryStatus<ReconciledFiles> {
        let declared_total = scope.declared_files();
        let observed_unique = adapter_items.len();
        let local = match oracle.local_files(scope.base(), scope.head()) {
            Ok(comparison) => comparison,
            Err(error) => {
                return InventoryStatus::Incomplete(IncompleteInventory {
                    kind: InventoryKind::Files,
                    pages_fetched,
                    observed_unique,
                    declared_total,
                    reasons: vec![IncompleteReason::LocalGitUnavailable {
                        message: error.to_string(),
                    }],
                    requires_local_comparison: true,
                });
            }
        };

        let local_map: BTreeMap<String, FileChange> = local
            .into_files()
            .into_iter()
            .map(|item| (item.path().to_owned(), item))
            .collect();

        if local_map == adapter_items {
            InventoryStatus::Complete(ReconciledFiles {
                files: adapter_items.into_values().collect(),
                pages_fetched,
                declared_total,
                verified_with_local_git: true,
            })
        } else {
            let (missing_from_adapter, extra_in_adapter) = diff_maps(&adapter_items, &local_map);
            InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Files,
                pages_fetched,
                observed_unique,
                declared_total,
                reasons: vec![IncompleteReason::LocalGitMismatch {
                    observed_unique,
                    local_unique: local_map.len(),
                    missing_from_adapter,
                    extra_in_adapter,
                }],
                requires_local_comparison: false,
            })
        }
    }

    fn complete_files_with_local_git(
        &self,
        scope: &PullRequestScope,
        oracle: &dyn LocalGitOracle,
        pages_fetched: usize,
        adapter_items: &BTreeMap<String, FileChange>,
        mut reasons: Vec<IncompleteReason>,
    ) -> InventoryStatus<ReconciledFiles> {
        let declared_total = scope.declared_files();
        let observed_unique = adapter_items.len();
        let local = match oracle.local_files(scope.base(), scope.head()) {
            Ok(comparison) => comparison,
            Err(error) => {
                reasons.push(IncompleteReason::LocalGitUnavailable {
                    message: error.to_string(),
                });
                return InventoryStatus::Incomplete(IncompleteInventory {
                    kind: InventoryKind::Files,
                    pages_fetched,
                    observed_unique,
                    declared_total,
                    reasons,
                    requires_local_comparison: true,
                });
            }
        };

        let local_map: BTreeMap<String, FileChange> = local
            .into_files()
            .into_iter()
            .map(|item| (item.path().to_owned(), item))
            .collect();

        let adapter_subset_matches = adapter_items
            .iter()
            .all(|(path, item)| local_map.get(path) == Some(item));

        if adapter_subset_matches && local_map.len() == declared_total {
            InventoryStatus::Complete(ReconciledFiles {
                files: local_map.into_values().collect(),
                pages_fetched,
                declared_total,
                verified_with_local_git: true,
            })
        } else {
            let (missing_from_adapter, extra_in_adapter) = diff_maps(adapter_items, &local_map);
            reasons.push(IncompleteReason::LocalGitMismatch {
                observed_unique,
                local_unique: local_map.len(),
                missing_from_adapter,
                extra_in_adapter,
            });
            if local_map.len() != declared_total {
                reasons.push(IncompleteReason::CountMismatch {
                    observed_unique: local_map.len(),
                    declared_total,
                    missing_count: declared_total.saturating_sub(local_map.len()),
                });
            }
            InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Files,
                pages_fetched,
                observed_unique,
                declared_total,
                reasons,
                requires_local_comparison: true,
            })
        }
    }

    fn verify_commits_with_local_git(
        &self,
        scope: &PullRequestScope,
        oracle: &dyn LocalGitOracle,
        pages_fetched: usize,
        adapter_items: BTreeMap<String, CommitRecord>,
        order: Vec<String>,
    ) -> InventoryStatus<ReconciledCommits> {
        let declared_total = scope.declared_commits();
        let observed_unique = adapter_items.len();
        let local = match oracle.local_commits(scope.base(), scope.head()) {
            Ok(comparison) => comparison,
            Err(error) => {
                return InventoryStatus::Incomplete(IncompleteInventory {
                    kind: InventoryKind::Commits,
                    pages_fetched,
                    observed_unique,
                    declared_total,
                    reasons: vec![IncompleteReason::LocalGitUnavailable {
                        message: error.to_string(),
                    }],
                    requires_local_comparison: true,
                });
            }
        };

        let local_keys: BTreeSet<String> = local
            .commits()
            .iter()
            .map(|commit| commit.revision().as_str().to_owned())
            .collect();
        let adapter_keys: BTreeSet<String> = adapter_items.keys().cloned().collect();

        if local_keys == adapter_keys {
            InventoryStatus::Complete(ReconciledCommits {
                commits: ordered_records(&adapter_items, &order),
                pages_fetched,
                declared_total,
                verified_with_local_git: true,
            })
        } else {
            let missing_from_adapter = local_keys.difference(&adapter_keys).cloned().collect();
            let extra_in_adapter = adapter_keys.difference(&local_keys).cloned().collect();
            InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Commits,
                pages_fetched,
                observed_unique,
                declared_total,
                reasons: vec![IncompleteReason::LocalGitMismatch {
                    observed_unique,
                    local_unique: local_keys.len(),
                    missing_from_adapter,
                    extra_in_adapter,
                }],
                requires_local_comparison: false,
            })
        }
    }

    fn complete_commits_with_local_git(
        &self,
        scope: &PullRequestScope,
        oracle: &dyn LocalGitOracle,
        pages_fetched: usize,
        adapter_items: &BTreeMap<String, CommitRecord>,
        mut reasons: Vec<IncompleteReason>,
    ) -> InventoryStatus<ReconciledCommits> {
        let declared_total = scope.declared_commits();
        let observed_unique = adapter_items.len();
        let local = match oracle.local_commits(scope.base(), scope.head()) {
            Ok(comparison) => comparison,
            Err(error) => {
                reasons.push(IncompleteReason::LocalGitUnavailable {
                    message: error.to_string(),
                });
                return InventoryStatus::Incomplete(IncompleteInventory {
                    kind: InventoryKind::Commits,
                    pages_fetched,
                    observed_unique,
                    declared_total,
                    reasons,
                    requires_local_comparison: true,
                });
            }
        };

        let mut local_map = BTreeMap::new();
        let mut local_order = Vec::new();
        for commit in local.into_commits() {
            let key = commit.revision().as_str().to_owned();
            if let std::collections::btree_map::Entry::Vacant(slot) = local_map.entry(key) {
                local_order.push(slot.key().clone());
                slot.insert(commit);
            }
        }

        let adapter_subset_matches = adapter_items.keys().all(|key| local_map.contains_key(key));
        let head_present =
            scope.base() == scope.head() || local_map.contains_key(scope.head().as_str());

        if adapter_subset_matches && local_map.len() == declared_total && head_present {
            InventoryStatus::Complete(ReconciledCommits {
                commits: ordered_records(&local_map, &local_order),
                pages_fetched,
                declared_total,
                verified_with_local_git: true,
            })
        } else {
            let local_keys: BTreeSet<String> = local_map.keys().cloned().collect();
            let adapter_keys: BTreeSet<String> = adapter_items.keys().cloned().collect();
            let missing_from_adapter = local_keys.difference(&adapter_keys).cloned().collect();
            let extra_in_adapter = adapter_keys.difference(&local_keys).cloned().collect();
            reasons.push(IncompleteReason::LocalGitMismatch {
                observed_unique,
                local_unique: local_map.len(),
                missing_from_adapter,
                extra_in_adapter,
            });
            if !head_present {
                reasons.push(IncompleteReason::HeadCommitMissing {
                    expected_head: scope.head().clone(),
                });
            }
            InventoryStatus::Incomplete(IncompleteInventory {
                kind: InventoryKind::Commits,
                pages_fetched,
                observed_unique,
                declared_total,
                reasons,
                requires_local_comparison: true,
            })
        }
    }
}

struct PagedCollection<T> {
    items: BTreeMap<String, T>,
    order: Vec<String>,
    pages_fetched: usize,
    reasons: Vec<IncompleteReason>,
    truncated: bool,
    corrupted: bool,
    hard_stopped: bool,
}

fn page_inventory<T, F, K>(
    scope: &PullRequestScope,
    declared_total: usize,
    max_pages: usize,
    service_cap: Option<usize>,
    mut fetch_page: F,
    mut key_of: K,
) -> PagedCollection<T>
where
    T: PartialEq,
    F: FnMut(Option<&Cursor>) -> Result<Page<T>, AdapterError>,
    K: FnMut(&T) -> String,
{
    let mut items: BTreeMap<String, T> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
    let mut next_cursor: Option<Cursor> = None;
    let mut pages_fetched = 0;
    let mut reasons = Vec::new();
    let mut truncated = false;
    let mut corrupted = false;
    let mut hard_stopped = false;

    loop {
        if pages_fetched >= max_pages {
            reasons.push(IncompleteReason::PageLimitExceeded { max_pages });
            hard_stopped = true;
            corrupted = true;
            break;
        }

        let page = match fetch_page(next_cursor.as_ref()) {
            Ok(page) => page,
            Err(AdapterError::ServiceCapReached { limit, .. }) => {
                reasons.push(IncompleteReason::ServiceCapReached {
                    observed_unique: items.len(),
                    cap: limit,
                    declared_total: Some(declared_total),
                });
                truncated = true;
                hard_stopped = true;
                break;
            }
            Err(error) => {
                reasons.push(IncompleteReason::AdapterFailure {
                    message: error.to_string(),
                });
                corrupted = true;
                hard_stopped = true;
                break;
            }
        };

        pages_fetched += 1;

        if page.observed_base() != scope.base() || page.observed_head() != scope.head() {
            reasons.push(IncompleteReason::RevisionChanged {
                expected_base: scope.base().clone(),
                expected_head: scope.head().clone(),
                observed_base: page.observed_base().clone(),
                observed_head: page.observed_head().clone(),
            });
            corrupted = true;
            hard_stopped = true;
            break;
        }

        if let Some(page_declared) = page.declared_total()
            && page_declared != declared_total
        {
            reasons.push(IncompleteReason::DeclaredTotalDrift {
                expected: declared_total,
                page_declared,
            });
            corrupted = true;
        }

        let page_truncated = page.is_truncated();
        let page_declared_total = page.declared_total();
        let page_next_cursor = page.next_cursor().cloned();

        for item in page.into_items() {
            let key = key_of(&item);
            if let Some(existing) = items.get(&key) {
                if existing != &item {
                    reasons.push(IncompleteReason::ConflictingRecord { key });
                    corrupted = true;
                }
            } else {
                order.push(key.clone());
                items.insert(key, item);
            }
        }

        if page_truncated {
            reasons.push(IncompleteReason::PageMarkedTruncated {
                observed_unique: items.len(),
                declared_total: page_declared_total.or(Some(declared_total)),
            });
            truncated = true;
            hard_stopped = true;
            break;
        }

        if let Some(cap) = service_cap
            && items.len() >= cap
            && (page_next_cursor.is_some() || declared_total > items.len())
        {
            reasons.push(IncompleteReason::ServiceCapReached {
                observed_unique: items.len(),
                cap,
                declared_total: page_declared_total.or(Some(declared_total)),
            });
            truncated = true;
            hard_stopped = true;
            break;
        }

        match page_next_cursor {
            Some(cursor) => {
                if !seen_cursors.insert(cursor.as_str().to_owned()) {
                    reasons.push(IncompleteReason::RepeatedCursor {
                        cursor: cursor.as_str().to_owned(),
                        page_index: pages_fetched,
                    });
                    corrupted = true;
                    hard_stopped = true;
                    break;
                }
                next_cursor = Some(cursor);
            }
            None => break,
        }
    }

    PagedCollection {
        items,
        order,
        pages_fetched,
        reasons,
        truncated,
        corrupted,
        hard_stopped,
    }
}

fn ordered_records<T: Clone>(map: &BTreeMap<String, T>, order: &[String]) -> Vec<T> {
    order
        .iter()
        .filter_map(|key| map.get(key).cloned())
        .collect()
}

fn diff_maps<T: PartialEq>(
    adapter: &BTreeMap<String, T>,
    local: &BTreeMap<String, T>,
) -> (Vec<String>, Vec<String>) {
    let mut missing_from_adapter = Vec::new();
    let mut extra_in_adapter = Vec::new();

    for (key, local_val) in local {
        match adapter.get(key) {
            None => missing_from_adapter.push(key.clone()),
            Some(adapter_val) if adapter_val != local_val => {
                missing_from_adapter.push(key.clone());
                extra_in_adapter.push(key.clone());
            }
            Some(_) => {}
        }
    }

    for key in adapter.keys() {
        if !local.contains_key(key) {
            extra_in_adapter.push(key.clone());
        }
    }

    (missing_from_adapter, extra_in_adapter)
}
