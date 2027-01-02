// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Event validation engine binding `VerifiedInventory`, base-pinned policy, and scanned blobs.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use crate::ci::changes::{FileChangeKind, Revision, VerifiedInventory};

use super::format;
use super::git::{GitRangeClassifier, RawDiffEntry};
use super::model::{
    ClassifiedItem, ClassifiedItemKind, EventPolicy, EventValidationError, GitObjectMode,
    GitParseErrorKind, SanitizedFinding, ScanEvidence, ScannedBlob,
};
use super::redact::{BlobOid, RedactedPath, RuleId};

/// Summary counters emitted for every event validation outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventCounts {
    inventory_files: usize,
    classified_items: usize,
    regular_blobs_expected: usize,
    regular_blobs_scanned: usize,
    missing_blobs: usize,
    unexpected_blobs: usize,
    deletions: usize,
    renames: usize,
    gitlinks: usize,
    symlinks: usize,
    base_suppressions_applied: usize,
    suppressed_required_counted: usize,
    rejected_head_suppressions: usize,
    findings: usize,
}

impl EventCounts {
    /// Total files reported by the upstream [`VerifiedInventory`].
    #[must_use]
    pub const fn inventory_files(self) -> usize {
        self.inventory_files
    }

    /// Total classified tree entries across the Git range.
    #[must_use]
    pub const fn classified_items(self) -> usize {
        self.classified_items
    }

    /// Number of regular changed blobs required for content coverage.
    #[must_use]
    pub const fn regular_blobs_expected(self) -> usize {
        self.regular_blobs_expected
    }

    /// Number of expected regular blobs whose exact head OID was verified as scanned.
    #[must_use]
    pub const fn regular_blobs_scanned(self) -> usize {
        self.regular_blobs_scanned
    }

    /// Number of expected regular blobs missing or mismatched in scan evidence.
    #[must_use]
    pub const fn missing_blobs(self) -> usize {
        self.missing_blobs
    }

    /// Number of scanned blobs that did not correspond to any classified regular file.
    #[must_use]
    pub const fn unexpected_blobs(self) -> usize {
        self.unexpected_blobs
    }

    /// Number of classified file deletions (metadata-only; no head blob).
    #[must_use]
    pub const fn deletions(self) -> usize {
        self.deletions
    }

    /// Number of classified file renames.
    #[must_use]
    pub const fn renames(self) -> usize {
        self.renames
    }

    /// Number of classified submodule gitlink updates (metadata-only; no regular blob).
    #[must_use]
    pub const fn gitlinks(self) -> usize {
        self.gitlinks
    }

    /// Number of classified symbolic link entries (metadata-only; no regular blob).
    #[must_use]
    pub const fn symlinks(self) -> usize {
        self.symlinks
    }

    /// Number of trusted base suppressions matched against classified items.
    #[must_use]
    pub const fn base_suppressions_applied(self) -> usize {
        self.base_suppressions_applied
    }

    /// Number of suppressed required files that still counted toward blob coverage.
    #[must_use]
    pub const fn suppressed_required_counted(self) -> usize {
        self.suppressed_required_counted
    }

    /// Number of head-only suppressions rejected because they were absent from the base policy.
    #[must_use]
    pub const fn rejected_head_suppressions(self) -> usize {
        self.rejected_head_suppressions
    }

    /// Number of unsuppressed sanitized findings observed across scanned blobs.
    #[must_use]
    pub const fn findings(self) -> usize {
        self.findings
    }
}

/// Specific sanitized reason why event validation failed closed as incomplete.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventIncompleteReason {
    /// Scan evidence claimed a different base revision than the verified inventory.
    BaseRevisionMismatch {
        /// Base revision proven by the verified inventory.
        inventory_base: Revision,
        /// Base revision observed on the scan evidence.
        observed_base: Revision,
    },
    /// Scan evidence claimed a different head revision than the verified inventory.
    HeadRevisionMismatch {
        /// Head revision proven by the verified inventory.
        inventory_head: Revision,
        /// Head revision observed on the scan evidence.
        observed_head: Revision,
    },
    /// The event policy did not match the protected base policy identity on the inventory.
    PolicyIdentityMismatch {
        /// Base revision expected by the verified inventory policy.
        expected_base: Revision,
        /// Base revision attached to the supplied event policy.
        observed_base: Revision,
    },
    /// The verified inventory policy identity did not carry a base policy content digest.
    PolicyDigestMissing,
    /// The supplied event policy content did not match the verified base policy snapshot digest.
    PolicyContentMismatch,
    /// A finding attached to a scanned blob did not match the blob's path, OID, or commit range.
    FindingBindingMismatch {
        /// Redacted path of the scanned blob carrying the mismatched finding.
        path_hash: RedactedPath,
    },
    /// Classified Git diff entries disagreed with the verified file inventory.
    InventoryDiffMismatch {
        /// Redacted paths present in the inventory but absent (or conflicting) in the Git diff.
        missing_from_diff: Vec<RedactedPath>,
        /// Redacted paths present in the Git diff but absent from the inventory.
        extra_in_diff: Vec<RedactedPath>,
    },
    /// An expected regular changed blob was omitted from scan evidence.
    MissingScannedBlob {
        /// Redacted path of the missing blob.
        path_hash: RedactedPath,
        /// Expected head blob OID from Git.
        expected_oid: BlobOid,
    },
    /// A scanned blob carried a different object ID than the head tree entry.
    BlobOidMismatch {
        /// Redacted path of the mismatched blob.
        path_hash: RedactedPath,
        /// Expected head blob OID from Git.
        expected_oid: BlobOid,
        /// Object ID reported by scan evidence.
        scanned_oid: BlobOid,
    },
    /// Scan evidence reported a blob that does not correspond to a classified regular file.
    UnexpectedScannedBlob {
        /// Redacted path of the unexpected blob.
        path_hash: RedactedPath,
        /// Object ID reported by scan evidence.
        scanned_oid: BlobOid,
    },
    /// Scan evidence reported the same path more than once.
    DuplicateScannedBlob {
        /// Redacted path duplicated in scan evidence.
        path_hash: RedactedPath,
    },
    /// A suppression present at head was not present in the trusted base policy snapshot.
    HeadOnlySuppressionRejected {
        /// Redacted path of the rejected head-only suppression.
        path_hash: RedactedPath,
        /// Optional rule ID of the rejected head-only suppression.
        rule_id: Option<RuleId>,
    },
    /// A forbidden ignore file (such as `.gitleaksignore`) was detected at head.
    ForbiddenIgnoreFileAtHead,
    /// The local Git range classifier failed.
    ClassifierFailure {
        /// Sanitized classifier error.
        error: EventValidationError,
    },
}

/// Sanitized validation report emitted when all range, policy, and coverage checks succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventReport {
    base: Revision,
    head: Revision,
    policy_base: Revision,
    counts: EventCounts,
    items: Vec<ClassifiedItem>,
    findings: Vec<SanitizedFinding>,
}

impl EventReport {
    /// Returns the proven base revision.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the proven head revision.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns the base revision pinning the trusted policy.
    #[must_use]
    pub fn policy_base(&self) -> &Revision {
        &self.policy_base
    }

    /// Returns the summary counts.
    #[must_use]
    pub const fn counts(&self) -> EventCounts {
        self.counts
    }

    /// Returns all classified change items (with redacted paths only).
    #[must_use]
    pub fn items(&self) -> &[ClassifiedItem] {
        &self.items
    }

    /// Returns all unsuppressed sanitized findings.
    #[must_use]
    pub fn findings(&self) -> &[SanitizedFinding] {
        &self.findings
    }
}

/// Sanitized report emitted when validation fails closed as incomplete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncompleteEventReport {
    base: Revision,
    head: Revision,
    policy_base: Revision,
    counts: EventCounts,
    items: Vec<ClassifiedItem>,
    reasons: Vec<EventIncompleteReason>,
    findings: Vec<SanitizedFinding>,
}

impl IncompleteEventReport {
    /// Returns the proven base revision from the verified inventory.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the proven head revision from the verified inventory.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns the base revision from the verified inventory policy.
    #[must_use]
    pub fn policy_base(&self) -> &Revision {
        &self.policy_base
    }

    /// Returns the summary counts collected before failing closed.
    #[must_use]
    pub const fn counts(&self) -> EventCounts {
        self.counts
    }

    /// Returns all classified items observed (with redacted paths only).
    #[must_use]
    pub fn items(&self) -> &[ClassifiedItem] {
        &self.items
    }

    /// Returns all sanitized reasons causing the incomplete status.
    #[must_use]
    pub fn reasons(&self) -> &[EventIncompleteReason] {
        &self.reasons
    }

    /// Returns any unsuppressed sanitized findings observed before failing closed.
    #[must_use]
    pub fn findings(&self) -> &[SanitizedFinding] {
        &self.findings
    }
}

/// Top-level outcome of validating an event range against a verified inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventOutcome {
    /// Range, base policy, classifications, and regular blob coverage all reconciled completely.
    Complete(EventReport),
    /// Validation failed closed; downstream content approval must not proceed.
    Incomplete(IncompleteEventReport),
}

impl EventOutcome {
    /// Returns `true` when validation completed with zero incomplete reasons.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete(_))
    }

    /// Returns the complete report when validation succeeded.
    #[must_use]
    pub fn complete(&self) -> Option<&EventReport> {
        match self {
            Self::Complete(report) => Some(report),
            Self::Incomplete(_) => None,
        }
    }

    /// Returns the incomplete report when validation failed closed.
    #[must_use]
    pub fn incomplete(&self) -> Option<&IncompleteEventReport> {
        match self {
            Self::Complete(_) => None,
            Self::Incomplete(report) => Some(report),
        }
    }

    /// Returns the summary counts regardless of outcome.
    #[must_use]
    pub const fn counts(&self) -> EventCounts {
        match self {
            Self::Complete(report) => report.counts,
            Self::Incomplete(report) => report.counts,
        }
    }

    /// Renders a sanitized human-readable text report containing counts and redacted paths only.
    #[must_use]
    pub fn render_text(&self) -> String {
        format::render_text(self)
    }

    /// Renders a sanitized structured JSON report containing counts and redacted paths only.
    #[must_use]
    pub fn render_structured(&self) -> String {
        format::render_structured(self)
    }

    /// Emits the sanitized structured report to `stdout` and sanitized diagnostic/error logs to
    /// `stderr`.
    ///
    /// # Errors
    ///
    /// Returns any underlying I/O error from writing to `stdout` or `stderr`.
    pub fn emit_streams(&self, stdout: &mut dyn Write, stderr: &mut dyn Write) -> io::Result<()> {
        format::emit_streams(self, stdout, stderr)
    }
}

/// Stateless validator that reconciles a [`VerifiedInventory`], base-pinned [`EventPolicy`],
/// Git tree classification, and [`ScanEvidence`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EventValidator;

impl EventValidator {
    /// Creates a new stateless [`EventValidator`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Validates `evidence` against `inventory`, `policy`, and `classifier`.
    #[must_use]
    pub fn validate(
        &self,
        inventory: &VerifiedInventory,
        policy: &EventPolicy,
        evidence: &ScanEvidence,
        classifier: &dyn GitRangeClassifier,
    ) -> EventOutcome {
        let mut counts = EventCounts {
            inventory_files: inventory.files().files().len(),
            ..EventCounts::default()
        };
        let mut reasons = Vec::new();

        check_bindings(inventory, policy, evidence, &mut reasons);
        if !reasons.is_empty() {
            return EventOutcome::Incomplete(IncompleteEventReport {
                base: inventory.base().clone(),
                head: inventory.head().clone(),
                policy_base: inventory.policy().base_revision().clone(),
                counts,
                items: Vec::new(),
                reasons,
                findings: Vec::new(),
            });
        }

        let raw_entries = match classifier.classify_range(inventory.base(), inventory.head()) {
            Ok(entries) => entries,
            Err(error) => {
                reasons.push(EventIncompleteReason::ClassifierFailure { error });
                return EventOutcome::Incomplete(IncompleteEventReport {
                    base: inventory.base().clone(),
                    head: inventory.head().clone(),
                    policy_base: inventory.policy().base_revision().clone(),
                    counts,
                    items: Vec::new(),
                    reasons,
                    findings: Vec::new(),
                });
            }
        };

        let items = classify_and_reconcile_inventory(
            inventory,
            policy,
            &raw_entries,
            &mut counts,
            &mut reasons,
        );

        check_suppressions(policy, evidence, &mut counts, &mut reasons);
        let findings = reconcile_blobs(
            inventory,
            policy,
            &items,
            evidence,
            &mut counts,
            &mut reasons,
        );

        if reasons.is_empty() {
            EventOutcome::Complete(EventReport {
                base: inventory.base().clone(),
                head: inventory.head().clone(),
                policy_base: inventory.policy().base_revision().clone(),
                counts,
                items,
                findings,
            })
        } else {
            EventOutcome::Incomplete(IncompleteEventReport {
                base: inventory.base().clone(),
                head: inventory.head().clone(),
                policy_base: inventory.policy().base_revision().clone(),
                counts,
                items,
                reasons,
                findings,
            })
        }
    }
}

fn check_bindings(
    inventory: &VerifiedInventory,
    policy: &EventPolicy,
    evidence: &ScanEvidence,
    reasons: &mut Vec<EventIncompleteReason>,
) {
    if policy.identity() != inventory.policy()
        || policy.identity().base_revision() != inventory.base()
    {
        reasons.push(EventIncompleteReason::PolicyIdentityMismatch {
            expected_base: inventory.policy().base_revision().clone(),
            observed_base: policy.identity().base_revision().clone(),
        });
    } else {
        match inventory.policy().policy_digest() {
            None => reasons.push(EventIncompleteReason::PolicyDigestMissing),
            Some(expected_digest) if expected_digest != policy.content_digest() => {
                reasons.push(EventIncompleteReason::PolicyContentMismatch);
            }
            Some(_) => {}
        }
    }
    if evidence.base() != inventory.base() {
        reasons.push(EventIncompleteReason::BaseRevisionMismatch {
            inventory_base: inventory.base().clone(),
            observed_base: evidence.base().clone(),
        });
    }
    if evidence.head() != inventory.head() {
        reasons.push(EventIncompleteReason::HeadRevisionMismatch {
            inventory_head: inventory.head().clone(),
            observed_head: evidence.head().clone(),
        });
    }
}

fn classify_and_reconcile_inventory(
    inventory: &VerifiedInventory,
    policy: &EventPolicy,
    raw_entries: &[RawDiffEntry],
    counts: &mut EventCounts,
    reasons: &mut Vec<EventIncompleteReason>,
) -> Vec<ClassifiedItem> {
    let mut inv_map: BTreeMap<RedactedPath, (FileChangeKind, Option<RedactedPath>)> =
        BTreeMap::new();
    for file in inventory.files().files() {
        inv_map.insert(
            RedactedPath::from_path(file.path()),
            (
                file.kind(),
                file.previous_path().map(RedactedPath::from_path),
            ),
        );
    }

    let mut diff_map: BTreeMap<RedactedPath, &RawDiffEntry> = BTreeMap::new();
    for entry in raw_entries {
        diff_map.insert(entry.path_hash().clone(), entry);
    }

    let mut missing_from_diff = Vec::new();
    for (path_hash, (inv_kind, inv_prev)) in &inv_map {
        match diff_map.get(path_hash) {
            Some(entry)
                if entry.change_kind() == *inv_kind
                    && entry.previous_path_hash() == inv_prev.as_ref() => {}
            _ => missing_from_diff.push(path_hash.clone()),
        }
    }

    let mut extra_in_diff = Vec::new();
    for path_hash in diff_map.keys() {
        if !inv_map.contains_key(path_hash) {
            extra_in_diff.push(path_hash.clone());
        }
    }

    if !missing_from_diff.is_empty() || !extra_in_diff.is_empty() {
        reasons.push(EventIncompleteReason::InventoryDiffMismatch {
            missing_from_diff,
            extra_in_diff,
        });
    }

    let mut items = Vec::with_capacity(diff_map.len());
    for entry in diff_map.values() {
        let is_gitlink = entry.head_mode() == Some(GitObjectMode::Gitlink)
            || (entry.head_mode().is_none() && entry.base_mode() == Some(GitObjectMode::Gitlink));
        let is_deletion = !is_gitlink && entry.head_mode().is_none();
        let is_symlink = !is_gitlink && entry.head_mode() == Some(GitObjectMode::Symlink);
        let is_rename = !is_gitlink
            && !is_deletion
            && !is_symlink
            && entry.change_kind() == FileChangeKind::Renamed;

        let (kind, is_regular_at_head) = if is_gitlink {
            counts.gitlinks += 1;
            (ClassifiedItemKind::Gitlink, false)
        } else if is_deletion {
            counts.deletions += 1;
            (ClassifiedItemKind::Deletion, false)
        } else if is_symlink {
            counts.symlinks += 1;
            (ClassifiedItemKind::Symlink, false)
        } else if is_rename {
            counts.renames += 1;
            (
                ClassifiedItemKind::Rename,
                entry
                    .head_mode()
                    .is_some_and(GitObjectMode::is_regular_file),
            )
        } else {
            (
                ClassifiedItemKind::RegularBlob,
                entry
                    .head_mode()
                    .is_some_and(GitObjectMode::is_regular_file),
            )
        };

        let required_for_coverage = policy.is_required(entry.path_hash())
            || entry
                .previous_path_hash()
                .is_some_and(|prev| policy.is_required(prev));
        let suppressed_at_base = policy.is_path_suppressed_at_base(entry.path_hash());

        let requires_blob_scan = if !is_regular_at_head {
            false
        } else if suppressed_at_base && required_for_coverage {
            counts.base_suppressions_applied += 1;
            counts.suppressed_required_counted += 1;
            true
        } else if suppressed_at_base {
            counts.base_suppressions_applied += 1;
            false
        } else {
            true
        };

        items.push(ClassifiedItem::new(
            entry.path_hash().clone(),
            entry.previous_path_hash().cloned(),
            kind,
            entry.change_kind(),
            entry.base_mode(),
            entry.head_mode(),
            entry.base_oid().cloned(),
            entry.head_oid().cloned(),
            requires_blob_scan,
            suppressed_at_base,
            required_for_coverage,
        ));
    }

    counts.classified_items = items.len();
    items
}

fn check_suppressions(
    policy: &EventPolicy,
    evidence: &ScanEvidence,
    counts: &mut EventCounts,
    reasons: &mut Vec<EventIncompleteReason>,
) {
    if evidence.ignore_file_present_at_head() {
        reasons.push(EventIncompleteReason::ForbiddenIgnoreFileAtHead);
    }
    for suppression in evidence.head_suppressions() {
        if !policy.base_suppressions().contains(suppression) {
            counts.rejected_head_suppressions += 1;
            reasons.push(EventIncompleteReason::HeadOnlySuppressionRejected {
                path_hash: suppression.path_hash().clone(),
                rule_id: suppression.rule_id().cloned(),
            });
        }
    }
}

fn reconcile_blobs(
    inventory: &VerifiedInventory,
    policy: &EventPolicy,
    items: &[ClassifiedItem],
    evidence: &ScanEvidence,
    counts: &mut EventCounts,
    reasons: &mut Vec<EventIncompleteReason>,
) -> Vec<SanitizedFinding> {
    let verified_commits: BTreeSet<&Revision> = inventory
        .commits()
        .commits()
        .iter()
        .map(|commit| commit.revision())
        .collect();
    let mut scanned_map: BTreeMap<RedactedPath, &ScannedBlob> = BTreeMap::new();
    let mut duplicated: BTreeSet<RedactedPath> = BTreeSet::new();
    for blob in evidence.scanned_blobs() {
        if scanned_map.insert(blob.path_hash().clone(), blob).is_some()
            && duplicated.insert(blob.path_hash().clone())
        {
            reasons.push(EventIncompleteReason::DuplicateScannedBlob {
                path_hash: blob.path_hash().clone(),
            });
        }
    }

    let mut allowed_regular_paths: BTreeSet<RedactedPath> = BTreeSet::new();
    let mut findings = Vec::new();

    for item in items {
        let is_regular = item.head_mode().is_some_and(GitObjectMode::is_regular_file);
        if is_regular {
            allowed_regular_paths.insert(item.path_hash().clone());
        } else {
            continue;
        }

        let required_scan = item.requires_blob_scan();
        if required_scan {
            counts.regular_blobs_expected += 1;
        }

        let scanned = scanned_map.get(item.path_hash()).copied();
        if !required_scan && scanned.is_none() {
            continue;
        }

        let Some(expected_oid) = item.head_oid() else {
            if required_scan {
                counts.missing_blobs += 1;
            }
            reasons.push(EventIncompleteReason::ClassifierFailure {
                error: EventValidationError::GitParseFailed {
                    kind: GitParseErrorKind::MissingHeadObjectId,
                },
            });
            continue;
        };

        match scanned {
            None => {
                counts.missing_blobs += 1;
                reasons.push(EventIncompleteReason::MissingScannedBlob {
                    path_hash: item.path_hash().clone(),
                    expected_oid: expected_oid.clone(),
                });
            }
            Some(scanned) if scanned.blob_oid() != expected_oid => {
                if required_scan {
                    counts.missing_blobs += 1;
                }
                reasons.push(EventIncompleteReason::BlobOidMismatch {
                    path_hash: item.path_hash().clone(),
                    expected_oid: expected_oid.clone(),
                    scanned_oid: scanned.blob_oid().clone(),
                });
            }
            Some(scanned) => {
                if required_scan {
                    counts.regular_blobs_scanned += 1;
                }
                for finding in scanned.findings() {
                    let path_matches = finding.path_hash() == scanned.path_hash()
                        && finding.path_hash() == item.path_hash();
                    let oid_matches = finding.blob_oid() == scanned.blob_oid()
                        && finding.blob_oid() == expected_oid;
                    let commit_matches =
                        verified_commits.is_empty() || verified_commits.contains(finding.commit());
                    if !path_matches || !oid_matches || !commit_matches {
                        reasons.push(EventIncompleteReason::FindingBindingMismatch {
                            path_hash: item.path_hash().clone(),
                        });
                        continue;
                    }
                    if !policy.is_finding_suppressed_at_base(finding.path_hash(), finding.rule_id())
                    {
                        findings.push(finding.clone());
                    }
                }
            }
        }
    }

    for (path_hash, scanned) in &scanned_map {
        if !allowed_regular_paths.contains(path_hash) {
            counts.unexpected_blobs += 1;
            reasons.push(EventIncompleteReason::UnexpectedScannedBlob {
                path_hash: path_hash.clone(),
                scanned_oid: scanned.blob_oid().clone(),
            });
        }
    }

    findings.sort();
    counts.findings = findings.len();
    findings
}
