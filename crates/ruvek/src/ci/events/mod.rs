// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Event-range change validation bound to verified pull request inventories.
//!
//! This module validates scanned content evidence against a [`crate::ci::changes::VerifiedInventory`]
//! pinned to a proven base revision, head revision, and protected-base policy snapshot. It classifies
//! deletions, renames, symlinks, and submodule gitlinks before reconciling regular changed blobs,
//! rejects head-only suppressions, preserves coverage counting for suppressed required files, and
//! emits only counts and SHA-256 redacted path identifiers across all outputs and error streams.

mod format;
mod git;
mod model;
mod redact;
mod validate;

pub use git::{GitCommandClassifier, GitOperation, GitRangeClassifier, RawDiffEntry};
pub use model::{
    ClassifiedItem, ClassifiedItemKind, EventPolicy, EventValidationError, GitObjectMode,
    GitParseErrorKind, SanitizedFinding, ScanEvidence, ScannedBlob, SuppressionEntry,
};
pub use redact::{BlobOid, RedactedPath, RuleId};
pub use validate::{
    EventCounts, EventIncompleteReason, EventOutcome, EventReport, EventValidator,
    IncompleteEventReport,
};

#[cfg(test)]
mod tests;
