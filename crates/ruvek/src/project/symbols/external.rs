// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Optional external consumer records with strict revision, feature, and authority isolation.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::provenance::{FeatureConfig, SnapshotRevision};

/// Scope within which an [`ExternalRecord`] is allowed to contribute supplementary facts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ValidityScope {
    /// Valid only when both revision fingerprint and feature configuration match exactly.
    ExactRevisionAndFeatures,
    /// Valid when the revision fingerprint matches, regardless of feature configuration.
    RevisionOnly,
    /// Valid only for symbols inside the given module prefix with matching revision and features.
    ModulePrefix(String),
}

impl ValidityScope {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ExactRevisionAndFeatures => "exact_revision_and_features",
            Self::RevisionOnly => "revision_only",
            Self::ModulePrefix(_) => "module_prefix",
        }
    }
}

/// Optional supplementary record supplied by an external consumer/provider.
///
/// External records can never override source-extracted symbol definitions,
/// signatures, locations, or existence, and are rejected whenever their
/// revision, working-tree digest, feature configuration, or validity scope does
/// not match the queried snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRecord {
    provider_id: String,
    revision_fingerprint: String,
    revision_label: Option<String>,
    feature_config: FeatureConfig,
    validity_scope: ValidityScope,
    qualified_name: String,
    signature_hint: Option<String>,
    location_hint: Option<PathBuf>,
    notes: Vec<String>,
    dependencies: BTreeSet<String>,
}

impl ExternalRecord {
    /// Constructs a provenance-bound external record.
    #[must_use]
    pub fn new(
        provider_id: impl Into<String>,
        revision_fingerprint: impl Into<String>,
        feature_config: FeatureConfig,
        validity_scope: ValidityScope,
        qualified_name: impl Into<String>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            revision_fingerprint: revision_fingerprint.into(),
            revision_label: None,
            feature_config,
            validity_scope,
            qualified_name: qualified_name.into(),
            signature_hint: None,
            location_hint: None,
            notes: Vec::new(),
            dependencies: BTreeSet::new(),
        }
    }

    /// Binds an optional VCS or snapshot revision label that must also match when present.
    #[must_use]
    pub fn with_revision_label(mut self, label: impl Into<String>) -> Self {
        self.revision_label = Some(label.into());
        self
    }

    /// Attaches a non-authoritative signature claim (used only for conflict detection).
    #[must_use]
    pub fn with_signature_hint(mut self, signature: impl Into<String>) -> Self {
        self.signature_hint = Some(signature.into());
        self
    }

    /// Attaches a non-authoritative path hint.
    #[must_use]
    pub fn with_location_hint(mut self, path: impl Into<PathBuf>) -> Self {
        self.location_hint = Some(path.into());
        self
    }

    /// Attaches a supplementary note from the external provider.
    #[must_use]
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }

    /// Attaches a supplementary dependency hint from the external provider.
    #[must_use]
    pub fn with_dependency(mut self, dep: impl Into<String>) -> Self {
        let dep = dep.into();
        if !dep.is_empty() {
            self.dependencies.insert(dep);
        }
        self
    }

    /// Identifier of the external provider.
    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Source revision fingerprint this record was produced for.
    #[must_use]
    pub fn revision_fingerprint(&self) -> &str {
        &self.revision_fingerprint
    }

    /// Optional revision label this record was produced for.
    #[must_use]
    pub fn revision_label(&self) -> Option<&str> {
        self.revision_label.as_deref()
    }

    /// Feature configuration this record was produced under.
    #[must_use]
    pub fn feature_config(&self) -> &FeatureConfig {
        &self.feature_config
    }

    /// Validity scope restricting where this record may apply.
    #[must_use]
    pub fn validity_scope(&self) -> &ValidityScope {
        &self.validity_scope
    }

    /// Qualified symbol name this record refers to.
    #[must_use]
    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    /// Non-authoritative signature hint, if supplied.
    #[must_use]
    pub fn signature_hint(&self) -> Option<&str> {
        self.signature_hint.as_deref()
    }

    /// Non-authoritative path hint, if supplied.
    #[must_use]
    pub fn location_hint(&self) -> Option<&Path> {
        self.location_hint.as_deref()
    }

    /// Supplementary notes from the provider.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Supplementary dependency hints from the provider.
    #[must_use]
    pub fn dependencies(&self) -> &BTreeSet<String> {
        &self.dependencies
    }
}

/// Reason an [`ExternalRecord`] was rejected and prevented from affecting query results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ExternalRejectionReason {
    /// Record's provider ID was empty.
    InvalidProvider,
    /// Record targeted a different source revision fingerprint or revision label.
    RevisionMismatch,
    /// Record targeted a different feature/cfg configuration.
    FeatureConfigMismatch,
    /// Record's module validity scope did not cover the target symbol.
    ScopeMismatch,
    /// Record claimed a symbol that does not exist in source evidence.
    MissingInSource,
    /// Record claimed a signature that conflicts with source evidence.
    SourceConflict,
}

impl ExternalRejectionReason {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidProvider => "invalid_provider",
            Self::RevisionMismatch => "revision_mismatch",
            Self::FeatureConfigMismatch => "feature_config_mismatch",
            Self::ScopeMismatch => "scope_mismatch",
            Self::MissingInSource => "missing_in_source",
            Self::SourceConflict => "source_conflict",
        }
    }
}

/// Audit record explaining why a supplied external record was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedExternalRecord {
    provider_id: String,
    qualified_name: String,
    reason: ExternalRejectionReason,
    detail: String,
}

impl RejectedExternalRecord {
    pub(super) fn new(
        provider_id: impl Into<String>,
        qualified_name: impl Into<String>,
        reason: ExternalRejectionReason,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            qualified_name: qualified_name.into(),
            reason,
            detail: detail.into(),
        }
    }

    /// Provider identifier from the rejected record.
    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Qualified symbol name from the rejected record.
    #[must_use]
    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    /// Structured rejection reason.
    #[must_use]
    pub fn reason(&self) -> ExternalRejectionReason {
        self.reason
    }

    /// Human-readable explanation of why the record was rejected.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Validated non-authoritative supplementary note attached to a matched source symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplementaryFact {
    provider_id: String,
    validity_scope: ValidityScope,
    notes: Vec<String>,
    dependencies: BTreeSet<String>,
}

impl SupplementaryFact {
    pub(super) fn from_record(record: &ExternalRecord) -> Self {
        Self {
            provider_id: record.provider_id.clone(),
            validity_scope: record.validity_scope.clone(),
            notes: record.notes.clone(),
            dependencies: record.dependencies.clone(),
        }
    }

    /// External provider that supplied this supplementary fact.
    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Validity scope verified against the snapshot.
    #[must_use]
    pub fn validity_scope(&self) -> &ValidityScope {
        &self.validity_scope
    }

    /// Supplementary notes from the provider.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Supplementary dependency hints from the provider.
    #[must_use]
    pub fn dependencies(&self) -> &BTreeSet<String> {
        &self.dependencies
    }
}

/// Status of optional external provider coverage for a query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SupplementaryCoverage {
    /// No valid external provider records were supplied; supplementary coverage is unknown.
    Unknown { reason: String },
    /// One or more external records matched the snapshot's revision, features, and source evidence.
    Available {
        providers: BTreeSet<String>,
        accepted_records: usize,
        rejected_records: usize,
    },
}

impl SupplementaryCoverage {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown { .. } => "unknown",
            Self::Available { .. } => "available",
        }
    }

    /// Returns `true` when supplementary coverage is unknown (no valid provider available).
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }
}

/// Validates provenance and scope of an external record against the snapshot revision.
pub(super) fn validate_provenance(
    record: &ExternalRecord,
    revision: &SnapshotRevision,
) -> Result<(), RejectedExternalRecord> {
    if record.provider_id.trim().is_empty() {
        return Err(RejectedExternalRecord::new(
            &record.provider_id,
            &record.qualified_name,
            ExternalRejectionReason::InvalidProvider,
            "external record is missing a non-empty provider_id",
        ));
    }
    if record.revision_fingerprint != revision.source_fingerprint() {
        return Err(RejectedExternalRecord::new(
            &record.provider_id,
            &record.qualified_name,
            ExternalRejectionReason::RevisionMismatch,
            format!(
                "record revision '{}' does not match snapshot revision '{}'",
                record.revision_fingerprint,
                revision.source_fingerprint()
            ),
        ));
    }
    if let (Some(rec_label), Some(snap_label)) =
        (record.revision_label.as_deref(), revision.revision_label())
        && rec_label != snap_label
    {
        return Err(RejectedExternalRecord::new(
            &record.provider_id,
            &record.qualified_name,
            ExternalRejectionReason::RevisionMismatch,
            format!(
                "record revision label '{rec_label}' does not match snapshot label '{snap_label}'"
            ),
        ));
    }
    match &record.validity_scope {
        ValidityScope::ExactRevisionAndFeatures => {
            if &record.feature_config != revision.feature_config() {
                return Err(RejectedExternalRecord::new(
                    &record.provider_id,
                    &record.qualified_name,
                    ExternalRejectionReason::FeatureConfigMismatch,
                    format!(
                        "record feature config '{}' does not match snapshot '{}'",
                        record.feature_config.canonical_label(),
                        revision.feature_config().canonical_label()
                    ),
                ));
            }
        }
        ValidityScope::RevisionOnly => {}
        ValidityScope::ModulePrefix(prefix) => {
            if &record.feature_config != revision.feature_config() {
                return Err(RejectedExternalRecord::new(
                    &record.provider_id,
                    &record.qualified_name,
                    ExternalRejectionReason::FeatureConfigMismatch,
                    format!(
                        "record feature config '{}' does not match snapshot '{}'",
                        record.feature_config.canonical_label(),
                        revision.feature_config().canonical_label()
                    ),
                ));
            }
            let in_scope = record.qualified_name == *prefix
                || record
                    .qualified_name
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with("::"));
            if !in_scope {
                return Err(RejectedExternalRecord::new(
                    &record.provider_id,
                    &record.qualified_name,
                    ExternalRejectionReason::ScopeMismatch,
                    format!(
                        "symbol '{}' is outside declared module scope '{prefix}'",
                        record.qualified_name
                    ),
                ));
            }
        }
    }
    Ok(())
}
