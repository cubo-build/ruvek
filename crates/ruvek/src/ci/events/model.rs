// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Domain types for base-pinned event policies, classified changes, and sanitized scan evidence.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use crate::ci::changes::{FileChangeKind, ProtectedPolicyIdentity, Revision, ScopeError};

use super::git::GitOperation;
use super::redact::{BlobOid, RedactedPath, RuleId, sha256_hex};

/// Closed set of structural parse failures for local Git raw diff output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GitParseErrorKind {
    /// Encountered an unexpected empty header token before end of stream.
    EmptyHeader,
    /// Raw diff header or path was not valid UTF-8.
    InvalidUtf8,
    /// Raw diff header did not start with `:`.
    MissingLeadingColon,
    /// Raw diff header was missing the base mode field.
    MissingBaseMode,
    /// Raw diff header was missing the head mode field.
    MissingHeadMode,
    /// Raw diff header was missing the base object ID field.
    MissingBaseOid,
    /// Raw diff header was missing the head object ID field.
    MissingHeadOid,
    /// Raw diff header was missing the status code field.
    MissingStatus,
    /// Raw diff header contained unexpected trailing tokens.
    ExtraHeaderToken,
    /// Mode presence disagreed with zero/non-zero object ID.
    InvalidModeOidBinding,
    /// NUL-delimited path field was truncated.
    TruncatedPath,
    /// Path field was empty.
    EmptyPath,
    /// Classified regular item was missing its head object ID.
    MissingHeadObjectId,
}

impl GitParseErrorKind {
    /// Returns a stable static error code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyHeader => "empty_header",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::MissingLeadingColon => "missing_leading_colon",
            Self::MissingBaseMode => "missing_base_mode",
            Self::MissingHeadMode => "missing_head_mode",
            Self::MissingBaseOid => "missing_base_oid",
            Self::MissingHeadOid => "missing_head_oid",
            Self::MissingStatus => "missing_status",
            Self::ExtraHeaderToken => "extra_header_token",
            Self::InvalidModeOidBinding => "invalid_mode_oid_binding",
            Self::TruncatedPath => "truncated_path",
            Self::EmptyPath => "empty_path",
            Self::MissingHeadObjectId => "missing_head_object_id",
        }
    }
}

impl fmt::Display for GitParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sanitized error returned by `ci::events` parsers, constructors, and Git classifiers.
///
/// Never embeds raw file paths, file content, or raw Git stderr so synthetic sensitive markers
/// cannot leak into error output.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventValidationError {
    /// A Git object ID was not a valid 40-character lowercase hexadecimal string.
    InvalidObjectId,
    /// A scanner or policy rule identifier contained disallowed characters or invalid length.
    InvalidRuleId,
    /// A Git tree entry mode was not recognized.
    UnsupportedGitMode,
    /// A Git diff status code was not recognized.
    UnsupportedGitStatus,
    /// One of the pinned revisions was absent from the local Git repository.
    MissingRevision {
        /// The missing revision.
        revision: Revision,
    },
    /// A local Git command failed to execute or returned a non-zero status.
    GitCommandFailed {
        /// The Git operation that failed.
        operation: GitOperation,
        /// Process exit code, when available.
        exit_code: Option<i32>,
    },
    /// Output from a local Git command could not be parsed safely.
    GitParseFailed {
        /// Closed structural parse failure code.
        kind: GitParseErrorKind,
    },
}

impl fmt::Display for EventValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidObjectId => {
                f.write_str("expected a 40-character lowercase hexadecimal Git object id")
            }
            Self::InvalidRuleId => f.write_str("invalid sanitized rule identifier"),
            Self::UnsupportedGitMode => f.write_str("unsupported Git tree entry mode"),
            Self::UnsupportedGitStatus => f.write_str("unsupported Git diff status"),
            Self::MissingRevision { revision } => {
                write!(f, "local Git repository is missing commit {revision}")
            }
            Self::GitCommandFailed {
                operation,
                exit_code: Some(code),
            } => write!(
                f,
                "local Git operation {operation} failed with exit code {code}"
            ),
            Self::GitCommandFailed {
                operation,
                exit_code: None,
            } => write!(f, "local Git operation {operation} failed to execute"),
            Self::GitParseFailed { kind } => {
                write!(f, "could not parse local Git diff output: {kind}")
            }
        }
    }
}

impl Error for EventValidationError {}

/// Git tree entry mode parsed from raw Git diff output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum GitObjectMode {
    /// Non-executable regular file (`100644`).
    RegularFile,
    /// Executable regular file (`100755`).
    ExecutableFile,
    /// Symbolic link (`120000`).
    Symlink,
    /// Submodule gitlink pointer (`160000`).
    Gitlink,
}

impl GitObjectMode {
    /// Parses a 6-digit octal Git mode, returning `Ok(None)` for `000000` (absent entry).
    ///
    /// # Errors
    ///
    /// Returns [`EventValidationError::UnsupportedGitMode`] on any unrecognized mode.
    pub fn parse_octal(mode: &str) -> Result<Option<Self>, EventValidationError> {
        match mode {
            "000000" => Ok(None),
            "100644" => Ok(Some(Self::RegularFile)),
            "100755" => Ok(Some(Self::ExecutableFile)),
            "120000" => Ok(Some(Self::Symlink)),
            "160000" => Ok(Some(Self::Gitlink)),
            _ => Err(EventValidationError::UnsupportedGitMode),
        }
    }

    /// Returns `true` when this mode represents a regular file blob (`100644` or `100755`).
    #[must_use]
    pub const fn is_regular_file(self) -> bool {
        matches!(self, Self::RegularFile | Self::ExecutableFile)
    }

    /// Returns the canonical 6-digit octal string for this mode.
    #[must_use]
    pub const fn as_octal(self) -> &'static str {
        match self {
            Self::RegularFile => "100644",
            Self::ExecutableFile => "100755",
            Self::Symlink => "120000",
            Self::Gitlink => "160000",
        }
    }
}

/// Classification of a changed repository entry prior to blob coverage reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ClassifiedItemKind {
    /// Regular file added, modified, copied, or mode-changed with content at head.
    RegularBlob,
    /// Regular or symbolic-link entry removed at head (no head blob to scan).
    Deletion,
    /// Regular file renamed from a previous path to a new path.
    Rename,
    /// Submodule gitlink pointer added, updated, or removed (metadata-only delta).
    Gitlink,
    /// Symbolic link added or modified (metadata-only delta).
    Symlink,
}

impl ClassifiedItemKind {
    /// Returns a stable lowercase label for text and structured output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegularBlob => "regular_blob",
            Self::Deletion => "deletion",
            Self::Rename => "rename",
            Self::Gitlink => "gitlink",
            Self::Symlink => "symlink",
        }
    }
}

/// Classified change item carrying only redacted path hashes, modes, and object IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedItem {
    path_hash: RedactedPath,
    previous_path_hash: Option<RedactedPath>,
    kind: ClassifiedItemKind,
    change_kind: FileChangeKind,
    base_mode: Option<GitObjectMode>,
    head_mode: Option<GitObjectMode>,
    base_oid: Option<BlobOid>,
    head_oid: Option<BlobOid>,
    requires_blob_scan: bool,
    suppressed_at_base: bool,
    required_for_coverage: bool,
}

impl ClassifiedItem {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        path_hash: RedactedPath,
        previous_path_hash: Option<RedactedPath>,
        kind: ClassifiedItemKind,
        change_kind: FileChangeKind,
        base_mode: Option<GitObjectMode>,
        head_mode: Option<GitObjectMode>,
        base_oid: Option<BlobOid>,
        head_oid: Option<BlobOid>,
        requires_blob_scan: bool,
        suppressed_at_base: bool,
        required_for_coverage: bool,
    ) -> Self {
        Self {
            path_hash,
            previous_path_hash,
            kind,
            change_kind,
            base_mode,
            head_mode,
            base_oid,
            head_oid,
            requires_blob_scan,
            suppressed_at_base,
            required_for_coverage,
        }
    }

    /// Returns the SHA-256 redacted path identifier.
    #[must_use]
    pub fn path_hash(&self) -> &RedactedPath {
        &self.path_hash
    }

    /// Returns the SHA-256 redacted previous path identifier for renames/copies.
    #[must_use]
    pub fn previous_path_hash(&self) -> Option<&RedactedPath> {
        self.previous_path_hash.as_ref()
    }

    /// Returns the classified item kind.
    #[must_use]
    pub const fn kind(&self) -> ClassifiedItemKind {
        self.kind
    }

    /// Returns the underlying inventory file change kind.
    #[must_use]
    pub const fn change_kind(&self) -> FileChangeKind {
        self.change_kind
    }

    /// Returns the Git mode at the base revision, if present.
    #[must_use]
    pub const fn base_mode(&self) -> Option<GitObjectMode> {
        self.base_mode
    }

    /// Returns the Git mode at the head revision, if present.
    #[must_use]
    pub const fn head_mode(&self) -> Option<GitObjectMode> {
        self.head_mode
    }

    /// Returns the Git object ID at the base revision, if present.
    #[must_use]
    pub fn base_oid(&self) -> Option<&BlobOid> {
        self.base_oid.as_ref()
    }

    /// Returns the Git object ID at the head revision, if present.
    #[must_use]
    pub fn head_oid(&self) -> Option<&BlobOid> {
        self.head_oid.as_ref()
    }

    /// Returns `true` when this item requires a scanned regular blob for coverage.
    #[must_use]
    pub const fn requires_blob_scan(&self) -> bool {
        self.requires_blob_scan
    }

    /// Returns `true` when a whole-path suppression existed in the trusted base policy.
    #[must_use]
    pub const fn suppressed_at_base(&self) -> bool {
        self.suppressed_at_base
    }

    /// Returns `true` when the trusted base policy marks this file as required for coverage.
    #[must_use]
    pub const fn required_for_coverage(&self) -> bool {
        self.required_for_coverage
    }
}

/// Sanitized suppression entry keyed by redacted path and optional rule ID.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SuppressionEntry {
    path_hash: RedactedPath,
    rule_id: Option<RuleId>,
}

impl SuppressionEntry {
    /// Creates a suppression entry by immediately hashing `path` into a [`RedactedPath`].
    #[must_use]
    pub fn for_path(path: &str, rule_id: Option<RuleId>) -> Self {
        Self {
            path_hash: RedactedPath::from_path(path),
            rule_id,
        }
    }

    /// Creates a suppression entry from an already-redacted path.
    #[must_use]
    pub const fn from_redacted(path_hash: RedactedPath, rule_id: Option<RuleId>) -> Self {
        Self { path_hash, rule_id }
    }

    /// Returns the redacted path covered by this suppression.
    #[must_use]
    pub fn path_hash(&self) -> &RedactedPath {
        &self.path_hash
    }

    /// Returns the optional rule identifier (`None` means whole-path suppression).
    #[must_use]
    pub fn rule_id(&self) -> Option<&RuleId> {
        self.rule_id.as_ref()
    }
}

/// Trusted policy snapshot pinned to the event base revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPolicy {
    identity: ProtectedPolicyIdentity,
    required_paths: BTreeSet<RedactedPath>,
    base_suppressions: BTreeSet<SuppressionEntry>,
}

impl EventPolicy {
    /// Creates a base-pinned event policy bound to `identity`.
    #[must_use]
    pub fn new(identity: ProtectedPolicyIdentity) -> Self {
        Self {
            identity,
            required_paths: BTreeSet::new(),
            base_suppressions: BTreeSet::new(),
        }
    }

    /// Marks `path` as a required file that always counts toward blob coverage even if suppressed.
    #[must_use]
    pub fn with_required_path(mut self, path: &str) -> Self {
        self.required_paths.insert(RedactedPath::from_path(path));
        self
    }

    /// Registers a suppression present in the trusted base policy snapshot.
    #[must_use]
    pub fn with_base_suppression(mut self, path: &str, rule_id: Option<RuleId>) -> Self {
        self.base_suppressions
            .insert(SuppressionEntry::for_path(path, rule_id));
        self
    }

    /// Computes the canonical SHA-256 content digest (`sha256:<hex>`) of this policy's required
    /// paths and base suppressions.
    ///
    /// This digest binds the policy content to [`ProtectedPolicyIdentity::policy_digest`] so a
    /// copied identity cannot authorize added suppressions or removed required paths.
    #[must_use]
    pub fn content_digest(&self) -> String {
        let mut canonical = String::from("ruvek-event-policy-v1\n");
        for path in &self.required_paths {
            canonical.push_str("req:");
            canonical.push_str(path.sha256_hex());
            canonical.push('\n');
        }
        for sup in &self.base_suppressions {
            canonical.push_str("sup:");
            canonical.push_str(sup.path_hash().sha256_hex());
            canonical.push(':');
            if let Some(rule) = sup.rule_id() {
                canonical.push_str(rule.sha256_hex());
            } else {
                canonical.push('*');
            }
            canonical.push('\n');
        }
        format!("sha256:{}", sha256_hex(canonical.as_bytes()))
    }

    /// Returns a [`ProtectedPolicyIdentity`] pinned to `policy_ref`, `base_revision`, and this
    /// policy's canonical [`Self::content_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError`] if `policy_ref` is empty or whitespace-only.
    pub fn pinned_identity(
        &self,
        policy_ref: impl Into<String>,
        base_revision: Revision,
    ) -> Result<ProtectedPolicyIdentity, ScopeError> {
        ProtectedPolicyIdentity::new(policy_ref, base_revision)?.with_digest(self.content_digest())
    }

    /// Replaces this policy's identity with one pinned to `policy_ref`, `base_revision`, and its
    /// current canonical [`Self::content_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError`] if `policy_ref` is empty or whitespace-only.
    pub fn with_pinned_identity(
        mut self,
        policy_ref: impl Into<String>,
        base_revision: Revision,
    ) -> Result<Self, ScopeError> {
        self.identity = self.pinned_identity(policy_ref, base_revision)?;
        Ok(self)
    }

    /// Returns the protected-base policy identity.
    #[must_use]
    pub fn identity(&self) -> &ProtectedPolicyIdentity {
        &self.identity
    }

    /// Returns the set of redacted paths required for coverage.
    #[must_use]
    pub fn required_paths(&self) -> &BTreeSet<RedactedPath> {
        &self.required_paths
    }

    /// Returns the set of suppressions trusted at the base snapshot.
    #[must_use]
    pub fn base_suppressions(&self) -> &BTreeSet<SuppressionEntry> {
        &self.base_suppressions
    }

    /// Returns `true` if `path_hash` is marked required in the trusted base policy.
    #[must_use]
    pub fn is_required(&self, path_hash: &RedactedPath) -> bool {
        self.required_paths.contains(path_hash)
    }

    /// Returns `true` if a whole-path suppression for `path_hash` exists in the base policy.
    #[must_use]
    pub fn is_path_suppressed_at_base(&self, path_hash: &RedactedPath) -> bool {
        self.base_suppressions
            .contains(&SuppressionEntry::from_redacted(path_hash.clone(), None))
    }

    /// Returns `true` if a finding on `(path_hash, rule_id)` is suppressed at the base snapshot.
    #[must_use]
    pub fn is_finding_suppressed_at_base(
        &self,
        path_hash: &RedactedPath,
        rule_id: &RuleId,
    ) -> bool {
        self.is_path_suppressed_at_base(path_hash)
            || self
                .base_suppressions
                .contains(&SuppressionEntry::from_redacted(
                    path_hash.clone(),
                    Some(rule_id.clone()),
                ))
    }
}

/// Sanitized content finding bound to a redacted path, exact blob OID, redacted rule ID, commit
/// revision, and line number.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SanitizedFinding {
    path_hash: RedactedPath,
    blob_oid: BlobOid,
    rule_id: RuleId,
    commit: Revision,
    line: u64,
}

impl SanitizedFinding {
    /// Creates a sanitized finding bound to `path` (immediately hashed), `blob_oid`, `rule_id`,
    /// `commit`, and 1-based `line`.
    #[must_use]
    pub fn new(
        path: &str,
        blob_oid: BlobOid,
        rule_id: RuleId,
        commit: Revision,
        line: u64,
    ) -> Self {
        Self {
            path_hash: RedactedPath::from_path(path),
            blob_oid,
            rule_id,
            commit,
            line,
        }
    }

    /// Returns the redacted path hash.
    #[must_use]
    pub fn path_hash(&self) -> &RedactedPath {
        &self.path_hash
    }

    /// Returns the Git blob OID this finding is bound to.
    #[must_use]
    pub fn blob_oid(&self) -> &BlobOid {
        &self.blob_oid
    }

    /// Returns the validated, redacted rule identifier.
    #[must_use]
    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    /// Returns the commit revision associated with the finding.
    #[must_use]
    pub fn commit(&self) -> &Revision {
        &self.commit
    }

    /// Returns the 1-based line number of the finding.
    #[must_use]
    pub const fn line(&self) -> u64 {
        self.line
    }
}

/// Evidence that a regular file blob at `head` was scanned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedBlob {
    path_hash: RedactedPath,
    blob_oid: BlobOid,
    findings: Vec<SanitizedFinding>,
}

impl ScannedBlob {
    /// Creates scanned blob evidence by immediately hashing `path`.
    #[must_use]
    pub fn new(path: &str, blob_oid: BlobOid) -> Self {
        Self {
            path_hash: RedactedPath::from_path(path),
            blob_oid,
            findings: Vec::new(),
        }
    }

    /// Creates scanned blob evidence from an already-redacted path hash.
    #[must_use]
    pub const fn from_redacted(path_hash: RedactedPath, blob_oid: BlobOid) -> Self {
        Self {
            path_hash,
            blob_oid,
            findings: Vec::new(),
        }
    }

    /// Attaches a sanitized finding observed while scanning this blob.
    #[must_use]
    pub fn with_finding(mut self, finding: SanitizedFinding) -> Self {
        self.findings.push(finding);
        self
    }

    /// Returns the redacted path hash.
    #[must_use]
    pub fn path_hash(&self) -> &RedactedPath {
        &self.path_hash
    }

    /// Returns the scanned Git blob object ID.
    #[must_use]
    pub fn blob_oid(&self) -> &BlobOid {
        &self.blob_oid
    }

    /// Returns the sanitized findings observed in this blob.
    #[must_use]
    pub fn findings(&self) -> &[SanitizedFinding] {
        &self.findings
    }
}

/// Pinned scan evidence collected for an event's `(base, head)` range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanEvidence {
    base: Revision,
    head: Revision,
    scanned_blobs: Vec<ScannedBlob>,
    head_suppressions: Vec<SuppressionEntry>,
    ignore_file_present_at_head: bool,
}

impl ScanEvidence {
    /// Creates scan evidence bound to `base` and `head`.
    #[must_use]
    pub const fn new(base: Revision, head: Revision) -> Self {
        Self {
            base,
            head,
            scanned_blobs: Vec::new(),
            head_suppressions: Vec::new(),
            ignore_file_present_at_head: false,
        }
    }

    /// Appends a scanned blob record.
    #[must_use]
    pub fn with_scanned_blob(mut self, blob: ScannedBlob) -> Self {
        self.scanned_blobs.push(blob);
        self
    }

    /// Appends a suppression entry observed at the head revision.
    #[must_use]
    pub fn with_head_suppression(mut self, path: &str, rule_id: Option<RuleId>) -> Self {
        self.head_suppressions
            .push(SuppressionEntry::for_path(path, rule_id));
        self
    }

    /// Records whether a forbidden scanner ignore file (such as `.gitleaksignore`) exists at head.
    #[must_use]
    pub const fn with_ignore_file_at_head(mut self, present: bool) -> Self {
        self.ignore_file_present_at_head = present;
        self
    }

    /// Returns the base revision the scan evidence claims to cover.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the head revision the scan evidence claims to cover.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns all scanned blob records.
    #[must_use]
    pub fn scanned_blobs(&self) -> &[ScannedBlob] {
        &self.scanned_blobs
    }

    /// Returns all suppressions observed at head.
    #[must_use]
    pub fn head_suppressions(&self) -> &[SuppressionEntry] {
        &self.head_suppressions
    }

    /// Returns whether a forbidden ignore file was detected at head.
    #[must_use]
    pub const fn ignore_file_present_at_head(&self) -> bool {
        self.ignore_file_present_at_head
    }
}
