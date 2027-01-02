// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Offline Cargo workspace manifest inventory and revision-bound reconciliation.
//!
//! Resolves declared workspace member globs and exclusions, parses each required
//! `Cargo.toml` at most once, resolves `[workspace.package]` inheritance and
//! dotted keys, keeps declared names and feature sets separate from resolved
//! Cargo metadata, and binds every record to an immutable source revision.

mod discovery;
mod path_glob;
mod resolve;
mod sha256;
pub(super) mod toml_doc;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use self::discovery::{discover_workspace_members, read_regular_file, validate_workspace_root};
use self::resolve::{extract_member_record, extract_workspace_context};
use self::sha256::Sha256;

/// Overall coverage outcome of reconciling the root manifest and declared
/// workspace members at a single snapshot.
///
/// Coverage is scoped strictly to the workspace root `Cargo.toml` and declared
/// `workspace.members` (minus `workspace.exclude`); implicit path-dependency
/// members omitted from `workspace.members` are outside this contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestOutcome {
    /// The root manifest and every declared required member manifest were read,
    /// parsed, and reconciled cleanly.
    Complete,
    /// The root manifest or at least one declared required member manifest was
    /// missing, unreadable, malformed, or invalid.
    Incomplete,
}

impl ManifestOutcome {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Stable category of an error that prevented complete manifest reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ManifestIssueKind {
    Discovery,
    Boundary,
    MissingMember,
    Read,
    Parse,
    InvalidManifest,
    Inheritance,
    Lockfile,
}

impl ManifestIssueKind {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Boundary => "boundary",
            Self::MissingMember => "missing_member",
            Self::Read => "read",
            Self::Parse => "parse",
            Self::InvalidManifest => "invalid_manifest",
            Self::Inheritance => "inheritance",
            Self::Lockfile => "lockfile",
        }
    }
}

/// A single issue encountered while reconciling required Cargo manifests.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ManifestIssue {
    path: PathBuf,
    kind: ManifestIssueKind,
    message: String,
}

impl ManifestIssue {
    pub(super) fn new(path: PathBuf, kind: ManifestIssueKind, message: impl Into<String>) -> Self {
        Self {
            path,
            kind,
            message: message.into(),
        }
    }

    /// Relative path to the affected manifest or workspace directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stable category of the failure.
    #[must_use]
    pub fn kind(&self) -> ManifestIssueKind {
        self.kind
    }

    /// Human-readable description of the failure.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Immutable content-addressed fingerprint of the reconciled workspace snapshot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceRevision {
    fingerprint: String,
    label: Option<String>,
}

impl SourceRevision {
    /// Deterministic SHA-256 hex digest over all required manifests, exclusions,
    /// missing members, and lockfile state.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Optional caller-supplied snapshot or commit identifier.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
}

/// Observed state of `Cargo.lock` at the reconciled snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockState {
    /// `Cargo.lock` was present and read cleanly as a regular file.
    Present { path: PathBuf, digest: String },
    /// No `Cargo.lock` existed at the workspace root.
    Absent,
    /// `Cargo.lock` existed or could not be read safely (e.g., symlink or I/O error).
    Unreadable { path: PathBuf, message: String },
}

impl LockState {
    /// Returns the lockfile SHA-256 digest when `Cargo.lock` was present and readable.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        match self {
            Self::Present { digest, .. } => Some(digest.as_str()),
            Self::Absent | Self::Unreadable { .. } => None,
        }
    }

    /// Returns `true` when `Cargo.lock` was present and readable.
    #[must_use]
    pub fn is_present(&self) -> bool {
        matches!(self, Self::Present { .. })
    }
}

/// Revision-bound receipt of the workspace `Cargo.lock` state at one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReceipt {
    state: LockState,
    revision: SourceRevision,
}

impl LockReceipt {
    /// Observed `Cargo.lock` state captured in this receipt.
    #[must_use]
    pub fn state(&self) -> &LockState {
        &self.state
    }

    /// Source revision to which this lock receipt is bound.
    #[must_use]
    pub fn revision(&self) -> &SourceRevision {
        &self.revision
    }
}

/// Declared workspace-level settings from the root `Cargo.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceMetadata {
    resolver: Option<String>,
    declared_members: Vec<String>,
    declared_excludes: Vec<String>,
    default_members: Vec<String>,
}

impl WorkspaceMetadata {
    /// Declared `workspace.resolver`, when specified.
    #[must_use]
    pub fn resolver(&self) -> Option<&str> {
        self.resolver.as_deref()
    }

    /// Raw entries declared in `workspace.members`.
    #[must_use]
    pub fn declared_members(&self) -> &[String] {
        &self.declared_members
    }

    /// Raw entries declared in `workspace.exclude`.
    #[must_use]
    pub fn declared_excludes(&self) -> &[String] {
        &self.declared_excludes
    }

    /// Raw entries declared in `workspace.default-members`.
    #[must_use]
    pub fn default_members(&self) -> &[String] {
        &self.default_members
    }
}

/// Declared feature definitions kept separate from resolved Cargo metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredFeatures {
    explicit: BTreeMap<String, Vec<String>>,
    optional_dependencies: BTreeSet<String>,
    implicit_features: BTreeSet<String>,
}

impl DeclaredFeatures {
    /// Explicit `[features]` table entries exactly as declared in `Cargo.toml`.
    #[must_use]
    pub fn explicit(&self) -> &BTreeMap<String, Vec<String>> {
        &self.explicit
    }

    /// Declared optional dependencies in `[dependencies]`, `[build-dependencies]`,
    /// and target-specific dependency tables.
    #[must_use]
    pub fn optional_dependencies(&self) -> &BTreeSet<String> {
        &self.optional_dependencies
    }

    /// Optional dependencies that implicitly create features because no
    /// explicit `[features]` entry suppresses them with `dep:<name>`.
    #[must_use]
    pub fn implicit_features(&self) -> &BTreeSet<String> {
        &self.implicit_features
    }

    /// Combined set of declared and implicit feature names exposed by Cargo.
    #[must_use]
    pub fn effective_names(&self) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = self.explicit.keys().cloned().collect();
        names.extend(self.implicit_features.iter().cloned());
        names
    }
}

/// Revision-bound identity of a workspace member package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberIdentity {
    manifest_path: PathBuf,
    declared_name: String,
    version: Option<String>,
    revision: SourceRevision,
}

impl MemberIdentity {
    /// Relative path to the member's `Cargo.toml`.
    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Declared `[package].name` from the manifest.
    #[must_use]
    pub fn declared_name(&self) -> &str {
        &self.declared_name
    }

    /// Resolved package version, if declared or inherited.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Source revision to which this identity is bound.
    #[must_use]
    pub fn revision(&self) -> &SourceRevision {
        &self.revision
    }
}

/// Revision- and lock-bound feature projection for one workspace member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureProjection {
    manifest_path: PathBuf,
    declared_name: String,
    revision: SourceRevision,
    lock_state: LockState,
    declared_features: DeclaredFeatures,
}

impl FeatureProjection {
    /// Relative path to the member's `Cargo.toml`.
    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Declared `[package].name` from the manifest.
    #[must_use]
    pub fn declared_name(&self) -> &str {
        &self.declared_name
    }

    /// Source revision to which this feature projection is bound.
    #[must_use]
    pub fn revision(&self) -> &SourceRevision {
        &self.revision
    }

    /// Lockfile state observed when this projection was captured.
    #[must_use]
    pub fn lock_state(&self) -> &LockState {
        &self.lock_state
    }

    /// Declared feature definitions for this member.
    #[must_use]
    pub fn declared_features(&self) -> &DeclaredFeatures {
        &self.declared_features
    }
}

/// Why a previously captured identity, lock state, or feature projection cannot be reused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReuseError {
    /// The target inventory is incomplete and cannot certify reuse.
    IncompleteInventory,
    /// The workspace snapshot revision changed.
    RevisionMismatch {
        expected: SourceRevision,
        actual: SourceRevision,
    },
    /// The lockfile state changed between snapshots.
    LockStateChanged,
    /// The member manifest no longer exists or its declared package name changed.
    MemberChanged {
        manifest_path: PathBuf,
        previous_name: String,
        current_name: Option<String>,
    },
    /// The member's declared feature set changed.
    FeaturesChanged { manifest_path: PathBuf },
}

impl fmt::Display for ReuseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompleteInventory => {
                write!(
                    f,
                    "cannot reuse cached manifest data for an incomplete inventory"
                )
            }
            Self::RevisionMismatch { expected, actual } => write!(
                f,
                "source revision mismatch: expected {}, actual {}",
                expected.fingerprint(),
                actual.fingerprint()
            ),
            Self::LockStateChanged => write!(f, "workspace Cargo.lock state changed"),
            Self::MemberChanged {
                manifest_path,
                previous_name,
                current_name,
            } => write!(
                f,
                "member '{}' changed from '{}' to {:?}",
                manifest_path.display(),
                previous_name,
                current_name
            ),
            Self::FeaturesChanged { manifest_path } => write!(
                f,
                "declared features changed for '{}'",
                manifest_path.display()
            ),
        }
    }
}

impl std::error::Error for ReuseError {}

/// Reconciled offline record for one required Cargo package manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRecord {
    manifest_path: PathBuf,
    package_dir: PathBuf,
    declared_name: String,
    version: Option<String>,
    edition: String,
    rust_version: Option<String>,
    description: Option<String>,
    license: Option<String>,
    license_file: Option<String>,
    homepage: Option<String>,
    repository: Option<String>,
    documentation: Option<String>,
    authors: Vec<String>,
    categories: Vec<String>,
    keywords: Vec<String>,
    publish: Option<bool>,
    inherited_fields: BTreeSet<String>,
    declared_features: DeclaredFeatures,
    revision: SourceRevision,
}

impl MemberRecord {
    /// Relative path to this member's `Cargo.toml`.
    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Relative path to this member's package directory (`.` for the root package).
    #[must_use]
    pub fn package_dir(&self) -> &Path {
        &self.package_dir
    }

    /// Exact `[package].name` declared in `Cargo.toml`.
    #[must_use]
    pub fn declared_name(&self) -> &str {
        &self.declared_name
    }

    /// Resolved package version (direct or inherited from `[workspace.package]`).
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Resolved Rust edition (direct, inherited, or Cargo default `"2015"`).
    #[must_use]
    pub fn edition(&self) -> &str {
        &self.edition
    }

    /// Resolved `rust-version` (MSRV), if present.
    #[must_use]
    pub fn rust_version(&self) -> Option<&str> {
        self.rust_version.as_deref()
    }

    /// Resolved package description, if present.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Resolved SPDX license expression, if present.
    #[must_use]
    pub fn license(&self) -> Option<&str> {
        self.license.as_deref()
    }

    /// Resolved `license-file`, if present.
    #[must_use]
    pub fn license_file(&self) -> Option<&str> {
        self.license_file.as_deref()
    }

    /// Resolved `homepage`, if present.
    #[must_use]
    pub fn homepage(&self) -> Option<&str> {
        self.homepage.as_deref()
    }

    /// Resolved `repository`, if present.
    #[must_use]
    pub fn repository(&self) -> Option<&str> {
        self.repository.as_deref()
    }

    /// Resolved `documentation`, if present.
    #[must_use]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// Resolved `authors` list.
    #[must_use]
    pub fn authors(&self) -> &[String] {
        &self.authors
    }

    /// Resolved `categories` list.
    #[must_use]
    pub fn categories(&self) -> &[String] {
        &self.categories
    }

    /// Resolved `keywords` list.
    #[must_use]
    pub fn keywords(&self) -> &[String] {
        &self.keywords
    }

    /// Resolved `publish` setting, if present.
    #[must_use]
    pub fn publish(&self) -> Option<bool> {
        self.publish
    }

    /// Names of package fields resolved via `workspace = true`.
    #[must_use]
    pub fn inherited_fields(&self) -> &BTreeSet<String> {
        &self.inherited_fields
    }

    /// Declared feature definitions for this member.
    #[must_use]
    pub fn declared_features(&self) -> &DeclaredFeatures {
        &self.declared_features
    }

    /// Source revision to which this member record is bound.
    #[must_use]
    pub fn revision(&self) -> &SourceRevision {
        &self.revision
    }

    /// Produces a revision-bound [`MemberIdentity`] handle for reuse checks.
    #[must_use]
    pub fn identity(&self) -> MemberIdentity {
        MemberIdentity {
            manifest_path: self.manifest_path.clone(),
            declared_name: self.declared_name.clone(),
            version: self.version.clone(),
            revision: self.revision.clone(),
        }
    }
}

/// Accounting counters for manifest discovery and parsing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestCoverage {
    required_manifests: usize,
    parsed_manifests: usize,
    read_count: usize,
    excluded_members: usize,
    missing_members: usize,
    issues: usize,
}

impl ManifestCoverage {
    /// Total number of required manifests identified (root + required members).
    #[must_use]
    pub fn required_manifests(&self) -> usize {
        self.required_manifests
    }

    /// Number of unique manifests parsed cleanly.
    #[must_use]
    pub fn parsed_manifests(&self) -> usize {
        self.parsed_manifests
    }

    /// Number of unique manifest file reads performed (at most one per canonical path).
    #[must_use]
    pub fn read_count(&self) -> usize {
        self.read_count
    }

    /// Number of workspace member directories skipped via `workspace.exclude`.
    #[must_use]
    pub fn excluded_members(&self) -> usize {
        self.excluded_members
    }

    /// Number of declared literal workspace members that were missing on disk.
    #[must_use]
    pub fn missing_members(&self) -> usize {
        self.missing_members
    }

    /// Number of recorded reconciliation issues.
    #[must_use]
    pub fn issues(&self) -> usize {
        self.issues
    }
}

/// Complete offline manifest inventory bound to a single workspace snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestInventory {
    outcome: ManifestOutcome,
    revision: SourceRevision,
    lock_state: LockState,
    workspace: Option<WorkspaceMetadata>,
    members: Vec<MemberRecord>,
    excluded_members: Vec<PathBuf>,
    missing_members: Vec<PathBuf>,
    issues: Vec<ManifestIssue>,
    coverage: ManifestCoverage,
}

impl ManifestInventory {
    /// Whether all required manifests were reconciled without errors.
    #[must_use]
    pub fn outcome(&self) -> ManifestOutcome {
        self.outcome
    }

    /// Shorthand for `self.outcome() == ManifestOutcome::Complete`.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.outcome == ManifestOutcome::Complete
    }

    /// Immutable revision fingerprint of this reconciled snapshot.
    #[must_use]
    pub fn revision(&self) -> &SourceRevision {
        &self.revision
    }

    /// Observed `Cargo.lock` state at this snapshot.
    #[must_use]
    pub fn lock_state(&self) -> &LockState {
        &self.lock_state
    }

    /// Produces a revision-bound [`LockReceipt`] for reuse validation across snapshots.
    #[must_use]
    pub fn lock_receipt(&self) -> LockReceipt {
        LockReceipt {
            state: self.lock_state.clone(),
            revision: self.revision.clone(),
        }
    }

    /// Workspace-level settings when the root manifest declares `[workspace]`.
    #[must_use]
    pub fn workspace(&self) -> Option<&WorkspaceMetadata> {
        self.workspace.as_ref()
    }

    /// Reconciled workspace member records sorted by relative manifest path.
    #[must_use]
    pub fn members(&self) -> &[MemberRecord] {
        &self.members
    }

    /// Looks up a member by its exact declared `[package].name`.
    #[must_use]
    pub fn member_by_name(&self, name: &str) -> Option<&MemberRecord> {
        self.members
            .iter()
            .find(|member| member.declared_name() == name)
    }

    /// Looks up a member by its relative manifest path (e.g. `crates/foo/Cargo.toml`).
    #[must_use]
    pub fn member_by_manifest(&self, relative_path: &Path) -> Option<&MemberRecord> {
        self.members
            .iter()
            .find(|member| member.manifest_path() == relative_path)
    }

    /// Builds a revision- and lock-bound [`FeatureProjection`] for a member.
    #[must_use]
    pub fn feature_projection(&self, relative_manifest: &Path) -> Option<FeatureProjection> {
        let member = self.member_by_manifest(relative_manifest)?;
        Some(FeatureProjection {
            manifest_path: member.manifest_path.clone(),
            declared_name: member.declared_name.clone(),
            revision: self.revision.clone(),
            lock_state: self.lock_state.clone(),
            declared_features: member.declared_features.clone(),
        })
    }

    /// Relative directories matched by `workspace.members` but excluded by `workspace.exclude`.
    #[must_use]
    pub fn excluded_members(&self) -> &[PathBuf] {
        &self.excluded_members
    }

    /// Relative manifest paths of declared literal members missing on disk.
    #[must_use]
    pub fn missing_members(&self) -> &[PathBuf] {
        &self.missing_members
    }

    /// All issues that prevented complete reconciliation.
    #[must_use]
    pub fn issues(&self) -> &[ManifestIssue] {
        &self.issues
    }

    /// Discovery and parse accounting counters.
    #[must_use]
    pub fn coverage(&self) -> &ManifestCoverage {
        &self.coverage
    }

    /// Verifies that a previously captured [`MemberIdentity`] is still valid in this snapshot.
    pub fn validate_identity(&self, identity: &MemberIdentity) -> Result<(), ReuseError> {
        if !self.is_complete() {
            return Err(ReuseError::IncompleteInventory);
        }
        if self.revision != identity.revision {
            return Err(ReuseError::RevisionMismatch {
                expected: identity.revision.clone(),
                actual: self.revision.clone(),
            });
        }
        match self.member_by_manifest(&identity.manifest_path) {
            Some(current) if current.declared_name == identity.declared_name => Ok(()),
            current => Err(ReuseError::MemberChanged {
                manifest_path: identity.manifest_path.clone(),
                previous_name: identity.declared_name.clone(),
                current_name: current.map(|m| m.declared_name.clone()),
            }),
        }
    }

    /// Verifies that a previously captured revision-bound [`LockReceipt`] is still valid in this snapshot.
    pub fn validate_lock_receipt(&self, receipt: &LockReceipt) -> Result<(), ReuseError> {
        if !self.is_complete() {
            return Err(ReuseError::IncompleteInventory);
        }
        if self.revision != receipt.revision {
            return Err(ReuseError::RevisionMismatch {
                expected: receipt.revision.clone(),
                actual: self.revision.clone(),
            });
        }
        if self.lock_state != receipt.state {
            return Err(ReuseError::LockStateChanged);
        }
        Ok(())
    }

    /// Verifies that a previously captured [`FeatureProjection`] can still be reused.
    pub fn validate_feature_projection(
        &self,
        projection: &FeatureProjection,
    ) -> Result<(), ReuseError> {
        if !self.is_complete() {
            return Err(ReuseError::IncompleteInventory);
        }
        if self.revision != projection.revision {
            return Err(ReuseError::RevisionMismatch {
                expected: projection.revision.clone(),
                actual: self.revision.clone(),
            });
        }
        if self.lock_state != projection.lock_state {
            return Err(ReuseError::LockStateChanged);
        }
        let Some(current) = self.member_by_manifest(&projection.manifest_path) else {
            return Err(ReuseError::MemberChanged {
                manifest_path: projection.manifest_path.clone(),
                previous_name: projection.declared_name.clone(),
                current_name: None,
            });
        };
        if current.declared_name != projection.declared_name {
            return Err(ReuseError::MemberChanged {
                manifest_path: projection.manifest_path.clone(),
                previous_name: projection.declared_name.clone(),
                current_name: Some(current.declared_name.clone()),
            });
        }
        if current.declared_features != projection.declared_features {
            return Err(ReuseError::FeaturesChanged {
                manifest_path: projection.manifest_path.clone(),
            });
        }
        Ok(())
    }
}

/// Reconciles all required Cargo manifests under `workspace_root` offline.
#[must_use]
pub fn reconcile(workspace_root: &Path) -> ManifestInventory {
    reconcile_internal(workspace_root, None)
}

/// Reconciles all required Cargo manifests under `workspace_root` and tags the
/// resulting [`SourceRevision`] with an explicit snapshot or commit label.
#[must_use]
pub fn reconcile_at_revision(
    workspace_root: &Path,
    revision_label: impl Into<String>,
) -> ManifestInventory {
    reconcile_internal(workspace_root, Some(revision_label.into()))
}

fn reconcile_internal(workspace_root: &Path, label: Option<String>) -> ManifestInventory {
    let mut issues = Vec::new();
    let mut hasher = Sha256::new();
    if let Some(ref tag) = label {
        hasher.update_len_prefixed(b"label:", tag.as_bytes());
    }

    let canonical_root = match validate_workspace_root(workspace_root) {
        Ok(root) => root,
        Err(error) => {
            issues.push(ManifestIssue::new(
                PathBuf::from("."),
                ManifestIssueKind::Boundary,
                error.to_string(),
            ));
            return incomplete_inventory(hasher, label, LockState::Absent, issues);
        }
    };

    let lock_state = inspect_lockfile(&canonical_root, &mut issues);
    hash_lock_state(&mut hasher, &lock_state);

    let root_manifest_path = canonical_root.join("Cargo.toml");
    let root_bytes = match read_regular_file(&root_manifest_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            let kind = if error.kind() == io::ErrorKind::NotFound {
                ManifestIssueKind::MissingMember
            } else {
                ManifestIssueKind::Read
            };
            issues.push(ManifestIssue::new(
                PathBuf::from("Cargo.toml"),
                kind,
                error.to_string(),
            ));
            return incomplete_inventory(hasher, label, lock_state, issues);
        }
    };

    hasher.update_len_prefixed(b"root-manifest:", &root_bytes);
    let mut read_count = 1usize;
    let mut parsed_manifests = 0usize;

    let root_text = match String::from_utf8(root_bytes) {
        Ok(text) => text,
        Err(error) => {
            issues.push(ManifestIssue::new(
                PathBuf::from("Cargo.toml"),
                ManifestIssueKind::Parse,
                format!("manifest is not valid UTF-8: {error}"),
            ));
            return incomplete_inventory(hasher, label, lock_state, issues);
        }
    };

    let root_table = match toml_doc::parse(&root_text) {
        Ok(table) => {
            parsed_manifests += 1;
            table
        }
        Err(error) => {
            issues.push(ManifestIssue::new(
                PathBuf::from("Cargo.toml"),
                ManifestIssueKind::Parse,
                error.message,
            ));
            return incomplete_inventory(hasher, label, lock_state, issues);
        }
    };

    let has_root_package = root_table.contains_key("package");
    let ws_context = extract_workspace_context(&root_table, &mut issues);

    if !has_root_package && ws_context.is_none() {
        issues.push(ManifestIssue::new(
            PathBuf::from("Cargo.toml"),
            ManifestIssueKind::InvalidManifest,
            "root Cargo.toml declares neither [package] nor [workspace]",
        ));
        return incomplete_inventory(hasher, label, lock_state, issues);
    }

    let (discovered_members, excluded_members, missing_members) = match ws_context.as_ref() {
        Some(ctx) => {
            let discovery = discover_workspace_members(
                &canonical_root,
                has_root_package,
                ctx.metadata.declared_members(),
                ctx.metadata.declared_excludes(),
            );
            issues.extend(discovery.issues);
            (
                discovery.members,
                discovery.excluded_members,
                discovery.missing_members,
            )
        }
        None => (
            vec![discovery::DiscoveredMember {
                relative_dir: PathBuf::from("."),
                relative_manifest: PathBuf::from("Cargo.toml"),
                canonical_manifest: root_manifest_path.clone(),
            }],
            Vec::new(),
            Vec::new(),
        ),
    };

    for excluded in &excluded_members {
        hasher.update_len_prefixed(b"excluded:", excluded.as_os_str().as_encoded_bytes());
    }
    for missing in &missing_members {
        hasher.update_len_prefixed(b"missing:", missing.as_os_str().as_encoded_bytes());
    }
    let mut discovery_issues = issues.clone();
    discovery_issues.sort();
    for issue in &discovery_issues {
        hasher.update_len_prefixed(b"discovery-issue-kind:", issue.kind().as_str().as_bytes());
        hasher.update_len_prefixed(
            b"discovery-issue-path:",
            issue.path().as_os_str().as_encoded_bytes(),
        );
    }

    // Read and parse every required member manifest at most once.
    let mut parsed_tables: Vec<(PathBuf, PathBuf, toml_doc::TomlTable)> = Vec::new();
    let mut seen_canonical: BTreeSet<PathBuf> = BTreeSet::new();
    let root_canonical = root_manifest_path
        .canonicalize()
        .unwrap_or_else(|_| root_manifest_path.clone());

    for member in &discovered_members {
        if !seen_canonical.insert(member.canonical_manifest.clone()) {
            continue;
        }
        if member.canonical_manifest == root_canonical {
            // Root Cargo.toml was already read and parsed once above.
            parsed_tables.push((
                member.relative_dir.clone(),
                member.relative_manifest.clone(),
                root_table.clone(),
            ));
            continue;
        }

        let bytes = match read_regular_file(&member.canonical_manifest) {
            Ok(bytes) => {
                read_count += 1;
                bytes
            }
            Err(error) => {
                issues.push(ManifestIssue::new(
                    member.relative_manifest.clone(),
                    ManifestIssueKind::Read,
                    error.to_string(),
                ));
                hasher.update_len_prefixed(
                    b"member-read-error:",
                    member.relative_manifest.as_os_str().as_encoded_bytes(),
                );
                continue;
            }
        };

        hasher.update_len_prefixed(
            b"member-path:",
            member.relative_manifest.as_os_str().as_encoded_bytes(),
        );
        hasher.update_len_prefixed(b"member-bytes:", &bytes);

        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                issues.push(ManifestIssue::new(
                    member.relative_manifest.clone(),
                    ManifestIssueKind::Parse,
                    format!("manifest is not valid UTF-8: {error}"),
                ));
                continue;
            }
        };

        match toml_doc::parse(&text) {
            Ok(table) => {
                parsed_manifests += 1;
                parsed_tables.push((
                    member.relative_dir.clone(),
                    member.relative_manifest.clone(),
                    table,
                ));
            }
            Err(error) => {
                issues.push(ManifestIssue::new(
                    member.relative_manifest.clone(),
                    ManifestIssueKind::Parse,
                    error.message,
                ));
            }
        }
    }

    let revision = SourceRevision {
        fingerprint: hasher.finish_hex(),
        label,
    };

    let mut members = Vec::with_capacity(parsed_tables.len());
    let mut seen_names: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel_dir, rel_manifest, table) in parsed_tables {
        if let Some(record) = extract_member_record(
            rel_dir,
            rel_manifest.clone(),
            &table,
            ws_context.as_ref(),
            &revision,
            &mut issues,
        ) {
            if let Some(first_path) =
                seen_names.insert(record.declared_name.clone(), rel_manifest.clone())
            {
                issues.push(ManifestIssue::new(
                    rel_manifest,
                    ManifestIssueKind::InvalidManifest,
                    format!(
                        "duplicate package name '{}' also declared in '{}'",
                        record.declared_name,
                        first_path.display()
                    ),
                ));
            }
            members.push(record);
        }
    }

    members.sort_by(|left, right| left.manifest_path.cmp(&right.manifest_path));
    issues.sort();

    let required_manifests = discovered_members.len()
        + missing_members.len()
        + usize::from(!has_root_package && ws_context.is_some());
    let outcome = if issues.is_empty() {
        ManifestOutcome::Complete
    } else {
        ManifestOutcome::Incomplete
    };

    let coverage = ManifestCoverage {
        required_manifests,
        parsed_manifests,
        read_count,
        excluded_members: excluded_members.len(),
        missing_members: missing_members.len(),
        issues: issues.len(),
    };

    ManifestInventory {
        outcome,
        revision,
        lock_state,
        workspace: ws_context.map(|ctx| ctx.metadata),
        members,
        excluded_members,
        missing_members,
        issues,
        coverage,
    }
}

fn inspect_lockfile(canonical_root: &Path, issues: &mut Vec<ManifestIssue>) -> LockState {
    let lock_path = canonical_root.join("Cargo.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let message = "Cargo.lock is a symbolic link".to_owned();
                issues.push(ManifestIssue::new(
                    PathBuf::from("Cargo.lock"),
                    ManifestIssueKind::Lockfile,
                    message.clone(),
                ));
                return LockState::Unreadable {
                    path: PathBuf::from("Cargo.lock"),
                    message,
                };
            }
            if !meta.is_file() {
                let message = "Cargo.lock is not a regular file".to_owned();
                issues.push(ManifestIssue::new(
                    PathBuf::from("Cargo.lock"),
                    ManifestIssueKind::Lockfile,
                    message.clone(),
                ));
                return LockState::Unreadable {
                    path: PathBuf::from("Cargo.lock"),
                    message,
                };
            }
            match fs::read(&lock_path) {
                Ok(bytes) => LockState::Present {
                    path: PathBuf::from("Cargo.lock"),
                    digest: sha256::digest_hex(&bytes),
                },
                Err(error) => {
                    let message = error.to_string();
                    issues.push(ManifestIssue::new(
                        PathBuf::from("Cargo.lock"),
                        ManifestIssueKind::Lockfile,
                        message.clone(),
                    ));
                    LockState::Unreadable {
                        path: PathBuf::from("Cargo.lock"),
                        message,
                    }
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => LockState::Absent,
        Err(error) => {
            let message = error.to_string();
            issues.push(ManifestIssue::new(
                PathBuf::from("Cargo.lock"),
                ManifestIssueKind::Lockfile,
                message.clone(),
            ));
            LockState::Unreadable {
                path: PathBuf::from("Cargo.lock"),
                message,
            }
        }
    }
}

fn hash_lock_state(hasher: &mut Sha256, lock_state: &LockState) {
    match lock_state {
        LockState::Present { path, digest } => {
            hasher.update_len_prefixed(b"lock-present:", path.as_os_str().as_encoded_bytes());
            hasher.update_len_prefixed(b"lock-digest:", digest.as_bytes());
        }
        LockState::Absent => {
            hasher.update(b"lock-absent");
        }
        LockState::Unreadable { path, message } => {
            hasher.update_len_prefixed(b"lock-unreadable:", path.as_os_str().as_encoded_bytes());
            hasher.update_len_prefixed(b"lock-error:", message.as_bytes());
        }
    }
}

fn incomplete_inventory(
    hasher: Sha256,
    label: Option<String>,
    lock_state: LockState,
    mut issues: Vec<ManifestIssue>,
) -> ManifestInventory {
    issues.sort();
    let coverage = ManifestCoverage {
        required_manifests: 1,
        parsed_manifests: 0,
        read_count: 0,
        excluded_members: 0,
        missing_members: 0,
        issues: issues.len(),
    };
    ManifestInventory {
        outcome: ManifestOutcome::Incomplete,
        revision: SourceRevision {
            fingerprint: hasher.finish_hex(),
            label,
        },
        lock_state,
        workspace: None,
        members: Vec::new(),
        excluded_members: Vec::new(),
        missing_members: Vec::new(),
        issues,
        coverage,
    }
}
