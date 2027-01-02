// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reviewable preview, explicit single-suggestion selection, disposable staging
//! validation, and atomic source replacement for stable Rust `MachineApplicable`
//! diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

mod apply;
mod parse;
mod sha256;
mod stage;

use crate::check::tools::{CommandRunner, ToolOutput};

/// Content-addressed identity of an authorized Rust source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceIdentity {
    path: PathBuf,
    sha256: [u8; 32],
    byte_len: usize,
}

impl SourceIdentity {
    /// Workspace-relative normalized path of the source file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Lowercase hex SHA-256 digest of the source bytes at capture time.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        sha256::to_hex(&self.sha256)
    }

    /// Exact byte length of the source file at capture time.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.byte_len
    }
}

/// One validated byte-range replacement within a Rust source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteReplacement {
    byte_start: usize,
    byte_end: usize,
    replacement: String,
}

impl ByteReplacement {
    /// Half-open byte range `byte_start..byte_end` in the captured source file.
    #[must_use]
    pub const fn byte_range(&self) -> Range<usize> {
        self.byte_start..self.byte_end
    }

    /// Replacement UTF-8 text to splice into [`Self::byte_range`].
    #[must_use]
    pub fn replacement(&self) -> &str {
        &self.replacement
    }
}

/// Deterministic identifier for one unambiguous `MachineApplicable` suggestion.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SuggestionId(String);

impl SuggestionId {
    /// Stable string representation of this suggestion identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SuggestionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Originating stable Cargo tool that emitted a suggestion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuggestionOrigin {
    /// Diagnostic emitted by `cargo check` (`rustc`).
    Rustc,
    /// Diagnostic emitted by `cargo clippy`.
    Clippy,
}

impl SuggestionOrigin {
    /// Cargo subcommand used to capture or revalidate this origin.
    #[must_use]
    pub const fn cargo_subcommand(self) -> &'static str {
        match self {
            Self::Rustc => "check",
            Self::Clippy => "clippy",
        }
    }
}

/// Content-addressed snapshot of authorized Rust source files captured before
/// running Cargo externally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSnapshot {
    files: BTreeMap<PathBuf, (String, [u8; 32])>,
}

impl SourceSnapshot {
    /// Snapshot all authorized `.rs` source files under `root`.
    ///
    /// # Errors
    /// Returns [`SuggestionError`] if `root` cannot be resolved or a source file cannot be read.
    pub fn capture(root: &Path) -> Result<Self, SuggestionError> {
        parse::snapshot_authorized_sources(root)
    }

    /// Snapshot a single authorized `.rs` source file under `root`.
    ///
    /// # Errors
    /// Returns [`SuggestionError`] if `rel_path` is unauthorized, excluded, or unreadable.
    pub fn capture_file(root: &Path, rel_path: &Path) -> Result<Self, SuggestionError> {
        parse::snapshot_authorized_file(root, rel_path)
    }

    /// Look up the captured [`SourceIdentity`] for a workspace-relative path.
    #[must_use]
    pub fn identity(&self, rel_path: &Path) -> Option<SourceIdentity> {
        let (text, digest) = self.files.get(rel_path)?;
        Some(SourceIdentity {
            path: rel_path.to_path_buf(),
            sha256: *digest,
            byte_len: text.len(),
        })
    }
}

/// Compilation profile dimensions captured from a Cargo `compiler-artifact` record
/// (`cfg(test)`, `cfg(debug_assertions)`, and `dev`/`release` `opt_level`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CompilationProfile {
    test: bool,
    debug_assertions: Option<bool>,
    opt_level: Option<String>,
}

impl CompilationProfile {
    /// Whether `cfg(test)` was enabled.
    #[must_use]
    pub const fn is_test(&self) -> bool {
        self.test
    }

    /// Whether `cfg(debug_assertions)` was enabled, when reported by Cargo.
    #[must_use]
    pub const fn debug_assertions(&self) -> Option<bool> {
        self.debug_assertions
    }

    /// Cargo optimization level (`"0"` for `dev`, `"3"` for `release`, etc.), when reported.
    #[must_use]
    pub fn opt_level(&self) -> Option<&str> {
        self.opt_level.as_deref()
    }

    pub(super) fn matches(&self, actual: &Self) -> bool {
        if self.test != actual.test {
            return false;
        }
        if let Some(expected_da) = self.debug_assertions
            && actual.debug_assertions != Some(expected_da)
        {
            return false;
        }
        if let Some(expected_opt) = &self.opt_level
            && actual.opt_level.as_deref() != Some(expected_opt.as_str())
        {
            return false;
        }
        true
    }
}

/// Originating Cargo target identity captured from a compiler diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuggestionTarget {
    package_origin: Option<parse::LocalPackageOrigin>,
    manifest_rel_path: Option<PathBuf>,
    src_rel_path: Option<PathBuf>,
    name: String,
    kinds: Vec<String>,
    features: Option<BTreeSet<String>>,
    profiles: BTreeSet<CompilationProfile>,
}

impl SuggestionTarget {
    /// Cargo target name (for example, crate or binary name).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Cargo target kinds (for example, `["lib"]`, `["bin"]`, `["test"]`).
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.kinds
    }

    /// Active Cargo features observed for this target, when present in the capture stream.
    #[must_use]
    pub fn features(&self) -> Option<&BTreeSet<String>> {
        self.features.as_ref()
    }

    /// Compilation profiles (`test`, `debug_assertions`, `opt_level`) observed for this target.
    #[must_use]
    pub fn profiles(&self) -> &BTreeSet<CompilationProfile> {
        &self.profiles
    }

    /// Whether `cfg(test)` compilation was observed for this target.
    #[must_use]
    pub fn requires_cfg_test(&self) -> bool {
        self.profiles.iter().any(CompilationProfile::is_test)
    }

    fn cargo_selector_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if self.kinds.iter().any(|kind| {
            matches!(
                kind.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
            )
        }) {
            args.push("--lib".to_owned());
            if self.requires_cfg_test() {
                args.push("--tests".to_owned());
            }
            return args;
        }
        if self.kinds.iter().any(|kind| kind == "bin") {
            args.push("--bin".to_owned());
            args.push(self.name.clone());
            if self.requires_cfg_test() {
                args.push("--tests".to_owned());
            }
            return args;
        }
        if self.kinds.iter().any(|kind| kind == "test") {
            return vec!["--test".to_owned(), self.name.clone()];
        }
        if self.kinds.iter().any(|kind| kind == "example") {
            return vec!["--example".to_owned(), self.name.clone()];
        }
        if self.kinds.iter().any(|kind| kind == "bench") {
            return vec!["--bench".to_owned(), self.name.clone()];
        }
        args
    }
}

/// One validated, unambiguous, single-file `MachineApplicable` suggestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuggestionCandidate {
    id: SuggestionId,
    origin: SuggestionOrigin,
    rule: String,
    target: Option<SuggestionTarget>,
    capture_cargo_args: Option<Vec<String>>,
    diagnostic_message: String,
    suggestion_message: String,
    source: SourceIdentity,
    replacements: Vec<ByteReplacement>,
    proposed_sha256: [u8; 32],
}

impl SuggestionCandidate {
    /// Deterministic identifier used for explicit selection.
    #[must_use]
    pub fn id(&self) -> &SuggestionId {
        &self.id
    }

    /// Originating Cargo tool (`rustc` or `clippy`).
    #[must_use]
    pub const fn origin(&self) -> SuggestionOrigin {
        self.origin
    }

    /// Diagnostic rule code (for example, `unused_mut` or `clippy::needless_return`).
    #[must_use]
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// Originating Cargo target, when present on the compiler diagnostic.
    #[must_use]
    pub fn target(&self) -> Option<&SuggestionTarget> {
        self.target.as_ref()
    }

    /// Top-level compiler diagnostic message.
    #[must_use]
    pub fn diagnostic_message(&self) -> &str {
        &self.diagnostic_message
    }

    /// Help text describing the suggested replacement.
    #[must_use]
    pub fn suggestion_message(&self) -> &str {
        &self.suggestion_message
    }

    /// Authorized source file identity at capture time.
    #[must_use]
    pub fn source(&self) -> &SourceIdentity {
        &self.source
    }

    /// Sorted, non-overlapping byte replacements.
    #[must_use]
    pub fn replacements(&self) -> &[ByteReplacement] {
        &self.replacements
    }
}

/// A suggestion-bearing diagnostic that was refused during capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedSuggestion {
    rule: Option<String>,
    path: Option<PathBuf>,
    reason: SuggestionError,
}

impl RejectedSuggestion {
    /// Rule code if the diagnostic declared one.
    #[must_use]
    pub fn rule(&self) -> Option<&str> {
        self.rule.as_deref()
    }

    /// Target path if one was present on the diagnostic.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Typed reason the suggestion was refused.
    #[must_use]
    pub fn reason(&self) -> &SuggestionError {
        &self.reason
    }
}

/// Captured `MachineApplicable` candidates and refused suggestions from a Cargo JSON stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuggestionCatalog {
    candidates: Vec<SuggestionCandidate>,
    rejected: Vec<RejectedSuggestion>,
}

impl SuggestionCatalog {
    /// Valid, unambiguous, single-file `MachineApplicable` candidates.
    #[must_use]
    pub fn candidates(&self) -> &[SuggestionCandidate] {
        &self.candidates
    }

    /// Diagnostics whose suggestions were refused by policy.
    #[must_use]
    pub fn rejected(&self) -> &[RejectedSuggestion] {
        &self.rejected
    }

    /// Look up a candidate by its explicit [`SuggestionId`].
    #[must_use]
    pub fn find(&self, id: &SuggestionId) -> Option<&SuggestionCandidate> {
        self.candidates.iter().find(|candidate| candidate.id == *id)
    }
}

/// Explicit selection of exactly one [`SuggestionCandidate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    id: SuggestionId,
}

impl Selection {
    /// Explicitly select a single suggestion by its [`SuggestionId`].
    #[must_use]
    pub fn exact(id: SuggestionId) -> Self {
        Self { id }
    }

    /// The selected [`SuggestionId`].
    #[must_use]
    pub fn id(&self) -> &SuggestionId {
        &self.id
    }
}

/// Reviewable diff preview for one selected suggestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuggestionPreview {
    suggestion_id: SuggestionId,
    source: SourceIdentity,
    rule: String,
    unified_diff: String,
    proposed_sha256: [u8; 32],
    proposed_bytes: Vec<u8>,
}

impl SuggestionPreview {
    /// Selected suggestion identifier.
    #[must_use]
    pub fn suggestion_id(&self) -> &SuggestionId {
        &self.suggestion_id
    }

    /// Captured source identity before the edit.
    #[must_use]
    pub fn source(&self) -> &SourceIdentity {
        &self.source
    }

    /// Originating diagnostic rule code.
    #[must_use]
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// Unified diff showing the proposed replacement.
    #[must_use]
    pub fn diff(&self) -> &str {
        &self.unified_diff
    }

    /// Lowercase hex SHA-256 digest of the proposed post-edit bytes.
    #[must_use]
    pub fn proposed_sha256_hex(&self) -> String {
        sha256::to_hex(&self.proposed_sha256)
    }
}

/// Policy controlling disposable staging and Cargo validation limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationPolicy {
    origin: Option<SuggestionOrigin>,
    offline: bool,
    cargo_jobs: Option<usize>,
    incremental: bool,
    stage_parent_dir: Option<PathBuf>,
    target_dir: Option<PathBuf>,
    extra_cargo_args: Vec<String>,
}

impl Default for ValidationPolicy {
    fn default() -> Self {
        Self {
            origin: None,
            offline: false,
            cargo_jobs: Some(1),
            incremental: false,
            stage_parent_dir: None,
            target_dir: None,
            extra_cargo_args: Vec::new(),
        }
    }
}

impl ValidationPolicy {
    /// Create a default policy (`jobs = 1`, `incremental = false`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the Cargo subcommand origin (`check` or `clippy`).
    #[must_use]
    pub fn with_origin(mut self, origin: SuggestionOrigin) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Pass `--offline` to Cargo invocations.
    #[must_use]
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// Set the `-j` / `CARGO_BUILD_JOBS` concurrency cap.
    #[must_use]
    pub fn with_cargo_jobs(mut self, jobs: Option<usize>) -> Self {
        self.cargo_jobs = jobs;
        self
    }

    /// Set whether Cargo incremental compilation is enabled (default `false`).
    #[must_use]
    pub fn with_incremental(mut self, incremental: bool) -> Self {
        self.incremental = incremental;
        self
    }

    /// Set the parent directory where exclusive disposable staging copies are created.
    #[must_use]
    pub fn with_stage_parent_dir(mut self, dir: PathBuf) -> Self {
        self.stage_parent_dir = Some(dir);
        self
    }

    /// Set an explicit exclusive `CARGO_TARGET_DIR` for Cargo capture or validation.
    #[must_use]
    pub fn with_target_dir(mut self, dir: PathBuf) -> Self {
        self.target_dir = Some(dir);
        self
    }

    /// Append extra arguments passed to Cargo (for example, `--lib`).
    #[must_use]
    pub fn with_extra_cargo_arg(mut self, arg: impl Into<String>) -> Self {
        self.extra_cargo_args.push(arg.into());
        self
    }
}

/// Verified outcome of an atomic suggestion replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyOutcome {
    suggestion_id: SuggestionId,
    path: PathBuf,
    previous_sha256: [u8; 32],
    applied_sha256: [u8; 32],
    validation_invocation: String,
    diff: String,
}

impl ApplyOutcome {
    /// Applied suggestion identifier.
    #[must_use]
    pub fn suggestion_id(&self) -> &SuggestionId {
        &self.suggestion_id
    }

    /// Workspace-relative path of the atomically replaced source file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Hex SHA-256 digest of the source before replacement.
    #[must_use]
    pub fn previous_sha256_hex(&self) -> String {
        sha256::to_hex(&self.previous_sha256)
    }

    /// Hex SHA-256 digest of the source after replacement.
    #[must_use]
    pub fn applied_sha256_hex(&self) -> String {
        sha256::to_hex(&self.applied_sha256)
    }

    /// Exact Cargo validation invocation that succeeded on the disposable staging copy.
    #[must_use]
    pub fn validation_invocation(&self) -> &str {
        &self.validation_invocation
    }

    /// Unified diff that was validated and atomically applied.
    #[must_use]
    pub fn diff(&self) -> &str {
        &self.diff
    }
}

/// Typed failure modes for suggestion capture, preview, validation, and atomic swap.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuggestionError {
    MalformedDiagnostic(String),
    UnsupportedConfigRepair {
        path: PathBuf,
    },
    UnauthorizedSource {
        path: PathBuf,
        reason: String,
    },
    NotMachineApplicable {
        rule: String,
        applicability: String,
    },
    AmbiguousSuggestion {
        rule: String,
        reason: String,
    },
    ConflictingRanges {
        path: PathBuf,
        reason: String,
    },
    SelectionNotFound {
        id: SuggestionId,
    },
    /// Target source file content diverged from capture (`expected_sha256` and `actual_sha256`
    /// hold 64-character lowercase hexadecimal SHA-256 digests exclusively).
    SourceChanged {
        path: PathBuf,
        expected_sha256: String,
        actual_sha256: String,
    },
    /// Target source file already matches the post-suggestion bytes (`sha256` holds the
    /// 64-character lowercase hexadecimal SHA-256 digest exclusively).
    AlreadyApplied {
        path: PathBuf,
        sha256: String,
    },
    ValidationInterrupted {
        reason: String,
    },
    ValidationFailed {
        reason: String,
    },
    /// Filesystem, lock, unsupported-exchange, or post-swap recovery outcome (`message` records
    /// the recovery state, and `path` holds `Some(...)` only when a target or preserved file path
    /// is positively verified, or `None` when recovery could not be proven).
    Io {
        path: Option<PathBuf>,
        message: String,
    },
}

impl fmt::Display for SuggestionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedDiagnostic(detail) => write!(f, "malformed diagnostic: {detail}"),
            Self::UnsupportedConfigRepair { path } => {
                write!(
                    f,
                    "configuration and non-Rust repairs are excluded: {}",
                    path.display()
                )
            }
            Self::UnauthorizedSource { path, reason } => {
                write!(f, "unauthorized source `{}`: {reason}", path.display())
            }
            Self::NotMachineApplicable {
                rule,
                applicability,
            } => write!(
                f,
                "suggestion for `{rule}` is not MachineApplicable (got `{applicability}`)"
            ),
            Self::AmbiguousSuggestion { rule, reason } => {
                write!(f, "ambiguous suggestion for `{rule}`: {reason}")
            }
            Self::ConflictingRanges { path, reason } => {
                write!(
                    f,
                    "conflicting byte ranges in `{}`: {reason}",
                    path.display()
                )
            }
            Self::SelectionNotFound { id } => {
                write!(f, "selected suggestion `{id}` was not found in catalog")
            }
            Self::SourceChanged {
                path,
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "source `{}` changed since capture (expected {expected_sha256}, found {actual_sha256})",
                path.display()
            ),
            Self::AlreadyApplied { path, sha256 } => {
                write!(
                    f,
                    "suggestion already applied to `{}` (digest {sha256})",
                    path.display()
                )
            }
            Self::ValidationInterrupted { reason } => {
                write!(f, "staged validation interrupted: {reason}")
            }
            Self::ValidationFailed { reason } => write!(f, "staged validation failed: {reason}"),
            Self::Io {
                path: Some(path),
                message,
            } => write!(f, "I/O error on `{}`: {message}", path.display()),
            Self::Io {
                path: None,
                message,
            } => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for SuggestionError {}

/// OS Cargo runner enforcing `CARGO_INCREMENTAL` and `CARGO_BUILD_JOBS` limits.
#[derive(Clone, Debug)]
pub struct ScopedCargoRunner {
    cargo_jobs: Option<usize>,
    incremental: bool,
}

impl ScopedCargoRunner {
    /// Construct a runner honoring the Cargo resource limits in `policy`.
    #[must_use]
    pub fn from_policy(policy: &ValidationPolicy) -> Self {
        Self {
            cargo_jobs: policy.cargo_jobs,
            incremental: policy.incremental,
        }
    }
}

impl CommandRunner for ScopedCargoRunner {
    fn run(&self, dir: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput> {
        let mut command = Command::new(program);
        command.args(args).current_dir(dir).stdin(Stdio::null());
        if !self.incremental {
            command.env("CARGO_INCREMENTAL", "0");
        }
        if let Some(jobs) = self.cargo_jobs {
            command.env("CARGO_BUILD_JOBS", jobs.to_string());
        }
        let output = command.output()?;
        Ok(ToolOutput {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Parse an external stable Cargo `--message-format=json` stream against a pre-captured
/// [`SourceSnapshot`] under `root`.
///
/// Requiring `snapshot` prevents recomputing source identity from already-altered files
/// (even when modified outside the diagnostic span with identical byte length).
///
/// # Errors
/// Returns [`SuggestionError::MalformedDiagnostic`] if the JSON stream itself is syntactically
/// invalid. Per-diagnostic policy refusals (ambiguity, overlaps, non-`MachineApplicable`,
/// config repairs, unauthorized paths, changed source) are recorded in
/// [`SuggestionCatalog::rejected`].
pub fn parse_suggestions(
    root: &Path,
    snapshot: &SourceSnapshot,
    json_stream: &str,
) -> Result<SuggestionCatalog, SuggestionError> {
    parse::parse_suggestion_stream(root, json_stream, snapshot, false, None, None)
}

/// Run Cargo with `--message-format=json` in `root` using [`ScopedCargoRunner`] and capture
/// valid `MachineApplicable` suggestions.
///
/// # Errors
/// Returns [`SuggestionError`] if the Cargo process fails to spawn or emits malformed JSON.
pub fn capture(
    root: &Path,
    policy: &ValidationPolicy,
) -> Result<SuggestionCatalog, SuggestionError> {
    let runner = ScopedCargoRunner::from_policy(policy);
    capture_with_runner(root, policy, &runner)
}

/// Run Cargo with `--message-format=json` in `root` via a custom [`CommandRunner`] and capture
/// valid `MachineApplicable` suggestions.
///
/// # Errors
/// Returns [`SuggestionError`] if the runner fails or emits malformed JSON.
pub fn capture_with_runner(
    root: &Path,
    policy: &ValidationPolicy,
    runner: &dyn CommandRunner,
) -> Result<SuggestionCatalog, SuggestionError> {
    let pre_cargo_snapshot = SourceSnapshot::capture(root)?;
    let origin = policy.origin.unwrap_or(SuggestionOrigin::Rustc);
    let args = build_cargo_args(
        root,
        origin,
        policy,
        policy.target_dir.as_deref(),
        CargoArgsSource::Capture,
    )?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = runner.run(root, "cargo", &arg_refs).map_err(|error| {
        SuggestionError::ValidationInterrupted {
            reason: format!(
                "could not run `cargo {}`: {error}",
                origin.cargo_subcommand()
            ),
        }
    })?;
    if output.status.is_none() {
        return Err(SuggestionError::ValidationInterrupted {
            reason: "capture command was terminated by a signal".to_owned(),
        });
    }
    parse::parse_suggestion_stream(
        root,
        &output.stdout,
        &pre_cargo_snapshot,
        true,
        Some(origin),
        Some(&policy.extra_cargo_args),
    )
}

/// Build a reviewable unified diff preview for one [`SuggestionCandidate`] without modifying disk.
///
/// # Errors
/// Returns [`SuggestionError::AlreadyApplied`] if the source already matches the post-edit bytes,
/// [`SuggestionError::SourceChanged`] if the source was modified since capture, or authorization /
/// range conflict errors.
pub fn preview(
    root: &Path,
    candidate: &SuggestionCandidate,
) -> Result<SuggestionPreview, SuggestionError> {
    let (rel_path, abs_path) =
        apply::authorize_source_path(root, &candidate.source.path.to_string_lossy())?;
    let current_bytes = fs::read(&abs_path).map_err(|error| SuggestionError::Io {
        path: Some(rel_path.clone()),
        message: format!("could not read source for preview: {error}"),
    })?;
    let current_hash = sha256::digest(&current_bytes);

    let current_text = String::from_utf8(current_bytes).map_err(|_| SuggestionError::Io {
        path: Some(rel_path.clone()),
        message: "source file is not valid UTF-8".to_owned(),
    })?;

    if current_hash != candidate.source.sha256 {
        if current_hash == candidate.proposed_sha256 {
            return Err(SuggestionError::AlreadyApplied {
                path: rel_path,
                sha256: sha256::to_hex(&current_hash),
            });
        }
        return Err(SuggestionError::SourceChanged {
            path: rel_path,
            expected_sha256: sha256::to_hex(&candidate.source.sha256),
            actual_sha256: sha256::to_hex(&current_hash),
        });
    }

    let proposed_bytes =
        apply::apply_replacements(&current_text, &candidate.replacements, &rel_path)?;
    let proposed_sha256 = sha256::digest(&proposed_bytes);
    let proposed_text = String::from_utf8(proposed_bytes.clone()).map_err(|_| {
        SuggestionError::ConflictingRanges {
            path: rel_path.clone(),
            reason: "replacement produced invalid UTF-8".to_owned(),
        }
    })?;
    let unified_diff = apply::render_unified_diff(&rel_path, &current_text, &proposed_text);

    Ok(SuggestionPreview {
        suggestion_id: candidate.id.clone(),
        source: candidate.source.clone(),
        rule: candidate.rule.clone(),
        unified_diff,
        proposed_sha256,
        proposed_bytes,
    })
}

/// Preview, stage in a disposable copy, revalidate the originating rule, and atomically
/// replace the unchanged authorized source for one explicitly selected suggestion.
///
/// # Concurrency & Platform Boundaries
/// Replacement holds a non-blocking advisory lock (`File::try_lock`), performs kernel atomic
/// two-path exchange (`renamex_np(RENAME_SWAP)` on macOS, `renameat2(RENAME_EXCHANGE)` on Linux),
/// verifies the installed proposal on disk, and re-verifies path/descriptor identity, link count
/// (`nlink == 1`), fingerprint, and full SHA-256 bytes of the displaced original immediately
/// before unlinking it (failing closed on platforms or filesystems without supported atomic
/// exchange, such as Windows). Because OS locks are advisory and `ruvek` avoids process-wide
/// kernel leases or signal handlers (`SIGIO`), late writes issued strictly after that final
/// pre-unlink check via an external non-cooperating writable file descriptor opened before the
/// swap are outside user-space advisory-lock guarantees and are not claimed as prevented.
///
/// # Errors
/// Refuses the edit and preserves the source on any selection, authorization, conflict,
/// stale-source, interruption, validation, or unsupported-exchange failure. Pre-swap content
/// mismatches return [`SuggestionError::SourceChanged`] or [`SuggestionError::AlreadyApplied`]
/// with hexadecimal SHA-256 digests only; post-swap rollback and preservation outcomes return
/// [`SuggestionError::Io`] separating the recovery state (`message`) from any positively verified
/// recoverable path (`path: Some(...)`, or `path: None` when recovery is unverified).
pub fn apply_selected(
    root: &Path,
    catalog: &SuggestionCatalog,
    selection: &Selection,
    policy: &ValidationPolicy,
) -> Result<ApplyOutcome, SuggestionError> {
    let runner = ScopedCargoRunner::from_policy(policy);
    apply_selected_with_runner(root, catalog, selection, policy, &runner)
}

/// Same as [`apply_selected`], using a custom [`CommandRunner`] for deterministic testing.
///
/// # Errors
/// Refuses the edit and preserves the source on any selection, authorization, conflict,
/// stale-source, interruption, or validation failure.
pub fn apply_selected_with_runner(
    root: &Path,
    catalog: &SuggestionCatalog,
    selection: &Selection,
    policy: &ValidationPolicy,
    runner: &dyn CommandRunner,
) -> Result<ApplyOutcome, SuggestionError> {
    let candidate =
        catalog
            .find(&selection.id)
            .ok_or_else(|| SuggestionError::SelectionNotFound {
                id: selection.id.clone(),
            })?;

    if let Some(requested_origin) = policy.origin
        && requested_origin != candidate.origin
    {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "policy origin `{}` does not match originating tool `{}` for rule `{}`",
                requested_origin.cargo_subcommand(),
                candidate.origin.cargo_subcommand(),
                candidate.rule
            ),
        });
    }

    let Some(expected_target) = candidate.target.as_ref() else {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing staged validation for `{}` because originating Cargo target is undetermined",
                candidate.rule
            ),
        });
    };
    if expected_target.src_rel_path.is_none() {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing staged validation for target `{}` ({}) because originating `target.src_path` is undetermined",
                expected_target.name,
                expected_target.kinds.join("+")
            ),
        });
    }

    let preview_result = preview(root, candidate)?;
    let proposed_text = String::from_utf8(preview_result.proposed_bytes.clone()).map_err(|_| {
        SuggestionError::ConflictingRanges {
            path: candidate.source.path.clone(),
            reason: "proposed edit is not valid UTF-8".to_owned(),
        }
    })?;

    let staging = stage::create_staging_copy(
        root,
        policy.stage_parent_dir.as_deref(),
        &candidate.source.path,
        &preview_result.proposed_bytes,
    )?;

    let stage_target = policy
        .target_dir
        .clone()
        .unwrap_or_else(|| staging.default_target_dir());
    let args_source = match candidate.capture_cargo_args.as_deref() {
        Some(captured_extra_args) => CargoArgsSource::CapturedRun {
            captured_extra_args,
            target: candidate.target.as_ref(),
        },
        None => CargoArgsSource::ExternalStream {
            target: candidate.target.as_ref(),
        },
    };
    let args = build_cargo_args(
        staging.path(),
        candidate.origin,
        policy,
        Some(stage_target.as_path()),
        args_source,
    )?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let invocation_display = format!("cargo {}", arg_refs.join(" "));

    let output = runner
        .run(staging.path(), "cargo", &arg_refs)
        .map_err(|error| SuggestionError::ValidationInterrupted {
            reason: format!("could not run staged validation `{invocation_display}`: {error}"),
        })?;

    parse::verify_validation_output(staging.path(), candidate, &proposed_text, &output)?;

    // Re-authorize and re-read the staged candidate file after Cargo exits so any modification
    // inside staging during compilation is caught and refused, proving that the exact bytes
    // validated in staging are the bytes installed on disk.
    let (staged_rel, staged_abs) =
        apply::authorize_source_path(staging.path(), &candidate.source.path.to_string_lossy())?;
    let staged_after_bytes = fs::read(&staged_abs).map_err(|error| SuggestionError::Io {
        path: Some(staged_rel.clone()),
        message: format!("could not re-read staged source after Cargo validation: {error}"),
    })?;
    let staged_after_sha256 = sha256::digest(&staged_after_bytes);
    if staged_after_sha256 != preview_result.proposed_sha256
        || staged_after_bytes != preview_result.proposed_bytes
    {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "staged source `{}` diverged from validated proposal during Cargo execution (expected {}, found {})",
                staged_rel.display(),
                sha256::to_hex(&preview_result.proposed_sha256),
                sha256::to_hex(&staged_after_sha256)
            ),
        });
    }

    // Re-authorize and atomically replace only if the live file stays locked and
    // byte-identical through temp write, sync, pre-commit check, and post-swap verification.
    let (rel_path, abs_path) =
        apply::authorize_source_path(root, &candidate.source.path.to_string_lossy())?;
    apply::atomic_replace_if_unchanged(
        &abs_path,
        &rel_path,
        &candidate.source.sha256,
        &staged_after_sha256,
        &staged_after_bytes,
    )?;

    Ok(ApplyOutcome {
        suggestion_id: candidate.id.clone(),
        path: rel_path,
        previous_sha256: candidate.source.sha256,
        applied_sha256: preview_result.proposed_sha256,
        validation_invocation: invocation_display,
        diff: preview_result.unified_diff,
    })
}

enum CargoArgsSource<'a> {
    /// Initial `capture` run: `policy.extra_cargo_args` defines the invocation verbatim.
    Capture,
    /// Staged validation for an externally parsed JSON stream (`parse_suggestions`),
    /// where the original Cargo CLI arguments were not observed by Ruvek.
    ExternalStream {
        target: Option<&'a SuggestionTarget>,
    },
    /// Staged validation for a candidate captured via `capture` / `capture_with_runner`
    /// with known original Cargo CLI arguments (even when empty, representing the
    /// default `dev` profile and default crate scope).
    CapturedRun {
        captured_extra_args: &'a [String],
        target: Option<&'a SuggestionTarget>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PartitionedCargoArgs {
    pre_passthrough: Vec<String>,
    scope_units: Vec<Vec<String>>,
    operational_units: Vec<Vec<String>>,
    passthrough: Vec<String>,
}

fn is_mutating_or_disallowed_cargo_flag(arg: &str) -> Option<&'static str> {
    if arg == "--fix"
        || arg.starts_with("--fix=")
        || matches!(
            arg,
            "--allow-dirty"
                | "--allow-staged"
                | "--allow-no-vcs"
                | "--broken-code"
                | "--edition"
                | "--edition-idioms"
        )
    {
        return Some(
            "suggestion capture and validation are strictly read-only (`--fix` and source-mutating flags are refused)",
        );
    }
    if arg == "-C"
        || arg.starts_with("-C")
        || arg == "--directory"
        || arg.starts_with("--directory=")
    {
        return Some(
            "directory-switching Cargo flags are refused so execution stays within the workspace or validation copy",
        );
    }
    if arg == "--lockfile-path" || arg.starts_with("--lockfile-path=") {
        return Some("external `--lockfile-path` selection is refused");
    }
    if arg == "--out-dir"
        || arg.starts_with("--out-dir=")
        || arg == "--artifact-dir"
        || arg.starts_with("--artifact-dir=")
        || arg == "--target-dir"
        || arg.starts_with("--target-dir=")
    {
        return Some("output and target directory overrides in extra Cargo arguments are refused");
    }
    if arg == "--config"
        || arg.starts_with("--config=")
        || arg == "-Z"
        || arg.starts_with("-Z")
        || arg == "--message-format"
        || arg.starts_with("--message-format=")
    {
        return Some(
            "configuration, unstable, and message-format overrides in extra Cargo arguments are refused",
        );
    }
    None
}

fn validate_contained_manifest_path(
    active_root: &Path,
    raw_manifest: &str,
) -> Result<(), SuggestionError> {
    if raw_manifest.is_empty() || raw_manifest.contains('\0') {
        return Err(SuggestionError::ValidationFailed {
            reason: "refusing empty or invalid `--manifest-path`".to_owned(),
        });
    }
    let rel = Path::new(raw_manifest);
    if rel.is_absolute() || rel.has_root() {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing `--manifest-path {raw_manifest}`: absolute manifest paths can select a manifest outside the validation copy"
            ),
        });
    }

    let mut normal_parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => normal_parts.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!(
                        "refusing `--manifest-path {raw_manifest}`: manifest path must stay inside the validation copy"
                    ),
                });
            }
        }
    }

    if normal_parts.is_empty()
        || rel.file_name().and_then(|name| name.to_str()) != Some("Cargo.toml")
    {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing `--manifest-path {raw_manifest}`: expected a relative `Cargo.toml` inside the workspace"
            ),
        });
    }

    let canonical_root = fs::canonicalize(active_root).map_err(|error| SuggestionError::Io {
        path: Some(active_root.to_path_buf()),
        message: format!("could not resolve active workspace root for manifest check: {error}"),
    })?;

    let mut current = canonical_root.clone();
    for part in normal_parts {
        current.push(part);
        let meta = fs::symlink_metadata(&current).map_err(|error| {
            SuggestionError::ValidationFailed {
                reason: format!(
                    "refusing `--manifest-path {raw_manifest}`: manifest does not exist inside workspace or validation copy ({error})"
                ),
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SuggestionError::ValidationFailed {
                reason: format!(
                    "refusing `--manifest-path {raw_manifest}`: symbolic links are not permitted along manifest path"
                ),
            });
        }
    }

    let final_meta =
        fs::symlink_metadata(&current).map_err(|error| SuggestionError::ValidationFailed {
            reason: format!(
                "refusing `--manifest-path {raw_manifest}`: could not inspect manifest ({error})"
            ),
        })?;
    if !final_meta.file_type().is_file() {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing `--manifest-path {raw_manifest}`: target is not a regular `Cargo.toml` file"
            ),
        });
    }
    let canonical_manifest = fs::canonicalize(&current).map_err(|error| {
        SuggestionError::ValidationFailed {
            reason: format!(
                "refusing `--manifest-path {raw_manifest}`: could not canonicalize manifest ({error})"
            ),
        }
    })?;
    if !canonical_manifest.starts_with(&canonical_root) {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing `--manifest-path {raw_manifest}`: resolved manifest escapes workspace or validation copy"
            ),
        });
    }
    Ok(())
}

fn scope_flag_takes_value(arg: &str) -> bool {
    matches!(
        arg,
        "--profile"
            | "--features"
            | "-F"
            | "-p"
            | "--package"
            | "--exclude"
            | "--bin"
            | "--test"
            | "--example"
            | "--bench"
            | "--target"
            | "--manifest-path"
    )
}

fn is_standalone_scope_flag(arg: &str) -> Result<bool, SuggestionError> {
    if matches!(
        arg,
        "--release"
            | "-r"
            | "--no-default-features"
            | "--all-features"
            | "--workspace"
            | "--all"
            | "--lib"
            | "--bins"
            | "--tests"
            | "--examples"
            | "--benches"
            | "--all-targets"
    ) {
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--features=") {
        if val.starts_with('-') {
            return Err(SuggestionError::ValidationFailed {
                reason: format!("invalid feature value in `{arg}`"),
            });
        }
        return Ok(true);
    }
    for prefix in [
        "--profile=",
        "--package=",
        "--exclude=",
        "--bin=",
        "--test=",
        "--example=",
        "--bench=",
        "--target=",
    ] {
        if let Some(val) = arg.strip_prefix(prefix) {
            if val.is_empty() || val.starts_with('-') {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!("missing or invalid value in Cargo scope argument `{arg}`"),
                });
            }
            return Ok(true);
        }
    }
    for short_prefix in ["-F", "-p"] {
        if let Some(val) = arg.strip_prefix(short_prefix)
            && !val.is_empty()
        {
            if val.starts_with('-') {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!("invalid value in Cargo scope argument `{arg}`"),
                });
            }
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_standalone_operational_flag(arg: &str) -> Result<bool, SuggestionError> {
    if matches!(
        arg,
        "--locked"
            | "--frozen"
            | "--offline"
            | "--quiet"
            | "-q"
            | "--verbose"
            | "-v"
            | "-vv"
            | "--keep-going"
            | "--no-deps"
            | "--future-incompat-report"
    ) {
        return Ok(true);
    }
    if let Some(color) = arg.strip_prefix("--color=") {
        if matches!(color, "auto" | "always" | "never") {
            return Ok(true);
        }
        return Err(SuggestionError::ValidationFailed {
            reason: format!("unsupported `--color` value in `{arg}`"),
        });
    }
    Ok(false)
}

fn require_flag_value(
    args: &[String],
    idx: usize,
    allow_empty: bool,
) -> Result<&str, SuggestionError> {
    let flag = &args[idx];
    let Some(next) = args.get(idx + 1) else {
        return Err(SuggestionError::ValidationFailed {
            reason: format!("Cargo argument `{flag}` is missing its value"),
        });
    };
    if next == "--" || next.starts_with('-') || (!allow_empty && next.is_empty()) {
        return Err(SuggestionError::ValidationFailed {
            reason: format!("Cargo argument `{flag}` has invalid value `{next}`"),
        });
    }
    Ok(next.as_str())
}

fn validate_passthrough_args(passthrough_tail: &[String]) -> Result<(), SuggestionError> {
    let mut idx = 1usize; // index 0 is `"--"`
    while idx < passthrough_tail.len() {
        let arg = &passthrough_tail[idx];
        if let Some(why) = is_mutating_or_disallowed_cargo_flag(arg) {
            return Err(SuggestionError::ValidationFailed {
                reason: format!("refusing passthrough argument `{arg}`: {why}"),
            });
        }
        if matches!(
            arg.as_str(),
            "-W" | "--warn"
                | "-A"
                | "--allow"
                | "-D"
                | "--deny"
                | "-F"
                | "--forbid"
                | "--cap-lints"
                | "--cfg"
                | "--check-cfg"
        ) {
            let Some(val) = passthrough_tail.get(idx + 1) else {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!("passthrough flag `{arg}` is missing its value"),
                });
            };
            if val.is_empty() || val.starts_with('-') {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!("passthrough flag `{arg}` has invalid value `{val}`"),
                });
            }
            idx += 2;
            continue;
        }
        let inline_ok = [
            "--warn=",
            "--allow=",
            "--deny=",
            "--forbid=",
            "--cap-lints=",
            "--cfg=",
            "--check-cfg=",
        ]
        .iter()
        .any(|prefix| {
            arg.strip_prefix(prefix)
                .is_some_and(|val| !val.is_empty() && !val.starts_with('-'))
        }) || ["-W", "-A", "-D", "-F"].iter().any(|short| {
            arg.strip_prefix(short)
                .is_some_and(|val| !val.is_empty() && !val.starts_with('-'))
        });
        if !inline_ok {
            return Err(SuggestionError::ValidationFailed {
                reason: format!(
                    "refusing non-read-only or unsupported passthrough argument `{arg}`"
                ),
            });
        }
        idx += 1;
    }
    Ok(())
}

fn validate_and_partition_cargo_args(
    active_root: &Path,
    args: &[String],
) -> Result<PartitionedCargoArgs, SuggestionError> {
    let mut pre_passthrough = Vec::new();
    let mut scope_units = Vec::new();
    let mut operational_units = Vec::new();
    let mut passthrough = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--" {
            validate_passthrough_args(&args[idx..])?;
            passthrough.extend_from_slice(&args[idx..]);
            break;
        }
        if let Some(why) = is_mutating_or_disallowed_cargo_flag(arg) {
            return Err(SuggestionError::ValidationFailed {
                reason: format!("refusing Cargo argument `{arg}`: {why}"),
            });
        }
        if let Some(raw_manifest) = arg.strip_prefix("--manifest-path=") {
            validate_contained_manifest_path(active_root, raw_manifest)?;
            let unit = vec![arg.clone()];
            idx += 1;
            pre_passthrough.extend(unit.iter().cloned());
            scope_units.push(unit);
        } else if scope_flag_takes_value(arg) {
            let allow_empty = matches!(arg.as_str(), "--features" | "-F");
            let val = require_flag_value(args, idx, allow_empty)?;
            if arg == "--manifest-path" {
                validate_contained_manifest_path(active_root, val)?;
            }
            let unit = args[idx..=idx + 1].to_vec();
            idx += 2;
            pre_passthrough.extend(unit.iter().cloned());
            scope_units.push(unit);
        } else if is_standalone_scope_flag(arg)? {
            let unit = vec![arg.clone()];
            idx += 1;
            pre_passthrough.extend(unit.iter().cloned());
            scope_units.push(unit);
        } else if arg == "--color" {
            let val = require_flag_value(args, idx, false)?;
            if !matches!(val, "auto" | "always" | "never") {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!("unsupported `--color` value `{val}`"),
                });
            }
            let unit = args[idx..=idx + 1].to_vec();
            idx += 2;
            pre_passthrough.extend(unit.iter().cloned());
            operational_units.push(unit);
        } else if is_standalone_operational_flag(arg)? {
            let unit = vec![arg.clone()];
            idx += 1;
            pre_passthrough.extend(unit.iter().cloned());
            operational_units.push(unit);
        } else {
            return Err(SuggestionError::ValidationFailed {
                reason: format!("refusing unsupported or non-read-only Cargo argument `{arg}`"),
            });
        }
    }

    Ok(PartitionedCargoArgs {
        pre_passthrough,
        scope_units,
        operational_units,
        passthrough,
    })
}

fn has_explicit_target_selector(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            matches!(
                arg.as_str(),
                "--lib"
                    | "--bin"
                    | "--bins"
                    | "--test"
                    | "--tests"
                    | "--example"
                    | "--examples"
                    | "--bench"
                    | "--benches"
                    | "--all-targets"
            ) || arg.starts_with("--bin=")
                || arg.starts_with("--test=")
                || arg.starts_with("--example=")
                || arg.starts_with("--bench=")
        })
}

fn build_cargo_args(
    active_root: &Path,
    origin: SuggestionOrigin,
    policy: &ValidationPolicy,
    target_dir: Option<&Path>,
    source: CargoArgsSource<'_>,
) -> Result<Vec<String>, SuggestionError> {
    let mut args = vec![
        origin.cargo_subcommand().to_owned(),
        "--message-format=json".to_owned(),
    ];
    if let Some(dir) = target_dir {
        args.push("--target-dir".to_owned());
        args.push(dir.to_string_lossy().into_owned());
    }
    if let Some(jobs) = policy.cargo_jobs {
        args.push("-j".to_owned());
        args.push(jobs.to_string());
    }
    if policy.offline {
        args.push("--offline".to_owned());
    }

    let requested = validate_and_partition_cargo_args(active_root, &policy.extra_cargo_args)?;

    let (target, effective_extra) = match source {
        CargoArgsSource::Capture => {
            let mut full = requested.pre_passthrough;
            full.extend(requested.passthrough);
            (None, full)
        }
        CargoArgsSource::ExternalStream { target } => {
            let mut full = requested.pre_passthrough;
            full.extend(requested.passthrough);
            (target, full)
        }
        CargoArgsSource::CapturedRun {
            captured_extra_args,
            target,
        } => {
            let captured = validate_and_partition_cargo_args(active_root, captured_extra_args)?;

            let policy_sets_scope =
                !requested.scope_units.is_empty() || !requested.passthrough.is_empty();
            if policy_sets_scope
                && (requested.scope_units != captured.scope_units
                    || requested.passthrough != captured.passthrough)
            {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!(
                        "validation policy compilation scope ({:?}, passthrough {:?}) conflicts with captured scope ({:?}, passthrough {:?})",
                        requested.scope_units,
                        requested.passthrough,
                        captured.scope_units,
                        captured.passthrough
                    ),
                });
            }

            // Preserve captured profile, target/feature scope, and repeated flag pairs verbatim,
            // appending only distinct non-scope operational flags before any `--` passthrough.
            let mut merged = captured.pre_passthrough;
            let mut seen_ops = captured.operational_units;
            for unit in requested.operational_units {
                if !seen_ops.contains(&unit) {
                    merged.extend(unit.iter().cloned());
                    seen_ops.push(unit);
                }
            }
            merged.extend(captured.passthrough);
            (target, merged)
        }
    };

    if let Some(target) = target
        && !has_explicit_target_selector(&effective_extra)
    {
        args.extend(target.cargo_selector_args());
    }
    args.extend(effective_extra);
    Ok(args)
}

#[cfg(test)]
mod tests;
