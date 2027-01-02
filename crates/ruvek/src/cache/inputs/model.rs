// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Portable, privacy-preserving input model separating declared and observed
//! reads per process, environment names, absences, tool settings, and effects.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::build::process::{ContainmentMode, ProcessPolicy};
use crate::cache::completion::{BoundProcessOutcome, InvocationId, TargetId};

use super::capture::InputError;
use super::digest::{Framer, InputDigest};
use super::settled_stat::{FileStat, Settle};

const ENV_VALUE_DOMAIN: &str = "ruvek-cache-env-value-v1";
const TOOL_SETTINGS_DOMAIN: &str = "ruvek-cache-tool-settings-v1";
const EFFECT_SUBJECT_DOMAIN: &str = "ruvek-cache-effect-subject-v1";

/// Checkout-relative, normalized logical path using forward slashes.
///
/// Never stores an absolute checkout root or host-specific path prefix, keeping
/// portable identities identical across equivalent checkouts.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativePath(String);

impl RelativePath {
    /// Validates and normalizes `path` as a checkout-relative logical path.
    ///
    /// Rejects empty paths, absolute paths, Windows prefixes, and parent (`..`)
    /// traversals.
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Option<Self> {
        let mut segments = Vec::new();
        for component in path.as_ref().components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => {
                    let text = part.to_str()?;
                    if text.is_empty() || text.contains('\0') {
                        return None;
                    }
                    segments.push(text);
                }
                Component::RootDir | Component::Prefix(_) | Component::ParentDir => return None,
            }
        }
        if segments.is_empty() {
            return None;
        }
        Some(Self(segments.join("/")))
    }

    /// Normalized forward-slash relative path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Converts back to a platform [`PathBuf`] relative to a checkout root.
    #[must_use]
    pub fn to_path_buf(&self) -> PathBuf {
        let mut buf = PathBuf::new();
        for segment in self.0.split('/') {
            buf.push(segment);
        }
        buf
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelativePath({:?})", self.0)
    }
}

/// What part of a tracked path determines whether it changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PathKind {
    /// Regular file whose content bytes decide; local stat only accelerates.
    File,
    /// File whose portable metadata (size and permission mode) decides.
    Metadata,
    /// Immediate and one-level-deep directory entry names.
    Listing,
    /// Recursive directory tree content digest (including empty directories).
    Tree,
}

impl PathKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Metadata => "metadata",
            Self::Listing => "listing",
            Self::Tree => "tree",
        }
    }
}

/// Portable presence and fingerprint state of a tracked path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathPresence {
    /// Path existed at capture time.
    Present {
        content_digest: InputDigest,
        mode: u32,
        size: u64,
    },
    /// Path did not exist at capture time; creating it invalidates the cache.
    Absent,
}

/// Local-only filesystem stat acceleration metadata.
///
/// Kept outside portable identities so equivalent checkouts on different paths,
/// disks, or timestamps still share an identical portable key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalFileMeta {
    stat: FileStat,
    settle: Settle,
}

impl LocalFileMeta {
    /// Creates local acceleration metadata from `stat` and `settle`.
    #[must_use]
    pub const fn new(stat: FileStat, settle: Settle) -> Self {
        Self { stat, settle }
    }

    /// Recorded local filesystem metadata.
    #[must_use]
    pub const fn stat(&self) -> FileStat {
        self.stat
    }

    /// Whether the recorded content digest can use the local stat fast path.
    #[must_use]
    pub const fn settle(&self) -> Settle {
        self.settle
    }
}

/// One tracked workspace path input (either declared or observed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedPath {
    path: RelativePath,
    kind: PathKind,
    presence: PathPresence,
    local_meta: Option<LocalFileMeta>,
}

impl TrackedPath {
    /// Constructs a tracked path record.
    #[must_use]
    pub const fn new(
        path: RelativePath,
        kind: PathKind,
        presence: PathPresence,
        local_meta: Option<LocalFileMeta>,
    ) -> Self {
        Self {
            path,
            kind,
            presence,
            local_meta,
        }
    }

    /// Checkout-relative path.
    #[must_use]
    pub fn path(&self) -> &RelativePath {
        &self.path
    }

    /// Comparison kind for this path.
    #[must_use]
    pub const fn kind(&self) -> PathKind {
        self.kind
    }

    /// Portable presence and content fingerprint.
    #[must_use]
    pub const fn presence(&self) -> PathPresence {
        self.presence
    }

    /// Local-only stat metadata for optional fast-path revalidation.
    #[must_use]
    pub const fn local_meta(&self) -> Option<LocalFileMeta> {
        self.local_meta
    }

    /// Returns a copy with local stat metadata stripped (portable view).
    #[must_use]
    pub fn without_local_meta(&self) -> Self {
        Self {
            path: self.path.clone(),
            kind: self.kind,
            presence: self.presence,
            local_meta: None,
        }
    }

    /// Returns a copy with replaced local-only acceleration metadata.
    ///
    /// Portable presence and content digest remain unchanged.
    #[must_use]
    pub fn with_local_meta(&self, local_meta: Option<LocalFileMeta>) -> Self {
        Self {
            path: self.path.clone(),
            kind: self.kind,
            presence: self.presence,
            local_meta,
        }
    }
}

/// Privacy-preserving fingerprint of an environment variable's state.
///
/// Distinguishes absent, empty (`""`), and non-empty values using a
/// domain-separated SHA-256 digest bound to the variable name, and never stores
/// or displays the raw variable value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvValueFingerprint(EnvStateInner);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum EnvStateInner {
    Absent,
    Empty,
    Present(InputDigest),
}

impl EnvValueFingerprint {
    /// Constructs a fingerprint from an optional OS environment value.
    #[must_use]
    pub fn from_os(name: &str, value: Option<&OsStr>) -> Self {
        match value {
            None => Self(EnvStateInner::Absent),
            Some(v) if v.is_empty() => Self(EnvStateInner::Empty),
            Some(v) => {
                let normalized = normalize_env_name(name);
                let mut framer = Framer::new(ENV_VALUE_DOMAIN);
                framer
                    .text("name", &normalized)
                    .bytes("value", v.as_encoded_bytes());
                Self(EnvStateInner::Present(framer.finish()))
            }
        }
    }

    /// Convenience constructor for UTF-8 optional values.
    #[must_use]
    pub fn from_str_opt(name: &str, value: Option<&str>) -> Self {
        Self::from_os(name, value.map(OsStr::new))
    }

    /// Captures the current process environment state for `name`.
    #[must_use]
    pub fn capture_current(name: &str) -> Self {
        let current = std::env::var_os(name);
        Self::from_os(name, current.as_deref())
    }

    /// Whether the variable was unset / absent.
    #[must_use]
    pub const fn is_absent(self) -> bool {
        matches!(self.0, EnvStateInner::Absent)
    }

    /// Whether the variable was present with an empty value (`""`).
    #[must_use]
    pub const fn is_empty(self) -> bool {
        matches!(self.0, EnvStateInner::Empty)
    }

    /// Whether the variable was present with a non-empty value.
    #[must_use]
    pub const fn is_present(self) -> bool {
        matches!(self.0, EnvStateInner::Present(_))
    }

    /// Digest of the non-empty value, if present.
    #[must_use]
    pub const fn digest(self) -> Option<InputDigest> {
        match self.0 {
            EnvStateInner::Present(digest) => Some(digest),
            EnvStateInner::Absent | EnvStateInner::Empty => None,
        }
    }

    /// Redacted state label (`"absent"`, `"empty"`, or `"present"`).
    #[must_use]
    pub const fn state_label(self) -> &'static str {
        match self.0 {
            EnvStateInner::Absent => "absent",
            EnvStateInner::Empty => "empty",
            EnvStateInner::Present(_) => "present",
        }
    }

    pub(crate) fn hash_into(self, framer: &mut Framer) {
        match self.0 {
            EnvStateInner::Absent => {
                framer.text("env_state", "absent");
            }
            EnvStateInner::Empty => {
                framer.text("env_state", "empty");
            }
            EnvStateInner::Present(digest) => {
                framer
                    .text("env_state", "present")
                    .digest("env_digest", digest);
            }
        }
    }
}

impl fmt::Display for EnvValueFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            EnvStateInner::Absent => f.write_str("absent"),
            EnvStateInner::Empty => f.write_str("empty"),
            EnvStateInner::Present(digest) => write!(f, "present(sha256:{})", digest.short_hex()),
        }
    }
}

impl fmt::Debug for EnvValueFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnvValueFingerprint({self})")
    }
}

/// Normalizes an environment variable name for cross-platform consistency.
#[must_use]
pub fn normalize_env_name(name: &str) -> String {
    if cfg!(windows) {
        name.to_ascii_uppercase()
    } else {
        name.to_owned()
    }
}

/// Terminal color policy distinguishing conditional color from forced color.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ColorMode {
    /// Emits ANSI color conditionally unless `NO_COLOR` is set and non-empty.
    Conditional,
    /// Forces ANSI color regardless of `NO_COLOR`.
    Forced,
    /// Disables ANSI color regardless of `NO_COLOR`.
    Never,
}

impl ColorMode {
    /// Whether ANSI color sequences are enabled given the `NO_COLOR` variable
    /// state.
    ///
    /// Per the `NO_COLOR` convention, only a present non-empty `NO_COLOR`
    /// disables conditional color; forced color ignores `NO_COLOR`.
    #[must_use]
    pub const fn effective_color_enabled(self, no_color: EnvValueFingerprint) -> bool {
        match self {
            Self::Forced => true,
            Self::Never => false,
            Self::Conditional => !no_color.is_present(),
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Conditional => "conditional",
            Self::Forced => "forced",
            Self::Never => "never",
        }
    }
}

/// Relevant tool and harness settings fingerprinted separately from checkout
/// paths.
///
/// [`fmt::Debug`] is redacted and never prints raw `flags`, `extra` values, or
/// raw `toolchain` strings that could contain private paths or secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolSettings {
    toolchain: String,
    target_triple: String,
    profile: String,
    flags: Vec<String>,
    color_mode: ColorMode,
    process_policy: ProcessPolicy,
    extra: BTreeMap<String, String>,
}

impl fmt::Debug for ToolSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolSettings")
            .field("target_triple", &self.target_triple)
            .field("profile", &self.profile)
            .field("color_mode", &self.color_mode)
            .field("containment", &self.process_policy.containment())
            .field("flag_count", &self.flags.len())
            .field("extra_keys", &self.extra.keys().collect::<Vec<_>>())
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

impl ToolSettings {
    /// Creates tool settings for `toolchain`, `target_triple`, and `profile`.
    #[must_use]
    pub fn new(
        toolchain: impl Into<String>,
        target_triple: impl Into<String>,
        profile: impl Into<String>,
    ) -> Self {
        Self {
            toolchain: toolchain.into(),
            target_triple: target_triple.into(),
            profile: profile.into(),
            flags: Vec::new(),
            color_mode: ColorMode::Conditional,
            process_policy: ProcessPolicy::new(),
            extra: BTreeMap::new(),
        }
    }

    /// Adds compiler or harness flags in order.
    #[must_use]
    pub fn with_flags<I, S>(mut self, flags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.flags = flags.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the terminal color policy (`Conditional`, `Forced`, or `Never`).
    #[must_use]
    pub const fn with_color_mode(mut self, mode: ColorMode) -> Self {
        self.color_mode = mode;
        self
    }

    /// Sets the supervised process execution policy bound to these tool
    /// settings.
    #[must_use]
    pub const fn with_process_policy(mut self, policy: ProcessPolicy) -> Self {
        self.process_policy = policy;
        self
    }

    /// Adds a named tool setting.
    #[must_use]
    pub fn with_setting(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra.insert(key.into(), value.into());
        self
    }

    /// Toolchain identifier string.
    #[must_use]
    pub fn toolchain(&self) -> &str {
        &self.toolchain
    }

    /// Target triple string.
    #[must_use]
    pub fn target_triple(&self) -> &str {
        &self.target_triple
    }

    /// Build profile name.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Ordered compiler/harness flags.
    #[must_use]
    pub fn flags(&self) -> &[String] {
        &self.flags
    }

    /// Terminal color mode.
    #[must_use]
    pub const fn color_mode(&self) -> ColorMode {
        self.color_mode
    }

    /// Supervised process execution policy bound to these tool settings.
    #[must_use]
    pub const fn process_policy(&self) -> &ProcessPolicy {
        &self.process_policy
    }

    /// Extra named tool settings.
    #[must_use]
    pub fn extra(&self) -> &BTreeMap<String, String> {
        &self.extra
    }

    /// Computes the portable SHA-256 fingerprint of these tool settings and
    /// their bound process supervision policy.
    #[must_use]
    pub fn fingerprint(&self) -> InputDigest {
        let mut framer = Framer::new(TOOL_SETTINGS_DOMAIN);
        framer
            .text("toolchain", &self.toolchain)
            .text("target_triple", &self.target_triple)
            .text("profile", &self.profile)
            .text("color_mode", self.color_mode.label())
            .number("flag_count", self.flags.len() as u64);
        for flag in &self.flags {
            framer.text("flag", flag);
        }
        hash_process_policy(&mut framer, &self.process_policy);
        framer.number("extra_count", self.extra.len() as u64);
        for (key, value) in &self.extra {
            framer.text("extra_key", key).text("extra_val", value);
        }
        framer.finish()
    }
}

fn hash_process_policy(framer: &mut Framer, policy: &ProcessPolicy) {
    hash_optional_duration(framer, "policy_total_deadline", policy.total_deadline());
    hash_optional_duration(framer, "policy_idle_deadline", policy.idle_deadline());
    hash_duration(framer, "policy_grace_period", policy.grace_period());
    hash_duration(framer, "policy_reap_grace", policy.reap_grace());
    framer
        .number("policy_max_stdout_bytes", policy.max_stdout_bytes() as u64)
        .number("policy_max_stderr_bytes", policy.max_stderr_bytes() as u64)
        .text(
            "policy_containment",
            containment_label(policy.containment()),
        )
        .number(
            "policy_allow_breakaway",
            u64::from(policy.allow_breakaway()),
        );
}

fn hash_optional_duration(framer: &mut Framer, tag: &str, value: Option<Duration>) {
    match value {
        None => {
            framer.text(tag, "none");
        }
        Some(duration) => {
            framer.text(tag, "some");
            hash_duration(framer, tag, duration);
        }
    }
}

fn hash_duration(framer: &mut Framer, tag: &str, duration: Duration) {
    framer
        .number(tag, duration.as_secs())
        .number(tag, u64::from(duration.subsec_nanos()));
}

const fn containment_label(mode: ContainmentMode) -> &'static str {
    match mode {
        ContainmentMode::Isolated => "isolated",
        ContainmentMode::Uncontained => "uncontained",
    }
}

/// Closed classification of unknown side effects that make a run uncacheable.
///
/// Uses fixed enum variants instead of free-form strings so diagnostics and
/// debug output never expose private paths or secret values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum UnknownEffectKind {
    /// Network socket or remote endpoint access.
    Network,
    /// Non-deterministic wall-clock or timer dependency.
    Clock,
    /// Untracked filesystem access outside the workspace.
    ExternalFilesystem,
    /// Unattributed child process or IPC interaction.
    UnattributedProcess,
    /// Any other unclassified side effect.
    Other,
}

impl UnknownEffectKind {
    /// Stable lowercase identifier for this unknown effect category.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Clock => "clock",
            Self::ExternalFilesystem => "external_filesystem",
            Self::UnattributedProcess => "unattributed_process",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for UnknownEffectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Classification of a process effect observed during execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EffectKind {
    /// Tracked read of a declared workspace path.
    DeclaredRead,
    /// Tracked read of an observed workspace path.
    ObservedRead,
    /// Tracked read of a named environment variable.
    ObservedEnv,
    /// Unknown or untracked effect that makes the run uncacheable.
    Unknown(UnknownEffectKind),
}

impl EffectKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DeclaredRead => "declared_read",
            Self::ObservedRead => "observed_read",
            Self::ObservedEnv => "observed_env",
            Self::Unknown(kind) => kind.label(),
        }
    }
}

/// An effect observed during a process execution.
///
/// [`fmt::Debug`] redacts the raw subject tag to a domain-separated digest so
/// free-form tags never leak through debug formatting or error messages.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservedEffect {
    kind: EffectKind,
    subject_tag: String,
    subject_digest: InputDigest,
}

impl fmt::Debug for ObservedEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedEffect")
            .field("kind", &self.kind)
            .field("subject_digest", &self.subject_digest)
            .finish()
    }
}

impl ObservedEffect {
    /// Creates a tracked effect record.
    #[must_use]
    pub fn new(kind: EffectKind, subject_tag: impl Into<String>) -> Self {
        let subject_tag = subject_tag.into();
        let subject_digest = hash_effect_subject(kind, &subject_tag);
        Self {
            kind,
            subject_tag,
            subject_digest,
        }
    }

    /// Creates an unknown effect that causes caching to fail closed.
    #[must_use]
    pub fn unknown(kind: UnknownEffectKind, subject_tag: impl Into<String>) -> Self {
        Self::new(EffectKind::Unknown(kind), subject_tag)
    }

    /// Effect classification.
    #[must_use]
    pub const fn kind(&self) -> EffectKind {
        self.kind
    }

    /// Redacted digest of the effect subject tag.
    #[must_use]
    pub const fn subject_digest(&self) -> InputDigest {
        self.subject_digest
    }

    pub(crate) fn subject_tag(&self) -> &str {
        &self.subject_tag
    }

    /// Whether this effect is unknown and therefore uncacheable.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self.kind, EffectKind::Unknown(_))
    }
}

fn hash_effect_subject(kind: EffectKind, subject_tag: &str) -> InputDigest {
    let mut framer = Framer::new(EFFECT_SUBJECT_DOMAIN);
    framer
        .text("kind", kind.label())
        .text("subject", subject_tag);
    framer.finish()
}

/// Immutable execution binding tying captured inputs to a specific supervised
/// [`BoundProcessOutcome`] and the pre-spawn [`ToolSettings`] (including
/// [`ColorMode`] and [`ProcessPolicy`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionBinding {
    invocation: InvocationId,
    run_id: u64,
    succeeded: bool,
    tool: ToolSettings,
}

impl ExecutionBinding {
    pub(crate) fn from_bound(bound: &BoundProcessOutcome, tool: ToolSettings) -> Self {
        Self {
            invocation: bound.invocation().clone(),
            run_id: bound.run_id(),
            succeeded: bound.outcome().is_success(),
            tool,
        }
    }

    /// Invocation identity bound at execution time.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Monotonic execution `run_id` from [`BoundProcessOutcome`].
    #[must_use]
    pub const fn run_id(&self) -> u64 {
        self.run_id
    }

    /// Whether the bound supervised process succeeded.
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        self.succeeded
    }

    /// Tool settings and process supervision policy bound before spawning the
    /// child process.
    #[must_use]
    pub fn tool(&self) -> &ToolSettings {
        &self.tool
    }
}

/// Immutable per-process input capture produced atomically by
/// [`super::run_tracked_target`].
///
/// Holds the private [`ExecutionBinding`] separately from the read-only
/// [`ProcessInputRecord`] view and exposes no public mutators, so cloning
/// [`Self::record`] yields an unbound lookup record that can never be mutated
/// and reinserted for certification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedProcessInputs {
    binding: ExecutionBinding,
    record: ProcessInputRecord,
}

impl CapturedProcessInputs {
    pub(crate) fn new(binding: ExecutionBinding, record: ProcessInputRecord) -> Self {
        Self { binding, record }
    }

    /// Underlying read-only [`ProcessInputRecord`] (unbound; cloning it never
    /// carries an [`ExecutionBinding`]).
    #[must_use]
    pub fn record(&self) -> &ProcessInputRecord {
        &self.record
    }

    /// Execution binding captured at run time.
    #[must_use]
    pub fn binding(&self) -> &ExecutionBinding {
        &self.binding
    }

    pub(crate) fn into_parts(self) -> (ExecutionBinding, ProcessInputRecord) {
        (self.binding, self.record)
    }
}

/// Per-process separation of declared and observed path/environment reads and
/// observed effects (unbound lookup / inspection record).
#[derive(Clone, PartialEq, Eq)]
pub struct ProcessInputRecord {
    process: TargetId,
    declared_paths: BTreeMap<RelativePath, TrackedPath>,
    observed_paths: BTreeMap<RelativePath, TrackedPath>,
    declared_env: BTreeMap<String, EnvValueFingerprint>,
    observed_env: BTreeMap<String, EnvValueFingerprint>,
    effects: Vec<ObservedEffect>,
    terminal_color_mode: Option<ColorMode>,
}

impl fmt::Debug for ProcessInputRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessInputRecord")
            .field("process", &self.process)
            .field("declared_paths", &self.declared_paths.len())
            .field("observed_paths", &self.observed_paths.len())
            .field("declared_env", &self.declared_env)
            .field("observed_env", &self.observed_env)
            .field("effects", &self.effects)
            .field("terminal_color_mode", &self.terminal_color_mode)
            .finish()
    }
}

impl ProcessInputRecord {
    /// Creates an unbound input record for cache lookup comparisons
    /// ([`super::evaluate_cache`]).
    ///
    /// Unbound records cannot be certified into an [`super::InputReceipt`].
    #[must_use]
    pub fn for_lookup(process: TargetId) -> Self {
        Self {
            process,
            declared_paths: BTreeMap::new(),
            observed_paths: BTreeMap::new(),
            declared_env: BTreeMap::new(),
            observed_env: BTreeMap::new(),
            effects: Vec::new(),
            terminal_color_mode: None,
        }
    }

    /// Process target identity.
    #[must_use]
    pub fn process(&self) -> &TargetId {
        &self.process
    }

    /// Records a declared workspace path read (present or absent).
    ///
    /// If the same path was already recorded with [`PathKind::File`] and a
    /// consistent [`PathKind::Metadata`] record follows, the stronger content
    /// fingerprint is preserved. Conflicting kinds or presence values are
    /// rejected with [`InputError::ConflictingPathRecord`].
    ///
    /// # Errors
    /// Returns [`InputError::ConflictingPathRecord`] on incompatible duplicate
    /// recordings for the same path.
    pub fn record_declared_path(&mut self, tracked: TrackedPath) -> Result<(), InputError> {
        insert_tracked_path(&mut self.declared_paths, tracked)
    }

    /// Records an observed workspace path read (present or absent).
    ///
    /// Preserves [`PathKind::File`] content fingerprints if a consistent
    /// [`PathKind::Metadata`] record follows, and rejects conflicting records.
    ///
    /// # Errors
    /// Returns [`InputError::ConflictingPathRecord`] on incompatible duplicate
    /// recordings for the same path.
    pub fn record_observed_path(&mut self, tracked: TrackedPath) -> Result<(), InputError> {
        insert_tracked_path(&mut self.observed_paths, tracked)
    }

    /// Records a declared environment variable name and its privacy-safe
    /// fingerprint.
    ///
    /// # Errors
    /// Returns [`InputError::ConflictingEnvRecord`] if the same variable was
    /// already recorded with a different fingerprint.
    pub fn record_declared_env(
        &mut self,
        name: &str,
        fingerprint: EnvValueFingerprint,
    ) -> Result<(), InputError> {
        insert_env_fingerprint(&mut self.declared_env, name, fingerprint)
    }

    /// Records an observed environment variable name and its privacy-safe
    /// fingerprint.
    ///
    /// # Errors
    /// Returns [`InputError::ConflictingEnvRecord`] if the same variable was
    /// already recorded with a different fingerprint.
    pub fn record_observed_env(
        &mut self,
        name: &str,
        fingerprint: EnvValueFingerprint,
    ) -> Result<(), InputError> {
        insert_env_fingerprint(&mut self.observed_env, name, fingerprint)
    }

    /// Records terminal `NO_COLOR` observation according to `color_mode`.
    ///
    /// Callers always supply the captured `NO_COLOR` fingerprint without
    /// manually omitting the variable:
    /// - Under [`ColorMode::Conditional`], `NO_COLOR` affects terminal output
    ///   bytes and is recorded as an observed environment input and effect.
    /// - Under [`ColorMode::Forced`] or [`ColorMode::Never`], `NO_COLOR` does
    ///   not alter terminal color output, so it is not recorded as a
    ///   color-invalidating input.
    ///
    /// # Errors
    /// Returns [`InputError::PolicyMismatch`] if called with conflicting
    /// [`ColorMode`]s on the same record, or
    /// [`InputError::ConflictingEnvRecord`] if `NO_COLOR` was already recorded
    /// with a different fingerprint.
    pub fn record_terminal_color_env(
        &mut self,
        color_mode: ColorMode,
        no_color: EnvValueFingerprint,
    ) -> Result<(), InputError> {
        if let Some(existing_mode) = self.terminal_color_mode
            && existing_mode != color_mode
        {
            return Err(InputError::PolicyMismatch);
        }
        self.terminal_color_mode = Some(color_mode);
        if color_mode == ColorMode::Conditional {
            self.record_observed_env("NO_COLOR", no_color)?;
            self.record_effect(ObservedEffect::new(EffectKind::ObservedEnv, "NO_COLOR"));
        }
        Ok(())
    }

    pub(crate) const fn terminal_color_mode(&self) -> Option<ColorMode> {
        self.terminal_color_mode
    }

    /// Records an observed process effect.
    pub fn record_effect(&mut self, effect: ObservedEffect) {
        self.effects.push(effect);
    }

    /// Declared workspace paths keyed by normalized checkout-relative path.
    #[must_use]
    pub fn declared_paths(&self) -> &BTreeMap<RelativePath, TrackedPath> {
        &self.declared_paths
    }

    /// Observed workspace paths keyed by normalized checkout-relative path.
    #[must_use]
    pub fn observed_paths(&self) -> &BTreeMap<RelativePath, TrackedPath> {
        &self.observed_paths
    }

    /// Declared environment variable names mapped to redacted fingerprints.
    #[must_use]
    pub fn declared_env(&self) -> &BTreeMap<String, EnvValueFingerprint> {
        &self.declared_env
    }

    /// Observed environment variable names mapped to redacted fingerprints.
    #[must_use]
    pub fn observed_env(&self) -> &BTreeMap<String, EnvValueFingerprint> {
        &self.observed_env
    }

    /// Effects recorded for this process.
    #[must_use]
    pub fn effects(&self) -> &[ObservedEffect] {
        &self.effects
    }

    /// First unknown effect recorded for this process, if any.
    #[must_use]
    pub fn first_unknown_effect(&self) -> Option<&ObservedEffect> {
        self.effects.iter().find(|effect| effect.is_unknown())
    }
}

fn insert_env_fingerprint(
    map: &mut BTreeMap<String, EnvValueFingerprint>,
    name: &str,
    fingerprint: EnvValueFingerprint,
) -> Result<(), InputError> {
    let normalized = normalize_env_name(name);
    match map.get(&normalized) {
        None => {
            map.insert(normalized, fingerprint);
            Ok(())
        }
        Some(existing) if *existing == fingerprint => Ok(()),
        Some(_) => Err(InputError::ConflictingEnvRecord { name: normalized }),
    }
}

fn insert_tracked_path(
    map: &mut BTreeMap<RelativePath, TrackedPath>,
    incoming: TrackedPath,
) -> Result<(), InputError> {
    let key = incoming.path().clone();
    let Some(existing) = map.get(&key) else {
        map.insert(key, incoming);
        return Ok(());
    };

    if existing.kind() == incoming.kind() {
        if existing.presence() == incoming.presence() {
            if existing.local_meta().is_none() && incoming.local_meta().is_some() {
                map.insert(key, incoming);
            }
            return Ok(());
        }
        return Err(InputError::ConflictingPathRecord { path: key });
    }

    match (existing.kind(), incoming.kind()) {
        (PathKind::File, PathKind::Metadata)
            if file_and_metadata_consistent(existing.presence(), incoming.presence()) =>
        {
            Ok(())
        }
        (PathKind::Metadata, PathKind::File)
            if file_and_metadata_consistent(incoming.presence(), existing.presence()) =>
        {
            map.insert(key, incoming);
            Ok(())
        }
        _ => Err(InputError::ConflictingPathRecord { path: key }),
    }
}

fn file_and_metadata_consistent(file: PathPresence, metadata: PathPresence) -> bool {
    match (file, metadata) {
        (PathPresence::Absent, PathPresence::Absent) => true,
        (
            PathPresence::Present {
                mode: file_mode,
                size: file_size,
                ..
            },
            PathPresence::Present {
                mode: meta_mode,
                size: meta_size,
                ..
            },
        ) => file_mode == meta_mode && file_size == meta_size,
        _ => false,
    }
}
