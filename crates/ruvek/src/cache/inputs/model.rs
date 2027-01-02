// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Portable, privacy-preserving input model separating declared and observed
//! reads per process, environment names, absences, tool settings, and effects.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::cache::completion::TargetId;

use super::digest::{Framer, InputDigest};
use super::settled_stat::{FileStat, Settle};

const ENV_VALUE_DOMAIN: &str = "ruvek-cache-env-value-v1";
const TOOL_SETTINGS_DOMAIN: &str = "ruvek-cache-tool-settings-v1";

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
    /// Recursive directory tree content digest.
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolSettings {
    toolchain: String,
    target_triple: String,
    profile: String,
    flags: Vec<String>,
    color_mode: ColorMode,
    extra: BTreeMap<String, String>,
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

    /// Extra named tool settings.
    #[must_use]
    pub fn extra(&self) -> &BTreeMap<String, String> {
        &self.extra
    }

    /// Computes the portable SHA-256 fingerprint of these tool settings.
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
        framer.number("extra_count", self.extra.len() as u64);
        for (key, value) in &self.extra {
            framer.text("extra_key", key).text("extra_val", value);
        }
        framer.finish()
    }
}

/// Classification of a process effect observed during execution.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EffectKind {
    /// Tracked read of a declared workspace path.
    DeclaredRead,
    /// Tracked read of an observed workspace path.
    ObservedRead,
    /// Tracked read of a named environment variable.
    ObservedEnv,
    /// Unknown or untracked effect that makes the run uncacheable.
    Unknown { category: String },
}

/// An effect observed during a process execution.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservedEffect {
    kind: EffectKind,
    subject_tag: String,
}

impl ObservedEffect {
    /// Creates a tracked effect record.
    #[must_use]
    pub fn new(kind: EffectKind, subject_tag: impl Into<String>) -> Self {
        Self {
            kind,
            subject_tag: subject_tag.into(),
        }
    }

    /// Creates an unknown effect that causes caching to fail closed.
    #[must_use]
    pub fn unknown(category: impl Into<String>, subject_tag: impl Into<String>) -> Self {
        Self {
            kind: EffectKind::Unknown {
                category: category.into(),
            },
            subject_tag: subject_tag.into(),
        }
    }

    /// Effect classification.
    #[must_use]
    pub fn kind(&self) -> &EffectKind {
        &self.kind
    }

    /// Sanitized subject tag (never raw values or private host paths).
    #[must_use]
    pub fn subject_tag(&self) -> &str {
        &self.subject_tag
    }

    /// Whether this effect is unknown and therefore uncacheable.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self.kind, EffectKind::Unknown { .. })
    }
}

/// Per-process separation of declared and observed path/environment reads and
/// observed effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInputRecord {
    process: TargetId,
    declared_paths: BTreeMap<RelativePath, TrackedPath>,
    observed_paths: BTreeMap<RelativePath, TrackedPath>,
    declared_env: BTreeMap<String, EnvValueFingerprint>,
    observed_env: BTreeMap<String, EnvValueFingerprint>,
    effects: Vec<ObservedEffect>,
}

impl ProcessInputRecord {
    /// Creates an empty input record for `process`.
    #[must_use]
    pub fn new(process: TargetId) -> Self {
        Self {
            process,
            declared_paths: BTreeMap::new(),
            observed_paths: BTreeMap::new(),
            declared_env: BTreeMap::new(),
            observed_env: BTreeMap::new(),
            effects: Vec::new(),
        }
    }

    /// Process target identity.
    #[must_use]
    pub fn process(&self) -> &TargetId {
        &self.process
    }

    /// Records a declared workspace path read (present or absent).
    pub fn record_declared_path(&mut self, tracked: TrackedPath) {
        let key = tracked.path().clone();
        self.declared_paths.insert(key, tracked);
    }

    /// Records an observed workspace path read (present or absent).
    pub fn record_observed_path(&mut self, tracked: TrackedPath) {
        let key = tracked.path().clone();
        self.observed_paths.insert(key, tracked);
    }

    /// Records a declared environment variable name and its privacy-safe
    /// fingerprint.
    pub fn record_declared_env(&mut self, name: &str, fingerprint: EnvValueFingerprint) {
        self.declared_env
            .insert(normalize_env_name(name), fingerprint);
    }

    /// Records an observed environment variable name and its privacy-safe
    /// fingerprint.
    pub fn record_observed_env(&mut self, name: &str, fingerprint: EnvValueFingerprint) {
        self.observed_env
            .insert(normalize_env_name(name), fingerprint);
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
