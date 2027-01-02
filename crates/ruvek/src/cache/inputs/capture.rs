// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Workspace-contained path capture, symlink escape guard, execution-bound
//! tracked process runner, and settled-stat / content revalidation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::Path;
use std::process::Command;

use crate::build::process::{CancellationToken, ProcessPolicy};
use crate::cache::completion::{BoundProcessOutcome, InvocationId, TargetId, run_bound_target};

use super::digest::{Framer, InputDigest, digest_reader};
use super::model::{
    CapturedProcessInputs, ColorMode, EffectKind, EnvValueFingerprint, ExecutionBinding,
    LocalFileMeta, ObservedEffect, PathKind, PathPresence, ProcessInputRecord, RelativePath,
    TrackedPath, normalize_env_name,
};
use super::settled_stat::{Scan, Settle, mode_of, stat_of};

const METADATA_DOMAIN: &str = "ruvek-cache-path-meta-v1";
const LISTING_DOMAIN: &str = "ruvek-cache-path-listing-v1";
const TREE_DOMAIN: &str = "ruvek-cache-path-tree-v1";

/// Error returned while capturing or validating workspace inputs.
#[derive(Debug)]
#[non_exhaustive]
pub enum InputError {
    /// Path was not a valid checkout-relative path.
    InvalidRelativePath,
    /// A symlink within the checkout escaped the checkout root.
    SymlinkEscape { path: RelativePath },
    /// Path existed with an unsupported filesystem entry type.
    UnsupportedFileType { path: RelativePath, kind: PathKind },
    /// Conflicting path kind or presence recorded for the same path.
    ConflictingPathRecord { path: RelativePath },
    /// Conflicting environment fingerprint recorded for the same variable name.
    ConflictingEnvRecord { name: String },
    /// Duplicate process record with conflicting contents or effects.
    DuplicateProcessRecord { target: TargetId },
    /// Attempted to mutate a sealed, execution-bound input snapshot.
    SealedSnapshot,
    /// A tracked declared or observed path changed while the child process was
    /// running (including a previously absent file created during execution).
    InputMutatedDuringRun { path: RelativePath },
    /// Filesystem I/O failure while reading or inspecting a tracked path.
    Io {
        path: RelativePath,
        source: io::Error,
    },
    /// Process supervision I/O failure while running a tracked target.
    ProcessIo { source: io::Error },
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRelativePath => {
                f.write_str("input path must be a normalized checkout-relative path")
            }
            Self::SymlinkEscape { path } => {
                write!(
                    f,
                    "input path '{path}' escapes the checkout root via symlink"
                )
            }
            Self::UnsupportedFileType { path, kind } => {
                write!(
                    f,
                    "input path '{path}' has unsupported file type for kind '{}'",
                    kind.label()
                )
            }
            Self::ConflictingPathRecord { path } => {
                write!(f, "conflicting path kind or presence recorded for '{path}'")
            }
            Self::ConflictingEnvRecord { name } => {
                write!(
                    f,
                    "conflicting environment fingerprint recorded for '{name}'"
                )
            }
            Self::DuplicateProcessRecord { target } => {
                write!(
                    f,
                    "duplicate conflicting input record for process '{target}'"
                )
            }
            Self::SealedSnapshot => {
                f.write_str("cannot insert unbound process records into a sealed captured snapshot")
            }
            Self::InputMutatedDuringRun { path } => {
                write!(
                    f,
                    "tracked input path '{path}' changed during process execution"
                )
            }
            Self::Io { path, source } => {
                write!(f, "I/O error while reading input path '{path}': {source}")
            }
            Self::ProcessIo { source } => {
                write!(f, "I/O error while running tracked target: {source}")
            }
        }
    }
}

impl std::error::Error for InputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::ProcessIo { source } => Some(source),
            Self::InvalidRelativePath
            | Self::SymlinkEscape { .. }
            | Self::UnsupportedFileType { .. }
            | Self::ConflictingPathRecord { .. }
            | Self::ConflictingEnvRecord { .. }
            | Self::DuplicateProcessRecord { .. }
            | Self::SealedSnapshot
            | Self::InputMutatedDuringRun { .. } => None,
        }
    }
}

/// Strategy for revalidating recorded file inputs against a checkout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationMode {
    /// Always re-hash file bytes (never skip hashing via stat metadata).
    #[default]
    ContentAlways,
    /// Skip re-hashing only when local `FileStat` matches identically and
    /// `Settle` is proven settled on the current host boot.
    SettledStatAccelerated,
}

/// Declarative input-capture specification passed to [`run_tracked_target`].
///
/// Guarantees that the child process executes with the exact environment
/// variables that are fingerprinted into the resulting immutable
/// [`CapturedProcessInputs`].
#[derive(Clone)]
pub struct TrackedRunSpec {
    declared_paths: Vec<(RelativePath, PathKind)>,
    observed_paths: Vec<(RelativePath, PathKind)>,
    declared_env: BTreeMap<String, Option<OsString>>,
    observed_env: BTreeMap<String, Option<OsString>>,
    color_mode: ColorMode,
    no_color: Option<Option<OsString>>,
    scan: Option<Scan>,
    extra_effects: Vec<ObservedEffect>,
}

impl fmt::Debug for TrackedRunSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackedRunSpec")
            .field("declared_paths", &self.declared_paths.len())
            .field("observed_paths", &self.observed_paths.len())
            .field(
                "declared_env_keys",
                &self.declared_env.keys().collect::<Vec<_>>(),
            )
            .field(
                "observed_env_keys",
                &self.observed_env.keys().collect::<Vec<_>>(),
            )
            .field("color_mode", &self.color_mode)
            .field("extra_effects", &self.extra_effects)
            .finish()
    }
}

impl TrackedRunSpec {
    /// Creates an empty tracked run specification for `color_mode`.
    #[must_use]
    pub fn new(color_mode: ColorMode) -> Self {
        Self {
            declared_paths: Vec::new(),
            observed_paths: Vec::new(),
            declared_env: BTreeMap::new(),
            observed_env: BTreeMap::new(),
            color_mode,
            no_color: None,
            scan: None,
            extra_effects: Vec::new(),
        }
    }

    /// Declares a workspace path to capture before running the child process.
    #[must_use]
    pub fn with_declared_path(mut self, path: RelativePath, kind: PathKind) -> Self {
        self.declared_paths.push((path, kind));
        self
    }

    /// Declares an observed workspace path to capture after running the child.
    #[must_use]
    pub fn with_observed_path(mut self, path: RelativePath, kind: PathKind) -> Self {
        self.observed_paths.push((path, kind));
        self
    }

    /// Sets a declared environment variable value (`None` removes it on the
    /// child `Command`) and fingerprints it.
    #[must_use]
    pub fn with_declared_env(
        mut self,
        name: impl Into<String>,
        value: Option<impl Into<OsString>>,
    ) -> Self {
        self.declared_env.insert(name.into(), value.map(Into::into));
        self
    }

    /// Sets an observed environment variable value (`None` removes it on the
    /// child `Command`) and fingerprints it.
    #[must_use]
    pub fn with_observed_env(
        mut self,
        name: impl Into<String>,
        value: Option<impl Into<OsString>>,
    ) -> Self {
        self.observed_env.insert(name.into(), value.map(Into::into));
        self
    }

    /// Sets the child's `NO_COLOR` variable (`None` removes it) and records it
    /// according to `color_mode` without manual omission.
    #[must_use]
    pub fn with_no_color(mut self, value: Option<impl Into<OsString>>) -> Self {
        self.no_color = Some(value.map(Into::into));
        self
    }

    /// Sets an optional [`Scan`] anchor for local settled-stat classification.
    #[must_use]
    pub const fn with_scan(mut self, scan: Scan) -> Self {
        self.scan = Some(scan);
        self
    }

    /// Appends an additional observed effect (for example an unknown effect).
    #[must_use]
    pub fn with_effect(mut self, effect: ObservedEffect) -> Self {
        self.extra_effects.push(effect);
        self
    }
}

/// Runs `command` through [`run_bound_target`] while atomically applying and
/// capturing all declared/observed paths, environment fingerprints, and effects
/// into an immutable [`CapturedProcessInputs`] bound to the resulting
/// [`BoundProcessOutcome::run_id`].
///
/// # Errors
/// Returns [`InputError`] if path capture, symlink containment, duplicate
/// input recording, or process supervision fails.
pub fn run_tracked_target(
    invocation: InvocationId,
    target: TargetId,
    checkout_root: &Path,
    spec: &TrackedRunSpec,
    mut command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<(BoundProcessOutcome, CapturedProcessInputs), InputError> {
    let scan = spec.scan.as_ref();

    // 1. Unify effective environment before spawn and reject conflicting definitions
    //    without overwriting a generic NO_COLOR declared/observed entry.
    let mut effective_env: BTreeMap<String, Option<OsString>> = BTreeMap::new();
    for (name, val) in &spec.declared_env {
        let key = normalize_env_name(name);
        match effective_env.get(&key) {
            None => {
                effective_env.insert(key, val.clone());
            }
            Some(existing) if existing == val => {}
            Some(_) => return Err(InputError::ConflictingEnvRecord { name: key }),
        }
    }
    for (name, val) in &spec.observed_env {
        let key = normalize_env_name(name);
        match effective_env.get(&key) {
            None => {
                effective_env.insert(key, val.clone());
            }
            Some(existing) if existing == val => {}
            Some(_) => return Err(InputError::ConflictingEnvRecord { name: key }),
        }
    }

    let no_color_key = normalize_env_name("NO_COLOR");
    let effective_no_color = match (effective_env.get(&no_color_key), &spec.no_color) {
        (Some(existing), Some(explicit)) if existing != explicit => {
            return Err(InputError::ConflictingEnvRecord { name: no_color_key });
        }
        (Some(existing), _) => existing.clone(),
        (None, Some(explicit)) => {
            effective_env.insert(no_color_key, explicit.clone());
            explicit.clone()
        }
        (None, None) => {
            let current = std::env::var_os("NO_COLOR");
            effective_env.insert(no_color_key, current.clone());
            current
        }
    };

    // 2. Capture BOTH declared and observed paths BEFORE spawning so any mutation
    //    during execution (including creating a previously absent file) is detected.
    let mut pre_declared = Vec::with_capacity(spec.declared_paths.len());
    for (rel, kind) in &spec.declared_paths {
        pre_declared.push(capture_path(checkout_root, rel.clone(), *kind, scan)?);
    }
    let mut pre_observed = Vec::with_capacity(spec.observed_paths.len());
    for (rel, kind) in &spec.observed_paths {
        pre_observed.push(capture_path(checkout_root, rel.clone(), *kind, scan)?);
    }

    // 3. Apply the single unified effective environment onto the child Command.
    for (name, val) in &effective_env {
        match val {
            Some(v) => {
                command.env(name, v);
            }
            None => {
                command.env_remove(name);
            }
        }
    }

    // 4. Execute under issue-25 process supervision.
    let bound = run_bound_target(invocation, target, command, policy, cancel)
        .map_err(|source| InputError::ProcessIo { source })?;

    // 5. Re-capture declared and observed paths after execution and fail closed
    //    if any tracked path changed during the run.
    for pre in &pre_declared {
        let post = capture_path(checkout_root, pre.path().clone(), pre.kind(), None)?;
        if post.presence() != pre.presence() {
            return Err(InputError::InputMutatedDuringRun {
                path: pre.path().clone(),
            });
        }
    }
    for pre in &pre_observed {
        let post = capture_path(checkout_root, pre.path().clone(), pre.kind(), None)?;
        if post.presence() != pre.presence() {
            return Err(InputError::InputMutatedDuringRun {
                path: pre.path().clone(),
            });
        }
    }

    // 6. Construct immutable execution-bound CapturedProcessInputs.
    let binding = ExecutionBinding::from_bound(&bound);
    let mut record = ProcessInputRecord::for_lookup(bound.target().clone());
    for tracked in pre_declared {
        let rel_str = tracked.path().as_str().to_owned();
        record.record_declared_path(tracked)?;
        record.record_effect(ObservedEffect::new(EffectKind::DeclaredRead, rel_str));
    }
    for tracked in pre_observed {
        let rel_str = tracked.path().as_str().to_owned();
        record.record_observed_path(tracked)?;
        record.record_effect(ObservedEffect::new(EffectKind::ObservedRead, rel_str));
    }
    for (name, val) in &spec.declared_env {
        record.record_declared_env(name, EnvValueFingerprint::from_os(name, val.as_deref()))?;
    }
    for (name, val) in &spec.observed_env {
        record.record_observed_env(name, EnvValueFingerprint::from_os(name, val.as_deref()))?;
        record.record_effect(ObservedEffect::new(EffectKind::ObservedEnv, name.clone()));
    }
    record.record_terminal_color_env(
        spec.color_mode,
        EnvValueFingerprint::from_os("NO_COLOR", effective_no_color.as_deref()),
    )?;
    for effect in &spec.extra_effects {
        record.record_effect(effect.clone());
    }

    Ok((bound, CapturedProcessInputs::new(binding, record)))
}

/// Result of revalidating one recorded [`TrackedPath`] against a checkout root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathValidation {
    Unchanged,
    Changed(&'static str),
    SymlinkEscape,
}

/// Captures a checkout-relative path (present or absent) without storing the
/// checkout root path in the resulting [`TrackedPath`].
///
/// # Errors
/// Returns [`InputError::SymlinkEscape`] if any component under `checkout_root`
/// is a symlink resolving outside `checkout_root`, or [`InputError::Io`] /
/// [`InputError::UnsupportedFileType`] on unreadable or incompatible entries.
pub fn capture_path(
    checkout_root: &Path,
    relative: RelativePath,
    kind: PathKind,
    scan: Option<&Scan>,
) -> Result<TrackedPath, InputError> {
    let canonical_root = fs::canonicalize(checkout_root).map_err(|source| InputError::Io {
        path: relative.clone(),
        source,
    })?;
    check_symlink_containment(&canonical_root, &relative)?;
    let full = canonical_root.join(relative.to_path_buf());
    match fs::metadata(&full) {
        Ok(meta) => {
            let (presence, local_meta) =
                capture_present(&canonical_root, &full, &relative, kind, &meta, scan)?;
            Ok(TrackedPath::new(relative, kind, presence, local_meta))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(TrackedPath::new(relative, kind, PathPresence::Absent, None))
        }
        Err(source) => Err(InputError::Io {
            path: relative,
            source,
        }),
    }
}

/// Revalidates `recorded` against `checkout_root`, returning whether it is
/// unchanged, changed (with a privacy-safe reason), or escaped via symlink.
pub(crate) fn revalidate_path(
    canonical_root: &Path,
    recorded: &TrackedPath,
    mode: ValidationMode,
) -> PathValidation {
    if check_symlink_containment(canonical_root, recorded.path()).is_err() {
        return PathValidation::SymlinkEscape;
    }
    let full = canonical_root.join(recorded.path().to_path_buf());
    match recorded.presence() {
        PathPresence::Absent => match fs::symlink_metadata(&full) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => PathValidation::Unchanged,
            Ok(_) => PathValidation::Changed("previously absent path now exists"),
            Err(_) => PathValidation::Changed("absent path could not be inspected"),
        },
        PathPresence::Present {
            content_digest,
            mode: recorded_mode,
            size: recorded_size,
        } => {
            let Ok(meta) = fs::metadata(&full) else {
                return PathValidation::Changed("recorded path is now absent or unreadable");
            };
            if mode == ValidationMode::SettledStatAccelerated
                && recorded.kind() == PathKind::File
                && let Some(local) = recorded.local_meta()
                && local.settle().can_reuse()
                && stat_of(&meta) == local.stat()
            {
                return PathValidation::Unchanged;
            }
            let Ok((current_presence, _)) = capture_present(
                canonical_root,
                &full,
                recorded.path(),
                recorded.kind(),
                &meta,
                None,
            ) else {
                return PathValidation::Changed("recorded path could not be re-read");
            };
            match current_presence {
                PathPresence::Present {
                    content_digest: cur_digest,
                    mode: cur_mode,
                    size: cur_size,
                } => {
                    if cur_digest != content_digest {
                        PathValidation::Changed("content digest changed")
                    } else if cur_size != recorded_size {
                        PathValidation::Changed("file size changed")
                    } else if cur_mode != recorded_mode {
                        PathValidation::Changed("file mode changed")
                    } else {
                        PathValidation::Unchanged
                    }
                }
                PathPresence::Absent => PathValidation::Changed("recorded path is now absent"),
            }
        }
    }
}

fn capture_present(
    canonical_root: &Path,
    full: &Path,
    relative: &RelativePath,
    kind: PathKind,
    meta: &Metadata,
    scan: Option<&Scan>,
) -> Result<(PathPresence, Option<LocalFileMeta>), InputError> {
    let stat = stat_of(meta);
    let settle = match (kind, scan) {
        (PathKind::File, Some(scan)) => scan.settle(stat),
        _ => Settle::Unsettled,
    };
    let (digest, size, mode) = match kind {
        PathKind::File => {
            if !meta.is_file() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let file = File::open(full).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let digest = digest_reader(file).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            (digest, meta.len(), mode_of(meta))
        }
        PathKind::Metadata => {
            let mut framer = Framer::new(METADATA_DOMAIN);
            framer
                .number("size", meta.len())
                .number("mode", u64::from(mode_of(meta)))
                .number("is_dir", u64::from(meta.is_dir()));
            (framer.finish(), meta.len(), mode_of(meta))
        }
        PathKind::Listing => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let digest = hash_listing(canonical_root, full, relative)?;
            (digest, 0, mode_of(meta))
        }
        PathKind::Tree => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let digest = hash_tree(canonical_root, full, relative)?;
            (digest, 0, mode_of(meta))
        }
    };
    Ok((
        PathPresence::Present {
            content_digest: digest,
            mode,
            size,
        },
        Some(LocalFileMeta::new(stat, settle)),
    ))
}

fn check_symlink_containment(
    canonical_root: &Path,
    relative: &RelativePath,
) -> Result<(), InputError> {
    let mut current = canonical_root.to_path_buf();
    for segment in relative.as_str().split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let inside = fs::canonicalize(&current)
                    .is_ok_and(|target| target.starts_with(canonical_root));
                if !inside {
                    return Err(InputError::SymlinkEscape {
                        path: relative.clone(),
                    });
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(InputError::Io {
                    path: relative.clone(),
                    source,
                });
            }
        }
    }
    Ok(())
}

fn hash_listing(
    canonical_root: &Path,
    dir: &Path,
    relative: &RelativePath,
) -> Result<InputDigest, InputError> {
    let mut entries: BTreeSet<Vec<Vec<u8>>> = BTreeSet::new();
    collect_listing_level(canonical_root, dir, relative, None, &mut entries)?;
    let mut framer = Framer::new(LISTING_DOMAIN);
    framer.number("count", entries.len() as u64);
    for segments in entries {
        framer.number("segment_count", segments.len() as u64);
        for seg in segments {
            framer.bytes("segment", &seg);
        }
    }
    Ok(framer.finish())
}

fn collect_listing_level(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    parent_name: Option<&[u8]>,
    out: &mut BTreeSet<Vec<Vec<u8>>>,
) -> Result<(), InputError> {
    let read_dir = fs::read_dir(dir).map_err(|source| InputError::Io {
        path: base_rel.clone(),
        source,
    })?;
    for entry in read_dir {
        let entry = entry.map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        let raw_name = entry.file_name().as_encoded_bytes().to_vec();
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            let inside = fs::canonicalize(&entry_path)
                .is_ok_and(|target| target.starts_with(canonical_root));
            if !inside {
                return Err(InputError::SymlinkEscape {
                    path: base_rel.clone(),
                });
            }
        }
        let key = match parent_name {
            None => vec![raw_name.clone()],
            Some(parent) => vec![parent.to_vec(), raw_name.clone()],
        };
        out.insert(key);
        if parent_name.is_none() && entry_path.is_dir() {
            collect_listing_level(canonical_root, &entry_path, base_rel, Some(&raw_name), out)?;
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum TreeEntry {
    Dir {
        segments: Vec<Vec<u8>>,
        mode: u32,
    },
    File {
        segments: Vec<Vec<u8>>,
        digest: InputDigest,
        mode: u32,
    },
}

fn hash_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
) -> Result<InputDigest, InputError> {
    let mut entries: Vec<TreeEntry> = Vec::new();
    collect_tree(canonical_root, dir, base_rel, &[], &mut entries)?;
    entries.sort();
    let mut framer = Framer::new(TREE_DOMAIN);
    framer.number("count", entries.len() as u64);
    for entry in entries {
        match entry {
            TreeEntry::Dir { segments, mode } => {
                framer
                    .text("entry_kind", "dir")
                    .number("segment_count", segments.len() as u64);
                for seg in segments {
                    framer.bytes("segment", &seg);
                }
                framer.number("mode", u64::from(mode));
            }
            TreeEntry::File {
                segments,
                digest,
                mode,
            } => {
                framer
                    .text("entry_kind", "file")
                    .number("segment_count", segments.len() as u64);
                for seg in segments {
                    framer.bytes("segment", &seg);
                }
                framer
                    .digest("digest", digest)
                    .number("mode", u64::from(mode));
            }
        }
    }
    Ok(framer.finish())
}

fn collect_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    prefix: &[Vec<u8>],
    out: &mut Vec<TreeEntry>,
) -> Result<(), InputError> {
    let read_dir = fs::read_dir(dir).map_err(|source| InputError::Io {
        path: base_rel.clone(),
        source,
    })?;
    for entry in read_dir {
        let entry = entry.map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        let raw_name = entry.file_name().as_encoded_bytes().to_vec();
        let entry_path = entry.path();
        let sym_meta = fs::symlink_metadata(&entry_path).map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        if sym_meta.file_type().is_symlink() {
            let inside = fs::canonicalize(&entry_path)
                .is_ok_and(|target| target.starts_with(canonical_root));
            if !inside {
                return Err(InputError::SymlinkEscape {
                    path: base_rel.clone(),
                });
            }
        }
        let mut segments = prefix.to_vec();
        segments.push(raw_name);
        let meta = fs::metadata(&entry_path).map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        if meta.is_dir() {
            out.push(TreeEntry::Dir {
                segments: segments.clone(),
                mode: mode_of(&meta),
            });
            collect_tree(canonical_root, &entry_path, base_rel, &segments, out)?;
        } else if meta.is_file() {
            let file = File::open(&entry_path).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            let digest = digest_reader(file).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            out.push(TreeEntry::File {
                segments,
                digest,
                mode: mode_of(&meta),
            });
        } else {
            return Err(InputError::UnsupportedFileType {
                path: base_rel.clone(),
                kind: PathKind::Tree,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{PathValidation, ValidationMode, capture_path, revalidate_path};
    use crate::cache::inputs::digest::Sha256;
    use crate::cache::inputs::model::{LocalFileMeta, PathKind, PathPresence, RelativePath};
    use crate::cache::inputs::settled_stat::{Settle, boot_id, stat_of};

    static UNIT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn stale_boot_id_forces_content_rehash_even_when_file_stat_matches_identically() {
        let seq = UNIT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ruvek-stale-boot-unit-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let file_path = root.join("data.bin");
        fs::write(&file_path, b"BRAVO-02").unwrap();

        let canonical_root = fs::canonicalize(&root).unwrap();
        let rel = RelativePath::new("data.bin").unwrap();
        let current_stat = stat_of(&fs::metadata(&file_path).unwrap());

        // Record a different content digest ("ALPHA-01") alongside the EXACT current FileStat,
        // paired with a stale boot ID (current boot ^ 1, or synthetic 0xDEAD_BEEF on Windows).
        let stale_boot = boot_id().map_or(0xDEAD_BEEF_u128, |id| id ^ 1);
        let stale_record = capture_path(&canonical_root, rel.clone(), PathKind::File, None)
            .unwrap()
            .with_local_meta(Some(LocalFileMeta::new(
                current_stat,
                Settle::Settled(stale_boot),
            )));
        let mismatched_content_record = crate::cache::inputs::model::TrackedPath::new(
            rel,
            PathKind::File,
            PathPresence::Present {
                content_digest: Sha256::digest(b"ALPHA-01"),
                mode: current_stat.mode(),
                size: current_stat.size(),
            },
            stale_record.local_meta(),
        );

        let validation = revalidate_path(
            &canonical_root,
            &mismatched_content_record,
            ValidationMode::SettledStatAccelerated,
        );
        assert_eq!(
            validation,
            PathValidation::Changed("content digest changed"),
            "stale boot ID must force content rehash even when FileStat matches identically"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
