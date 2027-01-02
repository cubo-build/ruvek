// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Workspace-contained path capture, symlink escape guard, execution-bound
//! tracked process runner, and settled-stat / content revalidation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::build::process::{CancellationToken, ProcessPolicy};
use crate::cache::completion::{BoundProcessOutcome, InvocationId, TargetId, run_bound_target};

use super::digest::{Framer, InputDigest, digest_reader};
use super::model::{
    CapturedProcessInputs, EffectKind, EnvValueFingerprint, ExecutionBinding, LocalFileMeta,
    ObservedEffect, PathKind, PathPresence, ProcessInputRecord, RelativePath, ToolSettings,
    TrackedPath, normalize_env_name,
};
use super::settled_stat::{Scan, Settle, Timestamp, mode_of, stat_of};

const METADATA_DOMAIN: &str = "ruvek-cache-path-meta-v1";
const LISTING_DOMAIN: &str = "ruvek-cache-path-listing-v1";
const TREE_DOMAIN: &str = "ruvek-cache-path-tree-v1";
const CLOCK_FENCE_TIMEOUT: Duration = Duration::from_millis(1200);
const CLOCK_FENCE_POLL: Duration = Duration::from_millis(2);
const MAX_SYMLINK_HOPS: usize = 40;

static WITNESS_SEQ: AtomicU64 = AtomicU64::new(0);

type EntryStampMap = BTreeMap<Vec<Vec<u8>>, ChainStep>;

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
    /// Post-spawn tool settings did not match the pre-spawn tool settings bound
    /// during process capture, or a captured snapshot had no bound processes.
    ToolSettingsMismatch,
    /// Process supervision policy, terminal color policy, or explicit
    /// `NO_COLOR` policy was missing or did not match the bound
    /// [`ToolSettings`].
    PolicyMismatch,
    /// A tracked declared or observed path changed while the child process was
    /// running (including transient `A -> B -> A` writes or a previously absent
    /// file created during execution).
    InputMutatedDuringRun { path: RelativePath },
    /// Tracked path lacked stable identity and status-change clock proof needed
    /// to rule out transient `A -> B -> A` mutations during execution.
    UnstableInputProof { path: RelativePath },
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
            Self::ToolSettingsMismatch => {
                f.write_str("snapshot tool settings do not match pre-spawn captured tool settings")
            }
            Self::PolicyMismatch => f.write_str(
                "process supervision policy or color policy does not match bound tool settings",
            ),
            Self::InputMutatedDuringRun { path } => {
                write!(
                    f,
                    "tracked input path '{path}' changed during process execution"
                )
            }
            Self::UnstableInputProof { path } => {
                write!(
                    f,
                    "tracked input path '{path}' lacks stable proof against transient mutations"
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
            | Self::ToolSettingsMismatch
            | Self::PolicyMismatch
            | Self::InputMutatedDuringRun { .. }
            | Self::UnstableInputProof { .. } => None,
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
/// Binds [`ToolSettings`] (including terminal [`super::ColorMode`] and
/// [`ProcessPolicy`]) before spawning, and guarantees that the child process
/// executes with the exact environment variables and policies fingerprinted
/// into the resulting immutable [`CapturedProcessInputs`].
#[derive(Clone)]
pub struct TrackedRunSpec {
    tool: ToolSettings,
    declared_paths: Vec<(RelativePath, PathKind)>,
    observed_paths: Vec<(RelativePath, PathKind)>,
    declared_env: BTreeMap<String, Option<OsString>>,
    observed_env: BTreeMap<String, Option<OsString>>,
    no_color: Option<Option<OsString>>,
    scan: Option<Scan>,
    extra_effects: Vec<ObservedEffect>,
}

impl fmt::Debug for TrackedRunSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackedRunSpec")
            .field("tool", &self.tool)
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
            .field("extra_effects", &self.extra_effects)
            .finish()
    }
}

impl TrackedRunSpec {
    /// Creates a tracked run specification binding `tool` (and its color and
    /// process supervision policies) prior to spawning the child process.
    #[must_use]
    pub fn new(tool: ToolSettings) -> Self {
        Self {
            tool,
            declared_paths: Vec::new(),
            observed_paths: Vec::new(),
            declared_env: BTreeMap::new(),
            observed_env: BTreeMap::new(),
            no_color: None,
            scan: None,
            extra_effects: Vec::new(),
        }
    }

    /// Pre-spawn tool settings and supervision policy bound by this spec.
    #[must_use]
    pub fn tool(&self) -> &ToolSettings {
        &self.tool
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

/// Runs `command` through [`run_bound_target`] while atomically binding
/// [`ToolSettings`] and [`ProcessPolicy`] before spawn, requiring an explicit
/// `NO_COLOR` policy on `spec` or `command` (so `Command::env_clear` never has
/// parent `NO_COLOR` re-injected), proving per-volume stable input and symlink
/// chain identity against transient `A -> B -> A` mid-run mutations, and
/// recording an immutable [`CapturedProcessInputs`] bound to
/// [`BoundProcessOutcome::run_id`].
///
/// # Errors
/// Returns [`InputError`] if policy verification, explicit `NO_COLOR`
/// configuration, path capture, symlink containment, environment unification,
/// per-volume stability proof, mid-run mutation checks, or process supervision
/// fails.
pub fn run_tracked_target(
    invocation: InvocationId,
    target: TargetId,
    checkout_root: &Path,
    spec: &TrackedRunSpec,
    mut command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<(BoundProcessOutcome, CapturedProcessInputs), InputError> {
    if spec.tool.process_policy() != policy {
        return Err(InputError::PolicyMismatch);
    }
    let bound_tool = spec.tool.clone();
    let color_mode = bound_tool.color_mode();
    let scan = spec.scan.as_ref();

    // 1. Unify effective environment before spawn, honoring explicit Command
    //    environment overrides (including `command.env_remove("NO_COLOR")`),
    //    rejecting conflicts, and requiring explicit `NO_COLOR` policy so a
    //    `Command::env_clear()` call can never have parent `NO_COLOR`
    //    re-injected.
    let mut effective_env: BTreeMap<String, Option<OsString>> = BTreeMap::new();
    for (name, val) in &spec.declared_env {
        let key = normalize_env_name(name);
        if let Some(cmd_val) = command_env_override(&command, &key)
            && &cmd_val != val
        {
            return Err(InputError::ConflictingEnvRecord { name: key });
        }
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
        if let Some(cmd_val) = command_env_override(&command, &key)
            && &cmd_val != val
        {
            return Err(InputError::ConflictingEnvRecord { name: key });
        }
        match effective_env.get(&key) {
            None => {
                effective_env.insert(key, val.clone());
            }
            Some(existing) if existing == val => {}
            Some(_) => return Err(InputError::ConflictingEnvRecord { name: key }),
        }
    }

    let no_color_key = normalize_env_name("NO_COLOR");
    let spec_no_color = match (effective_env.get(&no_color_key), &spec.no_color) {
        (Some(existing), Some(explicit)) if existing != explicit => {
            return Err(InputError::ConflictingEnvRecord { name: no_color_key });
        }
        (Some(existing), _) => Some(existing.clone()),
        (None, Some(explicit)) => Some(explicit.clone()),
        (None, None) => None,
    };
    let cmd_no_color = command_env_override(&command, "NO_COLOR");
    let effective_no_color = match (spec_no_color, cmd_no_color) {
        (Some(spec_val), Some(cmd_val)) if spec_val != cmd_val => {
            return Err(InputError::ConflictingEnvRecord { name: no_color_key });
        }
        (Some(spec_val), _) => {
            effective_env.insert(no_color_key, spec_val.clone());
            spec_val
        }
        (None, Some(cmd_val)) => {
            effective_env.insert(no_color_key, cmd_val.clone());
            cmd_val
        }
        (None, None) => {
            return Err(InputError::PolicyMismatch);
        }
    };

    // 2. Capture BOTH declared and observed paths with full symlink-chain
    //    stability witnesses BEFORE spawning, then advance persistent
    //    per-volume witness handles past every volume's pre-spawn ctime tick.
    let mut pre_declared = Vec::with_capacity(spec.declared_paths.len());
    for (rel, kind) in &spec.declared_paths {
        pre_declared.push(capture_path_with_stability(
            checkout_root,
            rel.clone(),
            *kind,
            scan,
        )?);
    }
    let mut pre_observed = Vec::with_capacity(spec.observed_paths.len());
    for (rel, kind) in &spec.observed_paths {
        pre_observed.push(capture_path_with_stability(
            checkout_root,
            rel.clone(),
            *kind,
            scan,
        )?);
    }

    let mut volume_targets: BTreeMap<u64, (RelativePath, Timestamp)> = BTreeMap::new();
    for item in pre_declared.iter().chain(pre_observed.iter()) {
        if !item.stability.has_stable_proof() {
            return Err(InputError::UnstableInputProof {
                path: item.tracked.path().clone(),
            });
        }
        item.stability.for_each_stamp(|stamp| {
            volume_targets
                .entry(stamp.volume_or_dev)
                .and_modify(|(_, max_ts)| *max_ts = (*max_ts).max(stamp.ctime))
                .or_insert_with(|| (item.tracked.path().clone(), stamp.ctime));
        });
    }

    let mut witnesses: BTreeMap<u64, (RelativePath, VolumeWitness)> = BTreeMap::new();
    let mut pre_fences: BTreeMap<u64, Timestamp> = BTreeMap::new();
    if !volume_targets.is_empty() {
        let first_path = pre_declared
            .first()
            .or_else(|| pre_observed.first())
            .expect("non-empty volume targets implies tracked path")
            .tracked
            .path()
            .clone();
        let canonical_root = fs::canonicalize(checkout_root).map_err(|source| InputError::Io {
            path: first_path,
            source,
        })?;
        for (vol_id, (anchor_path, max_pre_ctime)) in volume_targets {
            let mut witness =
                VolumeWitness::open_for_volume(vol_id, &canonical_root, &anchor_path)?;
            let fence_ts = witness.advance_past(max_pre_ctime, &anchor_path)?;
            pre_fences.insert(vol_id, fence_ts);
            witnesses.insert(vol_id, (anchor_path, witness));
        }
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

    // 5. Sample persistent per-volume witness handles after execution,
    //    re-capture declared and observed paths, and refuse any mutation
    //    (including A -> B -> A, symlink swaps, or Absent -> B -> Absent) or
    //    any path lacking per-volume stable proof across the execution window.
    let mut post_fences: BTreeMap<u64, Timestamp> = BTreeMap::new();
    for (vol_id, (anchor_path, witness)) in &mut witnesses {
        let post_ts = witness.sample_ctime(anchor_path)?;
        post_fences.insert(*vol_id, post_ts);
    }
    let mut post_declared = Vec::with_capacity(pre_declared.len());
    for pre in &pre_declared {
        post_declared.push(capture_path_with_stability(
            checkout_root,
            pre.tracked.path().clone(),
            pre.tracked.kind(),
            None,
        )?);
    }
    let mut post_observed = Vec::with_capacity(pre_observed.len());
    for pre in &pre_observed {
        post_observed.push(capture_path_with_stability(
            checkout_root,
            pre.tracked.path().clone(),
            pre.tracked.kind(),
            None,
        )?);
    }
    for (pre, post) in pre_declared
        .iter()
        .zip(post_declared.iter())
        .chain(pre_observed.iter().zip(post_observed.iter()))
    {
        if post.tracked.presence() != pre.tracked.presence() {
            return Err(InputError::InputMutatedDuringRun {
                path: pre.tracked.path().clone(),
            });
        }
    }
    for (pre, post) in pre_declared
        .iter()
        .zip(post_declared.iter())
        .chain(pre_observed.iter().zip(post_observed.iter()))
    {
        let check = PreRunPathCheck {
            path: pre.tracked.path(),
            presence: pre.tracked.presence(),
            stability: &pre.stability,
            pre_fences: &pre_fences,
        };
        verify_stable_execution_window(
            &check,
            post.tracked.presence(),
            &post.stability,
            &post_fences,
        )?;
    }

    // 6. Construct immutable execution-bound CapturedProcessInputs carrying the
    //    pre-spawn ToolSettings and ProcessPolicy.
    let binding = ExecutionBinding::from_bound(&bound, bound_tool);
    let mut record = ProcessInputRecord::for_lookup(bound.target().clone());
    for item in pre_declared {
        let rel_str = item.tracked.path().as_str().to_owned();
        record.record_declared_path(item.tracked)?;
        record.record_effect(ObservedEffect::new(EffectKind::DeclaredRead, rel_str));
    }
    for item in pre_observed {
        let rel_str = item.tracked.path().as_str().to_owned();
        record.record_observed_path(item.tracked)?;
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
        color_mode,
        EnvValueFingerprint::from_os("NO_COLOR", effective_no_color.as_deref()),
    )?;
    for effect in &spec.extra_effects {
        record.record_effect(effect.clone());
    }

    Ok((bound, CapturedProcessInputs::new(binding, record)))
}

fn command_env_override(command: &Command, target_name: &str) -> Option<Option<OsString>> {
    let mut found = None;
    for (key, value) in command.get_envs() {
        if env_key_matches(key, target_name) {
            found = Some(value.map(OsStr::to_os_string));
        }
    }
    found
}

fn env_key_matches(key: &OsStr, target_name: &str) -> bool {
    if cfg!(windows) {
        key.to_str()
            .is_some_and(|text| text.eq_ignore_ascii_case(target_name))
    } else {
        key == OsStr::new(target_name)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EntryStamp {
    volume_or_dev: u64,
    inode_or_id: u128,
    size: u64,
    mode_or_attrs: u32,
    mtime: Timestamp,
    ctime: Timestamp,
    creation_time: Timestamp,
    has_identity: bool,
}

impl PartialEq for EntryStamp {
    fn eq(&self, other: &Self) -> bool {
        self.volume_or_dev == other.volume_or_dev
            && self.inode_or_id == other.inode_or_id
            && self.size == other.size
            && self.mode_or_attrs == other.mode_or_attrs
            && self.mtime == other.mtime
            && self.ctime == other.ctime
            && self.creation_time == other.creation_time
            && self.has_identity == other.has_identity
    }
}

impl Eq for EntryStamp {}

impl EntryStamp {
    pub(crate) fn has_stable_proof(&self) -> bool {
        self.has_identity && self.volume_or_dev != 0 && self.ctime != Timestamp::default()
    }

    /// Physical directory identity plus status-change time for a traversed
    /// ancestor. A transient parent-directory swap (rename the ancestor away,
    /// read the replacement through the original path, then rename the original
    /// back) restores the inode while leaving a later `ctime`; comparing `ctime`
    /// as well as identity makes that swap fail the pre/post stability check
    /// instead of silently matching on a restored inode.
    fn same_dir_identity_and_ctime(&self, other: &Self) -> bool {
        self.volume_or_dev == other.volume_or_dev
            && self.inode_or_id == other.inode_or_id
            && self.creation_time == other.creation_time
            && self.ctime == other.ctime
            && self.has_identity == other.has_identity
    }
}

#[derive(Clone, Debug)]
pub(crate) enum ChainStepKind {
    TraversedDir,
    Symlink { target: Vec<u8> },
    TrackedEntry,
}

#[derive(Clone, Debug)]
pub(crate) struct ChainStep {
    stamp: EntryStamp,
    kind: ChainStepKind,
}

impl ChainStep {
    fn traversed_dir(stamp: EntryStamp) -> Self {
        Self {
            stamp,
            kind: ChainStepKind::TraversedDir,
        }
    }

    fn symlink(stamp: EntryStamp, target: Vec<u8>) -> Self {
        Self {
            stamp,
            kind: ChainStepKind::Symlink { target },
        }
    }

    fn tracked_entry(stamp: EntryStamp) -> Self {
        Self {
            stamp,
            kind: ChainStepKind::TrackedEntry,
        }
    }

    fn is_symlink(&self) -> bool {
        matches!(self.kind, ChainStepKind::Symlink { .. })
    }
}

impl PartialEq for ChainStep {
    fn eq(&self, other: &Self) -> bool {
        match (&self.kind, &other.kind) {
            (ChainStepKind::TraversedDir, ChainStepKind::TraversedDir) => {
                self.stamp.same_dir_identity_and_ctime(&other.stamp)
            }
            (ChainStepKind::Symlink { target: ta }, ChainStepKind::Symlink { target: tb }) => {
                self.stamp == other.stamp && ta == tb
            }
            (ChainStepKind::TrackedEntry, ChainStepKind::TrackedEntry) => self.stamp == other.stamp,
            _ => false,
        }
    }
}

impl Eq for ChainStep {}

#[derive(Clone, Debug)]
pub(crate) enum PathStability {
    Single {
        chain: Vec<ChainStep>,
        target: EntryStamp,
    },
    Absent {
        chain: Vec<ChainStep>,
        remaining_depth: usize,
        ancestor: EntryStamp,
    },
    Multi {
        chain: Vec<ChainStep>,
        entries: EntryStampMap,
    },
}

impl PartialEq for PathStability {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Single {
                    chain: ca,
                    target: ta,
                },
                Self::Single {
                    chain: cb,
                    target: tb,
                },
            ) => ca == cb && ta == tb,
            (
                Self::Absent {
                    chain: ca,
                    remaining_depth: da,
                    ancestor: aa,
                },
                Self::Absent {
                    chain: cb,
                    remaining_depth: db,
                    ancestor: ab,
                },
            ) => ca == cb && da == db && aa == ab,
            (
                Self::Multi {
                    chain: ca,
                    entries: ea,
                },
                Self::Multi {
                    chain: cb,
                    entries: eb,
                },
            ) => ca == cb && ea == eb,
            _ => false,
        }
    }
}

impl Eq for PathStability {}

impl PathStability {
    pub(crate) fn for_each_stamp(&self, mut visit: impl FnMut(&EntryStamp)) {
        match self {
            Self::Single { chain, target } => {
                for step in chain {
                    visit(&step.stamp);
                }
                visit(target);
            }
            Self::Absent {
                chain, ancestor, ..
            } => {
                for step in chain {
                    visit(&step.stamp);
                }
                visit(ancestor);
            }
            Self::Multi { chain, entries } => {
                for step in chain {
                    visit(&step.stamp);
                }
                for step in entries.values() {
                    visit(&step.stamp);
                }
            }
        }
    }

    pub(crate) fn has_stable_proof(&self) -> bool {
        let mut count = 0_usize;
        let mut all_valid = true;
        self.for_each_stamp(|stamp| {
            count += 1;
            if !stamp.has_stable_proof() {
                all_valid = false;
            }
        });
        count > 0 && all_valid
    }
}

struct PreRunPathCheck<'a> {
    path: &'a RelativePath,
    presence: PathPresence,
    stability: &'a PathStability,
    pre_fences: &'a BTreeMap<u64, Timestamp>,
}

fn verify_stable_execution_window(
    pre: &PreRunPathCheck<'_>,
    post_presence: PathPresence,
    post_stability: &PathStability,
    post_fences: &BTreeMap<u64, Timestamp>,
) -> Result<(), InputError> {
    if post_presence != pre.presence || post_stability != pre.stability {
        return Err(InputError::InputMutatedDuringRun {
            path: pre.path.clone(),
        });
    }
    if !pre.stability.has_stable_proof() || !post_stability.has_stable_proof() {
        return Err(InputError::UnstableInputProof {
            path: pre.path.clone(),
        });
    }
    let mut verified_all = true;
    pre.stability.for_each_stamp(|stamp| {
        let Some(&pre_fence) = pre.pre_fences.get(&stamp.volume_or_dev) else {
            verified_all = false;
            return;
        };
        let Some(&post_fence) = post_fences.get(&stamp.volume_or_dev) else {
            verified_all = false;
            return;
        };
        if !ctime_strictly_after(pre_fence, stamp.ctime)
            || post_fence < pre_fence
            || !ctime_strictly_after(post_fence, stamp.ctime)
        {
            verified_all = false;
        }
    });
    if !verified_all {
        return Err(InputError::UnstableInputProof {
            path: pre.path.clone(),
        });
    }
    Ok(())
}

fn ctime_strictly_after(fence_ctime: Timestamp, pre_ctime: Timestamp) -> bool {
    if pre_ctime == Timestamp::default() || fence_ctime == Timestamp::default() {
        return false;
    }
    if pre_ctime.nanos() == 0 {
        fence_ctime.secs() > pre_ctime.secs()
    } else {
        fence_ctime > pre_ctime
    }
}

struct VolumeWitness {
    file: Option<File>,
    path: PathBuf,
    volume_id: u64,
    inode_id: u128,
    toggle: u8,
}

impl VolumeWitness {
    fn open_for_volume(
        required_volume: u64,
        canonical_root: &Path,
        err_path: &RelativePath,
    ) -> Result<Self, InputError> {
        let mut candidate_dirs = vec![std::env::temp_dir()];
        if let Some(parent) = canonical_root.parent()
            && parent != canonical_root
        {
            candidate_dirs.push(parent.to_path_buf());
        }
        let pid = std::process::id();
        for dir in candidate_dirs {
            for _ in 0..32 {
                let seq = WITNESS_SEQ.fetch_add(1, Ordering::Relaxed);
                let candidate = dir.join(format!(".ruvek-input-witness-{pid}-{seq}"));
                let mut file = match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
                {
                    Ok(file) => file,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(_) => break,
                };
                if file.write_all(&[0]).is_err() {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    break;
                }
                let Ok(stamp) = entry_stamp_from_file(&file) else {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    break;
                };
                if stamp.has_stable_proof() && stamp.volume_or_dev == required_volume {
                    return Ok(Self {
                        file: Some(file),
                        path: candidate,
                        volume_id: required_volume,
                        inode_id: stamp.inode_or_id,
                        toggle: 0,
                    });
                }
                drop(file);
                let _ = fs::remove_file(&candidate);
                break;
            }
        }
        Err(InputError::UnstableInputProof {
            path: err_path.clone(),
        })
    }

    fn sample_ctime(&mut self, err_path: &RelativePath) -> Result<Timestamp, InputError> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| InputError::UnstableInputProof {
                path: err_path.clone(),
            })?;
        self.toggle ^= 1;
        let next_len = u64::from(self.toggle) + 1;
        file.rewind().map_err(|source| InputError::Io {
            path: err_path.clone(),
            source,
        })?;
        let payload = [self.toggle, self.toggle ^ 0x5a];
        file.write_all(&payload[..usize::from(self.toggle) + 1])
            .map_err(|source| InputError::Io {
                path: err_path.clone(),
                source,
            })?;
        file.set_len(next_len).map_err(|source| InputError::Io {
            path: err_path.clone(),
            source,
        })?;
        let stamp = entry_stamp_from_file(file).map_err(|source| InputError::Io {
            path: err_path.clone(),
            source,
        })?;
        if !stamp.has_stable_proof()
            || stamp.volume_or_dev != self.volume_id
            || stamp.inode_or_id != self.inode_id
        {
            return Err(InputError::UnstableInputProof {
                path: err_path.clone(),
            });
        }
        Ok(stamp.ctime)
    }

    fn advance_past(
        &mut self,
        target_ctime: Timestamp,
        err_path: &RelativePath,
    ) -> Result<Timestamp, InputError> {
        let deadline = Instant::now() + CLOCK_FENCE_TIMEOUT;
        loop {
            let now_ctime = self.sample_ctime(err_path)?;
            if ctime_strictly_after(now_ctime, target_ctime) {
                return Ok(now_ctime);
            }
            if Instant::now() >= deadline {
                return Err(InputError::UnstableInputProof {
                    path: err_path.clone(),
                });
            }
            thread::sleep(CLOCK_FENCE_POLL);
        }
    }
}

impl Drop for VolumeWitness {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn entry_stamp(_path: &Path, meta: &Metadata) -> EntryStamp {
    let stat = stat_of(meta);
    EntryStamp {
        volume_or_dev: stat.device(),
        inode_or_id: u128::from(stat.inode()),
        size: stat.size(),
        mode_or_attrs: stat.mode(),
        mtime: stat.mtime(),
        ctime: stat.ctime(),
        creation_time: Timestamp::default(),
        has_identity: stat.device() != 0 && stat.inode() != 0,
    }
}

#[cfg(unix)]
fn symlink_entry_stamp(path: &Path, sym_meta: &Metadata) -> EntryStamp {
    entry_stamp(path, sym_meta)
}

#[cfg(unix)]
fn entry_stamp_from_file(file: &File) -> io::Result<EntryStamp> {
    let meta = file.metadata()?;
    Ok(entry_stamp(Path::new(""), &meta))
}

#[cfg(windows)]
mod win_stamp {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::mem::{MaybeUninit, size_of};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::Path;

    use crate::cache::inputs::settled_stat::Timestamp;

    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_BASIC_INFO: i32 = 0;
    const FILE_ID_INFO: i32 = 18;
    const WINDOWS_TO_UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
    const TICKS_PER_SECOND: u64 = 10_000_000;

    #[repr(C)]
    struct FileBasicInfo {
        creation_time: i64,
        last_access_time: i64,
        last_write_time: i64,
        change_time: i64,
        file_attributes: u32,
    }

    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        identifier: [u8; 16],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            handle: RawHandle,
            class: i32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }

    pub(super) struct WinEntryInfo {
        pub(super) volume: u64,
        pub(super) file_id: [u8; 16],
        pub(super) attributes: u32,
        pub(super) write_time: Option<Timestamp>,
        pub(super) change_time: Option<Timestamp>,
        pub(super) creation_time: Option<Timestamp>,
    }

    pub(super) fn query_path(path: &Path, follow_symlinks: bool) -> Option<WinEntryInfo> {
        let flags = if follow_symlinks {
            BACKUP_SEMANTICS
        } else {
            BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        };
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .ok()?;
        query_handle(&handle)
    }

    pub(super) fn query_handle(file: &File) -> Option<WinEntryInfo> {
        let mut basic = MaybeUninit::<FileBasicInfo>::uninit();
        // SAFETY: FILE_BASIC_INFO writes a fixed C struct to a properly aligned buffer.
        let basic_ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FILE_BASIC_INFO,
                basic.as_mut_ptr().cast(),
                u32::try_from(size_of::<FileBasicInfo>()).ok()?,
            )
        };
        if basic_ok == 0 {
            return None;
        }
        // SAFETY: a non-zero return confirms GetFileInformationByHandleEx initialized basic.
        let basic = unsafe { basic.assume_init() };

        let mut id = MaybeUninit::<FileIdInfo>::uninit();
        // SAFETY: FILE_ID_INFO writes volume serial and 128-bit file ID to id.
        let id_ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FILE_ID_INFO,
                id.as_mut_ptr().cast(),
                u32::try_from(size_of::<FileIdInfo>()).ok()?,
            )
        };
        if id_ok == 0 {
            return None;
        }
        // SAFETY: a non-zero return confirms GetFileInformationByHandleEx initialized id.
        let id = unsafe { id.assume_init() };

        if basic.last_access_time == i64::MIN {
            return None;
        }
        Some(WinEntryInfo {
            volume: id.volume,
            file_id: id.identifier,
            attributes: basic.file_attributes,
            write_time: filetime_to_timestamp(basic.last_write_time),
            change_time: filetime_to_timestamp(basic.change_time),
            creation_time: filetime_to_timestamp(basic.creation_time),
        })
    }

    fn filetime_to_timestamp(ticks: i64) -> Option<Timestamp> {
        if ticks <= WINDOWS_TO_UNIX_EPOCH_TICKS {
            return None;
        }
        let unix_ticks = u64::try_from(ticks - WINDOWS_TO_UNIX_EPOCH_TICKS).ok()?;
        let secs = unix_ticks / TICKS_PER_SECOND;
        let nanos = u32::try_from((unix_ticks % TICKS_PER_SECOND) * 100).ok()?;
        Some(Timestamp::new(secs, nanos))
    }
}

#[cfg(windows)]
fn entry_stamp_from_win(meta: &Metadata, win: Option<win_stamp::WinEntryInfo>) -> EntryStamp {
    let stat = stat_of(meta);
    if let Some(win) = win {
        EntryStamp {
            volume_or_dev: win.volume,
            inode_or_id: u128::from_le_bytes(win.file_id),
            size: stat.size(),
            mode_or_attrs: win.attributes,
            mtime: win.write_time.unwrap_or(stat.mtime()),
            ctime: win.change_time.unwrap_or_default(),
            creation_time: win.creation_time.unwrap_or_default(),
            has_identity: win.volume != 0,
        }
    } else {
        EntryStamp {
            volume_or_dev: 0,
            inode_or_id: 0,
            size: stat.size(),
            mode_or_attrs: stat.mode(),
            mtime: stat.mtime(),
            ctime: Timestamp::default(),
            creation_time: Timestamp::default(),
            has_identity: false,
        }
    }
}

#[cfg(windows)]
fn entry_stamp(path: &Path, meta: &Metadata) -> EntryStamp {
    entry_stamp_from_win(meta, win_stamp::query_path(path, true))
}

#[cfg(windows)]
fn symlink_entry_stamp(path: &Path, sym_meta: &Metadata) -> EntryStamp {
    entry_stamp_from_win(sym_meta, win_stamp::query_path(path, false))
}

#[cfg(windows)]
fn entry_stamp_from_file(file: &File) -> io::Result<EntryStamp> {
    let meta = file.metadata()?;
    Ok(entry_stamp_from_win(&meta, win_stamp::query_handle(file)))
}

#[cfg(not(any(unix, windows)))]
fn entry_stamp(_path: &Path, meta: &Metadata) -> EntryStamp {
    let stat = stat_of(meta);
    EntryStamp {
        volume_or_dev: 0,
        inode_or_id: 0,
        size: stat.size(),
        mode_or_attrs: stat.mode(),
        mtime: stat.mtime(),
        ctime: Timestamp::default(),
        creation_time: Timestamp::default(),
        has_identity: false,
    }
}

#[cfg(not(any(unix, windows)))]
fn symlink_entry_stamp(path: &Path, sym_meta: &Metadata) -> EntryStamp {
    entry_stamp(path, sym_meta)
}

#[cfg(not(any(unix, windows)))]
fn entry_stamp_from_file(file: &File) -> io::Result<EntryStamp> {
    let meta = file.metadata()?;
    Ok(entry_stamp(Path::new(""), &meta))
}

/// Result of revalidating one recorded [`TrackedPath`] against a checkout root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathValidation {
    Unchanged,
    Changed(&'static str),
    SymlinkEscape,
}

struct CapturedPath {
    tracked: TrackedPath,
    stability: PathStability,
}

struct PresentCapture {
    presence: PathPresence,
    local_meta: Option<LocalFileMeta>,
    stability: PathStability,
}

struct DirectoryCapture {
    digest: InputDigest,
    stamps: EntryStampMap,
}

#[derive(Clone)]
enum PathStep {
    CurDir,
    ParentDir,
    Normal(OsString),
}

struct ResolvedPresent {
    resolved_path: PathBuf,
    meta: Metadata,
    target_stamp: EntryStamp,
    chain: Vec<ChainStep>,
}

enum ResolvedChain {
    Present(ResolvedPresent),
    Absent {
        remaining_depth: usize,
        ancestor_stamp: EntryStamp,
        chain: Vec<ChainStep>,
    },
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
    let captured = capture_path_with_stability(checkout_root, relative, kind, scan)?;
    Ok(captured.tracked)
}

fn capture_path_with_stability(
    checkout_root: &Path,
    relative: RelativePath,
    kind: PathKind,
    scan: Option<&Scan>,
) -> Result<CapturedPath, InputError> {
    let canonical_root = fs::canonicalize(checkout_root).map_err(|source| InputError::Io {
        path: relative.clone(),
        source,
    })?;
    let segments: Vec<OsString> = relative.as_str().split('/').map(OsString::from).collect();
    match resolve_contained_chain(&canonical_root, &segments, &relative)? {
        ResolvedChain::Present(present_target) => {
            let present = capture_present_with_stability(
                &canonical_root,
                &relative,
                kind,
                present_target,
                scan,
            )?;
            Ok(CapturedPath {
                tracked: TrackedPath::new(relative, kind, present.presence, present.local_meta),
                stability: present.stability,
            })
        }
        ResolvedChain::Absent {
            remaining_depth,
            ancestor_stamp,
            chain,
        } => Ok(CapturedPath {
            tracked: TrackedPath::new(relative, kind, PathPresence::Absent, None),
            stability: PathStability::Absent {
                chain,
                remaining_depth,
                ancestor: ancestor_stamp,
            },
        }),
    }
}

fn resolve_contained_chain(
    canonical_root: &Path,
    segments: &[OsString],
    report_rel: &RelativePath,
) -> Result<ResolvedChain, InputError> {
    let root_meta = fs::metadata(canonical_root).map_err(|source| InputError::Io {
        path: report_rel.clone(),
        source,
    })?;
    let root_stamp = entry_stamp(canonical_root, &root_meta);
    let mut current_dir = canonical_root.to_path_buf();
    let mut current_dir_stamp = root_stamp;
    let mut current_depth = 0_usize;
    let mut chain = vec![ChainStep::traversed_dir(root_stamp)];
    let mut queue: VecDeque<PathStep> = segments.iter().cloned().map(PathStep::Normal).collect();
    let mut hops = 0_usize;

    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::CurDir => {}
            PathStep::ParentDir => {
                if current_dir == canonical_root || current_depth == 0 {
                    return Err(InputError::SymlinkEscape {
                        path: report_rel.clone(),
                    });
                }
                current_dir.pop();
                current_depth -= 1;
                let parent_meta =
                    fs::symlink_metadata(&current_dir).map_err(|source| InputError::Io {
                        path: report_rel.clone(),
                        source,
                    })?;
                current_dir_stamp = entry_stamp(&current_dir, &parent_meta);
                chain.push(ChainStep::traversed_dir(current_dir_stamp));
            }
            PathStep::Normal(name) => {
                let candidate = current_dir.join(&name);
                match fs::symlink_metadata(&candidate) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        let mut sim_depth = current_depth + 1;
                        let mut remaining_steps = 1_usize;
                        for rem in &queue {
                            match rem {
                                PathStep::CurDir => {}
                                PathStep::ParentDir => {
                                    if sim_depth == 0 {
                                        return Err(InputError::SymlinkEscape {
                                            path: report_rel.clone(),
                                        });
                                    }
                                    sim_depth -= 1;
                                    remaining_steps += 1;
                                }
                                PathStep::Normal(_) => {
                                    sim_depth += 1;
                                    remaining_steps += 1;
                                }
                            }
                        }
                        return Ok(ResolvedChain::Absent {
                            remaining_depth: remaining_steps,
                            ancestor_stamp: current_dir_stamp,
                            chain,
                        });
                    }
                    Err(source) => {
                        return Err(InputError::Io {
                            path: report_rel.clone(),
                            source,
                        });
                    }
                    Ok(sym_meta) if sym_meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(InputError::Io {
                                path: report_rel.clone(),
                                source: io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "symlink loop or excessive symlink chain depth",
                                ),
                            });
                        }
                        let raw_target =
                            fs::read_link(&candidate).map_err(|source| InputError::Io {
                                path: report_rel.clone(),
                                source,
                            })?;
                        let link_stamp = symlink_entry_stamp(&candidate, &sym_meta);
                        chain.push(ChainStep::symlink(
                            link_stamp,
                            raw_target.as_os_str().as_encoded_bytes().to_vec(),
                        ));
                        let new_steps = if is_absolute_or_prefixed(&raw_target) {
                            let tail = strip_absolute_target_under_root(
                                canonical_root,
                                &raw_target,
                                report_rel,
                            )?;
                            current_dir = canonical_root.to_path_buf();
                            current_dir_stamp = root_stamp;
                            current_depth = 0;
                            chain.push(ChainStep::traversed_dir(root_stamp));
                            tail
                        } else {
                            components_to_steps(&raw_target, report_rel)?
                        };
                        for next in new_steps.into_iter().rev() {
                            queue.push_front(next);
                        }
                    }
                    Ok(reg_meta) => {
                        let stamp = entry_stamp(&candidate, &reg_meta);
                        let has_more_real_steps =
                            queue.iter().any(|rem| !matches!(rem, PathStep::CurDir));
                        if !has_more_real_steps {
                            queue.clear();
                            return Ok(ResolvedChain::Present(ResolvedPresent {
                                resolved_path: candidate,
                                meta: reg_meta,
                                target_stamp: stamp,
                                chain,
                            }));
                        }
                        if !reg_meta.is_dir() {
                            return Err(InputError::Io {
                                path: report_rel.clone(),
                                source: io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "non-directory component encountered in path",
                                ),
                            });
                        }
                        current_dir = candidate;
                        current_dir_stamp = stamp;
                        current_depth += 1;
                        chain.push(ChainStep::traversed_dir(stamp));
                    }
                }
            }
        }
    }

    let final_meta = fs::symlink_metadata(&current_dir).map_err(|source| InputError::Io {
        path: report_rel.clone(),
        source,
    })?;
    Ok(ResolvedChain::Present(ResolvedPresent {
        resolved_path: current_dir,
        meta: final_meta,
        target_stamp: current_dir_stamp,
        chain,
    }))
}

fn is_absolute_or_prefixed(path: &Path) -> bool {
    path.components()
        .any(|comp| matches!(comp, Component::Prefix(_) | Component::RootDir))
}

fn components_to_steps(
    path: &Path,
    report_rel: &RelativePath,
) -> Result<Vec<PathStep>, InputError> {
    let mut steps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => steps.push(PathStep::CurDir),
            Component::ParentDir => steps.push(PathStep::ParentDir),
            Component::Normal(part) => steps.push(PathStep::Normal(part.to_os_string())),
            Component::Prefix(_) | Component::RootDir => {
                return Err(InputError::SymlinkEscape {
                    path: report_rel.clone(),
                });
            }
        }
    }
    Ok(steps)
}

fn strip_absolute_target_under_root(
    canonical_root: &Path,
    abs_target: &Path,
    report_rel: &RelativePath,
) -> Result<Vec<PathStep>, InputError> {
    if let Ok(tail) = abs_target.strip_prefix(canonical_root) {
        return components_to_steps(tail, report_rel);
    }
    let mut prefix = PathBuf::new();
    let comps: Vec<Component<'_>> = abs_target.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        prefix.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if fs::canonicalize(&prefix).is_ok_and(|canon| canon == canonical_root) {
            let mut steps = Vec::new();
            for rem in &comps[idx + 1..] {
                match rem {
                    Component::CurDir => steps.push(PathStep::CurDir),
                    Component::ParentDir => steps.push(PathStep::ParentDir),
                    Component::Normal(part) => steps.push(PathStep::Normal(part.to_os_string())),
                    Component::Prefix(_) | Component::RootDir => {
                        return Err(InputError::SymlinkEscape {
                            path: report_rel.clone(),
                        });
                    }
                }
            }
            return Ok(steps);
        }
    }
    Err(InputError::SymlinkEscape {
        path: report_rel.clone(),
    })
}

/// Revalidates `recorded` against `checkout_root`, returning whether it is
/// unchanged, changed (with a privacy-safe reason), or escaped via symlink.
pub(crate) fn revalidate_path(
    canonical_root: &Path,
    recorded: &TrackedPath,
    mode: ValidationMode,
) -> PathValidation {
    let segments: Vec<OsString> = recorded
        .path()
        .as_str()
        .split('/')
        .map(OsString::from)
        .collect();
    let resolved = match resolve_contained_chain(canonical_root, &segments, recorded.path()) {
        Ok(res) => res,
        Err(InputError::SymlinkEscape { .. }) => return PathValidation::SymlinkEscape,
        Err(_) => {
            return match recorded.presence() {
                PathPresence::Absent => {
                    PathValidation::Changed("absent path could not be inspected")
                }
                PathPresence::Present { .. } => {
                    PathValidation::Changed("recorded path is now absent or unreadable")
                }
            };
        }
    };

    match (recorded.presence(), resolved) {
        (PathPresence::Absent, ResolvedChain::Absent { .. }) => PathValidation::Unchanged,
        (PathPresence::Absent, ResolvedChain::Present { .. }) => {
            PathValidation::Changed("previously absent path now exists")
        }
        (PathPresence::Present { .. }, ResolvedChain::Absent { .. }) => {
            PathValidation::Changed("recorded path is now absent or unreadable")
        }
        (
            PathPresence::Present {
                content_digest,
                mode: recorded_mode,
                size: recorded_size,
            },
            ResolvedChain::Present(present_target),
        ) => {
            let has_symlinks_in_chain = present_target.chain.iter().any(ChainStep::is_symlink);
            if mode == ValidationMode::SettledStatAccelerated
                && !has_symlinks_in_chain
                && recorded.kind() == PathKind::File
                && let Some(local) = recorded.local_meta()
                && local.settle().can_reuse()
                && stat_of(&present_target.meta) == local.stat()
            {
                return PathValidation::Unchanged;
            }
            let Ok(present) = capture_present_with_stability(
                canonical_root,
                recorded.path(),
                recorded.kind(),
                present_target,
                None,
            ) else {
                return PathValidation::Changed("recorded path could not be re-read");
            };
            match present.presence {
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

fn capture_present_with_stability(
    canonical_root: &Path,
    relative: &RelativePath,
    kind: PathKind,
    resolved: ResolvedPresent,
    scan: Option<&Scan>,
) -> Result<PresentCapture, InputError> {
    let ResolvedPresent {
        resolved_path,
        meta,
        target_stamp,
        chain,
    } = resolved;
    let has_symlinks_in_chain = chain.iter().any(ChainStep::is_symlink);
    let stat = stat_of(&meta);
    let settle = match (kind, scan) {
        (PathKind::File, Some(scan)) if !has_symlinks_in_chain => scan.settle(stat),
        _ => Settle::Unsettled,
    };
    let (digest, size, mode, stability) = match kind {
        PathKind::File => {
            if !meta.is_file() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let file = File::open(&resolved_path).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let fd_meta_before = file.metadata().map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let digest = digest_reader(&file).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let fd_meta_after = file.metadata().map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let fd_stamp_after = entry_stamp_from_file(&file).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            drop(file);
            let path_meta_after =
                fs::symlink_metadata(&resolved_path).map_err(|source| InputError::Io {
                    path: relative.clone(),
                    source,
                })?;
            let post_read_stamp = entry_stamp(&resolved_path, &path_meta_after);
            if stat_of(&fd_meta_before) != stat
                || stat_of(&fd_meta_after) != stat
                || fd_stamp_after != target_stamp
                || post_read_stamp != target_stamp
            {
                return Err(InputError::InputMutatedDuringRun {
                    path: relative.clone(),
                });
            }
            (
                digest,
                meta.len(),
                mode_of(&meta),
                PathStability::Single {
                    chain,
                    target: target_stamp,
                },
            )
        }
        PathKind::Metadata => {
            let mut framer = Framer::new(METADATA_DOMAIN);
            framer
                .number("size", meta.len())
                .number("mode", u64::from(mode_of(&meta)))
                .number("is_dir", u64::from(meta.is_dir()));
            (
                framer.finish(),
                meta.len(),
                mode_of(&meta),
                PathStability::Single {
                    chain,
                    target: target_stamp,
                },
            )
        }
        PathKind::Listing => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let mut captured = hash_listing(canonical_root, &resolved_path, relative)?;
            captured
                .stamps
                .insert(Vec::new(), ChainStep::tracked_entry(target_stamp));
            (
                captured.digest,
                0,
                mode_of(&meta),
                PathStability::Multi {
                    chain,
                    entries: captured.stamps,
                },
            )
        }
        PathKind::Tree => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let mut captured = hash_tree(canonical_root, &resolved_path, target_stamp, relative)?;
            captured
                .stamps
                .insert(Vec::new(), ChainStep::tracked_entry(target_stamp));
            (
                captured.digest,
                0,
                mode_of(&meta),
                PathStability::Multi {
                    chain,
                    entries: captured.stamps,
                },
            )
        }
    };
    Ok(PresentCapture {
        presence: PathPresence::Present {
            content_digest: digest,
            mode,
            size,
        },
        local_meta: Some(LocalFileMeta::new(stat, settle)),
        stability,
    })
}

struct ListingWalkState {
    entries: BTreeSet<Vec<Vec<u8>>>,
    stamps: EntryStampMap,
}

fn hash_listing(
    canonical_root: &Path,
    dir: &Path,
    relative: &RelativePath,
) -> Result<DirectoryCapture, InputError> {
    let mut state = ListingWalkState {
        entries: BTreeSet::new(),
        stamps: BTreeMap::new(),
    };
    collect_listing_level(canonical_root, dir, relative, None, &mut state)?;
    let mut framer = Framer::new(LISTING_DOMAIN);
    framer.number("count", state.entries.len() as u64);
    for segments in state.entries {
        framer.number("segment_count", segments.len() as u64);
        for seg in segments {
            framer.bytes("segment", &seg);
        }
    }
    Ok(DirectoryCapture {
        digest: framer.finish(),
        stamps: state.stamps,
    })
}

fn relative_os_segments_under_root(
    canonical_root: &Path,
    entry_path: &Path,
    report_rel: &RelativePath,
) -> Result<Vec<OsString>, InputError> {
    let stripped =
        entry_path
            .strip_prefix(canonical_root)
            .map_err(|_| InputError::SymlinkEscape {
                path: report_rel.clone(),
            })?;
    let mut out = Vec::new();
    for comp in stripped.components() {
        if let Component::Normal(part) = comp {
            out.push(part.to_os_string());
        }
    }
    Ok(out)
}

fn record_chain_hops(stamps: &mut EntryStampMap, base_key: &[Vec<u8>], chain: &[ChainStep]) {
    for (idx, step) in chain.iter().enumerate() {
        let mut hop_key = base_key.to_vec();
        hop_key.push(b"\0hop".to_vec());
        hop_key.push(idx.to_le_bytes().to_vec());
        stamps.insert(hop_key, step.clone());
    }
}

fn collect_listing_level(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    parent_name: Option<&[u8]>,
    state: &mut ListingWalkState,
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
        let key = match parent_name {
            None => vec![raw_name.clone()],
            Some(parent) => vec![parent.to_vec(), raw_name.clone()],
        };
        state.entries.insert(key.clone());

        if sym_meta.file_type().is_symlink() {
            let rel_segs = relative_os_segments_under_root(canonical_root, &entry_path, base_rel)?;
            let resolved = resolve_contained_chain(canonical_root, &rel_segs, base_rel)?;
            match resolved {
                ResolvedChain::Present(present_target) => {
                    record_chain_hops(&mut state.stamps, &key, &present_target.chain);
                    if parent_name.is_none() && present_target.meta.is_dir() {
                        state
                            .stamps
                            .insert(key, ChainStep::tracked_entry(present_target.target_stamp));
                        collect_listing_level(
                            canonical_root,
                            &present_target.resolved_path,
                            base_rel,
                            Some(&raw_name),
                            state,
                        )?;
                    }
                }
                ResolvedChain::Absent {
                    ancestor_stamp,
                    chain,
                    ..
                } => {
                    record_chain_hops(&mut state.stamps, &key, &chain);
                    state
                        .stamps
                        .insert(key, ChainStep::tracked_entry(ancestor_stamp));
                }
            }
        } else if parent_name.is_none() && sym_meta.is_dir() {
            state.stamps.insert(
                key,
                ChainStep::tracked_entry(entry_stamp(&entry_path, &sym_meta)),
            );
            collect_listing_level(
                canonical_root,
                &entry_path,
                base_rel,
                Some(&raw_name),
                state,
            )?;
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

struct TreeWalkState {
    entries: Vec<TreeEntry>,
    stamps: EntryStampMap,
    active_dirs: BTreeSet<(u64, u128)>,
}

fn hash_tree(
    canonical_root: &Path,
    dir: &Path,
    root_dir_stamp: EntryStamp,
    base_rel: &RelativePath,
) -> Result<DirectoryCapture, InputError> {
    let mut state = TreeWalkState {
        entries: Vec::new(),
        stamps: BTreeMap::new(),
        active_dirs: BTreeSet::new(),
    };
    if root_dir_stamp.has_identity {
        state
            .active_dirs
            .insert((root_dir_stamp.volume_or_dev, root_dir_stamp.inode_or_id));
    }
    collect_tree(canonical_root, dir, base_rel, &[], &mut state)?;
    state.entries.sort();
    let mut framer = Framer::new(TREE_DOMAIN);
    framer.number("count", state.entries.len() as u64);
    for entry in state.entries {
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
    Ok(DirectoryCapture {
        digest: framer.finish(),
        stamps: state.stamps,
    })
}

fn collect_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    prefix: &[Vec<u8>],
    state: &mut TreeWalkState,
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
        let mut segments = prefix.to_vec();
        segments.push(raw_name);

        let (resolved_path, meta, target_stamp) = if sym_meta.file_type().is_symlink() {
            let rel_segs = relative_os_segments_under_root(canonical_root, &entry_path, base_rel)?;
            match resolve_contained_chain(canonical_root, &rel_segs, base_rel)? {
                ResolvedChain::Present(present_target) => {
                    record_chain_hops(&mut state.stamps, &segments, &present_target.chain);
                    (
                        present_target.resolved_path,
                        present_target.meta,
                        present_target.target_stamp,
                    )
                }
                ResolvedChain::Absent { .. } => {
                    return Err(InputError::Io {
                        path: base_rel.clone(),
                        source: io::Error::new(
                            io::ErrorKind::NotFound,
                            "dangling symlink inside tracked tree",
                        ),
                    });
                }
            }
        } else {
            let stamp = entry_stamp(&entry_path, &sym_meta);
            (entry_path, sym_meta, stamp)
        };

        if meta.is_dir() {
            let dir_id = (target_stamp.volume_or_dev, target_stamp.inode_or_id);
            if target_stamp.has_identity && !state.active_dirs.insert(dir_id) {
                return Err(InputError::Io {
                    path: base_rel.clone(),
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "directory symlink cycle in tracked tree",
                    ),
                });
            }
            state
                .stamps
                .insert(segments.clone(), ChainStep::tracked_entry(target_stamp));
            state.entries.push(TreeEntry::Dir {
                segments: segments.clone(),
                mode: mode_of(&meta),
            });
            let res = collect_tree(canonical_root, &resolved_path, base_rel, &segments, state);
            if target_stamp.has_identity {
                state.active_dirs.remove(&dir_id);
            }
            res?;
        } else if meta.is_file() {
            let pre_stat = stat_of(&meta);
            let file = File::open(&resolved_path).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            let fd_before = file.metadata().map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            let digest = digest_reader(&file).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            let fd_after = file.metadata().map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            let fd_stamp_after = entry_stamp_from_file(&file).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            drop(file);
            let path_after =
                fs::symlink_metadata(&resolved_path).map_err(|source| InputError::Io {
                    path: base_rel.clone(),
                    source,
                })?;
            if stat_of(&fd_before) != pre_stat
                || stat_of(&fd_after) != pre_stat
                || fd_stamp_after != target_stamp
                || entry_stamp(&resolved_path, &path_after) != target_stamp
            {
                return Err(InputError::InputMutatedDuringRun {
                    path: base_rel.clone(),
                });
            }
            state
                .stamps
                .insert(segments.clone(), ChainStep::tracked_entry(target_stamp));
            state.entries.push(TreeEntry::File {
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
    use std::collections::BTreeMap;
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

    #[test]
    fn refuses_transient_window_without_stable_identity_per_volume_witness_or_advanced_clock() {
        use super::{
            ChainStep, EntryStamp, InputError, PathStability, PreRunPathCheck,
            verify_stable_execution_window,
        };
        use crate::cache::inputs::settled_stat::Timestamp;

        let rel = RelativePath::new("fixtures/payload.bin").unwrap();
        let presence = PathPresence::Present {
            content_digest: Sha256::digest(b"ALPHA-01"),
            mode: 0o644,
            size: 8,
        };

        // 1. Missing identity or zero ctime fails closed even when pre == post.
        let unstable_stamp = EntryStamp {
            volume_or_dev: 0,
            inode_or_id: 0,
            size: 8,
            mode_or_attrs: 0o644,
            mtime: Timestamp::new(100, 50),
            ctime: Timestamp::default(),
            creation_time: Timestamp::default(),
            has_identity: false,
        };
        let unstable = PathStability::Single {
            chain: Vec::new(),
            target: unstable_stamp,
        };
        let pre_fences_v1 = BTreeMap::from([(1_u64, Timestamp::new(101, 1))]);
        let post_fences_v1 = BTreeMap::from([(1_u64, Timestamp::new(101, 5))]);
        let check_unstable = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &unstable,
            pre_fences: &pre_fences_v1,
        };
        assert!(matches!(
            verify_stable_execution_window(&check_unstable, presence, &unstable, &post_fences_v1),
            Err(InputError::UnstableInputProof { .. })
        ));

        // 2. Unadvanced fine-grained clock fence (pre_fence == pre.ctime) fails closed.
        let fine_stamp = EntryStamp {
            volume_or_dev: 1,
            inode_or_id: 42,
            size: 8,
            mode_or_attrs: 0o644,
            mtime: Timestamp::new(100, 500),
            ctime: Timestamp::new(100, 500),
            creation_time: Timestamp::default(),
            has_identity: true,
        };
        let fine = PathStability::Single {
            chain: vec![ChainStep::traversed_dir(fine_stamp)],
            target: fine_stamp,
        };
        let same_tick_fences = BTreeMap::from([(1_u64, Timestamp::new(100, 500))]);
        let check_same_tick = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &fine,
            pre_fences: &same_tick_fences,
        };
        assert!(matches!(
            verify_stable_execution_window(&check_same_tick, presence, &fine, &post_fences_v1),
            Err(InputError::UnstableInputProof { .. })
        ));

        // 3. Coarse 1-second timestamp (nanos == 0) requires fence in strictly later second.
        let coarse_stamp = EntryStamp {
            ctime: Timestamp::new(100, 0),
            mtime: Timestamp::new(100, 0),
            ..fine_stamp
        };
        let coarse = PathStability::Single {
            chain: vec![ChainStep::traversed_dir(coarse_stamp)],
            target: coarse_stamp,
        };
        let coarse_same_sec = BTreeMap::from([(1_u64, Timestamp::new(100, 999_999_999))]);
        let check_coarse_same_sec = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &coarse,
            pre_fences: &coarse_same_sec,
        };
        assert!(matches!(
            verify_stable_execution_window(
                &check_coarse_same_sec,
                presence,
                &coarse,
                &post_fences_v1,
            ),
            Err(InputError::UnstableInputProof { .. })
        ));

        // 4. Witness on volume 1 does NOT prove clock advance for an input on volume 2!
        let vol2_stamp = EntryStamp {
            volume_or_dev: 2,
            ..coarse_stamp
        };
        let vol2 = PathStability::Single {
            chain: vec![ChainStep::traversed_dir(coarse_stamp)],
            target: vol2_stamp,
        };
        let check_wrong_vol = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &vol2,
            pre_fences: &pre_fences_v1,
        };
        assert!(matches!(
            verify_stable_execution_window(&check_wrong_vol, presence, &vol2, &post_fences_v1),
            Err(InputError::UnstableInputProof { .. })
        ));

        // 5. Regressed post-exit clock fence fails closed; matching per-volume monotonic fence succeeds.
        let check_valid = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &coarse,
            pre_fences: &pre_fences_v1,
        };
        let regressed_post = BTreeMap::from([(1_u64, Timestamp::new(100, 900))]);
        assert!(matches!(
            verify_stable_execution_window(&check_valid, presence, &coarse, &regressed_post),
            Err(InputError::UnstableInputProof { .. })
        ));
        assert!(
            verify_stable_execution_window(&check_valid, presence, &coarse, &post_fences_v1)
                .is_ok()
        );
    }
}
