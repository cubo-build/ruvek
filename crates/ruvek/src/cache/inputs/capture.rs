// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Workspace-contained path capture, symlink escape guard, execution-bound
//! tracked process runner, and settled-stat / content revalidation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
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

static WITNESS_SEQ: AtomicU64 = AtomicU64::new(0);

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
    /// Process supervision policy or terminal color policy did not match the
    /// bound [`ToolSettings`].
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
/// [`ToolSettings`] and [`ProcessPolicy`] before spawn, respecting `command`'s
/// `NO_COLOR` configuration (including `env_remove`), proving stable input
/// identity against transient `A -> B -> A` mid-run mutations, and recording an
/// immutable [`CapturedProcessInputs`] bound to [`BoundProcessOutcome::run_id`].
///
/// # Errors
/// Returns [`InputError`] if policy verification, path capture, symlink
/// containment, environment unification, stability proof, mid-run mutation
/// checks, or process supervision fails.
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
    //    environment overrides (including `command.env_remove("NO_COLOR")`) and
    //    rejecting conflicting definitions.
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
            let current = std::env::var_os("NO_COLOR");
            effective_env.insert(no_color_key, current.clone());
            current
        }
    };

    // 2. Capture BOTH declared and observed paths with stability witnesses
    //    BEFORE spawning, then advance past the pre-spawn filesystem ctime tick
    //    so any transient A -> B -> A mutation during execution is detected.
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

    let witness_anchor = pre_declared
        .first()
        .or_else(|| pre_observed.first())
        .map(|(tracked, _)| tracked.path().clone());
    let mut witness = match &witness_anchor {
        Some(anchor) => Some(WitnessGuard::new(anchor)?),
        None => None,
    };
    let pre_fence_ctime = if let Some(anchor) = &witness_anchor {
        let mut max_pre_ctime = Timestamp::default();
        for (tracked, stability) in pre_declared.iter().chain(pre_observed.iter()) {
            if !stability.has_stable_proof() {
                return Err(InputError::UnstableInputProof {
                    path: tracked.path().clone(),
                });
            }
            if let Some(ts) = stability.max_ctime() {
                max_pre_ctime = max_pre_ctime.max(ts);
            }
        }
        let guard = witness.as_mut().expect("witness initialized for anchor");
        Some(guard.advance_past(max_pre_ctime, anchor)?)
    } else {
        None
    };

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

    // 5. Re-capture declared and observed paths after execution and refuse both
    //    observed mutations (including A -> B -> A and Absent -> B -> Absent)
    //    and any path lacking stable proof across the execution window.
    let post_fence_ctime = match (&mut witness, &witness_anchor) {
        (Some(guard), Some(anchor)) => Some(guard.sample_ctime(anchor)?),
        _ => None,
    };
    for (pre, pre_stability) in &pre_declared {
        let (post, post_stability) =
            capture_path_with_stability(checkout_root, pre.path().clone(), pre.kind(), None)?;
        let check = PreRunPathCheck {
            path: pre.path(),
            presence: pre.presence(),
            stability: pre_stability,
            pre_fence_ctime,
        };
        verify_stable_execution_window(&check, post.presence(), &post_stability, post_fence_ctime)?;
    }
    for (pre, pre_stability) in &pre_observed {
        let (post, post_stability) =
            capture_path_with_stability(checkout_root, pre.path().clone(), pre.kind(), None)?;
        let check = PreRunPathCheck {
            path: pre.path(),
            presence: pre.presence(),
            stability: pre_stability,
            pre_fence_ctime,
        };
        verify_stable_execution_window(&check, post.presence(), &post_stability, post_fence_ctime)?;
    }

    // 6. Construct immutable execution-bound CapturedProcessInputs carrying the
    //    pre-spawn ToolSettings and ProcessPolicy.
    let binding = ExecutionBinding::from_bound(&bound, bound_tool);
    let mut record = ProcessInputRecord::for_lookup(bound.target().clone());
    for (tracked, _) in pre_declared {
        let rel_str = tracked.path().as_str().to_owned();
        record.record_declared_path(tracked)?;
        record.record_effect(ObservedEffect::new(EffectKind::DeclaredRead, rel_str));
    }
    for (tracked, _) in pre_observed {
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
        self.has_identity && self.ctime != Timestamp::default()
    }
}

#[derive(Clone, Debug)]
pub(crate) enum PathStability {
    Single(EntryStamp),
    AbsentAncestor { depth: usize, ancestor: EntryStamp },
    Multi(BTreeMap<Vec<Vec<u8>>, EntryStamp>),
}

impl PartialEq for PathStability {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Single(a), Self::Single(b)) => a == b,
            (
                Self::AbsentAncestor {
                    depth: da,
                    ancestor: aa,
                },
                Self::AbsentAncestor {
                    depth: db,
                    ancestor: ab,
                },
            ) => da == db && aa == ab,
            (Self::Multi(a), Self::Multi(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for PathStability {}

impl PathStability {
    pub(crate) fn has_stable_proof(&self) -> bool {
        match self {
            Self::Single(stamp)
            | Self::AbsentAncestor {
                ancestor: stamp, ..
            } => stamp.has_stable_proof(),
            Self::Multi(stamps) => {
                !stamps.is_empty() && stamps.values().all(EntryStamp::has_stable_proof)
            }
        }
    }

    pub(crate) fn max_ctime(&self) -> Option<Timestamp> {
        match self {
            Self::Single(stamp)
            | Self::AbsentAncestor {
                ancestor: stamp, ..
            } => Some(stamp.ctime),
            Self::Multi(stamps) => stamps.values().map(|stamp| stamp.ctime).max(),
        }
    }
}

struct PreRunPathCheck<'a> {
    path: &'a RelativePath,
    presence: PathPresence,
    stability: &'a PathStability,
    pre_fence_ctime: Option<Timestamp>,
}

fn verify_stable_execution_window(
    pre: &PreRunPathCheck<'_>,
    post_presence: PathPresence,
    post_stability: &PathStability,
    post_fence_ctime: Option<Timestamp>,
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
    let (Some(pre_fence), Some(post_fence), Some(max_pre)) = (
        pre.pre_fence_ctime,
        post_fence_ctime,
        pre.stability.max_ctime(),
    ) else {
        return Err(InputError::UnstableInputProof {
            path: pre.path.clone(),
        });
    };
    if !ctime_strictly_after(pre_fence, max_pre)
        || post_fence < pre_fence
        || !ctime_strictly_after(post_fence, max_pre)
    {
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

struct WitnessGuard {
    path: PathBuf,
    counter: u8,
}

impl WitnessGuard {
    fn new(err_path: &RelativePath) -> Result<Self, InputError> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = WITNESS_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("ruvek-input-witness-{pid}-{seq}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut file) => {
                    file.write_all(&[0]).map_err(|source| InputError::Io {
                        path: err_path.clone(),
                        source,
                    })?;
                    return Ok(Self {
                        path: candidate,
                        counter: 1,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(source) => {
                    return Err(InputError::Io {
                        path: err_path.clone(),
                        source,
                    });
                }
            }
        }
        Err(InputError::UnstableInputProof {
            path: err_path.clone(),
        })
    }

    fn sample_ctime(&mut self, err_path: &RelativePath) -> Result<Timestamp, InputError> {
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)
                .map_err(|source| InputError::Io {
                    path: err_path.clone(),
                    source,
                })?;
            let byte = self.counter;
            self.counter = self.counter.wrapping_add(1);
            file.write_all(&[byte]).map_err(|source| InputError::Io {
                path: err_path.clone(),
                source,
            })?;
        }
        let meta = fs::metadata(&self.path).map_err(|source| InputError::Io {
            path: err_path.clone(),
            source,
        })?;
        let stamp = entry_stamp(&self.path, &meta);
        if !stamp.has_stable_proof() {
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

impl Drop for WitnessGuard {
    fn drop(&mut self) {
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
        has_identity: stat.inode() != 0,
    }
}

#[cfg(windows)]
mod win_stamp {
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::mem::{MaybeUninit, size_of};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::Path;

    use crate::cache::inputs::settled_stat::Timestamp;

    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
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

    pub(super) fn query(path: &Path) -> Option<WinEntryInfo> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(BACKUP_SEMANTICS)
            .open(path)
            .ok()?;

        let mut basic = MaybeUninit::<FileBasicInfo>::uninit();
        // SAFETY: FILE_BASIC_INFO writes a fixed C struct to a properly aligned buffer.
        let basic_ok = unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle(),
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
                handle.as_raw_handle(),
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
fn entry_stamp(path: &Path, meta: &Metadata) -> EntryStamp {
    let stat = stat_of(meta);
    if let Some(win) = win_stamp::query(path) {
        EntryStamp {
            volume_or_dev: win.volume,
            inode_or_id: u128::from_le_bytes(win.file_id),
            size: stat.size(),
            mode_or_attrs: win.attributes,
            mtime: win.write_time.unwrap_or(stat.mtime()),
            ctime: win.change_time.unwrap_or_default(),
            creation_time: win.creation_time.unwrap_or_default(),
            has_identity: true,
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
    let (tracked, _) = capture_path_with_stability(checkout_root, relative, kind, scan)?;
    Ok(tracked)
}

fn capture_path_with_stability(
    checkout_root: &Path,
    relative: RelativePath,
    kind: PathKind,
    scan: Option<&Scan>,
) -> Result<(TrackedPath, PathStability), InputError> {
    let canonical_root = fs::canonicalize(checkout_root).map_err(|source| InputError::Io {
        path: relative.clone(),
        source,
    })?;
    check_symlink_containment(&canonical_root, &relative)?;
    let full = canonical_root.join(relative.to_path_buf());
    match fs::metadata(&full) {
        Ok(meta) => {
            let (presence, local_meta, stability) = capture_present_with_stability(
                &canonical_root,
                &full,
                &relative,
                kind,
                &meta,
                scan,
            )?;
            Ok((
                TrackedPath::new(relative, kind, presence, local_meta),
                stability,
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let stability = capture_absent_stability(&canonical_root, &relative)?;
            Ok((
                TrackedPath::new(relative, kind, PathPresence::Absent, None),
                stability,
            ))
        }
        Err(source) => Err(InputError::Io {
            path: relative,
            source,
        }),
    }
}

fn capture_absent_stability(
    canonical_root: &Path,
    relative: &RelativePath,
) -> Result<PathStability, InputError> {
    let mut deepest = canonical_root.to_path_buf();
    let mut depth = 0_usize;
    let segments: Vec<&str> = relative.as_str().split('/').collect();
    for seg in segments.iter().take(segments.len().saturating_sub(1)) {
        let candidate = deepest.join(seg);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_dir() => {
                deepest = candidate;
                depth += 1;
            }
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(InputError::Io {
                    path: relative.clone(),
                    source,
                });
            }
        }
    }
    let meta = fs::metadata(&deepest).map_err(|source| InputError::Io {
        path: relative.clone(),
        source,
    })?;
    Ok(PathStability::AbsentAncestor {
        depth,
        ancestor: entry_stamp(&deepest, &meta),
    })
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
            let Ok((current_presence, _, _)) = capture_present_with_stability(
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

fn capture_present_with_stability(
    canonical_root: &Path,
    full: &Path,
    relative: &RelativePath,
    kind: PathKind,
    meta: &Metadata,
    scan: Option<&Scan>,
) -> Result<(PathPresence, Option<LocalFileMeta>, PathStability), InputError> {
    let stat = stat_of(meta);
    let settle = match (kind, scan) {
        (PathKind::File, Some(scan)) => scan.settle(stat),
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
            let pre_open_stamp = entry_stamp(full, meta);
            let file = File::open(full).map_err(|source| InputError::Io {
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
            drop(file);
            let path_meta_after = fs::metadata(full).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let post_read_stamp = entry_stamp(full, &path_meta_after);
            if stat_of(&fd_meta_before) != stat
                || stat_of(&fd_meta_after) != stat
                || post_read_stamp != pre_open_stamp
            {
                return Err(InputError::InputMutatedDuringRun {
                    path: relative.clone(),
                });
            }
            (
                digest,
                meta.len(),
                mode_of(meta),
                PathStability::Single(pre_open_stamp),
            )
        }
        PathKind::Metadata => {
            let mut framer = Framer::new(METADATA_DOMAIN);
            framer
                .number("size", meta.len())
                .number("mode", u64::from(mode_of(meta)))
                .number("is_dir", u64::from(meta.is_dir()));
            (
                framer.finish(),
                meta.len(),
                mode_of(meta),
                PathStability::Single(entry_stamp(full, meta)),
            )
        }
        PathKind::Listing => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let (digest, mut stamps) = hash_listing(canonical_root, full, relative)?;
            stamps.insert(Vec::new(), entry_stamp(full, meta));
            (digest, 0, mode_of(meta), PathStability::Multi(stamps))
        }
        PathKind::Tree => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let (digest, mut stamps) = hash_tree(canonical_root, full, relative)?;
            stamps.insert(Vec::new(), entry_stamp(full, meta));
            (digest, 0, mode_of(meta), PathStability::Multi(stamps))
        }
    };
    Ok((
        PathPresence::Present {
            content_digest: digest,
            mode,
            size,
        },
        Some(LocalFileMeta::new(stat, settle)),
        stability,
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
) -> Result<(InputDigest, BTreeMap<Vec<Vec<u8>>, EntryStamp>), InputError> {
    let mut entries: BTreeSet<Vec<Vec<u8>>> = BTreeSet::new();
    let mut stamps: BTreeMap<Vec<Vec<u8>>, EntryStamp> = BTreeMap::new();
    collect_listing_level(
        canonical_root,
        dir,
        relative,
        None,
        &mut entries,
        &mut stamps,
    )?;
    let mut framer = Framer::new(LISTING_DOMAIN);
    framer.number("count", entries.len() as u64);
    for segments in entries {
        framer.number("segment_count", segments.len() as u64);
        for seg in segments {
            framer.bytes("segment", &seg);
        }
    }
    Ok((framer.finish(), stamps))
}

fn collect_listing_level(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    parent_name: Option<&[u8]>,
    out: &mut BTreeSet<Vec<Vec<u8>>>,
    stamps: &mut BTreeMap<Vec<Vec<u8>>, EntryStamp>,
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
        out.insert(key.clone());
        if parent_name.is_none()
            && let Ok(dir_meta) = fs::metadata(&entry_path)
            && dir_meta.is_dir()
        {
            stamps.insert(key, entry_stamp(&entry_path, &dir_meta));
            collect_listing_level(
                canonical_root,
                &entry_path,
                base_rel,
                Some(&raw_name),
                out,
                stamps,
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

fn hash_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
) -> Result<(InputDigest, BTreeMap<Vec<Vec<u8>>, EntryStamp>), InputError> {
    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut stamps: BTreeMap<Vec<Vec<u8>>, EntryStamp> = BTreeMap::new();
    collect_tree(
        canonical_root,
        dir,
        base_rel,
        &[],
        &mut entries,
        &mut stamps,
    )?;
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
    Ok((framer.finish(), stamps))
}

fn collect_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    prefix: &[Vec<u8>],
    out: &mut Vec<TreeEntry>,
    stamps: &mut BTreeMap<Vec<Vec<u8>>, EntryStamp>,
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
            stamps.insert(segments.clone(), entry_stamp(&entry_path, &meta));
            out.push(TreeEntry::Dir {
                segments: segments.clone(),
                mode: mode_of(&meta),
            });
            collect_tree(
                canonical_root,
                &entry_path,
                base_rel,
                &segments,
                out,
                stamps,
            )?;
        } else if meta.is_file() {
            let pre_open_stamp = entry_stamp(&entry_path, &meta);
            let pre_stat = stat_of(&meta);
            let file = File::open(&entry_path).map_err(|source| InputError::Io {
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
            drop(file);
            let path_after = fs::metadata(&entry_path).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            if stat_of(&fd_before) != pre_stat
                || stat_of(&fd_after) != pre_stat
                || entry_stamp(&entry_path, &path_after) != pre_open_stamp
            {
                return Err(InputError::InputMutatedDuringRun {
                    path: base_rel.clone(),
                });
            }
            stamps.insert(segments.clone(), pre_open_stamp);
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

    #[test]
    fn refuses_transient_window_without_stable_identity_or_advanced_clock_fence() {
        use super::{
            EntryStamp, InputError, PathStability, PreRunPathCheck, verify_stable_execution_window,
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
        let unstable = PathStability::Single(unstable_stamp);
        let check_unstable = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &unstable,
            pre_fence_ctime: Some(Timestamp::new(101, 0)),
        };
        assert!(matches!(
            verify_stable_execution_window(
                &check_unstable,
                presence,
                &unstable,
                Some(Timestamp::new(101, 5)),
            ),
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
        let fine = PathStability::Single(fine_stamp);
        let check_same_tick = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &fine,
            pre_fence_ctime: Some(Timestamp::new(100, 500)),
        };
        assert!(matches!(
            verify_stable_execution_window(
                &check_same_tick,
                presence,
                &fine,
                Some(Timestamp::new(100, 600)),
            ),
            Err(InputError::UnstableInputProof { .. })
        ));

        // 3. Coarse 1-second timestamp (nanos == 0) requires fence in strictly later second.
        let coarse_stamp = EntryStamp {
            ctime: Timestamp::new(100, 0),
            mtime: Timestamp::new(100, 0),
            ..fine_stamp
        };
        let coarse = PathStability::Single(coarse_stamp);
        let check_coarse_same_sec = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &coarse,
            pre_fence_ctime: Some(Timestamp::new(100, 999_999_999)),
        };
        assert!(matches!(
            verify_stable_execution_window(
                &check_coarse_same_sec,
                presence,
                &coarse,
                Some(Timestamp::new(101, 10)),
            ),
            Err(InputError::UnstableInputProof { .. })
        ));

        // 4. Regressed post-exit clock fence fails closed; strictly monotonic fence succeeds.
        let check_valid = PreRunPathCheck {
            path: &rel,
            presence,
            stability: &coarse,
            pre_fence_ctime: Some(Timestamp::new(101, 1)),
        };
        assert!(matches!(
            verify_stable_execution_window(
                &check_valid,
                presence,
                &coarse,
                Some(Timestamp::new(100, 900)),
            ),
            Err(InputError::UnstableInputProof { .. })
        ));
        assert!(
            verify_stable_execution_window(
                &check_valid,
                presence,
                &coarse,
                Some(Timestamp::new(101, 2)),
            )
            .is_ok()
        );
    }
}
