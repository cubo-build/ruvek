// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Portable cache identity computation, unknown-effect refusal, first-mismatch
//! invalidation reporting, and execution-bound completion-receipt certification.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::Path;

use crate::cache::completion::{CompletionReceipt, InvocationId, TargetId};

use super::capture::{InputError, PathValidation, ValidationMode, revalidate_path};
use super::digest::{Framer, InputDigest};
use super::model::{
    CapturedProcessInputs, ColorMode, EffectKind, EnvValueFingerprint, ExecutionBinding,
    ObservedEffect, PathPresence, ProcessInputRecord, RelativePath, ToolSettings, TrackedPath,
    UnknownEffectKind, normalize_env_name,
};

const PORTABLE_DECLARED_DOMAIN: &str = "ruvek-cache-declared-v1";
const PORTABLE_OBSERVED_DOMAIN: &str = "ruvek-cache-observed-v1";
const PORTABLE_KEY_DOMAIN: &str = "ruvek-cache-portable-key-v1";

/// Ordered classification of input mismatches.
///
/// The variant order defines the deterministic priority when reporting the
/// first mismatched input class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum InputClass {
    /// An unknown or untracked side effect was observed (always fail-closed).
    UnknownEffect,
    /// Relevant tool or harness settings changed (toolchain, flags, color mode).
    ToolSettings,
    /// A declared workspace path changed, appeared, vanished, or escaped root.
    DeclaredPath,
    /// An observed per-process path changed, appeared, vanished, or escaped root.
    ObservedPath,
    /// A declared environment variable changed between absent, empty, or value.
    DeclaredEnv,
    /// An observed per-process environment variable changed between absent,
    /// empty, or value.
    ObservedEnv,
}

impl InputClass {
    /// Stable lowercase identifier for this input class.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UnknownEffect => "unknown_effect",
            Self::ToolSettings => "tool_settings",
            Self::DeclaredPath => "declared_path",
            Self::ObservedPath => "observed_path",
            Self::DeclaredEnv => "declared_env",
            Self::ObservedEnv => "observed_env",
        }
    }
}

impl fmt::Display for InputClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One privacy-safe input mismatch entry.
///
/// Never contains raw environment variable values or absolute checkout paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputMismatch {
    class: InputClass,
    process: Option<TargetId>,
    subject: String,
    reason: String,
}

impl InputMismatch {
    pub(crate) fn new(
        class: InputClass,
        process: Option<TargetId>,
        subject: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            class,
            process,
            subject: subject.into(),
            reason: reason.into(),
        }
    }

    /// Input class of this mismatch.
    #[must_use]
    pub const fn class(&self) -> InputClass {
        self.class
    }

    /// Originating process target, when scoped to a specific process.
    #[must_use]
    pub fn process(&self) -> Option<&TargetId> {
        self.process.as_ref()
    }

    /// Privacy-safe subject name (env variable name, relative path, or setting).
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Privacy-safe reason describing the transition without revealing values.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for InputMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.process {
            Some(proc_id) => write!(
                f,
                "{}[{}] '{}': {}",
                self.class, proc_id, self.subject, self.reason
            ),
            None => write!(f, "{} '{}': {}", self.class, self.subject, self.reason),
        }
    }
}

/// Structured explanation of why a cached receipt was invalidated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidationReport {
    mismatches: Vec<InputMismatch>,
}

impl InvalidationReport {
    pub(crate) fn new(mut mismatches: Vec<InputMismatch>) -> Option<Self> {
        if mismatches.is_empty() {
            return None;
        }
        mismatches.sort_by(|a, b| {
            a.class
                .cmp(&b.class)
                .then_with(|| a.process.cmp(&b.process))
                .then_with(|| a.subject.cmp(&b.subject))
        });
        Some(Self { mismatches })
    }

    /// First mismatched input according to deterministic [`InputClass`] order.
    #[must_use]
    pub fn first_mismatch(&self) -> &InputMismatch {
        &self.mismatches[0]
    }

    /// First mismatched [`InputClass`].
    #[must_use]
    pub fn first_class(&self) -> InputClass {
        self.mismatches[0].class
    }

    /// All recorded mismatches in deterministic order.
    #[must_use]
    pub fn mismatches(&self) -> &[InputMismatch] {
        &self.mismatches
    }

    /// Concise, privacy-safe explanation naming the first mismatched class and
    /// subject without exposing secret values or private checkout paths.
    #[must_use]
    pub fn explain(&self) -> String {
        let first = self.first_mismatch();
        if self.mismatches.len() == 1 {
            format!("invalidated by {first}")
        } else {
            format!(
                "invalidated by {first} (+{} more mismatch(es))",
                self.mismatches.len() - 1
            )
        }
    }
}

impl fmt::Display for InvalidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.explain())
    }
}

/// Reason a run or snapshot cannot be cached.
///
/// Uses closed [`UnknownEffectKind`] variants and redacted digests so free-form
/// tags, private paths, or secret values never leak through error formatting.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UncacheableReason {
    /// An unknown or untracked effect was observed.
    UnknownEffect {
        process: TargetId,
        kind: UnknownEffectKind,
        subject_digest: InputDigest,
    },
    /// A declared or observed effect was recorded without a corresponding
    /// per-process path or environment fingerprint.
    UnfingerprintedEffect {
        process: TargetId,
        kind: EffectKind,
        subject_digest: InputDigest,
    },
    /// Snapshot was not bound to the completion receipt's exact execution and
    /// approved `run_id`s.
    ExecutionBindingMismatch { detail: String },
    /// Completion receipt and input snapshot did not cover the exact same
    /// target set.
    IncompleteCompletionReceipt { detail: String },
    /// Completion receipt did not record a cacheable pass.
    NonPassingReceipt {
        executed: u64,
        passed: u64,
        failed: u64,
    },
}

impl fmt::Display for UncacheableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEffect {
                process,
                kind,
                subject_digest,
            } => write!(
                f,
                "uncacheable unknown effect '{}' (sha256:{}) in process '{process}'",
                kind.label(),
                subject_digest.short_hex()
            ),
            Self::UnfingerprintedEffect {
                process,
                kind,
                subject_digest,
            } => write!(
                f,
                "uncacheable unfingerprinted {} effect (sha256:{}) in process '{process}'",
                kind.label(),
                subject_digest.short_hex()
            ),
            Self::ExecutionBindingMismatch { detail } => {
                write!(f, "uncacheable execution binding mismatch: {detail}")
            }
            Self::IncompleteCompletionReceipt { detail } => {
                write!(f, "uncacheable incomplete completion receipt: {detail}")
            }
            Self::NonPassingReceipt {
                executed,
                passed,
                failed,
            } => write!(
                f,
                "uncacheable non-passing receipt (executed={executed}, passed={passed}, failed={failed})"
            ),
        }
    }
}

impl std::error::Error for UncacheableReason {}

/// Portable identity computed separately from checkout paths and local stat.
///
/// Two equivalent checkouts at different absolute paths yield the exact same
/// [`PortableIdentity`] for identical tracked inputs and tool settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortableIdentity {
    tool_digest: InputDigest,
    declared_digest: InputDigest,
    observed_digest: InputDigest,
    combined: InputDigest,
}

impl PortableIdentity {
    /// Fingerprint of the tool and harness settings alone.
    #[must_use]
    pub const fn tool_digest(&self) -> InputDigest {
        self.tool_digest
    }

    /// Fingerprint of all declared paths and declared environment states.
    #[must_use]
    pub const fn declared_digest(&self) -> InputDigest {
        self.declared_digest
    }

    /// Fingerprint of all observed per-process paths and environment states.
    #[must_use]
    pub const fn observed_digest(&self) -> InputDigest {
        self.observed_digest
    }

    /// Combined portable identity digest.
    #[must_use]
    pub const fn digest(&self) -> InputDigest {
        self.combined
    }
}

impl fmt::Display for PortableIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.combined)
    }
}

/// Complete tracked input snapshot for an invocation across one or more
/// processes.
///
/// Snapshots built via [`Self::from_captured`] are sealed with per-target
/// [`ExecutionBinding`]s and cannot be mutated via [`Self::insert_process`].
/// Snapshots built via [`Self::for_lookup`] are mutable for cache lookup
/// comparisons only and can never be certified into an [`InputReceipt`].
#[derive(Clone, PartialEq, Eq)]
pub struct InputSnapshot {
    invocation: Option<InvocationId>,
    tool: ToolSettings,
    processes: BTreeMap<TargetId, ProcessInputRecord>,
    bindings: BTreeMap<TargetId, ExecutionBinding>,
}

impl fmt::Debug for InputSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputSnapshot")
            .field("invocation", &self.invocation)
            .field("tool", &self.tool)
            .field("process_count", &self.processes.len())
            .field("sealed", &self.invocation.is_some())
            .finish()
    }
}

impl InputSnapshot {
    /// Creates a sealed, invocation-bound input snapshot exclusively from
    /// immutable [`CapturedProcessInputs`] produced by
    /// [`super::run_tracked_target`].
    ///
    /// Verifies that at least one captured process is supplied and that every
    /// captured process was bound **before spawn** to `tool` (including its
    /// [`ColorMode`] and [`crate::build::process::ProcessPolicy`]).
    ///
    /// # Errors
    /// Returns [`InputError::PolicyMismatch`] if `tool`'s color or supervision
    /// policy differs from a captured process's pre-spawn binding,
    /// [`InputError::ToolSettingsMismatch`] if `captured` is empty or `tool`
    /// differs from the pre-spawn [`ToolSettings`], or
    /// [`InputError::DuplicateProcessRecord`] if the same target appears more
    /// than once with conflicting contents or bindings.
    pub fn from_captured<I>(
        invocation: InvocationId,
        tool: ToolSettings,
        captured: I,
    ) -> Result<Self, InputError>
    where
        I: IntoIterator<Item = CapturedProcessInputs>,
    {
        let mut processes = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        for item in captured {
            let (binding, record) = item.into_parts();
            if binding.tool().process_policy() != tool.process_policy()
                || binding.tool().color_mode() != tool.color_mode()
            {
                return Err(InputError::PolicyMismatch);
            }
            if binding.tool() != &tool {
                return Err(InputError::ToolSettingsMismatch);
            }
            let key = record.process().clone();
            match (processes.get(&key), bindings.get(&key)) {
                (None, None) => {
                    processes.insert(key.clone(), record);
                    bindings.insert(key, binding);
                }
                (Some(existing_rec), Some(existing_bind))
                    if existing_rec == &record && existing_bind == &binding => {}
                _ => return Err(InputError::DuplicateProcessRecord { target: key }),
            }
        }
        if processes.is_empty() {
            return Err(InputError::ToolSettingsMismatch);
        }
        Ok(Self {
            invocation: Some(invocation),
            tool,
            processes,
            bindings,
        })
    }

    /// Creates an unbound input snapshot for cache lookup comparisons
    /// ([`evaluate_cache`]).
    #[must_use]
    pub fn for_lookup(tool: ToolSettings) -> Self {
        Self {
            invocation: None,
            tool,
            processes: BTreeMap::new(),
            bindings: BTreeMap::new(),
        }
    }

    /// Inserts an unbound per-process input record into a lookup snapshot
    /// without overwriting an existing conflicting record (including any
    /// recorded unknown effects).
    ///
    /// Refuses insertion into a sealed snapshot created by
    /// [`Self::from_captured`].
    ///
    /// # Errors
    /// Returns [`InputError::SealedSnapshot`] if called on a captured snapshot,
    /// [`InputError::PolicyMismatch`] if `record` recorded terminal color
    /// observations under a [`ColorMode`] different from `self.tool()`, or
    /// [`InputError::DuplicateProcessRecord`] if the target already exists with
    /// different inputs or effects.
    pub fn insert_process(&mut self, record: ProcessInputRecord) -> Result<(), InputError> {
        if self.invocation.is_some() {
            return Err(InputError::SealedSnapshot);
        }
        if let Some(recorded_mode) = record.terminal_color_mode()
            && recorded_mode != self.tool.color_mode()
        {
            return Err(InputError::PolicyMismatch);
        }
        let key = record.process().clone();
        match self.processes.get(&key) {
            None => {
                self.processes.insert(key, record);
                Ok(())
            }
            Some(existing) if existing == &record => Ok(()),
            Some(_) => Err(InputError::DuplicateProcessRecord { target: key }),
        }
    }

    /// Bound invocation identity, if created via [`Self::from_captured`].
    #[must_use]
    pub fn invocation(&self) -> Option<&InvocationId> {
        self.invocation.as_ref()
    }

    /// Tool settings captured in this snapshot.
    #[must_use]
    pub fn tool(&self) -> &ToolSettings {
        &self.tool
    }

    /// Per-process input records keyed by [`TargetId`].
    #[must_use]
    pub fn processes(&self) -> &BTreeMap<TargetId, ProcessInputRecord> {
        &self.processes
    }

    /// Returns the first unknown effect across all processes, if any.
    #[must_use]
    pub fn first_unknown_effect(&self) -> Option<(&TargetId, &ObservedEffect)> {
        for (target, proc_rec) in &self.processes {
            if let Some(effect) = proc_rec.first_unknown_effect() {
                return Some((target, effect));
            }
        }
        None
    }

    /// Computes the checkout-independent [`PortableIdentity`], failing closed
    /// if any process recorded an unknown effect or an effect lacking its
    /// corresponding per-process fingerprint.
    ///
    /// # Errors
    /// Returns [`UncacheableReason::UnknownEffect`] or
    /// [`UncacheableReason::UnfingerprintedEffect`].
    pub fn portable_identity(&self) -> Result<PortableIdentity, UncacheableReason> {
        let no_color_key = normalize_env_name("NO_COLOR");
        for (process, proc_rec) in &self.processes {
            validate_process_effects(process, proc_rec)?;
            if self.invocation.is_some() {
                let Some(binding) = self.bindings.get(process) else {
                    return Err(UncacheableReason::ExecutionBindingMismatch {
                        detail: format!(
                            "sealed snapshot process '{process}' lacks pre-spawn execution binding"
                        ),
                    });
                };
                if binding.tool() != &self.tool {
                    return Err(UncacheableReason::ExecutionBindingMismatch {
                        detail: format!(
                            "sealed snapshot process '{process}' tool settings or supervision policy diverged from pre-spawn capture"
                        ),
                    });
                }
            }
            if self.tool.color_mode() == ColorMode::Conditional
                && !proc_rec.observed_env().contains_key(&no_color_key)
                && !proc_rec.declared_env().contains_key(&no_color_key)
            {
                let effect = ObservedEffect::new(EffectKind::ObservedEnv, "NO_COLOR");
                return Err(UncacheableReason::UnfingerprintedEffect {
                    process: process.clone(),
                    kind: EffectKind::ObservedEnv,
                    subject_digest: effect.subject_digest(),
                });
            }
        }

        let tool_digest = self.tool.fingerprint();

        let mut declared = Framer::new(PORTABLE_DECLARED_DOMAIN);
        declared.number("process_count", self.processes.len() as u64);
        for (target, proc_rec) in &self.processes {
            declared.text("process", &target.to_string());
            hash_tracked_paths(&mut declared, proc_rec.declared_paths());
            hash_env_map(&mut declared, proc_rec.declared_env());
        }
        let declared_digest = declared.finish();

        let mut observed = Framer::new(PORTABLE_OBSERVED_DOMAIN);
        observed.number("process_count", self.processes.len() as u64);
        for (target, proc_rec) in &self.processes {
            observed.text("process", &target.to_string());
            hash_tracked_paths(&mut observed, proc_rec.observed_paths());
            hash_env_map(&mut observed, proc_rec.observed_env());
        }
        let observed_digest = observed.finish();

        let mut key = Framer::new(PORTABLE_KEY_DOMAIN);
        key.digest("tool", tool_digest)
            .digest("declared", declared_digest)
            .digest("observed", observed_digest);

        Ok(PortableIdentity {
            tool_digest,
            declared_digest,
            observed_digest,
            combined: key.finish(),
        })
    }
}

fn validate_process_effects(
    process: &TargetId,
    proc_rec: &ProcessInputRecord,
) -> Result<(), UncacheableReason> {
    for effect in proc_rec.effects() {
        validate_single_effect(process, proc_rec, effect)?;
    }
    Ok(())
}

fn validate_single_effect(
    process: &TargetId,
    proc_rec: &ProcessInputRecord,
    effect: &ObservedEffect,
) -> Result<(), UncacheableReason> {
    match effect.kind() {
        EffectKind::Unknown(kind) => Err(UncacheableReason::UnknownEffect {
            process: process.clone(),
            kind,
            subject_digest: effect.subject_digest(),
        }),
        EffectKind::ObservedEnv => {
            let name = normalize_env_name(effect.subject_tag());
            if proc_rec.observed_env().contains_key(&name) {
                Ok(())
            } else {
                Err(UncacheableReason::UnfingerprintedEffect {
                    process: process.clone(),
                    kind: EffectKind::ObservedEnv,
                    subject_digest: effect.subject_digest(),
                })
            }
        }
        EffectKind::ObservedRead => {
            let covered = RelativePath::new(effect.subject_tag())
                .is_some_and(|rel| proc_rec.observed_paths().contains_key(&rel));
            if covered {
                Ok(())
            } else {
                Err(UncacheableReason::UnfingerprintedEffect {
                    process: process.clone(),
                    kind: EffectKind::ObservedRead,
                    subject_digest: effect.subject_digest(),
                })
            }
        }
        EffectKind::DeclaredRead => {
            let covered = RelativePath::new(effect.subject_tag())
                .is_some_and(|rel| proc_rec.declared_paths().contains_key(&rel));
            if covered {
                Ok(())
            } else {
                Err(UncacheableReason::UnfingerprintedEffect {
                    process: process.clone(),
                    kind: EffectKind::DeclaredRead,
                    subject_digest: effect.subject_digest(),
                })
            }
        }
    }
}

fn hash_tracked_paths(framer: &mut Framer, paths: &BTreeMap<RelativePath, TrackedPath>) {
    framer.number("path_count", paths.len() as u64);
    for (rel, tracked) in paths {
        framer
            .text("path", rel.as_str())
            .text("kind", tracked.kind().label());
        match tracked.presence() {
            PathPresence::Absent => {
                framer.text("presence", "absent");
            }
            PathPresence::Present {
                content_digest,
                mode,
                size,
            } => {
                framer
                    .text("presence", "present")
                    .digest("content", content_digest)
                    .number("mode", u64::from(mode))
                    .number("size", size);
            }
        }
    }
}

fn hash_env_map(framer: &mut Framer, envs: &BTreeMap<String, EnvValueFingerprint>) {
    framer.number("env_count", envs.len() as u64);
    for (name, fp) in envs {
        framer.text("env_name", name);
        fp.hash_into(framer);
    }
}

/// Certified cache receipt binding an issue-25 [`CompletionReceipt`] to its
/// execution-bound [`InputSnapshot`], approved `run_id`s, and
/// [`PortableIdentity`].
///
/// [`fmt::Debug`] is redacted and never exposes raw tool flags, extra setting
/// values, effect tags, or artifact paths.
#[derive(Clone, PartialEq, Eq)]
pub struct InputReceipt {
    identity: PortableIdentity,
    completion: CompletionReceipt,
    snapshot: InputSnapshot,
}

impl fmt::Debug for InputReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputReceipt")
            .field("identity", &self.identity)
            .field("invocation", self.completion.invocation())
            .field("target_count", &self.completion.targets().len())
            .field("summary", &self.completion.summary())
            .finish()
    }
}

impl InputReceipt {
    /// Certifies a cacheable receipt from a tracker-verified
    /// [`CompletionReceipt`] and its sealed execution-bound [`InputSnapshot`].
    ///
    /// Binds every target directly to the tracker-proven
    /// [`crate::cache::completion::TargetReceipt::run_id`] carried by
    /// `completion`, failing closed if:
    /// - any process recorded an unknown or unfingerprinted effect;
    /// - `snapshot` is not sealed via [`InputSnapshot::from_captured`] for
    ///   `completion.invocation()`;
    /// - `completion` lacks a tracker-proven `run_id` (e.g. decoded from disk);
    /// - any target's captured `run_id` or `invocation` does not match the
    ///   receipt's own tracker-proven `run_id`;
    /// - `completion.targets()` and `snapshot.processes()` do not match
    ///   one-to-one.
    ///
    /// # Errors
    /// Returns [`UncacheableReason`] explaining why the run cannot be cached.
    pub fn certify(
        completion: CompletionReceipt,
        snapshot: InputSnapshot,
    ) -> Result<Self, UncacheableReason> {
        let identity = snapshot.portable_identity()?;

        let Some(snap_inv) = snapshot.invocation() else {
            return Err(UncacheableReason::ExecutionBindingMismatch {
                detail: "input snapshot is not bound to an invocation".to_owned(),
            });
        };
        if snap_inv != completion.invocation() {
            return Err(UncacheableReason::ExecutionBindingMismatch {
                detail: format!(
                    "snapshot invocation '{}' does not match completion invocation '{}'",
                    snap_inv,
                    completion.invocation()
                ),
            });
        }

        let summary = completion.summary();
        if !summary.is_cacheable_pass() {
            return Err(UncacheableReason::NonPassingReceipt {
                executed: summary.executed,
                passed: summary.passed,
                failed: summary.failed,
            });
        }

        for (target_id, target_receipt) in completion.targets() {
            if target_receipt.exit_code() != 0 || !target_receipt.receipt().is_cacheable_pass() {
                return Err(UncacheableReason::NonPassingReceipt {
                    executed: target_receipt.receipt().executed,
                    passed: target_receipt.receipt().passed,
                    failed: target_receipt.receipt().failed,
                });
            }
            let Some(proven_run_id) = target_receipt.run_id() else {
                return Err(UncacheableReason::ExecutionBindingMismatch {
                    detail: format!(
                        "completion receipt for target '{target_id}' lacks tracker-proven run_id"
                    ),
                });
            };
            if !snapshot.processes().contains_key(target_id) {
                return Err(UncacheableReason::IncompleteCompletionReceipt {
                    detail: format!("completion target '{target_id}' has no tracked input record"),
                });
            }
            let Some(binding) = snapshot.bindings.get(target_id) else {
                return Err(UncacheableReason::ExecutionBindingMismatch {
                    detail: format!(
                        "input record for target '{target_id}' is not bound to a supervised execution"
                    ),
                });
            };
            if binding.invocation() != completion.invocation() || binding.run_id() != proven_run_id
            {
                return Err(UncacheableReason::ExecutionBindingMismatch {
                    detail: format!(
                        "input record for target '{target_id}' run_id {} does not match receipt tracker-proven run_id {proven_run_id}",
                        binding.run_id()
                    ),
                });
            }
            if !binding.succeeded() {
                return Err(UncacheableReason::ExecutionBindingMismatch {
                    detail: format!(
                        "input record for target '{target_id}' is bound to a non-passing execution"
                    ),
                });
            }
            if binding.tool() != &snapshot.tool {
                return Err(UncacheableReason::ExecutionBindingMismatch {
                    detail: format!(
                        "input record for target '{target_id}' was not captured under the snapshot's tool settings and supervision policy"
                    ),
                });
            }
        }

        for target_id in snapshot.processes().keys() {
            if !completion.targets().contains_key(target_id) {
                return Err(UncacheableReason::IncompleteCompletionReceipt {
                    detail: format!(
                        "input snapshot target '{target_id}' is not covered by the completion receipt"
                    ),
                });
            }
        }

        Ok(Self {
            identity,
            completion,
            snapshot,
        })
    }

    /// Portable identity for this certified receipt.
    #[must_use]
    pub const fn identity(&self) -> PortableIdentity {
        self.identity
    }

    /// Bound completion proof from [`crate::cache::completion`].
    #[must_use]
    pub fn completion(&self) -> &CompletionReceipt {
        &self.completion
    }

    /// Recorded input snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &InputSnapshot {
        &self.snapshot
    }
}

/// Result of checking a cached [`InputReceipt`] against current inputs.
///
/// [`fmt::Debug`] redacts [`Self::Hit`] so compiled executable paths inside
/// `CompletionReceipt` artifacts never leak through debug formatting.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheDecision {
    /// All tracked inputs and tool settings match; the completion receipt can
    /// be reused.
    Hit {
        identity: PortableIdentity,
        receipt: CompletionReceipt,
    },
    /// At least one tracked input diverged; the report exposes the first
    /// mismatched input class without revealing values or private paths.
    Miss { report: InvalidationReport },
    /// An unknown or unfingerprinted effect was observed; caching is refused
    /// fail-closed.
    Uncacheable { reason: UncacheableReason },
}

impl fmt::Debug for CacheDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hit { identity, receipt } => f
                .debug_struct("Hit")
                .field("identity", identity)
                .field("invocation", receipt.invocation())
                .field("target_count", &receipt.targets().len())
                .field("summary", &receipt.summary())
                .finish(),
            Self::Miss { report } => f.debug_struct("Miss").field("report", report).finish(),
            Self::Uncacheable { reason } => f
                .debug_struct("Uncacheable")
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Compares a cached [`InputReceipt`] against a newly captured
/// [`InputSnapshot`].
///
/// Unknown or unfingerprinted effects fail closed as
/// [`CacheDecision::Uncacheable`]. Otherwise, mismatches are collected and
/// ordered by [`InputClass`], returning [`CacheDecision::Miss`] with the first
/// mismatched class or [`CacheDecision::Hit`] when portable identities agree.
#[must_use]
pub fn evaluate_cache(cached: &InputReceipt, current: &InputSnapshot) -> CacheDecision {
    if let Err(reason) = cached.snapshot().portable_identity() {
        return CacheDecision::Uncacheable { reason };
    }
    let current_identity = match current.portable_identity() {
        Ok(id) => id,
        Err(reason) => return CacheDecision::Uncacheable { reason },
    };
    if current_identity == cached.identity() && current.tool() == cached.snapshot().tool() {
        return CacheDecision::Hit {
            identity: current_identity,
            receipt: cached.completion().clone(),
        };
    }

    let mut mismatches = Vec::new();
    compare_tool_settings(cached.snapshot().tool(), current.tool(), &mut mismatches);

    let all_targets: BTreeSet<&TargetId> = cached
        .snapshot()
        .processes()
        .keys()
        .chain(current.processes().keys())
        .collect();

    for target in all_targets {
        match (
            cached.snapshot().processes().get(target),
            current.processes().get(target),
        ) {
            (Some(old), Some(new)) => {
                compare_paths(
                    target,
                    InputClass::DeclaredPath,
                    old.declared_paths(),
                    new.declared_paths(),
                    &mut mismatches,
                );
                compare_paths(
                    target,
                    InputClass::ObservedPath,
                    old.observed_paths(),
                    new.observed_paths(),
                    &mut mismatches,
                );
                compare_envs(
                    target,
                    InputClass::DeclaredEnv,
                    old.declared_env(),
                    new.declared_env(),
                    &mut mismatches,
                );
                compare_envs(
                    target,
                    InputClass::ObservedEnv,
                    old.observed_env(),
                    new.observed_env(),
                    &mut mismatches,
                );
            }
            (Some(_), None) => {
                mismatches.push(InputMismatch::new(
                    InputClass::DeclaredPath,
                    Some(target.clone()),
                    target.to_string(),
                    "recorded process is missing from current snapshot",
                ));
            }
            (None, Some(_)) => {
                mismatches.push(InputMismatch::new(
                    InputClass::DeclaredPath,
                    Some(target.clone()),
                    target.to_string(),
                    "new process added to current snapshot",
                ));
            }
            (None, None) => {}
        }
    }

    let report = InvalidationReport::new(mismatches).unwrap_or_else(|| InvalidationReport {
        mismatches: vec![InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "portable_identity",
            "portable identity digest diverged",
        )],
    });
    CacheDecision::Miss { report }
}

/// Revalidates a cached [`InputReceipt`] directly against `checkout_root`,
/// `current_tool`, a per-target environment lookup function, and any newly
/// observed effects.
///
/// Unknown effects or effects lacking a per-process fingerprint fail closed
/// immediately as [`CacheDecision::Uncacheable`].
#[must_use]
pub fn revalidate_against_workspace(
    cached: &InputReceipt,
    checkout_root: &Path,
    current_tool: &ToolSettings,
    env_lookup: impl Fn(&TargetId, &str) -> Option<OsString>,
    observed_effects: &[(&TargetId, ObservedEffect)],
    mode: ValidationMode,
) -> CacheDecision {
    for (process, proc_rec) in cached.snapshot().processes() {
        if let Err(reason) = validate_process_effects(process, proc_rec) {
            return CacheDecision::Uncacheable { reason };
        }
    }

    for (process, effect) in observed_effects {
        if let EffectKind::Unknown(kind) = effect.kind() {
            return CacheDecision::Uncacheable {
                reason: UncacheableReason::UnknownEffect {
                    process: (*process).clone(),
                    kind,
                    subject_digest: effect.subject_digest(),
                },
            };
        }
        let Some(proc_rec) = cached.snapshot().processes().get(*process) else {
            return CacheDecision::Uncacheable {
                reason: UncacheableReason::UnfingerprintedEffect {
                    process: (*process).clone(),
                    kind: effect.kind(),
                    subject_digest: effect.subject_digest(),
                },
            };
        };
        if let Err(reason) = validate_single_effect(process, proc_rec, effect) {
            return CacheDecision::Uncacheable { reason };
        }
    }

    let mut mismatches = Vec::new();
    compare_tool_settings(cached.snapshot().tool(), current_tool, &mut mismatches);

    let canonical_root = match fs::canonicalize(checkout_root) {
        Ok(root) => root,
        Err(_) => {
            mismatches.push(InputMismatch::new(
                InputClass::DeclaredPath,
                None,
                ".",
                "checkout root is unavailable or unreadable",
            ));
            let report = InvalidationReport::new(mismatches).expect("non-empty mismatch");
            return CacheDecision::Miss { report };
        }
    };

    for (target, proc_rec) in cached.snapshot().processes() {
        for (rel, tracked) in proc_rec.declared_paths() {
            match revalidate_path(&canonical_root, tracked, mode) {
                PathValidation::Unchanged => {}
                PathValidation::Changed(reason) => {
                    mismatches.push(InputMismatch::new(
                        InputClass::DeclaredPath,
                        Some(target.clone()),
                        rel.as_str(),
                        reason,
                    ));
                }
                PathValidation::SymlinkEscape => {
                    mismatches.push(InputMismatch::new(
                        InputClass::DeclaredPath,
                        Some(target.clone()),
                        rel.as_str(),
                        "symlink escapes checkout root",
                    ));
                }
            }
        }
        for (rel, tracked) in proc_rec.observed_paths() {
            match revalidate_path(&canonical_root, tracked, mode) {
                PathValidation::Unchanged => {}
                PathValidation::Changed(reason) => {
                    mismatches.push(InputMismatch::new(
                        InputClass::ObservedPath,
                        Some(target.clone()),
                        rel.as_str(),
                        reason,
                    ));
                }
                PathValidation::SymlinkEscape => {
                    mismatches.push(InputMismatch::new(
                        InputClass::ObservedPath,
                        Some(target.clone()),
                        rel.as_str(),
                        "symlink escapes checkout root",
                    ));
                }
            }
        }
        for (name, recorded_fp) in proc_rec.declared_env() {
            let current_val = env_lookup(target, name);
            let current_fp = EnvValueFingerprint::from_os(name, current_val.as_deref());
            if current_fp != *recorded_fp {
                mismatches.push(InputMismatch::new(
                    InputClass::DeclaredEnv,
                    Some(target.clone()),
                    name.clone(),
                    describe_env_transition(*recorded_fp, current_fp),
                ));
            }
        }
        for (name, recorded_fp) in proc_rec.observed_env() {
            let current_val = env_lookup(target, name);
            let current_fp = EnvValueFingerprint::from_os(name, current_val.as_deref());
            if current_fp != *recorded_fp {
                mismatches.push(InputMismatch::new(
                    InputClass::ObservedEnv,
                    Some(target.clone()),
                    name.clone(),
                    describe_env_transition(*recorded_fp, current_fp),
                ));
            }
        }
    }

    match InvalidationReport::new(mismatches) {
        Some(report) => CacheDecision::Miss { report },
        None => CacheDecision::Hit {
            identity: cached.identity(),
            receipt: cached.completion().clone(),
        },
    }
}

fn compare_tool_settings(old: &ToolSettings, new: &ToolSettings, out: &mut Vec<InputMismatch>) {
    if old.toolchain() != new.toolchain() {
        out.push(InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "toolchain",
            "toolchain version or identity changed",
        ));
    }
    if old.target_triple() != new.target_triple() {
        out.push(InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "target_triple",
            "target triple changed",
        ));
    }
    if old.profile() != new.profile() {
        out.push(InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "profile",
            "build profile changed",
        ));
    }
    if old.color_mode() != new.color_mode() {
        out.push(InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "color_mode",
            format!(
                "color policy changed ({} -> {})",
                old.color_mode().label(),
                new.color_mode().label()
            ),
        ));
    }
    if old.flags() != new.flags() {
        out.push(InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "flags",
            "compiler or harness flags changed",
        ));
    }
    if old.process_policy() != new.process_policy() {
        out.push(InputMismatch::new(
            InputClass::ToolSettings,
            None,
            "process_policy",
            "process supervision policy changed",
        ));
    }
    if old.extra() != new.extra() {
        let keys: BTreeSet<&String> = old.extra().keys().chain(new.extra().keys()).collect();
        for key in keys {
            if old.extra().get(key) != new.extra().get(key) {
                out.push(InputMismatch::new(
                    InputClass::ToolSettings,
                    None,
                    format!("setting:{key}"),
                    "tool setting changed",
                ));
            }
        }
    }
}

fn compare_paths(
    target: &TargetId,
    class: InputClass,
    old: &BTreeMap<RelativePath, TrackedPath>,
    new: &BTreeMap<RelativePath, TrackedPath>,
    out: &mut Vec<InputMismatch>,
) {
    let keys: BTreeSet<&RelativePath> = old.keys().chain(new.keys()).collect();
    for rel in keys {
        match (old.get(rel), new.get(rel)) {
            (Some(a), Some(b)) => {
                if a.kind() != b.kind() {
                    out.push(InputMismatch::new(
                        class,
                        Some(target.clone()),
                        rel.as_str(),
                        "path tracking kind changed",
                    ));
                } else if a.presence() != b.presence() {
                    let reason = match (a.presence(), b.presence()) {
                        (PathPresence::Absent, PathPresence::Present { .. }) => {
                            "previously absent path now exists"
                        }
                        (PathPresence::Present { .. }, PathPresence::Absent) => {
                            "previously present path is now absent"
                        }
                        (
                            PathPresence::Present {
                                content_digest: da,
                                mode: ma,
                                size: sa,
                            },
                            PathPresence::Present {
                                content_digest: db,
                                mode: mb,
                                size: sb,
                            },
                        ) => {
                            if da != db {
                                "content digest changed"
                            } else if sa != sb {
                                "file size changed"
                            } else if ma != mb {
                                "file mode changed"
                            } else {
                                "path presence changed"
                            }
                        }
                        (PathPresence::Absent, PathPresence::Absent) => unreachable!(),
                    };
                    out.push(InputMismatch::new(
                        class,
                        Some(target.clone()),
                        rel.as_str(),
                        reason,
                    ));
                }
            }
            (Some(_), None) => {
                out.push(InputMismatch::new(
                    class,
                    Some(target.clone()),
                    rel.as_str(),
                    "tracked path removed from input set",
                ));
            }
            (None, Some(_)) => {
                out.push(InputMismatch::new(
                    class,
                    Some(target.clone()),
                    rel.as_str(),
                    "new tracked path added to input set",
                ));
            }
            (None, None) => {}
        }
    }
}

fn compare_envs(
    target: &TargetId,
    class: InputClass,
    old: &BTreeMap<String, EnvValueFingerprint>,
    new: &BTreeMap<String, EnvValueFingerprint>,
    out: &mut Vec<InputMismatch>,
) {
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in keys {
        match (old.get(name), new.get(name)) {
            (Some(a), Some(b)) if a != b => {
                out.push(InputMismatch::new(
                    class,
                    Some(target.clone()),
                    name.clone(),
                    describe_env_transition(*a, *b),
                ));
            }
            (Some(_), None) => {
                out.push(InputMismatch::new(
                    class,
                    Some(target.clone()),
                    name.clone(),
                    "environment variable removed from tracked set",
                ));
            }
            (None, Some(_)) => {
                out.push(InputMismatch::new(
                    class,
                    Some(target.clone()),
                    name.clone(),
                    "new environment variable added to tracked set",
                ));
            }
            _ => {}
        }
    }
}

fn describe_env_transition(old: EnvValueFingerprint, new: EnvValueFingerprint) -> String {
    if old.state_label() == new.state_label() {
        format!(
            "value fingerprint changed ({} -> {})",
            old.state_label(),
            new.state_label()
        )
    } else {
        format!(
            "state changed ({} -> {})",
            old.state_label(),
            new.state_label()
        )
    }
}
