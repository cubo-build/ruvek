// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::check::report::PolicySummary;
use crate::check::sources::{
    DiscoveredFile, collect_verifiable_roots, collect_verifiable_single_root,
    validate_requested_root,
};
use crate::check::{CheckErrorKind, CheckOutcome, CheckReport};
use crate::sdk::init::{
    CONFIG_FILE_NAME, EffectiveConfig, InitError, InvocationOverrides as ConfigInvocationOverrides,
    LoadedProject, load_project, resolve_effective,
};

use super::plan::{
    EffectivePlan, EffectiveRule, InvocationOverrides, PlanDiff, ProjectProfile, ResolutionError,
};
use super::registry::{RuleRegistry, TEST_CONDITIONAL_ASSERTION_ID};
use super::resolve::{
    combine_project_rules, diff_plans, load_and_resolve, project_config_ref, resolve,
    resolve_with_config,
};

/// Aggregated result of resolving a profile and running its blocking rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionResult {
    plan: EffectivePlan,
    executed_rules: Vec<&'static str>,
    outcome: CheckOutcome,
}

impl ExecutionResult {
    /// Resolved plan used for execution.
    #[must_use]
    pub const fn plan(&self) -> &EffectivePlan {
        &self.plan
    }

    /// Canonical IDs of blocking rules that actually executed in this run, in dispatch order.
    #[must_use]
    pub fn executed_rules(&self) -> &[&'static str] {
        &self.executed_rules
    }

    /// Aggregated check outcome (`Incomplete` > `Violation` > `Passed`).
    #[must_use]
    pub const fn outcome(&self) -> CheckOutcome {
        self.outcome
    }

    /// Process exit code matching Ruvek's contract: `0` passed, `1` violation, `2` incomplete.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.outcome {
            CheckOutcome::Passed => 0,
            CheckOutcome::Violation => 1,
            CheckOutcome::Incomplete => 2,
        }
    }
}

/// Error returned when loading `ruvek.toml` or resolving check profiles fails before execution.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProjectCheckError {
    /// Shared project configuration (`ruvek.toml`) could not be loaded or validated.
    Config(InitError),
    /// Rule profile resolution failed before discovery or rule execution.
    Profile(ResolutionError),
}

impl ProjectCheckError {
    /// Process exit code for any pre-execution configuration or profile failure (always `2`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Config(_) => 2,
            Self::Profile(error) => error.exit_code(),
        }
    }
}

impl fmt::Display for ProjectCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => fmt::Display::fmt(error, f),
            Self::Profile(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl Error for ProjectCheckError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Profile(error) => Some(error),
        }
    }
}

impl From<InitError> for ProjectCheckError {
    fn from(error: InitError) -> Self {
        Self::Config(error)
    }
}

impl From<ResolutionError> for ProjectCheckError {
    fn from(error: ResolutionError) -> Self {
        Self::Profile(error)
    }
}

/// Result of loading shared project configuration, resolving rule profiles, and running the
/// built-in check when enabled.
#[derive(Debug)]
pub struct ProjectCheckOutcome {
    loaded: Option<LoadedProject>,
    config: EffectiveConfig,
    plan: EffectivePlan,
    report: CheckReport,
    scanned: bool,
}

impl ProjectCheckOutcome {
    /// Project configuration loaded from `ruvek.toml` (or defaults when absent), or `None` when
    /// `root` itself could not be opened as a directory and discovery reported the error.
    #[must_use]
    pub const fn loaded(&self) -> Option<&LoadedProject> {
        self.loaded.as_ref()
    }

    /// Effective framework configuration resolved by `sdk::init`.
    #[must_use]
    pub const fn config(&self) -> &EffectiveConfig {
        &self.config
    }

    /// Effective rule plan resolved before discovery.
    #[must_use]
    pub const fn plan(&self) -> &EffectivePlan {
        &self.plan
    }

    /// Versioned check report rendered by the v1 report facade (including when all rules are off).
    #[must_use]
    pub const fn report(&self) -> &CheckReport {
        &self.report
    }

    /// Whether source discovery and scanning actually ran (`false` when all rules were off).
    #[must_use]
    pub const fn scanned(&self) -> bool {
        self.scanned
    }

    /// Overall outcome (`Passed`, `Violation`, or `Incomplete`).
    #[must_use]
    pub fn outcome(&self) -> CheckOutcome {
        self.report.outcome()
    }

    /// Process exit code matching Ruvek's contract: `0` passed, `1` violation, `2` incomplete.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.outcome() {
            CheckOutcome::Passed => 0,
            CheckOutcome::Violation => 1,
            CheckOutcome::Incomplete => 2,
        }
    }
}

/// Executes only the blocking rules of an already-resolved [`EffectivePlan`].
pub fn execute_plan<F>(plan: EffectivePlan, mut run_rule: F) -> ExecutionResult
where
    F: FnMut(&EffectiveRule) -> CheckOutcome,
{
    let mut executed_rules = Vec::new();
    let mut outcome = CheckOutcome::Passed;

    for rule in plan.blocking_rules() {
        executed_rules.push(rule.id());
        outcome = combine_outcome(outcome, run_rule(rule));
    }

    ExecutionResult {
        plan,
        executed_rules,
        outcome,
    }
}

/// Resolves the profile first and executes only blocking rules.
///
/// If resolution fails, `run_rule` is never invoked and [`ResolutionError`] (exit code 2) is
/// returned. Disabled (`Off`) rules are never passed to `run_rule`.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) before executing any rule.
pub fn resolve_and_run<F>(
    registry: &RuleRegistry,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
    run_rule: F,
) -> Result<ExecutionResult, ResolutionError>
where
    F: FnMut(&EffectiveRule) -> CheckOutcome,
{
    let plan = resolve(registry, project, invocation)?;
    Ok(execute_plan(plan, run_rule))
}

/// Resolves rules against a shared [`EffectiveConfig`] and executes only blocking rules.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) before executing any rule.
pub fn resolve_and_run_with_config<F>(
    registry: &RuleRegistry,
    effective_config: &EffectiveConfig,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
    run_rule: F,
) -> Result<ExecutionResult, ResolutionError>
where
    F: FnMut(&EffectiveRule) -> CheckOutcome,
{
    let plan = resolve_with_config(registry, effective_config, project, invocation)?;
    Ok(execute_plan(plan, run_rule))
}

/// Loads `ruvek.toml` via `sdk::init`, resolves rules against `registry` (including any
/// registered [`super::RuleModule`] extensions), and executes only blocking rules.
///
/// # Errors
/// Returns [`ProjectCheckError`] (exit code 2) before executing any rule.
pub fn load_and_run<F>(
    root: &Path,
    registry: &RuleRegistry,
    config_overrides: &ConfigInvocationOverrides,
    project_rules: &ProjectProfile,
    invocation_rules: &InvocationOverrides,
    run_rule: F,
) -> Result<(LoadedProject, EffectiveConfig, ExecutionResult), ProjectCheckError>
where
    F: FnMut(&EffectiveRule) -> CheckOutcome,
{
    let (loaded, config, plan) = load_and_resolve(
        root,
        registry,
        config_overrides,
        project_rules,
        invocation_rules,
    )?;
    let execution = execute_plan(plan, run_rule);
    Ok((loaded, config, execution))
}

/// Shared SDK and CLI entry point: loads `ruvek.toml` via `sdk::init`, merges persisted
/// `[rules]` overrides with `project_rules`, resolves the built-in rule profile before
/// discovery, and executes the real check only when [`TEST_CONDITIONAL_ASSERTION_ID`] is blocking.
///
/// When `root` itself is missing or not a directory, rules are still validated first; if the
/// built-in check is blocking, source discovery runs so callers receive the standard versioned
/// discovery diagnostic (`CheckErrorKind::Discovery`, exit code 2).
///
/// # Errors
/// Returns [`ProjectCheckError`] (exit code 2) before any source discovery or file read.
pub fn check_project(
    root: &Path,
    config_overrides: &ConfigInvocationOverrides,
    project_rules: &ProjectProfile,
    invocation_rules: &InvocationOverrides,
) -> Result<ProjectCheckOutcome, ProjectCheckError> {
    let registry = RuleRegistry::builtin();
    let has_explicit_overrides = config_overrides.preset().is_some()
        || !config_overrides.modules().is_empty()
        || project_rules.preset.is_some()
        || !project_rules.rule_tables.is_empty()
        || !project_rules.rules.is_empty()
        || !project_rules.settings.is_empty()
        || invocation_rules.preset.is_some()
        || !invocation_rules.rules.is_empty()
        || !invocation_rules.settings.is_empty();

    if let Err(root_error) = validate_requested_root(root) {
        let config = resolve_effective(None, config_overrides);
        let plan = resolve_with_config(&registry, &config, project_rules, invocation_rules)?;
        return if plan
            .rule(TEST_CONDITIONAL_ASSERTION_ID)
            .is_some_and(EffectiveRule::is_blocking)
        {
            let mut report = crate::check::check(root);
            if has_explicit_overrides {
                report = report.with_policy(policy_summary(&plan));
            }
            Ok(ProjectCheckOutcome {
                loaded: None,
                config,
                plan,
                report,
                scanned: true,
            })
        } else {
            Err(ProjectCheckError::Config(InitError::Read {
                path: root.to_path_buf(),
                source: root_error,
            }))
        };
    }

    match load_project(root) {
        Ok(loaded) => {
            let config = resolve_effective(project_config_ref(&loaded), config_overrides);
            let combined_project = combine_project_rules(&loaded, project_rules)?;
            let plan =
                resolve_with_config(&registry, &config, &combined_project, invocation_rules)?;
            let attach_policy = loaded.exists() || has_explicit_overrides;
            let blocking = plan
                .rule(TEST_CONDITIONAL_ASSERTION_ID)
                .is_some_and(EffectiveRule::is_blocking);
            let layers_blocking = plan
                .rule(crate::check::layers::RULE_ID)
                .is_some_and(EffectiveRule::is_blocking);
            let (report, scanned) = if blocking {
                let mut report = crate::check::check(root);
                if layers_blocking {
                    record_missing_layer_policy(&mut report);
                }
                if attach_policy {
                    report = report.with_policy(policy_summary(&plan));
                }
                (report, true)
            } else if layers_blocking {
                let mut report = CheckReport::new();
                record_missing_layer_policy(&mut report);
                if attach_policy {
                    report = report.with_policy(policy_summary(&plan));
                }
                (report, false)
            } else {
                (CheckReport::disabled(policy_summary(&plan)), false)
            };
            Ok(ProjectCheckOutcome {
                loaded: Some(loaded),
                config,
                plan,
                report,
                scanned,
            })
        }
        Err(error) if is_unreadable_root_dir(&error, root) => {
            let config = resolve_effective(None, config_overrides);
            let plan = resolve_with_config(&registry, &config, project_rules, invocation_rules)?;
            if plan
                .rule(TEST_CONDITIONAL_ASSERTION_ID)
                .is_some_and(EffectiveRule::is_blocking)
            {
                let mut report = crate::check::check(root);
                if has_explicit_overrides {
                    report = report.with_policy(policy_summary(&plan));
                }
                Ok(ProjectCheckOutcome {
                    loaded: None,
                    config,
                    plan,
                    report,
                    scanned: true,
                })
            } else {
                Err(ProjectCheckError::Config(error))
            }
        }
        Err(error) => Err(ProjectCheckError::Config(error)),
    }
}

/// Resolves the built-in framework profile together with `ruvek.toml` (via [`check_project`])
/// before source discovery and runs the built-in check only when [`TEST_CONDITIONAL_ASSERTION_ID`]
/// is blocking.
///
/// # Errors
/// Returns [`ProjectCheckError`] (exit code 2) before any directory discovery or file read.
pub fn check_with_profile(
    root: &Path,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
) -> Result<ProjectCheckOutcome, ProjectCheckError> {
    check_project(root, &ConfigInvocationOverrides::new(), project, invocation)
}

/// Loads `ruvek.toml` from `workspace`, resolves rule profiles before discovery, and scans
/// multiple source `roots` independently via [`crate::check::check_roots`] only when
/// [`TEST_CONDITIONAL_ASSERTION_ID`] is blocking.
///
/// When all rules are disabled, zero directory walks and zero source reads are performed inside
/// `roots`, while empty or invalid root directory arguments still fail closed with exit code 2.
///
/// # Errors
/// Returns [`ProjectCheckError`] (exit code 2) if `workspace` or `ruvek.toml` is invalid, if rule
/// profile resolution fails, or if all rules are disabled and any requested root is invalid.
pub fn check_project_roots<I, P>(
    workspace: &Path,
    roots: I,
    config_overrides: &ConfigInvocationOverrides,
    project_rules: &ProjectProfile,
    invocation_rules: &InvocationOverrides,
) -> Result<ProjectCheckOutcome, ProjectCheckError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let registry = RuleRegistry::builtin();
    let has_explicit_overrides = config_overrides.preset().is_some()
        || !config_overrides.modules().is_empty()
        || project_rules.preset.is_some()
        || !project_rules.rule_tables.is_empty()
        || !project_rules.rules.is_empty()
        || !project_rules.settings.is_empty()
        || invocation_rules.preset.is_some()
        || !invocation_rules.rules.is_empty()
        || !invocation_rules.settings.is_empty();

    validate_requested_root(workspace).map_err(|source| {
        ProjectCheckError::Config(InitError::Read {
            path: workspace.to_path_buf(),
            source,
        })
    })?;
    let loaded = load_project(workspace)?;
    let config = resolve_effective(project_config_ref(&loaded), config_overrides);
    let combined_project = combine_project_rules(&loaded, project_rules)?;
    let plan = resolve_with_config(&registry, &config, &combined_project, invocation_rules)?;
    let requested_roots: Vec<PathBuf> = roots
        .into_iter()
        .map(|root| root.as_ref().to_path_buf())
        .collect();
    let attach_policy = loaded.exists() || has_explicit_overrides;
    let blocking = plan
        .rule(TEST_CONDITIONAL_ASSERTION_ID)
        .is_some_and(EffectiveRule::is_blocking);
    let layers_blocking = plan
        .rule(crate::check::layers::RULE_ID)
        .is_some_and(EffectiveRule::is_blocking);
    let (report, scanned) = if blocking {
        let mut report = crate::check::check_roots(&requested_roots);
        if layers_blocking {
            record_missing_layer_policy(&mut report);
        }
        if attach_policy {
            report = report.with_policy(policy_summary(&plan));
        }
        (report, true)
    } else if layers_blocking {
        validate_root_arguments(&requested_roots)?;
        let mut report = CheckReport::new();
        record_missing_layer_policy(&mut report);
        if attach_policy {
            report = report.with_policy(policy_summary(&plan));
        }
        (report, false)
    } else {
        validate_root_arguments(&requested_roots)?;
        (CheckReport::disabled(policy_summary(&plan)), false)
    };
    Ok(ProjectCheckOutcome {
        loaded: Some(loaded),
        config,
        plan,
        report,
        scanned,
    })
}

/// Resolves the built-in framework profile before discovery and scans multiple source `roots`
/// independently via [`crate::check::check_roots`] only when [`TEST_CONDITIONAL_ASSERTION_ID`]
/// is blocking.
///
/// # Errors
/// Returns [`ProjectCheckError`] (exit code 2) if rule resolution fails or if all rules are
/// disabled and any requested root argument is empty or invalid.
pub fn check_roots_with_profile<I, P>(
    roots: I,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
) -> Result<ProjectCheckOutcome, ProjectCheckError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let registry = RuleRegistry::builtin();
    let config = resolve_effective(None, &ConfigInvocationOverrides::new());
    let plan = resolve_with_config(&registry, &config, project, invocation)?;
    let has_explicit_overrides = project.preset.is_some()
        || !project.rule_tables.is_empty()
        || !project.rules.is_empty()
        || !project.settings.is_empty()
        || invocation.preset.is_some()
        || !invocation.rules.is_empty()
        || !invocation.settings.is_empty();
    let requested_roots: Vec<PathBuf> = roots
        .into_iter()
        .map(|root| root.as_ref().to_path_buf())
        .collect();
    let blocking = plan
        .rule(TEST_CONDITIONAL_ASSERTION_ID)
        .is_some_and(EffectiveRule::is_blocking);
    let layers_blocking = plan
        .rule(crate::check::layers::RULE_ID)
        .is_some_and(EffectiveRule::is_blocking);
    let (report, scanned) = if blocking {
        let mut report = crate::check::check_roots(&requested_roots);
        if layers_blocking {
            record_missing_layer_policy(&mut report);
        }
        if has_explicit_overrides {
            report = report.with_policy(policy_summary(&plan));
        }
        (report, true)
    } else if layers_blocking {
        validate_root_arguments(&requested_roots)?;
        let mut report = CheckReport::new();
        record_missing_layer_policy(&mut report);
        if has_explicit_overrides {
            report = report.with_policy(policy_summary(&plan));
        }
        (report, false)
    } else {
        validate_root_arguments(&requested_roots)?;
        (CheckReport::disabled(policy_summary(&plan)), false)
    };
    Ok(ProjectCheckOutcome {
        loaded: None,
        config,
        plan,
        report,
        scanned,
    })
}

fn validate_root_arguments(roots: &[PathBuf]) -> Result<Vec<PathBuf>, ProjectCheckError> {
    if roots.is_empty() {
        return Err(ProjectCheckError::Config(InitError::InvalidRoot {
            path: PathBuf::new(),
            reason: "no source roots were requested",
        }));
    }
    let mut canonical_roots = Vec::with_capacity(roots.len());
    for root in roots {
        let canonical = validate_requested_root(root).map_err(|source| {
            ProjectCheckError::Config(InitError::Read {
                path: root.clone(),
                source,
            })
        })?;
        canonical_roots.push(canonical);
    }
    canonical_roots.sort();
    canonical_roots.dedup();
    Ok(canonical_roots)
}

fn record_missing_layer_policy(report: &mut CheckReport) {
    report.record_for_rule(
        crate::check::layers::RULE_ID,
        Path::new("."),
        None,
        Some(CheckErrorKind::Discovery),
        format!(
            "layer policy is required when `{}` is blocking",
            crate::check::layers::RULE_ID
        ),
    );
    report.sort_diagnostics();
}

fn policy_summary(plan: &EffectivePlan) -> PolicySummary {
    let preset = plan
        .framework_preset()
        .map_or_else(|| plan.preset().as_str(), |preset| preset.as_str());
    let blocking_rules = plan.blocking_rules().map(EffectiveRule::id).collect();
    let off_rules = plan.off_rules().map(EffectiveRule::id).collect();
    PolicySummary::new(
        preset,
        plan.check_module_enabled(),
        blocking_rules,
        off_rules,
    )
}

fn is_unreadable_root_dir(error: &InitError, root: &Path) -> bool {
    match error {
        InitError::Read { path, .. } | InitError::NotDirectory(path) if path.as_path() == root => {
            true
        }
        InitError::Read { path, .. } if path.file_name() == Some(OsStr::new(CONFIG_FILE_NAME)) => {
            fs::read_dir(root).is_err()
        }
        _ => false,
    }
}

/// One regular Rust (`.rs`) source file captured once into an immutable [`AnalysisSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedRustFile {
    pub(crate) disk_path: PathBuf,
    pub(crate) display_path: PathBuf,
    pub(crate) source: Arc<str>,
}

impl CapturedRustFile {
    /// Display path relative to the discovered root scope.
    #[must_use]
    pub fn display_path(&self) -> &Path {
        &self.display_path
    }

    /// Exact UTF-8 Rust source text captured into memory when the snapshot was built.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// Immutable in-memory snapshot of relative regular input files captured under a project root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedFiles {
    files: BTreeMap<PathBuf, Arc<[u8]>>,
}

impl CapturedFiles {
    /// Number of captured files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether no files are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Raw immutable bytes captured for `relative_path`, if present in the snapshot.
    #[must_use]
    pub fn get(&self, relative_path: impl AsRef<Path>) -> Option<&[u8]> {
        self.files.get(relative_path.as_ref()).map(Arc::as_ref)
    }

    /// UTF-8 view of the captured bytes for `relative_path`, if present and valid UTF-8.
    #[must_use]
    pub fn get_utf8(&self, relative_path: impl AsRef<Path>) -> Option<&str> {
        std::str::from_utf8(self.get(relative_path)?).ok()
    }

    /// Iterates over `(relative_path, captured_bytes)` in deterministic lexicographical order.
    pub fn iter(&self) -> impl Iterator<Item = (&Path, &[u8])> {
        self.files
            .iter()
            .map(|(path, bytes)| (path.as_path(), bytes.as_ref()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RustSourceSnapshot {
    files: Arc<[CapturedRustFile]>,
    digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BytesInputSnapshot {
    bytes: Arc<[u8]>,
    digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FilesInputSnapshot {
    files: Arc<CapturedFiles>,
    digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CustomInputSnapshot {
    Bytes(BytesInputSnapshot),
    Files(FilesInputSnapshot),
}

impl CustomInputSnapshot {
    const fn digest(&self) -> [u8; 32] {
        match self {
            Self::Bytes(snapshot) => snapshot.digest,
            Self::Files(snapshot) => snapshot.digest,
        }
    }
}

/// Immutable, content-verified in-memory snapshot of one or more project roots and rule inputs.
///
/// Every input file or byte slice included in an [`AnalysisSnapshot`] is read once into immutable
/// memory and hashed directly from those captured bytes. [`PlanCache`] stores and reuses a cached
/// per-rule [`CheckOutcome`] only when evaluation ran directly against that immutable snapshot
/// (producing a verified [`RuleEvaluation`]) and both the canonical root set and the rule's
/// snapshot digest match the cached run. When evaluation cannot prove the exact bytes it analyzed,
/// [`PlanCache`] preserves plan-resolution caching while refusing outcome reuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalysisSnapshot {
    canonical_roots: Vec<PathBuf>,
    rust_sources: Option<RustSourceSnapshot>,
    workspace_custom: Option<CustomInputSnapshot>,
    rule_custom: BTreeMap<&'static str, CustomInputSnapshot>,
}

impl AnalysisSnapshot {
    const fn empty_for_roots(canonical_roots: Vec<PathBuf>) -> Self {
        Self {
            canonical_roots,
            rust_sources: None,
            workspace_custom: None,
            rule_custom: BTreeMap::new(),
        }
    }

    /// Builds an immutable snapshot by validating `root`, reading all discovered regular UTF-8
    /// Rust (`.rs`) source files under `root` once through the shared discovery engine (honoring
    /// `.gitignore`, nested `.git` boundaries, excluded directories, and symbolic link
    /// exclusions), and hashing the exact captured bytes.
    ///
    /// Returns `None` if `root` is missing, is not a directory, is empty, traverses symbolic links,
    /// escapes the workspace, is excluded/gitignored, or encounters any discovery, UTF-8, or read
    /// error.
    #[must_use]
    pub fn from_rust_sources(root: impl AsRef<Path>) -> Option<Self> {
        let verified = collect_verifiable_single_root(root.as_ref())?;
        let rust_sources = capture_rust_snapshot(
            &verified.canonical_roots,
            b"rust-single-root",
            verified.files,
        )?;
        Some(Self {
            canonical_roots: verified.canonical_roots,
            rust_sources: Some(rust_sources),
            workspace_custom: None,
            rule_custom: BTreeMap::new(),
        })
    }

    /// Builds an immutable snapshot across one or more source `roots` through the shared
    /// multi-root discovery engine, requiring every requested root to be independently valid and
    /// non-empty, reading each selected regular UTF-8 `.rs` file once into memory, and hashing the
    /// exact captured bytes.
    ///
    /// Returns `None` if no roots were requested, if any root fails discovery or is empty, or if
    /// any selected `.rs` file cannot be read as UTF-8.
    #[must_use]
    pub fn from_rust_roots<I, P>(roots: I) -> Option<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let verified = collect_verifiable_roots(roots)?;
        let rust_sources = capture_rust_snapshot(
            &verified.canonical_roots,
            b"rust-multi-root",
            verified.files,
        )?;
        Some(Self {
            canonical_roots: verified.canonical_roots,
            rust_sources: Some(rust_sources),
            workspace_custom: None,
            rule_custom: BTreeMap::new(),
        })
    }

    /// Builds an immutable custom-rule snapshot by reading an explicit non-empty set of relative
    /// regular input files under `root` once into memory and hashing those captured bytes.
    ///
    /// Returns `None` if `root` fails scope validation, if `relative_files` is empty, or if any
    /// path is absolute, traverses `..`, is a symlink or directory, or cannot be read.
    #[must_use]
    pub fn from_input_files<I, P>(root: impl AsRef<Path>, relative_files: I) -> Option<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let canonical_root = validate_requested_root(root.as_ref()).ok()?;
        let files = normalize_relative_file_list(relative_files)?;
        let canonical_roots = vec![canonical_root];
        let captured = capture_relative_files(
            &canonical_roots[0],
            &canonical_roots,
            b"input-files",
            &files,
        )?;
        Some(Self {
            canonical_roots,
            rust_sources: None,
            workspace_custom: Some(CustomInputSnapshot::Files(captured)),
            rule_custom: BTreeMap::new(),
        })
    }

    /// Builds an immutable custom-rule snapshot from a verified project directory `root` and an
    /// explicit in-memory byte payload.
    ///
    /// Returns `None` if `root` fails directory scope validation.
    #[must_use]
    pub fn from_root_and_bytes(root: impl AsRef<Path>, input_bytes: &[u8]) -> Option<Self> {
        let canonical_root = validate_requested_root(root.as_ref()).ok()?;
        let canonical_roots = vec![canonical_root];
        let captured = capture_bytes(&canonical_roots, b"workspace-bytes", input_bytes);
        Some(Self {
            canonical_roots,
            rust_sources: None,
            workspace_custom: Some(CustomInputSnapshot::Bytes(captured)),
            rule_custom: BTreeMap::new(),
        })
    }

    /// Captures an immutable rule-specific file set from relative regular input files under
    /// [`Self::canonical_root`] for a custom extension rule (requires a single-root snapshot).
    ///
    /// Returns `None` for [`TEST_CONDITIONAL_ASSERTION_ID`], if this snapshot spans multiple
    /// roots, if `relative_files` is empty, or if any specified file is missing, unreadable,
    /// non-regular, or escapes root.
    #[must_use]
    pub fn with_rule_input_files<I, P>(
        mut self,
        rule_id: &'static str,
        relative_files: I,
    ) -> Option<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        if rule_id == TEST_CONDITIONAL_ASSERTION_ID || self.canonical_roots.len() != 1 {
            return None;
        }
        let files = normalize_relative_file_list(relative_files)?;
        let captured = capture_relative_files(
            &self.canonical_roots[0],
            &self.canonical_roots,
            rule_id.as_bytes(),
            &files,
        )?;
        self.rule_custom
            .insert(rule_id, CustomInputSnapshot::Files(captured));
        Some(self)
    }

    /// Captures an immutable rule-specific byte payload bound to [`Self::canonical_roots`] for a
    /// custom extension rule.
    ///
    /// Returns `None` for [`TEST_CONDITIONAL_ASSERTION_ID`], whose verified snapshot always comes
    /// from full Rust source discovery.
    #[must_use]
    pub fn with_rule_bytes(mut self, rule_id: &'static str, input_bytes: &[u8]) -> Option<Self> {
        if rule_id == TEST_CONDITIONAL_ASSERTION_ID {
            return None;
        }
        let captured = capture_bytes(&self.canonical_roots, rule_id.as_bytes(), input_bytes);
        self.rule_custom
            .insert(rule_id, CustomInputSnapshot::Bytes(captured));
        Some(self)
    }

    /// Primary canonical project root bound to this snapshot.
    #[must_use]
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_roots[0]
    }

    /// Sorted, deduplicated canonical roots bound to this snapshot.
    #[must_use]
    pub fn canonical_roots(&self) -> &[PathBuf] {
        &self.canonical_roots
    }

    /// Immutable Rust source files captured in this snapshot, when present.
    #[must_use]
    pub fn rust_files(&self) -> Option<&[CapturedRustFile]> {
        self.rust_sources.as_ref().map(|rust| rust.files.as_ref())
    }

    fn digest_for_rule(&self, rule_id: &str) -> Option<[u8; 32]> {
        if rule_id == TEST_CONDITIONAL_ASSERTION_ID {
            return self.rust_sources.as_ref().map(|rust| rust.digest);
        }
        self.rule_custom
            .get(rule_id)
            .or(self.workspace_custom.as_ref())
            .map(CustomInputSnapshot::digest)
    }
}

static NEXT_EVAL_TOKEN: AtomicU64 = AtomicU64::new(1);

/// Result of evaluating a blocking rule within [`PlanCache`].
///
/// A [`RuleEvaluation`] is marked verified only when produced directly from an immutable
/// [`RuleSnapshot`] (via [`RuleSnapshot::check_rust`], [`RuleSnapshot::verify_rust_outcome`],
/// [`RuleSnapshot::evaluate_bytes`], or [`RuleSnapshot::evaluate_files`]) and its outcome is
/// complete. Unverified evaluations (including bare [`CheckOutcome`] values from callbacks that
/// read external filesystem state) still contribute to the current [`ExecutionResult`], while
/// [`PlanCache`] refuses to store or reuse them on subsequent runs.
#[derive(Debug, PartialEq, Eq)]
pub struct RuleEvaluation {
    outcome: CheckOutcome,
    verified: Option<(u64, [u8; 32])>,
}

impl RuleEvaluation {
    /// Wraps an outcome whose evaluated input bytes were not proven against an immutable
    /// [`RuleSnapshot`]. [`PlanCache`] never caches or reuses unverified outcomes.
    #[must_use]
    pub const fn unverified(outcome: CheckOutcome) -> Self {
        Self {
            outcome,
            verified: None,
        }
    }

    const fn verified(token: u64, digest: [u8; 32], outcome: CheckOutcome) -> Self {
        let verified = match outcome {
            CheckOutcome::Passed | CheckOutcome::Violation => Some((token, digest)),
            CheckOutcome::Incomplete => None,
        };
        Self { outcome, verified }
    }

    /// Evaluated [`CheckOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> CheckOutcome {
        self.outcome
    }

    /// Whether this evaluation is bound to an immutable [`RuleSnapshot`] and eligible for
    /// [`PlanCache`] reuse.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.verified.is_some()
    }
}

impl From<CheckOutcome> for RuleEvaluation {
    fn from(outcome: CheckOutcome) -> Self {
        Self::unverified(outcome)
    }
}

/// Immutable per-rule input view passed to [`PlanCache`] callbacks.
///
/// Evaluating rules through [`RuleSnapshot`] guarantees that analysis operates on the exact
/// immutable in-memory bytes whose SHA-256 digest was captured in [`AnalysisSnapshot`], never on a
/// subsequent filesystem re-read.
#[derive(Debug)]
pub struct RuleSnapshot<'a> {
    rule_id: &'static str,
    token: u64,
    snapshot: Option<&'a AnalysisSnapshot>,
}

impl<'a> RuleSnapshot<'a> {
    fn new(rule_id: &'static str, snapshot: Option<&'a AnalysisSnapshot>) -> Self {
        Self {
            rule_id,
            token: NEXT_EVAL_TOKEN.fetch_add(1, Ordering::Relaxed),
            snapshot,
        }
    }

    /// Canonical roots bound to the underlying [`AnalysisSnapshot`], if available.
    #[must_use]
    pub fn canonical_roots(&self) -> Option<&'a [PathBuf]> {
        self.snapshot.map(AnalysisSnapshot::canonical_roots)
    }

    /// Immutable Rust source files captured in memory when evaluating
    /// [`TEST_CONDITIONAL_ASSERTION_ID`], if available.
    #[must_use]
    pub fn rust_files(&self) -> Option<&'a [CapturedRustFile]> {
        if self.rule_id != TEST_CONDITIONAL_ASSERTION_ID {
            return None;
        }
        self.snapshot.and_then(AnalysisSnapshot::rust_files)
    }

    /// Evaluates [`TEST_CONDITIONAL_ASSERTION_ID`] directly over the captured immutable in-memory
    /// Rust source files without reading the filesystem.
    #[must_use]
    pub fn check_rust(&self) -> Option<(CheckReport, RuleEvaluation)> {
        if self.rule_id != TEST_CONDITIONAL_ASSERTION_ID {
            return None;
        }
        let rust = self.snapshot?.rust_sources.as_ref()?;
        let report = crate::check::check_captured_sources(&rust.files);
        let evaluation = RuleEvaluation::verified(self.token, rust.digest, report.outcome());
        Some((report, evaluation))
    }

    /// Evaluates [`TEST_CONDITIONAL_ASSERTION_ID`] against the captured immutable Rust source
    /// snapshot and returns its verified [`RuleEvaluation`], if a complete snapshot is present.
    #[must_use]
    pub fn verify_rust_outcome(&self) -> Option<RuleEvaluation> {
        self.check_rust().map(|(_, evaluation)| evaluation)
    }

    /// Evaluates [`TEST_CONDITIONAL_ASSERTION_ID`] against the captured immutable snapshot when
    /// available, or runs `fallback` as an unverified evaluation (for example to surface discovery
    /// or empty-root `Incomplete` diagnostics without caching).
    pub fn verify_rust_or_else<F>(&self, fallback: F) -> RuleEvaluation
    where
        F: FnOnce() -> CheckOutcome,
    {
        self.verify_rust_outcome()
            .unwrap_or_else(|| RuleEvaluation::unverified(fallback()))
    }

    /// Evaluates a custom extension rule over its captured immutable in-memory byte payload.
    ///
    /// Returns `None` for [`TEST_CONDITIONAL_ASSERTION_ID`] or if no byte snapshot was captured
    /// for this rule.
    pub fn evaluate_bytes<F>(&self, evaluate: F) -> Option<RuleEvaluation>
    where
        F: FnOnce(&[u8]) -> CheckOutcome,
    {
        if self.rule_id == TEST_CONDITIONAL_ASSERTION_ID {
            return None;
        }
        let snapshot = self.snapshot?;
        let custom = snapshot
            .rule_custom
            .get(self.rule_id)
            .or(snapshot.workspace_custom.as_ref())?;
        let CustomInputSnapshot::Bytes(bytes_snapshot) = custom else {
            return None;
        };
        let outcome = evaluate(&bytes_snapshot.bytes);
        Some(RuleEvaluation::verified(
            self.token,
            bytes_snapshot.digest,
            outcome,
        ))
    }

    /// Evaluates a custom extension rule over its captured immutable in-memory file set.
    ///
    /// Returns `None` for [`TEST_CONDITIONAL_ASSERTION_ID`] or if no file-set snapshot was
    /// captured for this rule.
    pub fn evaluate_files<F>(&self, evaluate: F) -> Option<RuleEvaluation>
    where
        F: FnOnce(&CapturedFiles) -> CheckOutcome,
    {
        if self.rule_id == TEST_CONDITIONAL_ASSERTION_ID {
            return None;
        }
        let snapshot = self.snapshot?;
        let custom = snapshot
            .rule_custom
            .get(self.rule_id)
            .or(snapshot.workspace_custom.as_ref())?;
        let CustomInputSnapshot::Files(files_snapshot) = custom else {
            return None;
        };
        let outcome = evaluate(&files_snapshot.files);
        Some(RuleEvaluation::verified(
            self.token,
            files_snapshot.digest,
            outcome,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlanResolutionKey {
    registry: RuleRegistry,
    effective_config: Option<EffectiveConfig>,
    project: ProjectProfile,
    invocation: InvocationOverrides,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedPlan {
    key: PlanResolutionKey,
    plan: EffectivePlan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CachedRuleOutcome {
    input_digest: [u8; 32],
    outcome: CheckOutcome,
}

/// Incremental planner that caches resolved plans, computes rule-level diffs, and reuses per-rule
/// analysis outcomes only when evaluation is bound to an immutable [`AnalysisSnapshot`] with
/// matching canonical roots and input digests.
///
/// Any invalid or conflicting configuration or root argument clears all cached plan and analysis
/// state.
#[derive(Clone, Debug, Default)]
pub struct PlanCache {
    last_plan: Option<CachedPlan>,
    last_roots: Option<Vec<PathBuf>>,
    rule_outcomes: BTreeMap<&'static str, CachedRuleOutcome>,
}

impl PlanCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Last valid resolved plan, if the most recent resolution succeeded.
    #[must_use]
    pub fn last_plan(&self) -> Option<&EffectivePlan> {
        self.last_plan.as_ref().map(|cached| &cached.plan)
    }

    /// Aggregated cached outcome across the blocking rules of the last valid plan when backed by a
    /// verified root set and immutable per-rule snapshot digests, or `None` if no verified run is
    /// cached or if any blocking rule lacks a verified cached outcome.
    #[must_use]
    pub fn cached_outcome(&self) -> Option<CheckOutcome> {
        let plan = self.last_plan()?;
        self.last_roots.as_ref()?;
        let mut outcome = CheckOutcome::Passed;
        for rule in plan.blocking_rules() {
            let entry = self.rule_outcomes.get(rule.id())?;
            outcome = combine_outcome(outcome, entry.outcome);
        }
        Some(outcome)
    }

    fn invalidate_all(&mut self) {
        self.last_plan = None;
        self.last_roots = None;
        self.rule_outcomes.clear();
    }

    fn apply_plan(
        &mut self,
        key: PlanResolutionKey,
        plan: EffectivePlan,
    ) -> (&EffectivePlan, PlanDiff) {
        let diff = diff_plans(self.last_plan(), &plan);
        for &removed in diff.removed_rules() {
            self.rule_outcomes.remove(removed);
        }
        for &changed in diff.changed_rules() {
            self.rule_outcomes.remove(changed);
        }
        for off_rule in plan.off_rules() {
            self.rule_outcomes.remove(off_rule.id());
        }
        let cached = self.last_plan.insert(CachedPlan { key, plan });
        (&cached.plan, diff)
    }

    fn resolve_cached(
        &mut self,
        registry: &RuleRegistry,
        effective_config: Option<&EffectiveConfig>,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
    ) -> Result<(&EffectivePlan, PlanDiff), ResolutionError> {
        let key = PlanResolutionKey {
            registry: registry.clone(),
            effective_config: effective_config.cloned(),
            project: project.clone(),
            invocation: invocation.clone(),
        };
        let needs_resolve = self
            .last_plan
            .as_ref()
            .is_none_or(|cached| cached.key != key);
        if needs_resolve {
            let resolved = match effective_config {
                Some(config) => resolve_with_config(registry, config, project, invocation),
                None => resolve(registry, project, invocation),
            };
            return match resolved {
                Ok(plan) => Ok(self.apply_plan(key, plan)),
                Err(error) => {
                    self.invalidate_all();
                    Err(error)
                }
            };
        }
        let Some(cached) = self.last_plan.as_ref() else {
            unreachable!("empty cache takes the needs_resolve branch");
        };
        let unchanged_rules = cached.plan.rules().iter().map(EffectiveRule::id).collect();
        let diff = PlanDiff {
            preset_changed: false,
            changed_rules: Vec::new(),
            removed_rules: Vec::new(),
            unchanged_rules,
        };
        Ok((&cached.plan, diff))
    }

    /// Recomputes the effective plan and returns the affected scope diff.
    ///
    /// On any resolution error, any previously cached plan and per-rule outcomes are cleared.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) without retaining prior cached state.
    pub fn recompute(
        &mut self,
        registry: &RuleRegistry,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
    ) -> Result<(&EffectivePlan, PlanDiff), ResolutionError> {
        self.resolve_cached(registry, None, project, invocation)
    }

    /// Recomputes the effective plan against a shared [`EffectiveConfig`] from `sdk::init`.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) without retaining prior cached state.
    pub fn recompute_with_config(
        &mut self,
        registry: &RuleRegistry,
        effective_config: &EffectiveConfig,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
    ) -> Result<(&EffectivePlan, PlanDiff), ResolutionError> {
        self.resolve_cached(registry, Some(effective_config), project, invocation)
    }

    fn execute_unverified<F>(
        &mut self,
        plan: EffectivePlan,
        diff: PlanDiff,
        mut run_rule: F,
    ) -> (ExecutionResult, PlanDiff)
    where
        F: FnMut(&EffectiveRule) -> CheckOutcome,
    {
        self.last_roots = None;
        self.rule_outcomes.clear();

        let mut executed_rules = Vec::new();
        let mut outcome = CheckOutcome::Passed;

        for rule in plan.blocking_rules() {
            executed_rules.push(rule.id());
            outcome = combine_outcome(outcome, run_rule(rule));
        }

        (
            ExecutionResult {
                plan,
                executed_rules,
                outcome,
            },
            diff,
        )
    }

    fn execute_snapshot<F, R>(
        &mut self,
        plan: EffectivePlan,
        diff: PlanDiff,
        snapshot: Option<&AnalysisSnapshot>,
        mut run_rule: F,
    ) -> (ExecutionResult, PlanDiff)
    where
        F: FnMut(&EffectiveRule, &RuleSnapshot<'_>) -> R,
        R: Into<RuleEvaluation>,
    {
        match snapshot {
            Some(snap) => {
                if self.last_roots.as_deref() != Some(snap.canonical_roots()) {
                    self.last_roots = Some(snap.canonical_roots().to_vec());
                    self.rule_outcomes.clear();
                }
            }
            None => {
                self.last_roots = None;
                self.rule_outcomes.clear();
            }
        }

        let mut executed_rules = Vec::new();
        let mut outcome = CheckOutcome::Passed;

        for rule in plan.blocking_rules() {
            let expected_digest = snapshot.and_then(|snap| snap.digest_for_rule(rule.id()));
            let cached = expected_digest.and_then(|digest| {
                self.rule_outcomes
                    .get(rule.id())
                    .filter(|entry| entry.input_digest == digest)
                    .map(|entry| entry.outcome)
            });

            let rule_outcome = if let Some(cached_outcome) = cached {
                cached_outcome
            } else {
                self.rule_outcomes.remove(rule.id());
                executed_rules.push(rule.id());
                let rule_snapshot = RuleSnapshot::new(rule.id(), snapshot);
                let token = rule_snapshot.token;
                let evaluation = run_rule(rule, &rule_snapshot).into();
                if let Some(digest) = expected_digest
                    && evaluation.verified == Some((token, digest))
                    && evaluation.outcome != CheckOutcome::Incomplete
                {
                    self.rule_outcomes.insert(
                        rule.id(),
                        CachedRuleOutcome {
                            input_digest: digest,
                            outcome: evaluation.outcome,
                        },
                    );
                }
                evaluation.outcome
            };
            outcome = combine_outcome(outcome, rule_outcome);
        }

        (
            ExecutionResult {
                plan,
                executed_rules,
                outcome,
            },
            diff,
        )
    }

    /// Recomputes (or reuses) the plan without an [`AnalysisSnapshot`] and executes all blocking
    /// rules.
    ///
    /// Because no immutable snapshot is bound to `run_rule`, analysis outcomes are never cached or
    /// reused across calls; use [`Self::run_with_snapshot`], [`Self::run_project`],
    /// [`Self::run_identified_project`], or [`Self::run_roots`] when evaluating against a verified
    /// immutable snapshot.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run<F>(
        &mut self,
        registry: &RuleRegistry,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(ExecutionResult, PlanDiff), ResolutionError>
    where
        F: FnMut(&EffectiveRule) -> CheckOutcome,
    {
        let (plan, diff) = self.recompute(registry, project, invocation)?;
        let plan = plan.clone();
        Ok(self.execute_unverified(plan, diff, run_rule))
    }

    /// Recomputes (or reuses) the plan and reuses per-rule outcomes only when `snapshot` is
    /// present, matches both canonical roots and per-rule input digests, and `run_rule` produces a
    /// verified [`RuleEvaluation`] from that immutable [`RuleSnapshot`].
    ///
    /// When `snapshot` is `None` or `run_rule` returns an unverified [`CheckOutcome`], plan
    /// resolution remains cached while outcome reuse is refused.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run_with_snapshot<F, R>(
        &mut self,
        registry: &RuleRegistry,
        snapshot: Option<&AnalysisSnapshot>,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(ExecutionResult, PlanDiff), ResolutionError>
    where
        F: FnMut(&EffectiveRule, &RuleSnapshot<'_>) -> R,
        R: Into<RuleEvaluation>,
    {
        let (plan, diff) = self.recompute(registry, project, invocation)?;
        let plan = plan.clone();
        Ok(self.execute_snapshot(plan, diff, snapshot, run_rule))
    }

    /// Recomputes (or reuses) against a shared [`EffectiveConfig`] without an
    /// [`AnalysisSnapshot`] and executes all blocking rules without caching outcomes.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run_with_config<F>(
        &mut self,
        registry: &RuleRegistry,
        effective_config: &EffectiveConfig,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(ExecutionResult, PlanDiff), ResolutionError>
    where
        F: FnMut(&EffectiveRule) -> CheckOutcome,
    {
        let (plan, diff) =
            self.recompute_with_config(registry, effective_config, project, invocation)?;
        let plan = plan.clone();
        Ok(self.execute_unverified(plan, diff, run_rule))
    }

    /// Recomputes (or reuses) against a shared [`EffectiveConfig`] and reuses per-rule outcomes
    /// only when `snapshot` is present, matches canonical roots and input digests, and `run_rule`
    /// evaluates the immutable [`RuleSnapshot`].
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run_with_config_and_snapshot<F, R>(
        &mut self,
        registry: &RuleRegistry,
        effective_config: &EffectiveConfig,
        snapshot: Option<&AnalysisSnapshot>,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(ExecutionResult, PlanDiff), ResolutionError>
    where
        F: FnMut(&EffectiveRule, &RuleSnapshot<'_>) -> R,
        R: Into<RuleEvaluation>,
    {
        let (plan, diff) =
            self.recompute_with_config(registry, effective_config, project, invocation)?;
        let plan = plan.clone();
        Ok(self.execute_snapshot(plan, diff, snapshot, run_rule))
    }

    fn load_and_recompute_project(
        &mut self,
        root: &Path,
        registry: &RuleRegistry,
        config_overrides: &ConfigInvocationOverrides,
        project_rules: &ProjectProfile,
        invocation_rules: &InvocationOverrides,
    ) -> Result<(LoadedProject, EffectiveConfig, EffectivePlan, PlanDiff), ProjectCheckError> {
        if let Err(source) = validate_requested_root(root) {
            self.invalidate_all();
            return Err(ProjectCheckError::Config(InitError::Read {
                path: root.to_path_buf(),
                source,
            }));
        }
        let loaded = match load_project(root) {
            Ok(loaded) => loaded,
            Err(error) => {
                self.invalidate_all();
                return Err(ProjectCheckError::Config(error));
            }
        };
        let config = resolve_effective(project_config_ref(&loaded), config_overrides);
        let combined_project = match combine_project_rules(&loaded, project_rules) {
            Ok(combined) => combined,
            Err(error) => {
                self.invalidate_all();
                return Err(ProjectCheckError::Profile(error));
            }
        };
        let (plan, diff) =
            self.recompute_with_config(registry, &config, &combined_project, invocation_rules)?;
        let plan = plan.clone();
        Ok((loaded, config, plan, diff))
    }

    /// Loads `ruvek.toml` via `sdk::init`, recomputes against `registry`, captures an immutable
    /// in-memory [`AnalysisSnapshot`] for blocking built-in Rust rules (performing zero source
    /// reads when disabled), and executes affected or uncached blocking rules.
    ///
    /// Outcomes are cached for reuse only when `run_rule` evaluates the immutable
    /// [`RuleSnapshot`]; callbacks returning an unverified [`CheckOutcome`] (for example from a
    /// separate filesystem re-read) never store reusable outcomes.
    ///
    /// # Errors
    /// Returns [`ProjectCheckError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run_project<F, R>(
        &mut self,
        root: &Path,
        registry: &RuleRegistry,
        config_overrides: &ConfigInvocationOverrides,
        project_rules: &ProjectProfile,
        invocation_rules: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(LoadedProject, EffectiveConfig, ExecutionResult, PlanDiff), ProjectCheckError>
    where
        F: FnMut(&EffectiveRule, &RuleSnapshot<'_>) -> R,
        R: Into<RuleEvaluation>,
    {
        let (loaded, config, plan, diff) = self.load_and_recompute_project(
            root,
            registry,
            config_overrides,
            project_rules,
            invocation_rules,
        )?;
        let derived_snapshot = derive_builtin_project_snapshot(root, &loaded, &plan);
        let (execution, diff) =
            self.execute_snapshot(plan, diff, derived_snapshot.as_ref(), run_rule);
        Ok((loaded, config, execution, diff))
    }

    /// Loads `ruvek.toml` from `snapshot.canonical_root()`, recomputes against `registry`, and
    /// executes only affected or uncached blocking rules against the caller-captured immutable
    /// `snapshot`.
    ///
    /// # Errors
    /// Returns [`ProjectCheckError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run_identified_project<F, R>(
        &mut self,
        snapshot: &AnalysisSnapshot,
        registry: &RuleRegistry,
        config_overrides: &ConfigInvocationOverrides,
        project_rules: &ProjectProfile,
        invocation_rules: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(LoadedProject, EffectiveConfig, ExecutionResult, PlanDiff), ProjectCheckError>
    where
        F: FnMut(&EffectiveRule, &RuleSnapshot<'_>) -> R,
        R: Into<RuleEvaluation>,
    {
        let (loaded, config, plan, diff) = self.load_and_recompute_project(
            snapshot.canonical_root(),
            registry,
            config_overrides,
            project_rules,
            invocation_rules,
        )?;
        let verified_snapshot = (snapshot.canonical_roots().len() == 1
            && Some(snapshot.canonical_root()) == loaded.path().parent())
        .then_some(snapshot);
        let (execution, diff) = self.execute_snapshot(plan, diff, verified_snapshot, run_rule);
        Ok((loaded, config, execution, diff))
    }

    /// Recomputes (or reuses) the plan across one or more source `roots`, validating root
    /// arguments first (propagating exit code 2 and clearing cached state on empty or invalid root
    /// lists even when rules are disabled) and capturing an immutable in-memory `.rs` snapshot
    /// through the shared multi-root discovery engine only when [`TEST_CONDITIONAL_ASSERTION_ID`]
    /// is blocking.
    ///
    /// When rules are disabled and all requested roots are valid directories, zero directory walks
    /// and zero file reads occur inside `roots`. When any valid root is empty of Rust sources or
    /// encounters an internal discovery/read failure while blocking, the snapshot is absent so
    /// blocking rules re-execute and `Incomplete` takes precedence.
    ///
    /// # Errors
    /// Returns [`ProjectCheckError`] (exit code 2) before discovery or source reads when profile
    /// resolution or root argument validation fails, clearing all cached state.
    pub fn run_roots<I, P, F, R>(
        &mut self,
        roots: I,
        registry: &RuleRegistry,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(ExecutionResult, PlanDiff), ProjectCheckError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
        F: FnMut(&EffectiveRule, &RuleSnapshot<'_>) -> R,
        R: Into<RuleEvaluation>,
    {
        let (plan, diff) = self.recompute(registry, project, invocation)?;
        let plan = plan.clone();
        let requested_roots: Vec<PathBuf> = roots
            .into_iter()
            .map(|root| root.as_ref().to_path_buf())
            .collect();
        let canonical_roots = match validate_root_arguments(&requested_roots) {
            Ok(canonical_roots) => canonical_roots,
            Err(error) => {
                self.invalidate_all();
                return Err(error);
            }
        };
        let derived_snapshot =
            derive_builtin_roots_snapshot(canonical_roots, &requested_roots, &plan);
        Ok(self.execute_snapshot(plan, diff, derived_snapshot.as_ref(), run_rule))
    }
}

fn derive_builtin_project_snapshot(
    root: &Path,
    loaded: &LoadedProject,
    plan: &EffectivePlan,
) -> Option<AnalysisSnapshot> {
    let canonical_root = loaded.path().parent()?.to_path_buf();
    if plan
        .rule(TEST_CONDITIONAL_ASSERTION_ID)
        .is_some_and(EffectiveRule::is_blocking)
    {
        let snapshot = AnalysisSnapshot::from_rust_sources(root)?;
        if snapshot.canonical_roots() != std::slice::from_ref(&canonical_root) {
            return None;
        }
        return Some(snapshot);
    }
    Some(AnalysisSnapshot::empty_for_roots(vec![canonical_root]))
}

fn derive_builtin_roots_snapshot(
    canonical_roots: Vec<PathBuf>,
    requested_roots: &[PathBuf],
    plan: &EffectivePlan,
) -> Option<AnalysisSnapshot> {
    if plan
        .rule(TEST_CONDITIONAL_ASSERTION_ID)
        .is_some_and(EffectiveRule::is_blocking)
    {
        let snapshot = AnalysisSnapshot::from_rust_roots(requested_roots)?;
        if snapshot.canonical_roots() != canonical_roots.as_slice() {
            return None;
        }
        return Some(snapshot);
    }
    Some(AnalysisSnapshot::empty_for_roots(canonical_roots))
}

fn normalize_relative_file_list<I, P>(relative_files: I) -> Option<Vec<PathBuf>>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut files = Vec::new();
    for raw in relative_files {
        let path = raw.as_ref();
        if path.as_os_str().is_empty() || path.is_absolute() {
            return None;
        }
        let mut normalized = PathBuf::new();
        for component in path.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => normalized.push(part),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        if normalized.as_os_str().is_empty() {
            return None;
        }
        files.push(normalized);
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return None;
    }
    Some(files)
}

fn capture_rust_snapshot(
    canonical_roots: &[PathBuf],
    domain: &[u8],
    files: Vec<DiscoveredFile>,
) -> Option<RustSourceSnapshot> {
    let mut hasher = Sha256::new();
    hasher.update(b"ruvek:discovered-sources:v1\0");
    hasher.update_framed(domain);
    hash_canonical_roots(&mut hasher, canonical_roots);
    hasher.update_u64(files.len() as u64);
    let mut captured = Vec::with_capacity(files.len());
    for file in files {
        if !fs::symlink_metadata(&file.disk_path).ok()?.is_file() {
            return None;
        }
        let bytes = fs::read(&file.disk_path).ok()?;
        let text = String::from_utf8(bytes).ok()?;
        hasher.update_framed(file.display_path.as_os_str().as_encoded_bytes());
        hasher.update_framed(file.disk_path.as_os_str().as_encoded_bytes());
        hasher.update_framed(text.as_bytes());
        captured.push(CapturedRustFile {
            disk_path: file.disk_path,
            display_path: file.display_path,
            source: Arc::from(text),
        });
    }
    Some(RustSourceSnapshot {
        files: captured.into(),
        digest: hasher.finalize(),
    })
}

fn capture_relative_files(
    read_root: &Path,
    canonical_roots: &[PathBuf],
    domain: &[u8],
    files: &[PathBuf],
) -> Option<FilesInputSnapshot> {
    let mut hasher = Sha256::new();
    hasher.update(b"ruvek:analysis-identity:v1\0");
    hasher.update_framed(domain);
    hash_canonical_roots(&mut hasher, canonical_roots);
    hasher.update_u64(files.len() as u64);
    let mut captured = BTreeMap::new();
    for rel_path in files {
        let mut cursor = read_root.to_path_buf();
        if let Some(parent) = rel_path.parent() {
            for component in parent.components() {
                cursor.push(component);
                if !fs::symlink_metadata(&cursor).ok()?.is_dir() {
                    return None;
                }
            }
        }
        let full_path = read_root.join(rel_path);
        if !fs::symlink_metadata(&full_path).ok()?.is_file() {
            return None;
        }
        let bytes: Arc<[u8]> = fs::read(&full_path).ok()?.into();
        hasher.update_framed(rel_path.as_os_str().as_encoded_bytes());
        hasher.update_framed(&bytes);
        captured.insert(rel_path.clone(), bytes);
    }
    Some(FilesInputSnapshot {
        files: Arc::new(CapturedFiles { files: captured }),
        digest: hasher.finalize(),
    })
}

fn capture_bytes(canonical_roots: &[PathBuf], domain: &[u8], payload: &[u8]) -> BytesInputSnapshot {
    let bytes: Arc<[u8]> = Arc::from(payload);
    let mut hasher = Sha256::new();
    hasher.update(b"ruvek:analysis-bytes:v1\0");
    hasher.update_framed(domain);
    hash_canonical_roots(&mut hasher, canonical_roots);
    hasher.update_framed(&bytes);
    BytesInputSnapshot {
        bytes,
        digest: hasher.finalize(),
    }
}

fn hash_canonical_roots(hasher: &mut Sha256, canonical_roots: &[PathBuf]) {
    hasher.update_u64(canonical_roots.len() as u64);
    for root in canonical_roots {
        hasher.update_framed(root.as_os_str().as_encoded_bytes());
    }
}

struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    const INITIAL_STATE: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: Self::INITIAL_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn update_u64(&mut self, value: u64) {
        self.update(&value.to_be_bytes());
    }

    fn update_framed(&mut self, bytes: &[u8]) {
        self.update_u64(bytes.len() as u64);
        self.update(bytes);
    }

    fn update(&mut self, mut bytes: &[u8]) {
        self.total_len = self.total_len.wrapping_add(bytes.len() as u64);
        if self.buffer_len > 0 {
            let needed = 64 - self.buffer_len;
            if bytes.len() < needed {
                self.buffer[self.buffer_len..self.buffer_len + bytes.len()].copy_from_slice(bytes);
                self.buffer_len += bytes.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&bytes[..needed]);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
            bytes = &bytes[needed..];
        }
        while bytes.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&bytes[..64]);
            self.compress(&block);
            bytes = &bytes[64..];
        }
        if !bytes.is_empty() {
            self.buffer[..bytes.len()].copy_from_slice(bytes);
            self.buffer_len = bytes.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }
        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for (chunk, word) in chunks.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (slot, &word_bytes) in w[..16].iter_mut().zip(words) {
            *slot = u32::from_be_bytes(word_bytes);
        }
        for idx in 16..64 {
            let s0 =
                w[idx - 15].rotate_right(7) ^ w[idx - 15].rotate_right(18) ^ (w[idx - 15] >> 3);
            let s1 = w[idx - 2].rotate_right(17) ^ w[idx - 2].rotate_right(19) ^ (w[idx - 2] >> 10);
            w[idx] = w[idx - 16]
                .wrapping_add(s0)
                .wrapping_add(w[idx - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in Self::K.iter().zip(&w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (slot, delta) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
}

fn combine_outcome(current: CheckOutcome, next: CheckOutcome) -> CheckOutcome {
    match (current, next) {
        (CheckOutcome::Incomplete, _) | (_, CheckOutcome::Incomplete) => CheckOutcome::Incomplete,
        (CheckOutcome::Violation, _) | (_, CheckOutcome::Violation) => CheckOutcome::Violation,
        (CheckOutcome::Passed, CheckOutcome::Passed) => CheckOutcome::Passed,
    }
}
