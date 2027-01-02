// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::path::Path;

use crate::check::report::PolicySummary;
use crate::check::{CheckOutcome, CheckReport};
use crate::sdk::init::{
    EffectiveConfig, InitError, InvocationOverrides as ConfigInvocationOverrides, LoadedProject,
    load_project, resolve_effective,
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
        || !project_rules.rules.is_empty()
        || !project_rules.settings.is_empty()
        || invocation_rules.preset.is_some()
        || !invocation_rules.rules.is_empty()
        || !invocation_rules.settings.is_empty();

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
            let (report, scanned) = if blocking {
                let mut report = crate::check::check(root);
                if attach_policy {
                    report = report.with_policy(policy_summary(&plan));
                }
                (report, true)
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
        Err(error) if is_root_discovery_error(&error, root) => {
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

fn is_root_discovery_error(error: &InitError, root: &Path) -> bool {
    match error {
        InitError::Read { path, .. } | InitError::NotDirectory(path) => path.as_path() == root,
        _ => false,
    }
}

/// Incremental planner that compares new plans against the last valid plan, discards stale
/// per-rule outcomes on changes or removals, recomputes only affected rules, and never retains
/// cached state after an invalid or conflicting override.
#[derive(Clone, Debug, Default)]
pub struct PlanCache {
    last_plan: Option<EffectivePlan>,
    rule_outcomes: BTreeMap<&'static str, CheckOutcome>,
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
        self.last_plan.as_ref()
    }

    /// Aggregated cached outcome across the blocking rules of the last valid plan, or `None`
    /// if no valid run is cached or if any blocking rule is not yet cached.
    #[must_use]
    pub fn cached_outcome(&self) -> Option<CheckOutcome> {
        let plan = self.last_plan.as_ref()?;
        let mut outcome = CheckOutcome::Passed;
        for rule in plan.blocking_rules() {
            let &rule_outcome = self.rule_outcomes.get(rule.id())?;
            outcome = combine_outcome(outcome, rule_outcome);
        }
        Some(outcome)
    }

    fn invalidate_all(&mut self) {
        self.last_plan = None;
        self.rule_outcomes.clear();
    }

    fn apply_plan(&mut self, plan: EffectivePlan) -> (&EffectivePlan, PlanDiff) {
        let diff = diff_plans(self.last_plan.as_ref(), &plan);
        for &removed in diff.removed_rules() {
            self.rule_outcomes.remove(removed);
        }
        for &changed in diff.changed_rules() {
            self.rule_outcomes.remove(changed);
        }
        for off_rule in plan.off_rules() {
            self.rule_outcomes.remove(off_rule.id());
        }
        self.last_plan = Some(plan);
        (self.last_plan.as_ref().expect("just populated"), diff)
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
        match resolve(registry, project, invocation) {
            Ok(plan) => Ok(self.apply_plan(plan)),
            Err(error) => {
                self.invalidate_all();
                Err(error)
            }
        }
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
        match resolve_with_config(registry, effective_config, project, invocation) {
            Ok(plan) => Ok(self.apply_plan(plan)),
            Err(error) => {
                self.invalidate_all();
                Err(error)
            }
        }
    }

    fn execute_cached<F>(
        &mut self,
        plan: EffectivePlan,
        diff: PlanDiff,
        mut run_rule: F,
    ) -> (ExecutionResult, PlanDiff)
    where
        F: FnMut(&EffectiveRule) -> CheckOutcome,
    {
        let mut executed_rules = Vec::new();
        let mut outcome = CheckOutcome::Passed;

        for rule in plan.blocking_rules() {
            let rule_outcome = if let Some(&cached) = self.rule_outcomes.get(rule.id()) {
                cached
            } else {
                executed_rules.push(rule.id());
                let computed = run_rule(rule);
                self.rule_outcomes.insert(rule.id(), computed);
                computed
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

    /// Recomputes the plan and executes only affected or uncached blocking rules.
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
        Ok(self.execute_cached(plan, diff, run_rule))
    }

    /// Recomputes against a shared [`EffectiveConfig`] and executes only affected or uncached
    /// blocking rules.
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
        Ok(self.execute_cached(plan, diff, run_rule))
    }

    /// Loads `ruvek.toml` via `sdk::init`, recomputes against `registry`, and executes only
    /// affected or uncached blocking rules.
    ///
    /// # Errors
    /// Returns [`ProjectCheckError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run_project<F>(
        &mut self,
        root: &Path,
        registry: &RuleRegistry,
        config_overrides: &ConfigInvocationOverrides,
        project_rules: &ProjectProfile,
        invocation_rules: &InvocationOverrides,
        run_rule: F,
    ) -> Result<(LoadedProject, EffectiveConfig, ExecutionResult, PlanDiff), ProjectCheckError>
    where
        F: FnMut(&EffectiveRule) -> CheckOutcome,
    {
        let (loaded, config, plan) = match load_and_resolve(
            root,
            registry,
            config_overrides,
            project_rules,
            invocation_rules,
        ) {
            Ok(resolved) => resolved,
            Err(error) => {
                self.invalidate_all();
                return Err(error);
            }
        };
        let (stored_plan, diff) = self.apply_plan(plan);
        let stored_plan = stored_plan.clone();
        let (execution, diff) = self.execute_cached(stored_plan, diff, run_rule);
        Ok((loaded, config, execution, diff))
    }
}

fn combine_outcome(current: CheckOutcome, next: CheckOutcome) -> CheckOutcome {
    match (current, next) {
        (CheckOutcome::Incomplete, _) | (_, CheckOutcome::Incomplete) => CheckOutcome::Incomplete,
        (CheckOutcome::Violation, _) | (_, CheckOutcome::Violation) => CheckOutcome::Violation,
        (CheckOutcome::Passed, CheckOutcome::Passed) => CheckOutcome::Passed,
    }
}
