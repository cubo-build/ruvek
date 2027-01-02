// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Rule registry, alias tracking, preset resolution, and precedence for `ruvek check`.
//!
//! This module resolves built-in defaults, presets, persisted project configuration loaded
//! through `crate::sdk::init`, and invocation overrides strictly in increasing precedence
//! (`Default < Preset < Project < Invocation`).

mod aliases;
mod plan;
mod registry;
mod resolve;
mod runner;

pub use aliases::{RuleAlias, RuleAliases};
pub use plan::{
    EffectivePlan, EffectiveRule, EffectiveSetting, InvocationOverrides, PlanDiff, Precedence,
    ProfileError, ProjectProfile, ResolutionError, RuleOverride, SettingOverride,
};
pub use registry::{
    BUILTIN_RULE_ALIASES, DuplicateRuleError, Preset, RuleAvailability, RuleDescriptor,
    RuleExamples, RuleModule, RuleRegistry, RuleState, SetupRequirement,
    TEST_CONDITIONAL_ASSERTION, TEST_CONDITIONAL_ASSERTION_ID, UnknownNameError,
};
pub use resolve::{diff_plans, load_and_resolve, resolve, resolve_with_config};
pub use runner::{
    AnalysisSnapshot, CapturedFiles, CapturedRustFile, ExecutionResult, PlanCache,
    ProjectCheckError, ProjectCheckOutcome, RuleEvaluation, RuleSnapshot, check_project,
    check_project_roots, check_roots_with_profile, check_with_profile, execute_plan, load_and_run,
    resolve_and_run, resolve_and_run_with_config,
};

#[cfg(test)]
mod tests;
