// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Rule registry, alias tracking, preset resolution, and precedence for `ruvek check`.
//!
//! This module resolves built-in defaults, presets, project-level values, and invocation
//! overrides strictly in increasing precedence (`Default < Preset < Project < Invocation`).
//! Project configuration parsing, reading, writing, and initialization live outside this
//! module and pass parsed values via [`ProjectProfile`] and [`InvocationOverrides`].

mod aliases;
mod registry;
mod resolve;

pub use aliases::{RuleAlias, RuleAliases};
pub use registry::{
    BUILTIN_RULE_ALIASES, DuplicateRuleError, Preset, RuleAvailability, RuleDescriptor,
    RuleExamples, RuleModule, RuleRegistry, RuleState, SetupRequirement,
    TEST_CONDITIONAL_ASSERTION, TEST_CONDITIONAL_ASSERTION_ID, UnknownNameError,
};
pub use resolve::{
    EffectivePlan, EffectiveRule, EffectiveSetting, ExecutionResult, InvocationOverrides,
    PlanCache, PlanDiff, Precedence, ProfileError, ProjectCheckError, ProjectCheckOutcome,
    ProjectProfile, ResolutionError, RuleOverride, SettingOverride, check_project,
    check_with_profile, diff_plans, load_and_resolve, resolve, resolve_and_run,
    resolve_with_config,
};

#[cfg(test)]
mod tests;
