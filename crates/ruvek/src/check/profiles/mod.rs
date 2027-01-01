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
    RuleExamples, RuleRegistry, RuleState, SetupRequirement, TEST_CONDITIONAL_ASSERTION,
    TEST_CONDITIONAL_ASSERTION_ID, UnknownNameError,
};
pub use resolve::{
    EffectivePlan, EffectiveRule, EffectiveSetting, ExecutionResult, InvocationOverrides,
    PlanCache, PlanDiff, Precedence, ProfileError, ProjectProfile, ResolutionError, RuleOverride,
    SettingOverride, check_with_profile, diff_plans, resolve, resolve_and_run,
};

#[cfg(test)]
mod tests;
