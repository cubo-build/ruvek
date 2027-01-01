// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::fmt;

use super::identity::{TargetId, TestId};
use super::selection::SelectedPlan;

/// Supported Rust test runner backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum RunnerKind {
    Cargo,
    Nextest,
}

impl fmt::Display for RunnerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cargo => "cargo",
            Self::Nextest => "nextest",
        })
    }
}

/// Availability status of a configured test runner backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunnerAvailability {
    Available,
    Unavailable { reason: String },
}

/// Probe result describing which test runners can execute in the current environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunnerEnvironment {
    pub(crate) cargo: RunnerAvailability,
    pub(crate) nextest: RunnerAvailability,
}

impl RunnerEnvironment {
    pub(crate) fn both_available() -> Self {
        Self {
            cargo: RunnerAvailability::Available,
            nextest: RunnerAvailability::Available,
        }
    }

    pub(crate) fn cargo_only(nextest_reason: impl Into<String>) -> Self {
        Self {
            cargo: RunnerAvailability::Available,
            nextest: RunnerAvailability::Unavailable {
                reason: nextest_reason.into(),
            },
        }
    }

    pub(crate) fn availability(&self, runner: RunnerKind) -> &RunnerAvailability {
        match runner {
            RunnerKind::Cargo => &self.cargo,
            RunnerKind::Nextest => &self.nextest,
        }
    }
}

/// One routed execution phase. Doctests are always isolated into [`Phase::Doctest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Phase {
    Harness {
        runner: RunnerKind,
        targets: Vec<TargetId>,
        tests: Vec<TestId>,
    },
    Doctest {
        runner: RunnerKind,
        targets: Vec<TargetId>,
        tests: Vec<TestId>,
    },
}

/// Record of a required runner that could not be invoked without silently changing scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnavailableRunner {
    pub(crate) runner: RunnerKind,
    pub(crate) reason: String,
    pub(crate) targets: Vec<TargetId>,
    pub(crate) tests: Vec<TestId>,
}

/// Result of routing a [`SelectedPlan`] through Cargo or configured nextest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutingPlan {
    configured: RunnerKind,
    phases: Vec<Phase>,
    unavailable: Vec<UnavailableRunner>,
}

impl RoutingPlan {
    pub(crate) const fn configured(&self) -> RunnerKind {
        self.configured
    }

    pub(crate) fn phases(&self) -> &[Phase] {
        &self.phases
    }

    pub(crate) fn unavailable(&self) -> &[UnavailableRunner] {
        &self.unavailable
    }

    pub(crate) fn is_runnable(&self) -> bool {
        self.unavailable.is_empty()
    }
}

/// Routes selected non-doctest targets through `configured` (`Cargo` or `Nextest`) and routes
/// doctests explicitly through `Cargo` (`cargo test --doc`).
///
/// When a required runner is unavailable, this function records the unavailability instead of
/// silently falling back or narrowing scope.
pub(crate) fn route_plan(
    plan: &SelectedPlan,
    configured: RunnerKind,
    env: &RunnerEnvironment,
) -> RoutingPlan {
    let mut phases = Vec::new();
    let mut unavailable = Vec::new();

    let non_doctests = plan.non_doctests();
    if !non_doctests.is_empty() {
        let targets = distinct_targets(&non_doctests);
        match env.availability(configured) {
            RunnerAvailability::Available => phases.push(Phase::Harness {
                runner: configured,
                targets,
                tests: non_doctests,
            }),
            RunnerAvailability::Unavailable { reason } => unavailable.push(UnavailableRunner {
                runner: configured,
                reason: reason.clone(),
                targets,
                tests: non_doctests,
            }),
        }
    }

    let doctests = plan.doctests();
    if !doctests.is_empty() {
        let targets = distinct_targets(&doctests);
        match env.availability(RunnerKind::Cargo) {
            RunnerAvailability::Available => phases.push(Phase::Doctest {
                runner: RunnerKind::Cargo,
                targets,
                tests: doctests,
            }),
            RunnerAvailability::Unavailable { reason } => unavailable.push(UnavailableRunner {
                runner: RunnerKind::Cargo,
                reason: reason.clone(),
                targets,
                tests: doctests,
            }),
        }
    }

    RoutingPlan {
        configured,
        phases,
        unavailable,
    }
}

fn distinct_targets(tests: &[TestId]) -> Vec<TargetId> {
    let set: BTreeSet<TargetId> = tests.iter().map(|id| id.target().clone()).collect();
    set.into_iter().collect()
}
