// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::process::Command;

use crate::build::process::{CancellationToken, ProcessPolicy, run_supervised};

use super::identity::{TargetId, TestId};
use super::selection::SelectedPlan;

/// Supported Rust test runner backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RunnerKind {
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
#[non_exhaustive]
pub enum RunnerAvailability {
    Available,
    Unavailable { reason: String },
}

/// Probe result describing which test runners can execute in the current environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerEnvironment {
    pub cargo: RunnerAvailability,
    pub nextest: RunnerAvailability,
}

impl RunnerEnvironment {
    #[must_use]
    pub fn both_available() -> Self {
        Self {
            cargo: RunnerAvailability::Available,
            nextest: RunnerAvailability::Available,
        }
    }

    #[must_use]
    pub fn cargo_only(nextest_reason: impl Into<String>) -> Self {
        Self {
            cargo: RunnerAvailability::Available,
            nextest: RunnerAvailability::Unavailable {
                reason: nextest_reason.into(),
            },
        }
    }

    /// Probes the local environment for `cargo` and `cargo nextest` using supervised execution.
    #[must_use]
    pub fn probe(cargo: &Path, policy: &ProcessPolicy, cancel: &CancellationToken) -> Self {
        let cargo_status = probe_command(cargo, &["--version"], policy, cancel);
        let nextest_status = if matches!(cargo_status, RunnerAvailability::Available) {
            probe_command(cargo, &["nextest", "--version"], policy, cancel)
        } else {
            RunnerAvailability::Unavailable {
                reason: "cargo is unavailable".to_owned(),
            }
        };
        Self {
            cargo: cargo_status,
            nextest: nextest_status,
        }
    }

    #[must_use]
    pub fn availability(&self, runner: RunnerKind) -> &RunnerAvailability {
        match runner {
            RunnerKind::Cargo => &self.cargo,
            RunnerKind::Nextest => &self.nextest,
        }
    }
}

fn probe_command(
    program: &Path,
    args: &[&str],
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> RunnerAvailability {
    let mut cmd = Command::new(program);
    cmd.args(args);
    match run_supervised(cmd, policy, cancel) {
        Ok(outcome) if outcome.is_success() => RunnerAvailability::Available,
        Ok(outcome) => RunnerAvailability::Unavailable {
            reason: format!(
                "`{} {}` exited with status {:?}",
                program.display(),
                args.join(" "),
                outcome.terminal_record().exit_code()
            ),
        },
        Err(error) => RunnerAvailability::Unavailable {
            reason: format!("failed to launch `{}`: {error}", program.display()),
        },
    }
}

/// One routed execution phase. Doctests are always isolated into [`Phase::Doctest`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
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
pub struct UnavailableRunner {
    pub runner: RunnerKind,
    pub reason: String,
    pub targets: Vec<TargetId>,
    pub tests: Vec<TestId>,
}

/// Result of routing a [`SelectedPlan`] through Cargo or configured nextest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingPlan {
    configured: RunnerKind,
    phases: Vec<Phase>,
    unavailable: Vec<UnavailableRunner>,
}

impl RoutingPlan {
    #[must_use]
    pub const fn configured(&self) -> RunnerKind {
        self.configured
    }

    #[must_use]
    pub fn phases(&self) -> &[Phase] {
        &self.phases
    }

    #[must_use]
    pub fn unavailable(&self) -> &[UnavailableRunner] {
        &self.unavailable
    }

    #[must_use]
    pub fn is_runnable(&self) -> bool {
        self.unavailable.is_empty()
    }
}

/// Routes selected non-doctest targets through `configured` (`Cargo` or `Nextest`) and routes
/// doctests explicitly through `Cargo` (`cargo test --doc`).
///
/// When a required runner is unavailable, this function records the unavailability instead of
/// silently falling back or narrowing scope.
#[must_use]
pub fn route_plan(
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
