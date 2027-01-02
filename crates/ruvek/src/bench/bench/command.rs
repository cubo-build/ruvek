// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Command-backed benchmark workload shared by library consumers and the `ruvek bench` CLI.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::model::{BenchError, Phase, ValidationMismatch, ValidationOutcome, Variant};
use super::runner::Workload;

/// Executable program and literal arguments for a setup, workload, or teardown step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    program: PathBuf,
    args: Vec<OsString>,
}

impl CommandSpec {
    /// Creates a command specification for `program` with no arguments.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
        }
    }

    /// Appends literal arguments passed verbatim without shell interpretation.
    #[must_use]
    pub fn with_args<I>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = OsString>,
    {
        self.args.extend(args);
        self
    }

    /// Executable path or name.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Verbatim arguments passed to the executable.
    #[must_use]
    pub fn args(&self) -> &[OsString] {
        &self.args
    }
}

/// Process-backed [`Workload`] executing consumer-supplied commands for control, candidate,
/// optional setup, and optional teardown, validating stdout output lines for equivalence.
#[derive(Clone, Debug)]
pub struct CommandWorkload {
    control: CommandSpec,
    candidate: CommandSpec,
    setup: Option<CommandSpec>,
    teardown: Option<CommandSpec>,
    working_dir: Option<PathBuf>,
}

impl CommandWorkload {
    /// Creates a workload comparing `control` against `candidate`.
    #[must_use]
    pub const fn new(control: CommandSpec, candidate: CommandSpec) -> Self {
        Self {
            control,
            candidate,
            setup: None,
            teardown: None,
            working_dir: None,
        }
    }

    /// Configures an optional setup command executed once per variant before warmup.
    #[must_use]
    pub fn with_setup(mut self, setup: CommandSpec) -> Self {
        self.setup = Some(setup);
        self
    }

    /// Configures an optional teardown command executed for every initialized variant.
    #[must_use]
    pub fn with_teardown(mut self, teardown: CommandSpec) -> Self {
        self.teardown = Some(teardown);
        self
    }

    /// Configures an explicit working directory for spawned commands.
    #[must_use]
    pub fn with_working_dir(mut self, working_dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(working_dir.into());
        self
    }

    fn execute(
        &self,
        spec: &CommandSpec,
        variant: Variant,
        phase: Phase,
    ) -> Result<Vec<String>, BenchError> {
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .env("RUVEK_BENCH_VARIANT", variant.as_str())
            .env("RUVEK_BENCH_PHASE", phase.as_str());
        if let Some(dir) = &self.working_dir {
            command.current_dir(dir);
        }
        let output = command.output().map_err(|error| {
            let msg = format!("failed to spawn `{}`: {error}", spec.program.display());
            match phase {
                Phase::Setup => BenchError::Setup(msg),
                Phase::Teardown => BenchError::Teardown(msg),
                Phase::Warmup | Phase::Measure => BenchError::Execution(msg),
            }
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            let msg = if detail.is_empty() {
                format!("`{}` exited with {}", spec.program.display(), output.status)
            } else {
                format!(
                    "`{}` exited with {}: {detail}",
                    spec.program.display(),
                    output.status
                )
            };
            return Err(match phase {
                Phase::Setup => BenchError::Setup(msg),
                Phase::Teardown => BenchError::Teardown(msg),
                Phase::Warmup | Phase::Measure => BenchError::Execution(msg),
            });
        }
        let stdout = String::from_utf8(output.stdout).map_err(|error| {
            BenchError::Execution(format!(
                "`{}` emitted non-UTF-8 stdout: {error}",
                spec.program.display()
            ))
        })?;
        Ok(stdout.lines().map(ToOwned::to_owned).collect())
    }
}

impl Workload for CommandWorkload {
    type State = Variant;
    type Output = Vec<String>;

    fn setup(&mut self, variant: Variant) -> Result<Self::State, BenchError> {
        if let Some(setup) = &self.setup {
            self.execute(setup, variant, Phase::Setup)?;
        }
        Ok(variant)
    }

    fn run(
        &mut self,
        variant: Variant,
        _state: &mut Self::State,
    ) -> Result<Self::Output, BenchError> {
        let spec = match variant {
            Variant::Control => &self.control,
            Variant::Candidate => &self.candidate,
        };
        self.execute(spec, variant, Phase::Measure)
    }

    fn validate(&self, control: &Self::Output, candidate: &Self::Output) -> ValidationOutcome {
        validate_line_outputs(control, candidate)
    }

    fn teardown(&mut self, variant: Variant, _state: Self::State) -> Result<(), BenchError> {
        if let Some(teardown) = &self.teardown {
            self.execute(teardown, variant, Phase::Teardown)?;
        }
        Ok(())
    }
}

/// Validates line-oriented query or command outputs, reporting any missing expected outputs
/// or unexpected candidate outputs before timing is interpreted.
#[must_use]
pub fn validate_line_outputs(control: &[String], candidate: &[String]) -> ValidationOutcome {
    if control == candidate {
        return ValidationOutcome::Equivalent;
    }

    let mut control_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in control {
        *control_counts.entry(line.as_str()).or_insert(0) += 1;
    }
    let mut candidate_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in candidate {
        *candidate_counts.entry(line.as_str()).or_insert(0) += 1;
    }

    let mut missing = Vec::new();
    for (line, &expected) in &control_counts {
        let actual = candidate_counts.get(line).copied().unwrap_or(0);
        if actual < expected {
            for _ in 0..(expected - actual) {
                missing.push((*line).to_owned());
            }
        }
    }

    let mut unexpected = Vec::new();
    for (line, &actual) in &candidate_counts {
        let expected = control_counts.get(line).copied().unwrap_or(0);
        if actual > expected {
            for _ in 0..(actual - expected) {
                unexpected.push((*line).to_owned());
            }
        }
    }

    let reason = if !missing.is_empty() && !unexpected.is_empty() {
        format!(
            "candidate output mismatch: {} missing expected output(s), {} unexpected output(s)",
            missing.len(),
            unexpected.len()
        )
    } else if !missing.is_empty() {
        format!("candidate dropped {} expected output(s)", missing.len())
    } else if !unexpected.is_empty() {
        format!(
            "candidate produced {} unexpected output(s)",
            unexpected.len()
        )
    } else {
        "candidate output order diverged from control".to_owned()
    };

    ValidationOutcome::Invalid(
        ValidationMismatch::new(reason)
            .with_missing_outputs(missing)
            .with_unexpected_outputs(unexpected),
    )
}
