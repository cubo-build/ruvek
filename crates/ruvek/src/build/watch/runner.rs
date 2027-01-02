// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Supervised ordinary Cargo rebuild and optional child-process execution for watch generations.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use crate::build::cargo::{self, Mode, Request, SupervisedPlanError};
use crate::build::process::{
    CancellationToken, ProcessOutcome, ProcessPolicy, TerminalRecord, run_supervised,
};

use super::{WatchError, WorkspaceFingerprint};

/// Result of the build phase for a single watch generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildExecution {
    succeeded: bool,
    exit_code: Option<i32>,
    terminal: TerminalRecord,
}

impl BuildExecution {
    /// Construct a build execution summary from a supervised process outcome.
    pub fn from_process_outcome(outcome: &ProcessOutcome) -> Self {
        Self {
            succeeded: outcome.is_success(),
            exit_code: outcome.exit_code(),
            terminal: outcome.terminal_record(),
        }
    }

    /// Construct a build execution summary from a completed [`cargo::Outcome`].
    pub fn from_cargo_outcome(outcome: &cargo::Outcome) -> Self {
        let terminal = outcome.terminal_record();
        Self {
            succeeded: terminal.is_complete_success(),
            exit_code: outcome.status.code(),
            terminal,
        }
    }

    pub(crate) fn from_failed_terminal(terminal: TerminalRecord) -> Self {
        Self {
            succeeded: false,
            exit_code: terminal.exit_code(),
            terminal,
        }
    }

    /// Returns `true` only when the build exited with status 0 and complete supervision proof.
    pub fn succeeded(&self) -> bool {
        self.succeeded
    }

    /// Direct child exit code, when available.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// OS process identifier of the build child, when spawned.
    pub fn pid(&self) -> Option<u32> {
        self.terminal.pid()
    }

    /// Terminal proof record captured by the integrated process supervisor.
    pub fn terminal_record(&self) -> TerminalRecord {
        self.terminal
    }
}

/// Strategy for building and optionally running each coalesced watch generation.
pub trait WatchRunner: Send + 'static {
    /// Execute an ordinary rebuild for `generation` under `policy` and `cancel`.
    fn build(
        &mut self,
        generation: u64,
        fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError>;

    /// Optionally execute the built artifact for `generation` under `policy` and `cancel`.
    ///
    /// Return `Ok(None)` when the watch loop only performs rebuilds without a child service.
    fn run(
        &mut self,
        generation: u64,
        fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError>;
}

type RunCommandFactory =
    Box<dyn FnMut(u64, WorkspaceFingerprint) -> io::Result<Command> + Send + 'static>;

/// Ordinary Cargo rebuild runner built on [`crate::build::cargo`] and [`crate::build::process`].
///
/// Always uses ordinary Cargo rebuilds (no hot reload or consumer reload adapter) and runs
/// both the Cargo build and any configured child command under the integrated supervisor.
pub struct CargoWatchRunner {
    root: PathBuf,
    mode: Mode,
    cargo_args: Vec<OsString>,
    run_command: Option<RunCommandFactory>,
}

impl CargoWatchRunner {
    /// Create a runner that executes `cargo +stable <mode>` in `root`.
    pub fn new(root: impl Into<PathBuf>, mode: Mode) -> Self {
        Self {
            root: root.into(),
            mode,
            cargo_args: Vec::new(),
            run_command: None,
        }
    }

    /// Append arguments forwarded to [`Request::args`].
    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        self.cargo_args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Configure an optional command to run under supervision after each successful build.
    pub fn with_run_command<F>(mut self, factory: F) -> Self
    where
        F: FnMut(u64, WorkspaceFingerprint) -> io::Result<Command> + Send + 'static,
    {
        self.run_command = Some(Box::new(factory));
        self
    }
}

impl WatchRunner for CargoWatchRunner {
    fn build(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError> {
        let plan = match Request::new(&self.root, self.mode)
            .args(self.cargo_args.iter().cloned())
            .plan_supervised(policy, cancel)
        {
            Ok(plan) => plan,
            Err(SupervisedPlanError::Supervision(outcome)) => {
                return Ok(BuildExecution::from_process_outcome(&outcome));
            }
            Err(SupervisedPlanError::DiscoveryFailed { terminal, .. }) => {
                return Ok(BuildExecution::from_failed_terminal(terminal));
            }
            Err(SupervisedPlanError::Cargo(error)) => return Err(WatchError::Cargo(error)),
        };
        match plan.execute_supervised(policy, cancel) {
            Ok(outcome) => Ok(BuildExecution::from_cargo_outcome(&outcome)),
            Err(cargo::Error::Supervision(outcome)) => {
                Ok(BuildExecution::from_process_outcome(&outcome))
            }
            Err(error) => Err(WatchError::Cargo(error)),
        }
    }

    fn run(
        &mut self,
        generation: u64,
        fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError> {
        let Some(factory) = self.run_command.as_mut() else {
            return Ok(None);
        };
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let command = factory(generation, fingerprint)?;
        let outcome = run_supervised(command, policy, cancel)?;
        Ok(Some(outcome))
    }
}
