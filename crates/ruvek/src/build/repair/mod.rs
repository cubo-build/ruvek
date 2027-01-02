// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Guarded, preview-first repair for conflicting local Cargo `build.target-dir`.
//!
//! Captures a local `<workspace>/.cargo/config.toml` (or `.cargo/config`),
//! produces a minimal line diff preserving unrelated settings and comments,
//! refuses ambiguous inherited configuration or concurrent edits, exposes
//! rollback bytes locally, and replaces the target file atomically only on
//! explicit application. Global Cargo configuration is never modified.

mod atomic;
mod diff;
mod discover;
mod error;
mod toml_edit;

#[cfg(test)]
mod tests;

use std::env;
use std::ffi::OsString;
use std::fs::Permissions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use atomic::{ExpectedState, recheck_target, replace_atomically};
use discover::capture_local_and_check_inherited;
use toml_edit::apply_edit;

pub use diff::{ConfigDiff, DiffKind, DiffLine};
pub use error::Error;

/// Guarded repair operation on local Cargo `build.target-dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetDirRepair {
    /// Remove a conflicting local `build.target-dir` override.
    Remove,
    /// Set local `build.target-dir` to the given path value.
    Set(String),
}

/// Explicit opt-in required to mutate the local Cargo configuration.
///
/// Defaults to [`Confirmation::Preview`], which leaves all files untouched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confirmation {
    /// Read-only preview mode (the default).
    #[default]
    Preview,
    /// Explicit approval to atomically replace the captured local config file.
    Apply,
}

/// Result of applying a [`RepairPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyOutcome {
    /// The local config already satisfied the repair; no file was written.
    Unchanged,
    /// The local config was atomically replaced; original bytes are returned for rollback.
    Applied {
        /// Path of the modified local Cargo configuration file.
        path: PathBuf,
        /// Exact original bytes captured before replacement.
        rollback_bytes: Vec<u8>,
    },
}

/// Result of restoring original bytes via [`RepairPlan::restore_rollback`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestoreOutcome {
    /// The file on disk already matched the captured original bytes.
    AlreadyOriginal,
    /// The original bytes were atomically restored.
    Restored { path: PathBuf },
}

/// Request describing a local `build.target-dir` repair preview.
#[derive(Clone, Debug)]
pub struct RepairRequest {
    workspace_root: PathBuf,
    action: TargetDirRepair,
    environment: Option<Vec<(OsString, OsString)>>,
    cargo_home: Option<PathBuf>,
    ancestor_stop: Option<PathBuf>,
}

impl RepairRequest {
    /// Creates a preview-first repair request for `workspace_root`.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>, action: TargetDirRepair) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            action,
            environment: None,
            cargo_home: None,
            ancestor_stop: None,
        }
    }

    /// Supplies an explicit environment snapshot instead of reading process env.
    #[must_use]
    pub fn with_environment(
        mut self,
        environment: impl IntoIterator<Item = (impl Into<OsString>, impl Into<OsString>)>,
    ) -> Self {
        self.environment = Some(
            environment
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        );
        self
    }

    /// Supplies an explicit `CARGO_HOME` directory for read-only inherited checks.
    #[must_use]
    pub fn with_cargo_home(mut self, cargo_home: impl Into<PathBuf>) -> Self {
        self.cargo_home = Some(cargo_home.into());
        self
    }

    /// Limits ancestor `.cargo` inspection to directories at or below `stop`.
    #[must_use]
    pub fn with_ancestor_stop(mut self, stop: impl Into<PathBuf>) -> Self {
        self.ancestor_stop = Some(stop.into());
        self
    }

    /// Builds a read-only [`RepairPlan`] without modifying any files on disk.
    ///
    /// # Errors
    ///
    /// Fails closed if the workspace or local config is missing/unsafe, if the
    /// local config uses unsupported or ambiguous syntax, or if inherited
    /// settings conflict or are ambiguous.
    pub fn preview(&self) -> Result<RepairPlan, Error> {
        plan_target_dir_repair(self)
    }
}

/// Read-only preview of a reversible local Cargo `build.target-dir` repair.
#[derive(Clone, Debug)]
pub struct RepairPlan {
    workspace_root: PathBuf,
    config_path: PathBuf,
    action: TargetDirRepair,
    original_bytes: Vec<u8>,
    proposed_bytes: Vec<u8>,
    permissions: Permissions,
    #[cfg(unix)]
    file_identity: (u64, u64),
    diff: ConfigDiff,
}

impl RepairPlan {
    /// Path to the captured local Cargo configuration file.
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Requested repair action.
    #[must_use]
    pub fn action(&self) -> &TargetDirRepair {
        &self.action
    }

    /// Returns `true` when no edits are needed (idempotent / empty diff).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.original_bytes == self.proposed_bytes
    }

    /// Minimal line-level diff between captured and proposed configuration.
    #[must_use]
    pub fn diff(&self) -> &ConfigDiff {
        &self.diff
    }

    /// Exact original bytes captured at preview time for local rollback.
    #[must_use]
    pub fn rollback_bytes(&self) -> &[u8] {
        &self.original_bytes
    }

    /// Exact proposed bytes that [`Self::apply`] will write atomically.
    #[must_use]
    pub fn proposed_bytes(&self) -> &[u8] {
        &self.proposed_bytes
    }

    /// Writes a human-readable preview without touching disk.
    ///
    /// # Errors
    ///
    /// Propagates any write error from `out`.
    pub fn write_preview(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.is_empty() {
            writeln!(
                out,
                "Preview: no repair needed ({} already matches requested target-dir state).",
                self.config_path.display()
            )?;
            return Ok(());
        }
        writeln!(
            out,
            "Preview: proposed repair for {} (not applied; pass Confirmation::Apply to write):",
            self.config_path.display()
        )?;
        write!(out, "{}", self.diff)
    }

    /// Atomically applies the previewed repair after rechecking original bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ConfirmationRequired`] unless `confirmation` is
    /// [`Confirmation::Apply`], [`Error::ConcurrentModification`] if the file
    /// changed since preview, or [`Error::Write`] if staging or atomic
    /// replacement fails (leaving the original file untouched).
    pub fn apply(&self, confirmation: Confirmation) -> Result<ApplyOutcome, Error> {
        if confirmation != Confirmation::Apply {
            return Err(Error::ConfirmationRequired);
        }
        let expected = self.expected_original();
        if self.is_empty() {
            let _ = recheck_target(&expected)?;
            return Ok(ApplyOutcome::Unchanged);
        }
        replace_atomically(&expected, &self.proposed_bytes)?;
        Ok(ApplyOutcome::Applied {
            path: self.config_path.clone(),
            rollback_bytes: self.original_bytes.clone(),
        })
    }

    /// Atomically restores the captured [`Self::rollback_bytes`] after verifying
    /// the on-disk file still matches [`Self::proposed_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ConfirmationRequired`] unless `confirmation` is
    /// [`Confirmation::Apply`], [`Error::ConcurrentModification`] if the file
    /// was edited after apply, or [`Error::Write`] if atomic restore fails.
    pub fn restore_rollback(&self, confirmation: Confirmation) -> Result<RestoreOutcome, Error> {
        if confirmation != Confirmation::Apply {
            return Err(Error::ConfirmationRequired);
        }
        if self.is_empty() {
            let expected = self.expected_original();
            let _ = recheck_target(&expected)?;
            return Ok(RestoreOutcome::AlreadyOriginal);
        }
        let expected_after_apply = ExpectedState {
            workspace_root: &self.workspace_root,
            config_path: &self.config_path,
            expected_bytes: &self.proposed_bytes,
            expected_permissions: Some(&self.permissions),
            #[cfg(unix)]
            expected_identity: None,
        };
        replace_atomically(&expected_after_apply, &self.original_bytes)?;
        Ok(RestoreOutcome::Restored {
            path: self.config_path.clone(),
        })
    }

    fn expected_original(&self) -> ExpectedState<'_> {
        ExpectedState {
            workspace_root: &self.workspace_root,
            config_path: &self.config_path,
            expected_bytes: &self.original_bytes,
            expected_permissions: Some(&self.permissions),
            #[cfg(unix)]
            expected_identity: Some(self.file_identity),
        }
    }

    #[cfg(test)]
    fn apply_with_fault(
        &self,
        confirmation: Confirmation,
        fault: Option<atomic::WriteFault>,
    ) -> Result<ApplyOutcome, Error> {
        if confirmation != Confirmation::Apply {
            return Err(Error::ConfirmationRequired);
        }
        let expected = self.expected_original();
        if self.is_empty() {
            let _ = recheck_target(&expected)?;
            return Ok(ApplyOutcome::Unchanged);
        }
        atomic::replace_atomically_with_fault(&expected, &self.proposed_bytes, fault)?;
        Ok(ApplyOutcome::Applied {
            path: self.config_path.clone(),
            rollback_bytes: self.original_bytes.clone(),
        })
    }
}

/// Captures the local Cargo config and builds a read-only repair preview.
///
/// # Errors
///
/// Fails closed before modifying any file if the local config is missing,
/// unsafe, or ambiguous, or if inherited settings conflict or are ambiguous.
pub fn plan_target_dir_repair(request: &RepairRequest) -> Result<RepairPlan, Error> {
    if let TargetDirRepair::Set(value) = &request.action {
        if value.trim().is_empty() {
            return Err(Error::InvalidTargetDir {
                reason: "target-dir value cannot be empty",
            });
        }
        if value.contains('\0') {
            return Err(Error::InvalidTargetDir {
                reason: "target-dir value cannot contain NUL bytes",
            });
        }
    }

    let (environment, system_home) = match &request.environment {
        Some(env_slice) => (env_slice.clone(), None),
        None => (env::vars_os().collect(), env::home_dir()),
    };

    let captured = capture_local_and_check_inherited(
        &request.workspace_root,
        &environment,
        request.cargo_home.as_deref(),
        system_home.as_deref(),
        request.ancestor_stop.as_deref(),
    )?;

    let proposed_text = apply_edit(&captured.original_text, &request.action).map_err(|reason| {
        Error::AmbiguousLocalConfig {
            path: captured.config_path.clone(),
            reason,
        }
    })?;
    let diff = ConfigDiff::between(&captured.original_text, &proposed_text);
    let proposed_bytes = proposed_text.into_bytes();

    Ok(RepairPlan {
        workspace_root: captured.workspace_root,
        config_path: captured.config_path,
        action: request.action.clone(),
        original_bytes: captured.original_bytes,
        proposed_bytes,
        permissions: captured.permissions,
        #[cfg(unix)]
        file_identity: captured.file_identity,
        diff,
    })
}
