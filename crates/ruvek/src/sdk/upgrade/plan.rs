// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::sdk::init::{CONFIG_FILE_NAME, Confirmation, InvocationOverrides};

use super::config::{EffectiveSnapshot, MigratedConfig, migrate_config_str};
use super::error::{UpgradeError, UpgradeStage};
use super::report::{MigratedReport, migrate_report_str};

/// Paths inside the temporary scratch workspace created while staging an upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpgrade {
    scratch_dir: PathBuf,
    config_backup: PathBuf,
    report_backup: PathBuf,
    config_path: PathBuf,
    report_path: PathBuf,
}

impl StagedUpgrade {
    /// Temporary scratch directory holding backups and staged files.
    #[must_use]
    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Path to the saved byte-for-byte backup of `ruvek.toml`.
    #[must_use]
    pub fn config_backup(&self) -> &Path {
        &self.config_backup
    }

    /// Path to the saved byte-for-byte backup of the report fixture.
    #[must_use]
    pub fn report_backup(&self) -> &Path {
        &self.report_backup
    }

    /// Target `ruvek.toml` path.
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Target report path.
    #[must_use]
    pub fn report_path(&self) -> &Path {
        &self.report_path
    }
}

/// Outcome of applying an [`UpgradePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpgradeOutcome {
    /// Both configuration and report were already at the target schema version.
    Unchanged,
    /// Staged files were applied and verified cleanly.
    Applied {
        /// Upgraded configuration path.
        config_path: PathBuf,
        /// Upgraded report path.
        report_path: PathBuf,
    },
}

/// Read-only preview of a coordinated configuration and report upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradePlan {
    root: PathBuf,
    config_path: PathBuf,
    report_path: PathBuf,
    original_config_bytes: Vec<u8>,
    original_report_bytes: Vec<u8>,
    config: MigratedConfig,
    report: MigratedReport,
    config_diff: String,
    report_diff: String,
}

impl UpgradePlan {
    /// Target `ruvek.toml` path.
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Target report file path.
    #[must_use]
    pub fn report_path(&self) -> &Path {
        &self.report_path
    }

    /// Whether both configuration and report are already at the current schema version.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.config.changed() && !self.report.changed()
    }

    /// Migrated configuration details.
    #[must_use]
    pub const fn config(&self) -> &MigratedConfig {
        &self.config
    }

    /// Migrated report details.
    #[must_use]
    pub const fn report(&self) -> &MigratedReport {
        &self.report
    }

    /// Line-level diff for `ruvek.toml` (empty when already at v1).
    #[must_use]
    pub fn config_diff(&self) -> &str {
        &self.config_diff
    }

    /// Line-level diff for the report JSON (empty when already at v1).
    #[must_use]
    pub fn report_diff(&self) -> &str {
        &self.report_diff
    }

    /// Effective configuration behavior before migration with optional invocation overrides.
    #[must_use]
    pub fn effective_before(&self, overrides: &InvocationOverrides) -> EffectiveSnapshot {
        self.config.effective_before(overrides)
    }

    /// Effective configuration behavior after migration with optional invocation overrides.
    #[must_use]
    pub fn effective_after(&self, overrides: &InvocationOverrides) -> EffectiveSnapshot {
        self.config.effective_after(overrides)
    }

    /// Writes a human-readable preview without modifying any file on disk.
    ///
    /// # Errors
    ///
    /// Propagates any write error from `out`.
    pub fn write_preview(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.is_empty() {
            writeln!(
                out,
                "Preview: no upgrade needed ({} and {} are already at schema v1).",
                self.config_path.display(),
                self.report_path.display()
            )?;
            return Ok(());
        }
        writeln!(
            out,
            "Preview: proposed upgrade (not written; confirm to apply):"
        )?;
        writeln!(
            out,
            "- config {}: v{} -> v{}",
            self.config_path.display(),
            self.config.source_version().as_u32(),
            self.config.target_version().as_u32()
        )?;
        if !self.config_diff.is_empty() {
            out.write_all(self.config_diff.as_bytes())?;
        }
        writeln!(
            out,
            "- report {}: v{} -> v{}",
            self.report_path.display(),
            self.report.source_version().as_u32(),
            self.report.target_version().as_u32()
        )?;
        if !self.report_diff.is_empty() {
            out.write_all(self.report_diff.as_bytes())?;
        }
        Ok(())
    }

    /// Applies the previewed upgrade after saving original bytes in a scratch workspace.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradeError::ConfirmationRequired`] unless `confirmation` is
    /// [`Confirmation::Confirmed`], [`UpgradeError::StalePlan`] if either file
    /// changed on disk after preview, or [`UpgradeError::RolledBack`] if a
    /// write fails after staging and original bytes were restored.
    pub fn apply(&self, confirmation: Confirmation) -> Result<UpgradeOutcome, UpgradeError> {
        self.apply_with_verification(confirmation, |_| Ok(()))
    }

    /// Applies the previewed upgrade, running `verify` after staging and writing
    /// target files. If `verify` returns `Err`, original bytes are restored byte
    /// for byte and the scratch workspace is cleaned up.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradeError::ConfirmationRequired`] if unconfirmed,
    /// [`UpgradeError::StalePlan`] if either file changed since preview,
    /// [`UpgradeError::RolledBack`] when verification or target writes fail and
    /// rollback restores the original bytes, or [`UpgradeError::RollbackFailed`]
    /// if rollback itself fails.
    pub fn apply_with_verification<F>(
        &self,
        confirmation: Confirmation,
        verify: F,
    ) -> Result<UpgradeOutcome, UpgradeError>
    where
        F: FnOnce(&StagedUpgrade) -> Result<(), String>,
    {
        if confirmation != Confirmation::Confirmed {
            return Err(UpgradeError::ConfirmationRequired);
        }
        verify_disk_bytes(&self.config_path, &self.original_config_bytes)?;
        verify_disk_bytes(&self.report_path, &self.original_report_bytes)?;

        if self.is_empty() {
            return Ok(UpgradeOutcome::Unchanged);
        }

        let scratch_dir = create_scratch_dir(&self.root)?;
        let config_backup = scratch_dir.join("config.orig");
        let report_backup = scratch_dir.join("report.orig");
        let config_staged = scratch_dir.join("config.next");
        let report_staged = scratch_dir.join("report.next");

        if let Err(err) = write_staged_entries(&[
            (&config_backup, &self.original_config_bytes),
            (&report_backup, &self.original_report_bytes),
            (&config_staged, self.config.rendered_toml().as_bytes()),
            (&report_staged, self.report.rendered_json().as_bytes()),
        ]) {
            let _ = fs::remove_dir_all(&scratch_dir);
            return Err(err);
        }

        let staged = StagedUpgrade {
            scratch_dir: scratch_dir.clone(),
            config_backup,
            report_backup,
            config_path: self.config_path.clone(),
            report_path: self.report_path.clone(),
        };

        let mut applied = AppliedTargets {
            config: false,
            report: false,
        };

        if let Err(reason) = apply_staged_targets(
            &staged,
            self.config.changed(),
            self.report.changed(),
            &config_staged,
            &report_staged,
            &mut applied,
        ) {
            return Err(rollback_and_cleanup(
                &staged,
                applied,
                &self.original_config_bytes,
                &self.original_report_bytes,
                UpgradeStage::Applying,
                reason,
            ));
        }

        if let Err(reason) = verify(&staged) {
            return Err(rollback_and_cleanup(
                &staged,
                applied,
                &self.original_config_bytes,
                &self.original_report_bytes,
                UpgradeStage::Verification,
                reason,
            ));
        }

        let _ = fs::remove_dir_all(&scratch_dir);
        Ok(UpgradeOutcome::Applied {
            config_path: self.config_path.clone(),
            report_path: self.report_path.clone(),
        })
    }
}

/// Reads `ruvek.toml` under `root` and the paired report file at `report_path`,
/// validates and previews the schema migration without writing any file.
///
/// # Errors
///
/// Returns an [`UpgradeError`] before mutating anything if either path is
/// missing, is not a regular file, has an unknown schema version, or requires a
/// lossy conversion.
pub fn plan_upgrade(
    root: impl AsRef<Path>,
    report_path: impl AsRef<Path>,
) -> Result<UpgradePlan, UpgradeError> {
    let root = root.as_ref();
    if root.as_os_str().is_empty() {
        return Err(UpgradeError::InvalidRoot {
            path: root.to_path_buf(),
            reason: "path cannot be empty",
        });
    }
    match fs::symlink_metadata(root) {
        Err(source) => {
            return Err(UpgradeError::Read {
                path: root.to_path_buf(),
                source,
            });
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(UpgradeError::InvalidRoot {
                path: root.to_path_buf(),
                reason: "root must be a directory",
            });
        }
        Ok(_) => {}
    }

    let abs_root = fs::canonicalize(root).map_err(|source| UpgradeError::Read {
        path: root.to_path_buf(),
        source,
    })?;
    let config_path = abs_root.join(CONFIG_FILE_NAME);
    let report_path = resolve_report_path(&abs_root, report_path.as_ref());

    let (original_config_bytes, config_text) = read_regular_utf8(&config_path)?;
    let (original_report_bytes, report_text) = read_regular_utf8(&report_path)?;

    let config = migrate_config_str(&config_text)?;
    let report = migrate_report_str(&report_text)?;

    let config_diff = if config.changed() {
        simple_diff(&config_text, config.rendered_toml())
    } else {
        String::new()
    };
    let report_diff = if report.changed() {
        simple_diff(&report_text, report.rendered_json())
    } else {
        String::new()
    };

    Ok(UpgradePlan {
        root: abs_root,
        config_path,
        report_path,
        original_config_bytes,
        original_report_bytes,
        config,
        report,
        config_diff,
        report_diff,
    })
}

fn resolve_report_path(abs_root: &Path, report_path: &Path) -> PathBuf {
    if report_path.is_absolute() {
        report_path.to_path_buf()
    } else {
        abs_root.join(report_path)
    }
}

fn read_regular_utf8(path: &Path) -> Result<(Vec<u8>, String), UpgradeError> {
    let meta = fs::symlink_metadata(path).map_err(|source| UpgradeError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(UpgradeError::NotRegularFile(path.to_path_buf()));
    }
    let bytes = fs::read(path).map_err(|source| UpgradeError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let text = String::from_utf8(bytes.clone()).map_err(|err| UpgradeError::Syntax {
        artifact: "file",
        message: format!("`{}` is not valid UTF-8: {err}", path.display()),
    })?;
    Ok((bytes, text))
}

fn verify_disk_bytes(path: &Path, expected: &[u8]) -> Result<(), UpgradeError> {
    let meta = fs::symlink_metadata(path).map_err(|source| UpgradeError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(UpgradeError::NotRegularFile(path.to_path_buf()));
    }
    let current = fs::read(path).map_err(|source| UpgradeError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if current != expected {
        return Err(UpgradeError::StalePlan {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn create_scratch_dir(root: &Path) -> Result<PathBuf, UpgradeError> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let candidate = root.join(format!(
            ".ruvek-upgrade-scratch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(UpgradeError::Write {
                    path: candidate,
                    source,
                });
            }
        }
    }
}

fn write_staged_entries(entries: &[(&Path, &[u8])]) -> Result<(), UpgradeError> {
    for &(path, data) in entries {
        fs::write(path, data).map_err(|source| UpgradeError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct AppliedTargets {
    config: bool,
    report: bool,
}

fn apply_staged_targets(
    staged: &StagedUpgrade,
    config_changed: bool,
    report_changed: bool,
    config_staged: &Path,
    report_staged: &Path,
    applied: &mut AppliedTargets,
) -> Result<(), String> {
    if config_changed {
        let bytes = fs::read(config_staged).map_err(|err| err.to_string())?;
        applied.config = true;
        fs::write(&staged.config_path, bytes).map_err(|err| err.to_string())?;
    }
    if report_changed {
        let bytes = fs::read(report_staged).map_err(|err| err.to_string())?;
        applied.report = true;
        fs::write(&staged.report_path, bytes).map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn rollback_and_cleanup(
    staged: &StagedUpgrade,
    applied: AppliedTargets,
    original_config: &[u8],
    original_report: &[u8],
    stage: UpgradeStage,
    reason: String,
) -> UpgradeError {
    let mut first_failure: Option<(PathBuf, io::Error)> = None;
    for (affected, target, expected) in [
        (applied.config, &staged.config_path, original_config),
        (applied.report, &staged.report_path, original_report),
    ] {
        if !affected {
            continue;
        }
        if fs::read(target).ok().as_deref() == Some(expected) {
            continue;
        }
        if let Err(source) = fs::write(target, expected)
            && first_failure.is_none()
        {
            first_failure = Some((target.clone(), source));
        }
    }
    if let Some((path, source)) = first_failure {
        return UpgradeError::RollbackFailed {
            stage,
            reason,
            path,
            source,
        };
    }
    let _ = fs::remove_dir_all(&staged.scratch_dir);
    UpgradeError::RolledBack { stage, reason }
}

fn simple_diff(before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let mut out = String::new();
    for line in before.lines() {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in after.lines() {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}
