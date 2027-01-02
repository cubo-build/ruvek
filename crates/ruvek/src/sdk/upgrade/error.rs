// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::sdk::init::InitError;

/// Phase of a staged upgrade where a failure occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpgradeStage {
    /// Writing backups and staged outputs into the scratch directory.
    Staging,
    /// Copying staged outputs to target files.
    Applying,
    /// Caller-provided verification after staging.
    Verification,
}

impl UpgradeStage {
    /// Short lowercase label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Applying => "applying",
            Self::Verification => "verification",
        }
    }
}

impl fmt::Display for UpgradeStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a configuration or report upgrade could not be planned or applied.
#[derive(Debug)]
#[non_exhaustive]
pub enum UpgradeError {
    /// A target file or directory could not be read.
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A scratch or target file could not be written.
    Write {
        /// Path that failed to write.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A target path is not a regular file (for example a directory or symlink).
    NotRegularFile(PathBuf),
    /// The project root path is empty or not a directory.
    InvalidRoot {
        /// Rejected project root path.
        path: PathBuf,
        /// Explanation of why the path is invalid.
        reason: &'static str,
    },
    /// A configuration or report input failed syntax parsing.
    Syntax {
        /// Artifact kind (`config` or `report`).
        artifact: &'static str,
        /// Description of the syntax error.
        message: String,
    },
    /// An artifact declared an unknown or unsupported schema version.
    UnknownVersion {
        /// Artifact kind (`config` or `report`).
        artifact: &'static str,
        /// Found version, or `None` when omitted.
        found: Option<u64>,
    },
    /// A setting or field is not recognized by the supported schema.
    UnknownField {
        /// Artifact kind (`config` or `report`).
        artifact: &'static str,
        /// Rejected field or key name.
        field: String,
    },
    /// A setting or field was declared more than once.
    DuplicateField {
        /// Artifact kind (`config` or `report`).
        artifact: &'static str,
        /// Duplicated field name.
        field: String,
    },
    /// A setting or field had an invalid value or type.
    InvalidValue {
        /// Artifact kind (`config` or `report`).
        artifact: &'static str,
        /// Field name.
        field: String,
        /// Explanation of the expected value.
        expected: &'static str,
    },
    /// Migrating a field would silently drop or alter semantics.
    LossyConversion {
        /// Artifact kind (`config` or `report`).
        artifact: &'static str,
        /// Field that cannot be represented losslessly in the target schema.
        field: String,
        /// Explanation of what would be lost.
        reason: &'static str,
    },
    /// A migrated configuration failed validation by `sdk::init`.
    ConfigValidation(InitError),
    /// Persistence was attempted without explicit confirmation.
    ConfirmationRequired,
    /// A target file changed on disk between preview and confirmation.
    StalePlan {
        /// Path whose contents no longer match the previewed snapshot.
        path: PathBuf,
    },
    /// A failure occurred after staging and all target files were restored byte for byte.
    RolledBack {
        /// Stage at which the failure occurred.
        stage: UpgradeStage,
        /// Failure message that triggered rollback.
        reason: String,
    },
    /// Rollback itself encountered an I/O error while restoring original bytes.
    RollbackFailed {
        /// Stage at which the original failure occurred.
        stage: UpgradeStage,
        /// Original failure message.
        reason: String,
        /// Path whose rollback failed.
        path: PathBuf,
        /// Underlying rollback I/O error.
        source: io::Error,
    },
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => {
                write!(f, "cannot read `{}`: {source}", path.display())
            }
            Self::Write { path, source } => {
                write!(f, "cannot write `{}`: {source}", path.display())
            }
            Self::NotRegularFile(path) => {
                write!(
                    f,
                    "`{}` is not a regular file and cannot be upgraded",
                    path.display()
                )
            }
            Self::InvalidRoot { path, reason } => {
                write!(f, "invalid project root `{}`: {reason}", path.display())
            }
            Self::Syntax { artifact, message } => {
                write!(f, "{artifact} syntax error: {message}")
            }
            Self::UnknownVersion {
                artifact,
                found: Some(version),
            } => write!(f, "unsupported {artifact} schema version `{version}`"),
            Self::UnknownVersion {
                artifact,
                found: None,
            } => write!(f, "missing {artifact} schema version"),
            Self::UnknownField { artifact, field } => {
                write!(f, "unknown {artifact} field `{field}`")
            }
            Self::DuplicateField { artifact, field } => {
                write!(f, "duplicate {artifact} field `{field}`")
            }
            Self::InvalidValue {
                artifact,
                field,
                expected,
            } => write!(f, "invalid {artifact} field `{field}`: expected {expected}"),
            Self::LossyConversion {
                artifact,
                field,
                reason,
            } => write!(f, "lossy {artifact} conversion at `{field}`: {reason}"),
            Self::ConfigValidation(err) => write!(f, "migrated configuration invalid: {err}"),
            Self::ConfirmationRequired => {
                f.write_str("confirmation is required before applying an upgrade plan")
            }
            Self::StalePlan { path } => write!(
                f,
                "`{}` changed after preview; re-run preview before confirming",
                path.display()
            ),
            Self::RolledBack { stage, reason } => {
                write!(
                    f,
                    "upgrade failed during {stage} ({reason}); original bytes restored"
                )
            }
            Self::RollbackFailed {
                stage,
                reason,
                path,
                source,
            } => write!(
                f,
                "upgrade failed during {stage} ({reason}) and rollback of `{}` failed: {source}",
                path.display()
            ),
        }
    }
}

impl Error for UpgradeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. }
            | Self::Write { source, .. }
            | Self::RollbackFailed { source, .. } => Some(source),
            Self::ConfigValidation(err) => Some(err),
            _ => None,
        }
    }
}
