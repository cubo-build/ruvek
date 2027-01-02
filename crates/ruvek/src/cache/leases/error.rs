// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Error types for lease-protected cache reclamation.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::SystemTime;

/// Error returned by [`crate::cache::leases::LeaseStore`] operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum LeaseError {
    /// Underlying filesystem I/O error.
    Io {
        operation: &'static str,
        source: io::Error,
    },
    /// A root or entry path escaped the managed root or traversed a symlink.
    PathEscape { path: PathBuf, reason: String },
    /// Caller-supplied input violated a lease invariant.
    InvalidInput { field: &'static str, detail: String },
    /// A persisted lease or store state record was truncated or malformed.
    CorruptRecord { path: PathBuf, detail: String },
    /// The private lease store lock is currently held by another process.
    StoreLocked { path: PathBuf },
    /// An active lease already covers this entry, an ancestor, a descendant, or an alias.
    ActiveLease {
        entry: PathBuf,
        owner: String,
        expires_at: SystemTime,
    },
    /// A reclamation plan did not match this store's persistent root identity.
    PlanMismatch { detail: String },
    /// The requested entry is not registered in the private lease store.
    UnknownEntry { entry: PathBuf },
    /// The caller's generation did not match the stored lease record.
    GenerationMismatch {
        entry: PathBuf,
        expected: u64,
        actual: u64,
    },
    /// The caller's owner did not match the stored lease record.
    OwnerMismatch {
        entry: PathBuf,
        expected: String,
        actual: String,
    },
    /// Underlying storage reported no space left on device (`ENOSPC`).
    NoSpace { path: PathBuf, detail: String },
}

impl LeaseError {
    pub(crate) fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }

    pub(crate) fn path_escape(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::PathEscape {
            path: path.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn invalid_input(field: &'static str, detail: impl Into<String>) -> Self {
        Self::InvalidInput {
            field,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => {
                write!(f, "lease store I/O error during {operation}: {source}")
            }
            Self::PathEscape { path, reason } => {
                write!(f, "path escape rejected for '{}': {reason}", path.display())
            }
            Self::InvalidInput { field, detail } => {
                write!(f, "invalid lease input for '{field}': {detail}")
            }
            Self::CorruptRecord { path, detail } => {
                write!(f, "corrupt lease record at '{}': {detail}", path.display())
            }
            Self::StoreLocked { path } => {
                write!(f, "lease store lock at '{}' is busy", path.display())
            }
            Self::ActiveLease { entry, owner, .. } => {
                write!(
                    f,
                    "entry '{}' is already covered by an active lease owned by '{owner}'",
                    entry.display()
                )
            }
            Self::PlanMismatch { detail } => {
                write!(
                    f,
                    "reclamation plan does not match store identity: {detail}"
                )
            }
            Self::UnknownEntry { entry } => {
                write!(f, "unregistered lease entry '{}'", entry.display())
            }
            Self::GenerationMismatch {
                entry,
                expected,
                actual,
            } => write!(
                f,
                "lease generation mismatch for '{}': expected {expected}, found {actual}",
                entry.display()
            ),
            Self::OwnerMismatch {
                entry,
                expected,
                actual,
            } => write!(
                f,
                "lease owner mismatch for '{}': expected '{expected}', found '{actual}'",
                entry.display()
            ),
            Self::NoSpace { path, detail } => {
                write!(
                    f,
                    "no space left on device at '{}': {detail}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for LeaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::PathEscape { .. }
            | Self::InvalidInput { .. }
            | Self::CorruptRecord { .. }
            | Self::StoreLocked { .. }
            | Self::ActiveLease { .. }
            | Self::PlanMismatch { .. }
            | Self::UnknownEntry { .. }
            | Self::GenerationMismatch { .. }
            | Self::OwnerMismatch { .. }
            | Self::NoSpace { .. } => None,
        }
    }
}

/// Returns `true` when `error` indicates disk exhaustion (`ENOSPC` / `StorageFull`).
pub(crate) fn is_no_space(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    match error.raw_os_error() {
        #[cfg(unix)]
        Some(28) => true,
        #[cfg(windows)]
        Some(112 | 39) => true,
        _ => false,
    }
}
