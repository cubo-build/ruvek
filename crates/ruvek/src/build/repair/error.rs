// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::io;
use std::path::PathBuf;

/// Failures returned while previewing, applying, or rolling back a local
/// Cargo configuration repair.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Applying or rolling back requires explicit confirmation.
    ConfirmationRequired,
    /// The supplied workspace root is invalid or does not exist.
    InvalidWorkspace { path: PathBuf, reason: &'static str },
    /// No local Cargo configuration file was found under `<workspace>/.cargo/`.
    ConfigNotFound { workspace: PathBuf },
    /// The target path or its parent `.cargo` directory is not a safe regular path.
    UnsafePath { path: PathBuf, reason: &'static str },
    /// The local Cargo configuration cannot be edited unambiguously.
    AmbiguousLocalConfig { path: PathBuf, reason: String },
    /// Inherited Cargo configuration or environment settings conflict or are ambiguous.
    AmbiguousInherited { source: String, reason: String },
    /// The local configuration changed on disk between preview and apply.
    ConcurrentModification { path: PathBuf },
    /// The requested target directory value is invalid.
    InvalidTargetDir { reason: &'static str },
    /// Reading a configuration file or directory failed.
    Read { path: PathBuf, source: io::Error },
    /// Writing or atomically replacing the local configuration failed.
    Write {
        path: PathBuf,
        stage: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfirmationRequired => f.write_str(
                "repair preview is read-only; pass Confirmation::Apply to modify the local Cargo config",
            ),
            Self::InvalidWorkspace { path, reason } => {
                write!(f, "invalid workspace root `{}`: {reason}", path.display())
            }
            Self::ConfigNotFound { workspace } => write!(
                f,
                "no local Cargo config file found under `{}/.cargo`",
                workspace.display()
            ),
            Self::UnsafePath { path, reason } => {
                write!(f, "refusing unsafe path `{}`: {reason}", path.display())
            }
            Self::AmbiguousLocalConfig { path, reason } => {
                write!(
                    f,
                    "ambiguous local Cargo config `{}`: {reason}",
                    path.display()
                )
            }
            Self::AmbiguousInherited { source, reason } => {
                write!(f, "ambiguous inherited setting from {source}: {reason}")
            }
            Self::ConcurrentModification { path } => write!(
                f,
                "local Cargo config `{}` changed on disk since preview; refusing to overwrite",
                path.display()
            ),
            Self::InvalidTargetDir { reason } => {
                write!(f, "invalid target directory value: {reason}")
            }
            Self::Read { path, source } => {
                write!(f, "failed to read `{}`: {source}", path.display())
            }
            Self::Write {
                path,
                stage,
                source,
            } => write!(
                f,
                "failed to write `{}` during {stage}: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } | Self::Write { source, .. } => Some(source),
            _ => None,
        }
    }
}
