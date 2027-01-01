// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;

/// A string named no known [`Preset`](super::Preset) or [`Module`](super::Module).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownNameError {
    kind: &'static str,
    name: String,
}

impl UnknownNameError {
    pub(crate) fn new(kind: &'static str, name: &str) -> Self {
        Self {
            kind,
            name: name.to_owned(),
        }
    }

    /// The string that failed to parse.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for UnknownNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {} `{}`", self.kind, self.name)
    }
}

impl Error for UnknownNameError {}

/// Why project configuration loading, planning, or persistence failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum InitError {
    /// The configuration file could not be read.
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// The configuration file could not be written.
    Write {
        /// Path that failed to write.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// The configuration path is not a regular file (for example a directory or symlink).
    NotRegularFile(PathBuf),
    /// The project root path is empty or malformed.
    InvalidRoot {
        /// Rejected project root path.
        path: PathBuf,
        /// Explanation of why the path is invalid.
        reason: &'static str,
    },
    /// The project root path exists but is not a directory.
    NotDirectory(PathBuf),
    /// The configuration file is not valid TOML within the supported schema.
    Syntax {
        /// One-based line number where parsing failed.
        line: usize,
        /// Description of the syntax problem.
        message: String,
    },
    /// The configuration schema version is missing or unsupported.
    InvalidVersion {
        /// Version found in the file, or `None` when the key was omitted.
        found: Option<u64>,
        /// Supported schema version.
        expected: u32,
    },
    /// A key or section is not defined by the project configuration contract.
    UnknownSetting {
        /// Rejected setting key.
        key: String,
    },
    /// A setting has the wrong value type.
    WrongType {
        /// Setting key.
        key: String,
        /// Human-readable description of the expected type.
        expected: &'static str,
    },
    /// A key or section was declared more than once.
    DuplicateKey {
        /// Duplicated key or section name.
        key: String,
    },
    /// A preset name is not recognized.
    UnknownPreset(UnknownNameError),
    /// A module name is not recognized.
    UnknownModule(UnknownNameError),
    /// Contradictory settings or overrides were provided in the same request.
    ConflictingOverride {
        /// Setting that received conflicting values.
        setting: String,
    },
    /// Persistence was attempted without explicit confirmation.
    ConfirmationRequired,
    /// The configuration file changed on disk between preview and confirmation.
    StalePlan {
        /// Path whose contents no longer match the previewed snapshot.
        path: PathBuf,
    },
    /// The existing configuration could not be updated in place without reformatting.
    AmbiguousPatch {
        /// Path that could not be patched unambiguously.
        path: PathBuf,
    },
}

impl fmt::Display for InitError {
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
                    "`{}` is not a regular file and cannot be read or modified",
                    path.display()
                )
            }
            Self::InvalidRoot { path, reason } => {
                write!(f, "invalid project root `{}`: {reason}", path.display())
            }
            Self::NotDirectory(path) => {
                write!(f, "`{}` is not a directory", path.display())
            }
            Self::Syntax { line, message } => {
                write!(f, "syntax error on line {line}: {message}")
            }
            Self::InvalidVersion {
                found: Some(version),
                expected,
            } => write!(
                f,
                "unsupported configuration version `{version}`; expected `{expected}`"
            ),
            Self::InvalidVersion {
                found: None,
                expected,
            } => write!(
                f,
                "missing configuration `version`; expected `version = {expected}`"
            ),
            Self::UnknownSetting { key } => write!(f, "unknown setting `{key}`"),
            Self::WrongType { key, expected } => write!(f, "`{key}` must be {expected}"),
            Self::DuplicateKey { key } => write!(f, "duplicate setting `{key}`"),
            Self::UnknownPreset(error) => error.fmt(f),
            Self::UnknownModule(error) => error.fmt(f),
            Self::ConflictingOverride { setting } => {
                write!(f, "conflicting override for `{setting}`")
            }
            Self::ConfirmationRequired => {
                f.write_str("confirmation is required before persisting project configuration")
            }
            Self::StalePlan { path } => write!(
                f,
                "`{}` changed after preview; re-run preview before confirming",
                path.display()
            ),
            Self::AmbiguousPatch { path } => write!(
                f,
                "cannot update `{}` unambiguously without reformatting",
                path.display()
            ),
        }
    }
}

impl Error for InitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } | Self::Write { source, .. } => Some(source),
            Self::UnknownPreset(error) | Self::UnknownModule(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{InitError, UnknownNameError};

    #[test]
    fn unknown_name_error_names_what_went_wrong() {
        let unknown = UnknownNameError::new("preset", "lenient");
        assert_eq!(unknown.name(), "lenient");
        assert_eq!(unknown.to_string(), "unknown preset `lenient`");
    }

    #[test]
    fn init_errors_format_clearly() {
        assert_eq!(
            InitError::InvalidVersion {
                found: Some(2),
                expected: 1,
            }
            .to_string(),
            "unsupported configuration version `2`; expected `1`"
        );
        assert_eq!(
            InitError::ConfirmationRequired.to_string(),
            "confirmation is required before persisting project configuration"
        );
    }
}
