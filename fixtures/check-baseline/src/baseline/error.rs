use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;

/// A baseline could not be read, trusted, or written.
#[derive(Debug)]
#[non_exhaustive]
pub enum BaselineError {
    /// A baseline file or directory could not be read, written, or removed.
    Io {
        /// The file or directory.
        path: PathBuf,
        /// What the filesystem reported.
        source: io::Error,
    },
    /// A baseline file is not exactly one well-formed entry under its expected name.
    Malformed {
        /// The file, relative to the baseline directory.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// A finding is in a file whose path is not UTF-8, so it has no unambiguous key.
    NonUtf8Path(PathBuf),
    /// A rule id cannot name a baseline directory.
    InvalidRuleId(String),
    /// A baseline with entries was asked to adopt new debt.
    AlreadyInitialized,
    /// The baseline at a base reference could not be read, so nothing can be compared to it.
    Base {
        /// The reference, such as `origin/main`.
        reference: String,
        /// Why it could not be read.
        reason: String,
    },
}

impl BaselineError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn malformed(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::Malformed {
            path: path.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn base(reference: &str, reason: impl Into<String>) -> Self {
        Self::Base {
            reference: reference.to_owned(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "cannot access baseline `{}`: {source}", path.display())
            }
            Self::Malformed { path, reason } => {
                write!(f, "malformed baseline entry `{}`: {reason}", path.display())
            }
            Self::NonUtf8Path(path) => write!(
                f,
                "path `{}` is not UTF-8 and cannot be baselined",
                path.display()
            ),
            Self::InvalidRuleId(id) => write!(f, "rule id `{id}` cannot name a baseline entry"),
            Self::AlreadyInitialized => {
                f.write_str("the baseline already has entries and only ever shrinks")
            }
            Self::Base { reference, reason } => {
                write!(f, "cannot read the baseline at `{reference}`: {reason}")
            }
        }
    }
}

impl Error for BaselineError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        if let Self::Io { source, .. } = self {
            Some(source)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;

    use super::BaselineError;

    #[test]
    fn names_the_file_and_keeps_the_cause() {
        let error = BaselineError::io(".ruvek/baseline", io::Error::other("denied"));
        assert_eq!(
            error.to_string(),
            "cannot access baseline `.ruvek/baseline`: denied"
        );
        assert!(error.source().is_some());

        let error = BaselineError::malformed("no-panic/a.toml", "count is 0");
        assert_eq!(
            error.to_string(),
            "malformed baseline entry `no-panic/a.toml`: count is 0"
        );
        assert!(error.source().is_none());

        let error = BaselineError::base("origin/main", "not a commit");
        assert_eq!(
            error.to_string(),
            "cannot read the baseline at `origin/main`: not a commit"
        );
    }
}
