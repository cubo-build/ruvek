use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// A rule id was registered twice with one [`Engine`](crate::Engine).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateRuleError {
    id: &'static str,
}

impl DuplicateRuleError {
    pub(crate) const fn new(id: &'static str) -> Self {
        Self { id }
    }

    /// The id that was already taken.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }
}

impl fmt::Display for DuplicateRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule `{}` is already registered", self.id)
    }
}

impl Error for DuplicateRuleError {}

/// A string named no known [`Severity`](crate::Severity) or [`Preset`](crate::Preset).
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

/// A scan stopped because a directory or file could not be read.
#[derive(Debug)]
pub struct ScanError {
    path: PathBuf,
    source: io::Error,
}

impl ScanError {
    /// Associates a failed scan input with its path.
    pub fn new(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn discovery(root: &Path, source: io::Error) -> Self {
        source
            .downcast::<Self>()
            .unwrap_or_else(|error| Self::new(root, error))
    }

    /// The directory or file that could not be read.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot read `{}`: {}", self.path.display(), self.source)
    }
}

impl Error for ScanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;
    use std::path::Path;

    use super::{DuplicateRuleError, ScanError, UnknownNameError};

    #[test]
    fn a_scan_error_names_the_path_and_keeps_its_cause() {
        let error = ScanError::new("src/lib.rs", io::Error::other("denied"));
        assert_eq!(error.path(), Path::new("src/lib.rs"));
        assert_eq!(error.to_string(), "cannot read `src/lib.rs`: denied");
        assert_eq!(
            error.source().map(ToString::to_string).as_deref(),
            Some("denied")
        );
    }

    #[test]
    fn errors_name_what_went_wrong() {
        let duplicate = DuplicateRuleError::new("file-loc-cap");
        assert_eq!(duplicate.id(), "file-loc-cap");
        assert_eq!(
            duplicate.to_string(),
            "rule `file-loc-cap` is already registered"
        );

        let unknown = UnknownNameError::new("preset", "lenient");
        assert_eq!(unknown.name(), "lenient");
        assert_eq!(unknown.to_string(), "unknown preset `lenient`");
    }
}
