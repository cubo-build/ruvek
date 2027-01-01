use std::error::Error;
use std::fmt;

/// The step of preparing a `--new-since` comparison that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NewSinceStep {
    /// Finding the git repository that holds the workspace.
    Repository,
    /// Resolving the reference to a local commit.
    Reference,
    /// Finding the merge base of `HEAD` and the reference.
    MergeBase,
    /// Checking that the checkout is one the comparator can compare, such as not sparse.
    Layout,
    /// Detecting renames between the merge base and the working tree.
    Renames,
    /// Writing the merge base tree to a temporary directory.
    Materialize,
}

impl fmt::Display for NewSinceStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Repository => "find the git repository",
            Self::Reference => "resolve the reference",
            Self::MergeBase => "find the merge base with HEAD",
            Self::Layout => "check the repository layout",
            Self::Renames => "detect renames since the merge base",
            Self::Materialize => "materialize the merge base tree",
        })
    }
}

/// A `--new-since` comparison could not be prepared, so nothing was compared.
///
/// ```
/// use ruvek_baseline_fixture::new_since::{NewSinceError, NewSinceStep};
///
/// let error = NewSinceError::new(NewSinceStep::Reference, "nope", "not a commit");
/// assert_eq!(error.to_string(), "--new-since nope: cannot resolve the reference: not a commit");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSinceError {
    step: NewSinceStep,
    reference: String,
    reason: String,
}

impl NewSinceError {
    /// Creates the error for `step` of comparing against `reference`.
    pub fn new(step: NewSinceStep, reference: &str, reason: impl Into<String>) -> Self {
        Self {
            step,
            reference: reference.to_owned(),
            reason: reason.into(),
        }
    }

    /// The step that failed.
    #[must_use]
    pub const fn step(&self) -> NewSinceStep {
        self.step
    }

    /// Why it failed.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for NewSinceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "--new-since {}: cannot {}: {}",
            self.reference, self.step, self.reason
        )
    }
}

impl Error for NewSinceError {}
