// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only adapter traits for paged remote inventories and local Git comparisons.

use std::error::Error;
use std::fmt;

use super::model::{CommitRecord, Cursor, FileChange, Page, PullRequestScope, Revision};

/// Error returned by a read-only [`InventoryAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterError {
    /// Remote service rejected further pagination because an API cap was reached.
    ServiceCapReached {
        /// Maximum item count supported by the remote endpoint.
        limit: usize,
        /// Human-readable detail from the adapter.
        message: String,
    },
    /// Remote service throttled the request.
    RateLimited {
        /// Human-readable detail from the adapter.
        message: String,
    },
    /// Remote service was unreachable or returned a transient failure.
    Unavailable {
        /// Human-readable detail from the adapter.
        message: String,
    },
    /// Remote service returned a malformed or unparseable response.
    InvalidResponse {
        /// Human-readable detail from the adapter.
        message: String,
    },
}

impl AdapterError {
    /// Constructs a [`Self::ServiceCapReached`] error.
    #[must_use]
    pub fn service_cap_reached(limit: usize, message: impl Into<String>) -> Self {
        Self::ServiceCapReached {
            limit,
            message: message.into(),
        }
    }

    /// Constructs a [`Self::RateLimited`] error.
    #[must_use]
    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::RateLimited {
            message: message.into(),
        }
    }

    /// Constructs a [`Self::Unavailable`] error.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
        }
    }

    /// Constructs a [`Self::InvalidResponse`] error.
    #[must_use]
    pub fn invalid_response(message: impl Into<String>) -> Self {
        Self::InvalidResponse {
            message: message.into(),
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceCapReached { limit, message } => {
                write!(f, "adapter service cap reached at {limit}: {message}")
            }
            Self::RateLimited { message } => write!(f, "adapter rate limited: {message}"),
            Self::Unavailable { message } => write!(f, "adapter unavailable: {message}"),
            Self::InvalidResponse { message } => write!(f, "invalid adapter response: {message}"),
        }
    }
}

impl Error for AdapterError {}

/// Read-only source of paged pull request file and commit records.
///
/// Implementations must never mutate pull requests or remote repository state.
pub trait InventoryAdapter {
    /// Fetches a single page of changed files pinned to `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] when the page cannot be retrieved or hits a service cap.
    fn fetch_files_page(
        &self,
        scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<FileChange>, AdapterError>;

    /// Fetches a single page of commits pinned to `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] when the page cannot be retrieved or hits a service cap.
    fn fetch_commits_page(
        &self,
        scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<CommitRecord>, AdapterError>;
}

/// Complete file comparison produced by a local Git repository for a pinned revision pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalFileComparison {
    files: Vec<FileChange>,
}

impl LocalFileComparison {
    /// Creates a local file comparison result.
    #[must_use]
    pub fn new(files: Vec<FileChange>) -> Self {
        Self { files }
    }

    /// Returns the changed files observed locally.
    #[must_use]
    pub fn files(&self) -> &[FileChange] {
        &self.files
    }

    /// Consumes the comparison and returns its file records.
    #[must_use]
    pub fn into_files(self) -> Vec<FileChange> {
        self.files
    }
}

/// Complete commit comparison produced by a local Git repository for a pinned revision pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalCommitComparison {
    commits: Vec<CommitRecord>,
}

impl LocalCommitComparison {
    /// Creates a local commit comparison result.
    #[must_use]
    pub fn new(commits: Vec<CommitRecord>) -> Self {
        Self { commits }
    }

    /// Returns the commits observed locally.
    #[must_use]
    pub fn commits(&self) -> &[CommitRecord] {
        &self.commits
    }

    /// Consumes the comparison and returns its commit records.
    #[must_use]
    pub fn into_commits(self) -> Vec<CommitRecord> {
        self.commits
    }
}

/// Error returned when a local Git oracle cannot produce a complete comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalGitError {
    /// One of the pinned revisions does not exist locally as a commit object.
    MissingRevision {
        /// The missing revision.
        revision: Revision,
    },
    /// Spawning or running the `git` process failed.
    CommandFailed {
        /// Human-readable diagnostic message.
        message: String,
    },
    /// `git` produced output that violated the expected format.
    ParseFailed {
        /// Human-readable diagnostic message.
        message: String,
    },
}

impl LocalGitError {
    /// Constructs a [`Self::MissingRevision`] error.
    #[must_use]
    pub fn missing_revision(revision: Revision) -> Self {
        Self::MissingRevision { revision }
    }

    /// Constructs a [`Self::CommandFailed`] error.
    #[must_use]
    pub fn command_failed(message: impl Into<String>) -> Self {
        Self::CommandFailed {
            message: message.into(),
        }
    }

    /// Constructs a [`Self::ParseFailed`] error.
    #[must_use]
    pub fn parse_failed(message: impl Into<String>) -> Self {
        Self::ParseFailed {
            message: message.into(),
        }
    }
}

impl fmt::Display for LocalGitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRevision { revision } => {
                write!(f, "local Git repository is missing commit {revision}")
            }
            Self::CommandFailed { message } => write!(f, "local Git command failed: {message}"),
            Self::ParseFailed { message } => {
                write!(f, "could not parse local Git output: {message}")
            }
        }
    }
}

impl Error for LocalGitError {}

/// Read-only local Git oracle used to verify or complete truncated inventories.
pub trait LocalGitOracle {
    /// Computes the complete set of changed files between `base` and `head` locally.
    ///
    /// # Errors
    ///
    /// Returns [`LocalGitError`] when either revision is absent or Git fails.
    fn local_files(
        &self,
        base: &Revision,
        head: &Revision,
    ) -> Result<LocalFileComparison, LocalGitError>;

    /// Computes the complete set of commits between `base` and `head` locally.
    ///
    /// # Errors
    ///
    /// Returns [`LocalGitError`] when either revision is absent or Git fails.
    fn local_commits(
        &self,
        base: &Revision,
        head: &Revision,
    ) -> Result<LocalCommitComparison, LocalGitError>;
}
