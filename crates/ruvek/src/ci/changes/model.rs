// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Core value types for pinned pull request file and commit inventories.

use std::error::Error;
use std::fmt;
use std::str::FromStr;

const REVISION_HEX_LEN: usize = 40;
const REVISION_DISPLAY_CAP: usize = 64;

/// A pinned 40-character lowercase hexadecimal Git commit revision.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Revision(String);

impl Revision {
    /// Parses `text`, accepting only a full 40-character lowercase hexadecimal SHA.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidRevision`] for abbreviated, uppercase, empty, or non-hexadecimal input.
    pub fn parse(text: &str) -> Result<Self, InvalidRevision> {
        let valid = text.len() == REVISION_HEX_LEN
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidRevision {
                input: text.chars().take(REVISION_DISPLAY_CAP).collect(),
            })
        }
    }

    /// Returns the validated 40-character lowercase hexadecimal revision string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Revision {
    type Err = InvalidRevision;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Error returned when a revision string is not a 40-character lowercase hexadecimal SHA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidRevision {
    input: String,
}

impl InvalidRevision {
    /// Returns the rejected input prefix (capped for diagnostics).
    #[must_use]
    pub fn input(&self) -> &str {
        &self.input
    }
}

impl fmt::Display for InvalidRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not a 40-character lowercase hexadecimal Git revision",
            self.input
        )
    }
}

impl Error for InvalidRevision {}

/// Error returned when constructing an invalid scope, cursor, file record, or policy identity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeError {
    /// A required string field (such as a policy ref, cursor, or path) was empty or blank.
    EmptyField {
        /// Name of the field that failed validation.
        field: &'static str,
    },
    /// The protected-base policy identity is pinned to a different revision than the PR base.
    PolicyBaseMismatch {
        /// Base revision declared for the pull request scope.
        scope_base: Revision,
        /// Base revision recorded on the protected policy identity.
        policy_base: Revision,
    },
    /// A renamed or copied file entry did not supply a distinct previous path.
    InvalidPreviousPath {
        /// Current path of the file entry.
        path: String,
    },
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField { field } => write!(f, "field `{field}` must not be empty"),
            Self::PolicyBaseMismatch {
                scope_base,
                policy_base,
            } => write!(
                f,
                "protected policy base revision {policy_base} does not match pull request base {scope_base}"
            ),
            Self::InvalidPreviousPath { path } => write!(
                f,
                "file `{path}` requires a non-empty previous path distinct from its new path"
            ),
        }
    }
}

impl Error for ScopeError {}

/// Opaque identity of the protected-base policy forwarded to downstream event validation.
///
/// `ci::changes` preserves this identity without evaluating downstream policy rules.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtectedPolicyIdentity {
    policy_ref: String,
    base_revision: Revision,
    policy_digest: Option<String>,
}

impl ProtectedPolicyIdentity {
    /// Creates a protected-base policy identity pinned to `policy_ref` and `base_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::EmptyField`] if `policy_ref` is empty or whitespace-only.
    pub fn new(policy_ref: impl Into<String>, base_revision: Revision) -> Result<Self, ScopeError> {
        let policy_ref = policy_ref.into();
        if policy_ref.trim().is_empty() {
            return Err(ScopeError::EmptyField {
                field: "policy_ref",
            });
        }
        Ok(Self {
            policy_ref,
            base_revision,
            policy_digest: None,
        })
    }

    /// Attaches an optional content digest identifying the exact policy snapshot at the base.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::EmptyField`] if `digest` is empty or whitespace-only.
    pub fn with_digest(mut self, digest: impl Into<String>) -> Result<Self, ScopeError> {
        let digest = digest.into();
        if digest.trim().is_empty() {
            return Err(ScopeError::EmptyField {
                field: "policy_digest",
            });
        }
        self.policy_digest = Some(digest);
        Ok(self)
    }

    /// Returns the protected reference name (for example, `refs/heads/main`).
    #[must_use]
    pub fn policy_ref(&self) -> &str {
        &self.policy_ref
    }

    /// Returns the pinned base commit revision for the protected policy.
    #[must_use]
    pub fn base_revision(&self) -> &Revision {
        &self.base_revision
    }

    /// Returns the optional policy snapshot digest, when supplied.
    #[must_use]
    pub fn policy_digest(&self) -> Option<&str> {
        self.policy_digest.as_deref()
    }
}

/// Pinned pull request event scope used to reconcile file and commit inventories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullRequestScope {
    base: Revision,
    head: Revision,
    declared_files: usize,
    declared_commits: usize,
    policy: ProtectedPolicyIdentity,
}

impl PullRequestScope {
    /// Creates a pinned scope binding `base`, `head`, declared inventory totals, and policy identity.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::PolicyBaseMismatch`] if `policy.base_revision()` differs from `base`.
    pub fn new(
        base: Revision,
        head: Revision,
        declared_files: usize,
        declared_commits: usize,
        policy: ProtectedPolicyIdentity,
    ) -> Result<Self, ScopeError> {
        if policy.base_revision() != &base {
            return Err(ScopeError::PolicyBaseMismatch {
                scope_base: base,
                policy_base: policy.base_revision().clone(),
            });
        }
        Ok(Self {
            base,
            head,
            declared_files,
            declared_commits,
            policy,
        })
    }

    /// Returns the pinned base revision.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the pinned head revision.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns the declared number of changed files from the event metadata.
    #[must_use]
    pub const fn declared_files(&self) -> usize {
        self.declared_files
    }

    /// Returns the declared number of commits from the event metadata.
    #[must_use]
    pub const fn declared_commits(&self) -> usize {
        self.declared_commits
    }

    /// Returns the protected-base policy identity bound to this scope.
    #[must_use]
    pub fn policy(&self) -> &ProtectedPolicyIdentity {
        &self.policy
    }
}

/// Opaque pagination continuation cursor.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor(String);

impl Cursor {
    /// Constructs a validated non-empty continuation cursor.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::EmptyField`] if `token` is empty.
    pub fn new(token: impl Into<String>) -> Result<Self, ScopeError> {
        let token = token.into();
        if token.is_empty() {
            return Err(ScopeError::EmptyField { field: "cursor" });
        }
        Ok(Self(token))
    }

    /// Returns the raw cursor token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Classification of a file change in a pull request inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum FileChangeKind {
    /// File was newly created.
    Added,
    /// Existing file content was modified.
    Modified,
    /// Existing file was deleted.
    Removed,
    /// Existing file was moved or renamed.
    Renamed,
    /// File was copied from another path.
    Copied,
    /// File mode or type changed without a rename.
    ModeChanged,
}

/// A single changed file entry reported by a paged inventory or local Git comparison.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileChange {
    path: String,
    previous_path: Option<String>,
    kind: FileChangeKind,
}

impl FileChange {
    /// Creates a file change record for a non-rename/non-copy change.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::EmptyField`] if `path` is empty, or
    /// [`ScopeError::InvalidPreviousPath`] if `kind` is [`FileChangeKind::Renamed`] or
    /// [`FileChangeKind::Copied`] (use [`Self::renamed`] or [`Self::copied`] instead).
    pub fn new(path: impl Into<String>, kind: FileChangeKind) -> Result<Self, ScopeError> {
        let path = path.into();
        if path.is_empty() {
            return Err(ScopeError::EmptyField { field: "path" });
        }
        if matches!(kind, FileChangeKind::Renamed | FileChangeKind::Copied) {
            return Err(ScopeError::InvalidPreviousPath { path });
        }
        Ok(Self {
            path,
            previous_path: None,
            kind,
        })
    }

    /// Creates a renamed file change record carrying both previous and new paths.
    ///
    /// # Errors
    ///
    /// Returns an error if either path is empty or both paths are identical.
    pub fn renamed(
        previous_path: impl Into<String>,
        path: impl Into<String>,
    ) -> Result<Self, ScopeError> {
        Self::with_previous(previous_path, path, FileChangeKind::Renamed)
    }

    /// Creates a copied file change record carrying both source and destination paths.
    ///
    /// # Errors
    ///
    /// Returns an error if either path is empty or both paths are identical.
    pub fn copied(
        previous_path: impl Into<String>,
        path: impl Into<String>,
    ) -> Result<Self, ScopeError> {
        Self::with_previous(previous_path, path, FileChangeKind::Copied)
    }

    fn with_previous(
        previous_path: impl Into<String>,
        path: impl Into<String>,
        kind: FileChangeKind,
    ) -> Result<Self, ScopeError> {
        let previous_path = previous_path.into();
        let path = path.into();
        if path.is_empty() {
            return Err(ScopeError::EmptyField { field: "path" });
        }
        if previous_path.is_empty() || previous_path == path {
            return Err(ScopeError::InvalidPreviousPath { path });
        }
        Ok(Self {
            path,
            previous_path: Some(previous_path),
            kind,
        })
    }

    /// Returns the path of the changed file at the head revision (or removed path on deletion).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the previous path for renamed or copied files.
    #[must_use]
    pub fn previous_path(&self) -> Option<&str> {
        self.previous_path.as_deref()
    }

    /// Returns the file change kind.
    #[must_use]
    pub const fn kind(&self) -> FileChangeKind {
        self.kind
    }
}

/// A single commit entry reported by a paged inventory or local Git comparison.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitRecord {
    revision: Revision,
    parent_revisions: Vec<Revision>,
    subject: Option<String>,
}

impl CommitRecord {
    /// Creates a commit record identified by its pinned [`Revision`].
    #[must_use]
    pub fn new(revision: Revision) -> Self {
        Self {
            revision,
            parent_revisions: Vec::new(),
            subject: None,
        }
    }

    /// Attaches parent commit revisions to this record.
    #[must_use]
    pub fn with_parents(mut self, parents: Vec<Revision>) -> Self {
        self.parent_revisions = parents;
        self
    }

    /// Attaches an optional commit subject line to this record.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Returns the commit revision.
    #[must_use]
    pub fn revision(&self) -> &Revision {
        &self.revision
    }

    /// Returns the recorded parent commit revisions.
    #[must_use]
    pub fn parent_revisions(&self) -> &[Revision] {
        &self.parent_revisions
    }

    /// Returns the optional commit subject line.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }
}

/// One page of inventory items returned by a read-only adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    observed_base: Revision,
    observed_head: Revision,
    items: Vec<T>,
    next_cursor: Option<Cursor>,
    declared_total: Option<usize>,
    truncated: bool,
}

impl<T> Page<T> {
    /// Creates a page bound to the observed `observed_base` and `observed_head` revisions.
    #[must_use]
    pub fn new(observed_base: Revision, observed_head: Revision, items: Vec<T>) -> Self {
        Self {
            observed_base,
            observed_head,
            items,
            next_cursor: None,
            declared_total: None,
            truncated: false,
        }
    }

    /// Sets the continuation cursor for the following page.
    #[must_use]
    pub fn with_next_cursor(mut self, cursor: Cursor) -> Self {
        self.next_cursor = Some(cursor);
        self
    }

    /// Records the total item count declared by the remote service on this page.
    #[must_use]
    pub const fn with_declared_total(mut self, total: usize) -> Self {
        self.declared_total = Some(total);
        self
    }

    /// Marks whether the remote service indicated this listing was truncated.
    #[must_use]
    pub const fn with_truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
        self
    }

    /// Returns the base revision observed when this page was fetched.
    #[must_use]
    pub fn observed_base(&self) -> &Revision {
        &self.observed_base
    }

    /// Returns the head revision observed when this page was fetched.
    #[must_use]
    pub fn observed_head(&self) -> &Revision {
        &self.observed_head
    }

    /// Returns the items carried on this page.
    #[must_use]
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// Consumes the page and returns its items.
    #[must_use]
    pub fn into_items(self) -> Vec<T> {
        self.items
    }

    /// Returns the continuation cursor, if another page follows.
    #[must_use]
    pub fn next_cursor(&self) -> Option<&Cursor> {
        self.next_cursor.as_ref()
    }

    /// Returns the declared total reported on this page, if any.
    #[must_use]
    pub const fn declared_total(&self) -> Option<usize> {
        self.declared_total
    }

    /// Returns whether the service explicitly marked this page as truncated.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}
