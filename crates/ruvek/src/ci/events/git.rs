// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only Git range classifier backed by `git diff --raw --no-abbrev -z --find-renames`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ci::changes::{FileChangeKind, Revision};

use super::model::{EventValidationError, GitObjectMode};
use super::redact::{BlobOid, RedactedPath};

/// Identifies which local Git operation failed, without exposing raw command stderr.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GitOperation {
    /// Verifying that a pinned commit exists locally (`git cat-file -e`).
    VerifyCommit,
    /// Classifying changed tree entries across the event range (`git diff --raw`).
    DiffRaw,
}

impl fmt::Display for GitOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VerifyCommit => f.write_str("verify-commit"),
            Self::DiffRaw => f.write_str("diff-raw"),
        }
    }
}

/// Sanitized tree entry parsed from a Git raw diff.
///
/// Paths are hashed immediately on parse so raw path names never enter downstream reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDiffEntry {
    path_hash: RedactedPath,
    previous_path_hash: Option<RedactedPath>,
    change_kind: FileChangeKind,
    base_mode: Option<GitObjectMode>,
    head_mode: Option<GitObjectMode>,
    base_oid: Option<BlobOid>,
    head_oid: Option<BlobOid>,
}

impl RawDiffEntry {
    /// Creates a sanitized raw diff entry from pre-validated components.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        path_hash: RedactedPath,
        previous_path_hash: Option<RedactedPath>,
        change_kind: FileChangeKind,
        base_mode: Option<GitObjectMode>,
        head_mode: Option<GitObjectMode>,
        base_oid: Option<BlobOid>,
        head_oid: Option<BlobOid>,
    ) -> Self {
        Self {
            path_hash,
            previous_path_hash,
            change_kind,
            base_mode,
            head_mode,
            base_oid,
            head_oid,
        }
    }

    /// Returns the SHA-256 redacted path identifier.
    #[must_use]
    pub fn path_hash(&self) -> &RedactedPath {
        &self.path_hash
    }

    /// Returns the SHA-256 redacted previous path identifier for renames/copies.
    #[must_use]
    pub fn previous_path_hash(&self) -> Option<&RedactedPath> {
        self.previous_path_hash.as_ref()
    }

    /// Returns the change kind reported by Git.
    #[must_use]
    pub const fn change_kind(&self) -> FileChangeKind {
        self.change_kind
    }

    /// Returns the base tree entry mode, if present.
    #[must_use]
    pub const fn base_mode(&self) -> Option<GitObjectMode> {
        self.base_mode
    }

    /// Returns the head tree entry mode, if present.
    #[must_use]
    pub const fn head_mode(&self) -> Option<GitObjectMode> {
        self.head_mode
    }

    /// Returns the base object ID, if present.
    #[must_use]
    pub fn base_oid(&self) -> Option<&BlobOid> {
        self.base_oid.as_ref()
    }

    /// Returns the head object ID, if present.
    #[must_use]
    pub fn head_oid(&self) -> Option<&BlobOid> {
        self.head_oid.as_ref()
    }
}

/// Read-only classifier that inspects Git tree entries for a pinned `(base, head)` range.
pub trait GitRangeClassifier {
    /// Returns every changed tree entry between `base` and `head` with modes and object IDs.
    ///
    /// # Errors
    ///
    /// Returns [`EventValidationError`] when a revision is missing or Git output cannot be parsed.
    fn classify_range(
        &self,
        base: &Revision,
        head: &Revision,
    ) -> Result<Vec<RawDiffEntry>, EventValidationError>;
}

/// Local Git range classifier that invokes read-only `git` commands in a repository checkout.
#[derive(Clone, Debug)]
pub struct GitCommandClassifier {
    repo_dir: PathBuf,
}

impl GitCommandClassifier {
    /// Creates a classifier bound to `repo_dir`.
    #[must_use]
    pub fn new(repo_dir: impl Into<PathBuf>) -> Self {
        Self {
            repo_dir: repo_dir.into(),
        }
    }

    /// Returns the repository directory queried by this classifier.
    #[must_use]
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    fn ensure_commit(&self, revision: &Revision) -> Result<(), EventValidationError> {
        let spec = format!("{}^{{commit}}", revision.as_str());
        let output = Command::new("git")
            .current_dir(&self.repo_dir)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["cat-file", "-e", &spec])
            .output()
            .map_err(|_| EventValidationError::GitCommandFailed {
                operation: GitOperation::VerifyCommit,
                exit_code: None,
            })?;

        if output.status.success() {
            Ok(())
        } else {
            Err(EventValidationError::MissingRevision {
                revision: revision.clone(),
            })
        }
    }
}

impl GitRangeClassifier for GitCommandClassifier {
    fn classify_range(
        &self,
        base: &Revision,
        head: &Revision,
    ) -> Result<Vec<RawDiffEntry>, EventValidationError> {
        self.ensure_commit(base)?;
        self.ensure_commit(head)?;

        let range = format!("{}...{}", base.as_str(), head.as_str());
        let output = Command::new("git")
            .current_dir(&self.repo_dir)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "diff",
                "--raw",
                "--no-abbrev",
                "-z",
                "--find-renames",
                &range,
            ])
            .output()
            .map_err(|_| EventValidationError::GitCommandFailed {
                operation: GitOperation::DiffRaw,
                exit_code: None,
            })?;

        if !output.status.success() {
            return Err(EventValidationError::GitCommandFailed {
                operation: GitOperation::DiffRaw,
                exit_code: output.status.code(),
            });
        }

        parse_raw_diff_z(&output.stdout)
    }
}

/// Parses `git diff --raw --no-abbrev -z --find-renames` output into [`RawDiffEntry`] records.
///
/// Fails closed on any unknown mode, unknown status, malformed OID, or truncated NUL record,
/// and never embeds raw paths or content in returned errors.
pub(crate) fn parse_raw_diff_z(raw: &[u8]) -> Result<Vec<RawDiffEntry>, EventValidationError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut fields = raw.split(|&byte| byte == 0);
    let mut entries = Vec::new();

    while let Some(header_bytes) = fields.next() {
        if header_bytes.is_empty() {
            if fields.next().is_none() {
                break;
            }
            return Err(EventValidationError::GitParseFailed {
                reason: "unexpected empty header token",
            });
        }

        let header = std::str::from_utf8(header_bytes).map_err(|_| {
            EventValidationError::GitParseFailed {
                reason: "non-UTF-8 raw diff header",
            }
        })?;
        let header = header
            .strip_prefix(':')
            .ok_or(EventValidationError::GitParseFailed {
                reason: "raw diff header missing leading colon",
            })?;

        let mut parts = header.split(' ');
        let base_mode_str = parts.next().ok_or(EventValidationError::GitParseFailed {
            reason: "missing base mode",
        })?;
        let head_mode_str = parts.next().ok_or(EventValidationError::GitParseFailed {
            reason: "missing head mode",
        })?;
        let base_oid_str = parts.next().ok_or(EventValidationError::GitParseFailed {
            reason: "missing base object id",
        })?;
        let head_oid_str = parts.next().ok_or(EventValidationError::GitParseFailed {
            reason: "missing head object id",
        })?;
        let status = parts.next().ok_or(EventValidationError::GitParseFailed {
            reason: "missing status code",
        })?;
        if parts.next().is_some() {
            return Err(EventValidationError::GitParseFailed {
                reason: "unexpected extra token in raw diff header",
            });
        }

        let base_mode = GitObjectMode::parse_octal(base_mode_str)?;
        let head_mode = GitObjectMode::parse_octal(head_mode_str)?;
        let base_oid = parse_optional_oid(base_mode, base_oid_str)?;
        let head_oid = parse_optional_oid(head_mode, head_oid_str)?;

        let status_code = status
            .as_bytes()
            .first()
            .copied()
            .ok_or(EventValidationError::UnsupportedGitStatus)?;

        let (change_kind, previous_path_hash, path_hash) = match status_code {
            b'A' => (
                FileChangeKind::Added,
                None,
                next_redacted_path(&mut fields)?,
            ),
            b'M' => (
                FileChangeKind::Modified,
                None,
                next_redacted_path(&mut fields)?,
            ),
            b'D' => (
                FileChangeKind::Removed,
                None,
                next_redacted_path(&mut fields)?,
            ),
            b'T' => (
                FileChangeKind::ModeChanged,
                None,
                next_redacted_path(&mut fields)?,
            ),
            b'R' => {
                let prev = next_redacted_path(&mut fields)?;
                let next = next_redacted_path(&mut fields)?;
                (FileChangeKind::Renamed, Some(prev), next)
            }
            b'C' => {
                let prev = next_redacted_path(&mut fields)?;
                let next = next_redacted_path(&mut fields)?;
                (FileChangeKind::Copied, Some(prev), next)
            }
            _ => return Err(EventValidationError::UnsupportedGitStatus),
        };

        entries.push(RawDiffEntry::new(
            path_hash,
            previous_path_hash,
            change_kind,
            base_mode,
            head_mode,
            base_oid,
            head_oid,
        ));
    }

    Ok(entries)
}

fn parse_optional_oid(
    mode: Option<GitObjectMode>,
    raw: &str,
) -> Result<Option<BlobOid>, EventValidationError> {
    let oid = BlobOid::parse(raw)?;
    match (mode, oid.is_zero()) {
        (None, true) => Ok(None),
        (Some(_), false) => Ok(Some(oid)),
        (None, false) => Err(EventValidationError::GitParseFailed {
            reason: "absent mode paired with non-zero object id",
        }),
        (Some(_), true) => Err(EventValidationError::GitParseFailed {
            reason: "present mode paired with zero object id",
        }),
    }
}

fn next_redacted_path<'a>(
    fields: &mut impl Iterator<Item = &'a [u8]>,
) -> Result<RedactedPath, EventValidationError> {
    let bytes = fields.next().ok_or(EventValidationError::GitParseFailed {
        reason: "truncated NUL-delimited path field",
    })?;
    if bytes.is_empty() {
        return Err(EventValidationError::GitParseFailed {
            reason: "empty path field in raw diff",
        });
    }
    let path = std::str::from_utf8(bytes).map_err(|_| EventValidationError::GitParseFailed {
        reason: "non-UTF-8 path field in raw diff",
    })?;
    Ok(RedactedPath::from_path(path))
}
