// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only local Git oracle backed by the `git` CLI.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::adapter::{LocalCommitComparison, LocalFileComparison, LocalGitError, LocalGitOracle};
use super::model::{CommitRecord, FileChange, FileChangeKind, Revision};

/// Local Git oracle that queries a repository directory via read-only `git` commands.
#[derive(Clone, Debug)]
pub struct GitCommandOracle {
    repo_dir: PathBuf,
}

impl GitCommandOracle {
    /// Creates an oracle bound to `repo_dir`.
    #[must_use]
    pub fn new(repo_dir: impl Into<PathBuf>) -> Self {
        Self {
            repo_dir: repo_dir.into(),
        }
    }

    /// Returns the repository directory queried by this oracle.
    #[must_use]
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    fn git_output(&self, args: &[&str]) -> Result<Vec<u8>, LocalGitError> {
        let output = Command::new("git")
            .current_dir(&self.repo_dir)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(args)
            .output()
            .map_err(|error| {
                LocalGitError::command_failed(format!("failed to invoke git: {error}"))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(LocalGitError::command_failed(format!(
                "git {:?} exited with {}: {}",
                args,
                output.status,
                stderr.trim()
            )));
        }

        Ok(output.stdout)
    }

    fn ensure_commit(&self, revision: &Revision) -> Result<(), LocalGitError> {
        let spec = format!("{}^{{commit}}", revision.as_str());
        let output = Command::new("git")
            .current_dir(&self.repo_dir)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["cat-file", "-e", &spec])
            .output()
            .map_err(|error| {
                LocalGitError::command_failed(format!("failed to invoke git cat-file: {error}"))
            })?;

        if output.status.success() {
            Ok(())
        } else {
            Err(LocalGitError::missing_revision(revision.clone()))
        }
    }
}

impl LocalGitOracle for GitCommandOracle {
    fn local_files(
        &self,
        base: &Revision,
        head: &Revision,
    ) -> Result<LocalFileComparison, LocalGitError> {
        self.ensure_commit(base)?;
        self.ensure_commit(head)?;

        let range = format!("{}...{}", base.as_str(), head.as_str());
        let raw = self.git_output(&["diff", "--name-status", "-z", "--find-renames", &range])?;
        let files = parse_name_status_z(&raw)?;
        Ok(LocalFileComparison::new(files))
    }

    fn local_commits(
        &self,
        base: &Revision,
        head: &Revision,
    ) -> Result<LocalCommitComparison, LocalGitError> {
        self.ensure_commit(base)?;
        self.ensure_commit(head)?;

        let range = format!("{}..{}", base.as_str(), head.as_str());
        let raw = self.git_output(&["rev-list", "--reverse", "--parents", &range])?;
        let commits = parse_rev_list_parents(&raw)?;
        Ok(LocalCommitComparison::new(commits))
    }
}

/// Parses `git diff --name-status -z --find-renames` output into [`FileChange`] records.
///
/// Fails closed on any unknown status code, malformed UTF-8, or truncated NUL record.
pub(crate) fn parse_name_status_z(raw: &[u8]) -> Result<Vec<FileChange>, LocalGitError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut fields = raw.split(|&byte| byte == 0);
    let mut files = Vec::new();

    while let Some(status_bytes) = fields.next() {
        if status_bytes.is_empty() {
            if fields.next().is_none() {
                break;
            }
            return Err(LocalGitError::parse_failed(
                "unexpected empty status token in git diff --name-status -z output",
            ));
        }

        let status = std::str::from_utf8(status_bytes).map_err(|error| {
            LocalGitError::parse_failed(format!("non-UTF-8 status token: {error}"))
        })?;

        let code =
            status.as_bytes().first().copied().ok_or_else(|| {
                LocalGitError::parse_failed("empty status token in git diff output")
            })?;

        let change = match code {
            b'A' => {
                let path = next_utf8_field(&mut fields, "added path")?;
                FileChange::new(path, FileChangeKind::Added)
            }
            b'M' => {
                let path = next_utf8_field(&mut fields, "modified path")?;
                FileChange::new(path, FileChangeKind::Modified)
            }
            b'D' => {
                let path = next_utf8_field(&mut fields, "removed path")?;
                FileChange::new(path, FileChangeKind::Removed)
            }
            b'T' => {
                let path = next_utf8_field(&mut fields, "type-changed path")?;
                FileChange::new(path, FileChangeKind::ModeChanged)
            }
            b'R' => {
                let previous = next_utf8_field(&mut fields, "rename source path")?;
                let path = next_utf8_field(&mut fields, "rename target path")?;
                FileChange::renamed(previous, path)
            }
            b'C' => {
                let previous = next_utf8_field(&mut fields, "copy source path")?;
                let path = next_utf8_field(&mut fields, "copy target path")?;
                FileChange::copied(previous, path)
            }
            _ => {
                return Err(LocalGitError::parse_failed(format!(
                    "unsupported git diff status `{status}`"
                )));
            }
        }
        .map_err(|error| LocalGitError::parse_failed(error.to_string()))?;

        files.push(change);
    }

    Ok(files)
}

fn next_utf8_field<'a>(
    fields: &mut impl Iterator<Item = &'a [u8]>,
    label: &str,
) -> Result<&'a str, LocalGitError> {
    let bytes = fields.next().ok_or_else(|| {
        LocalGitError::parse_failed(format!("truncated git diff output: missing {label}"))
    })?;
    if bytes.is_empty() {
        return Err(LocalGitError::parse_failed(format!(
            "empty {label} in git diff output"
        )));
    }
    std::str::from_utf8(bytes)
        .map_err(|error| LocalGitError::parse_failed(format!("non-UTF-8 {label}: {error}")))
}

/// Parses `git rev-list --reverse --parents` output into [`CommitRecord`] values.
pub(crate) fn parse_rev_list_parents(raw: &[u8]) -> Result<Vec<CommitRecord>, LocalGitError> {
    let text = std::str::from_utf8(raw).map_err(|error| {
        LocalGitError::parse_failed(format!("non-UTF-8 rev-list output: {error}"))
    })?;

    let mut commits = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let sha = tokens
            .next()
            .ok_or_else(|| LocalGitError::parse_failed("empty line in git rev-list output"))?;
        let revision = Revision::parse(sha).map_err(|error| {
            LocalGitError::parse_failed(format!("invalid commit revision in rev-list: {error}"))
        })?;
        let mut parents = Vec::new();
        for parent in tokens {
            let parent_rev = Revision::parse(parent).map_err(|error| {
                LocalGitError::parse_failed(format!("invalid parent revision in rev-list: {error}"))
            })?;
            parents.push(parent_rev);
        }
        commits.push(CommitRecord::new(revision).with_parents(parents));
    }

    Ok(commits)
}
