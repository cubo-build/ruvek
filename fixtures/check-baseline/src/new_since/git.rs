use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::blobs::{Entry, parse_gitlinks, parse_renames, parse_tree, write_blobs};
use super::scratch::Scratch;
use super::{BaseLayout, NewSinceError, NewSinceStep};
use crate::Host;

/// The merge base of `HEAD` and a reference, with the renames since it and the submodules
/// to leave out, resolved before anything is written or scanned.
#[derive(Debug)]
pub struct BasePlan {
    layout: BaseLayout,
    entries: Vec<Entry>,
    workspace: PathBuf,
    reference: String,
    host: Host,
}

impl BasePlan {
    /// Resolves `git merge-base HEAD <reference>` for the workspace at `workspace`.
    ///
    /// # Errors
    ///
    /// A [`NewSinceError`] naming the step that failed: the workspace is not in a git
    /// repository, the checkout is sparse, or the reference is unknown.
    /// Prepares a comparison using the supplied host.
    ///
    /// # Errors
    ///
    /// Returns the failed step if Git cannot prepare the comparison.
    pub fn prepare(workspace: &Path, reference: &str, host: Host) -> Result<Self, NewSinceError> {
        let git = Git {
            dir: workspace,
            reference,
            host: &host,
        };
        git.text(
            NewSinceStep::Repository,
            &["rev-parse", "--is-inside-work-tree"],
        )?;
        let sparse = git.optional(&["config", "--bool", "core.sparseCheckout"]);
        if sparse.as_deref().map(str::trim) == Some("true") {
            return Err(git.error(
                NewSinceStep::Layout,
                "sparse checkouts are not supported; use a full checkout",
            ));
        }
        let commit = git.commit()?;
        let base = git.text(NewSinceStep::MergeBase, &["merge-base", "HEAD", &commit])?;
        let base = base.trim().to_owned();
        let changes = [
            "diff-index",
            "--cached",
            "--find-renames",
            "--name-status",
            "-z",
            "--relative",
            &base,
        ];
        let renames = parse_renames(&git.bytes(NewSinceStep::Renames, &changes)?);
        let entries =
            parse_tree(&git.bytes(NewSinceStep::Materialize, &["ls-tree", "-r", "-z", &base])?);
        let excluded = excluded(&git, &entries)?;
        Ok(Self {
            layout: BaseLayout::new(base)
                .with_renames(renames)
                .excluding(excluded),
            entries,
            workspace: workspace.to_path_buf(),
            reference: reference.to_owned(),
            host,
        })
    }

    /// The commit, the renames since it, and the submodules left out of the comparison.
    #[must_use]
    pub const fn layout(&self) -> &BaseLayout {
        &self.layout
    }

    /// Writes the workspace's part of the merge base to a temporary directory.
    ///
    /// # Errors
    ///
    /// A [`NewSinceError`] when the tree cannot be written.
    pub fn materialize(self) -> Result<BaseTree, NewSinceError> {
        let git = Git {
            dir: &self.workspace,
            reference: &self.reference,
            host: &self.host,
        };
        let materialize = |reason: String| git.error(NewSinceStep::Materialize, reason);
        let scratch = Scratch::create(self.host.clone()).map_err(materialize)?;
        let root = scratch.path().join("tree");
        self.host
            .create_dir(&root)
            .map_err(|error| materialize(error.to_string()))?;
        let command = git
            .command()
            .map_err(|error| materialize(error.to_string()))?;
        write_blobs(command, &self.entries, &root, &self.host).map_err(materialize)?;
        Ok(BaseTree {
            layout: self.layout,
            root,
            _scratch: scratch,
        })
    }
}

/// The tree of the merge base of `HEAD` and a reference, written to a temporary directory
/// that is removed when the value is dropped.
///
/// Blobs are copied raw with `git cat-file`, without filters or a checkout, so the working
/// tree, the index, and the repository's hooks and filters are never involved.
#[derive(Debug)]
pub struct BaseTree {
    layout: BaseLayout,
    root: PathBuf,
    _scratch: Scratch,
}

impl BaseTree {
    /// Resolves `git merge-base HEAD <reference>` for the workspace at `workspace` and
    /// materializes the workspace's part of that commit.
    ///
    /// # Errors
    ///
    /// A [`NewSinceError`] naming the step that failed, as [`BasePlan::prepare`] and
    /// [`BasePlan::materialize`] describe.
    pub fn materialize(
        workspace: &Path,
        reference: &str,
        host: Host,
    ) -> Result<Self, NewSinceError> {
        BasePlan::prepare(workspace, reference, host)?.materialize()
    }

    /// The merge base commit.
    #[must_use]
    pub fn commit(&self) -> &str {
        self.layout.commit()
    }

    /// The workspace inside the materialized tree.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The commit, the renames since it, and the submodules left out of the comparison.
    #[must_use]
    pub const fn layout(&self) -> &BaseLayout {
        &self.layout
    }
}

fn excluded(git: &Git<'_>, entries: &[Entry]) -> Result<Vec<PathBuf>, NewSinceError> {
    let index = git.bytes(NewSinceStep::Layout, &["ls-files", "--stage", "-z"])?;
    let mut excluded = parse_gitlinks(&index);
    let gitlinks = entries.iter().filter(|entry| entry.is_gitlink());
    excluded.extend(gitlinks.filter_map(Entry::path));
    excluded.sort();
    excluded.dedup();
    Ok(excluded)
}

struct Git<'a> {
    dir: &'a Path,
    reference: &'a str,
    host: &'a Host,
}

impl Git<'_> {
    fn command(&self) -> std::io::Result<Command> {
        let mut command = self.host.command(OsStr::new("git"))?;
        command
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env_remove("GIT_INDEX_FILE")
            .arg("-C")
            .arg(self.dir);
        Ok(command)
    }

    fn error(&self, step: NewSinceStep, reason: impl Into<String>) -> NewSinceError {
        NewSinceError::new(step, self.reference, reason)
    }

    fn bytes(&self, step: NewSinceStep, args: &[&str]) -> Result<Vec<u8>, NewSinceError> {
        let output = self
            .command()
            .map_err(|error| self.error(step, format!("cannot construct git command: {error}")))?
            .args(args)
            .output()
            .map_err(|failure| self.error(step, format!("cannot run git: {failure}")))?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(self.error(
            step,
            match stderr.trim() {
                "" => "git failed".to_owned(),
                stderr => stderr.to_owned(),
            },
        ))
    }

    fn text(&self, step: NewSinceStep, args: &[&str]) -> Result<String, NewSinceError> {
        String::from_utf8(self.bytes(step, args)?)
            .map_err(|_| self.error(step, "git printed text that is not UTF-8"))
    }

    fn optional(&self, args: &[&str]) -> Option<String> {
        self.text(NewSinceStep::Layout, args).ok()
    }

    fn commit(&self) -> Result<String, NewSinceError> {
        let unknown = || self.error(NewSinceStep::Reference, "not a commit of this repository");
        if self.reference.is_empty() || self.reference.starts_with('-') {
            return Err(unknown());
        }
        let peeled = format!("{}^{{commit}}", self.reference);
        let commit = self
            .optional(&["rev-parse", "--verify", "--quiet", &peeled])
            .ok_or_else(unknown)?;
        let commit = commit.trim();
        let is_hash = !commit.is_empty() && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
        if is_hash {
            Ok(commit.to_owned())
        } else {
            Err(unknown())
        }
    }
}
