use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use super::{BASELINE_DIR, BaseLoader, BaseSnapshot, BaselineError, EntryFile};
use crate::Host;

/// The default [`BaseLoader`]: reads the baseline of a workspace at a git reference with
/// `git ls-tree` and `git show`, without touching the working tree.
#[derive(Clone, Debug)]
pub struct GitBaseLoader {
    root: PathBuf,
    host: Host,
}

impl GitBaseLoader {
    /// Creates a loader for the workspace at `root`, which is inside a git repository.
    /// Creates a loader with a caller-provided command capability.
    #[must_use]
    pub fn in_workspace(root: &Path, host: Host) -> Self {
        Self {
            root: root.to_owned(),
            host,
        }
    }

    fn git(&self, reference: &str, args: &[&str]) -> Result<String, BaselineError> {
        String::from_utf8(self.bytes(reference, args)?)
            .map_err(|_| BaselineError::base(reference, "git printed text that is not UTF-8"))
    }

    fn bytes(&self, reference: &str, args: &[&str]) -> Result<Vec<u8>, BaselineError> {
        let output = self
            .host
            .command(OsStr::new("git"))
            .map_err(|error| {
                BaselineError::base(reference, format!("cannot construct git command: {error}"))
            })?
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .output()
            .map_err(|error| BaselineError::base(reference, format!("cannot run git: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let reason = match stderr.trim() {
                "" => format!("`git {}` failed", args.first().copied().unwrap_or_default()),
                stderr => stderr.to_owned(),
            };
            return Err(BaselineError::base(reference, reason));
        }
        Ok(output.stdout)
    }

    /// Indexes a local commit for lazy, binary-safe reads of its ordinary files.
    ///
    /// # Errors
    /// Returns an error if the reference or its tree cannot be read.
    pub fn tree(&self, reference: &str) -> Result<GitTree, BaselineError> {
        let commit = self.commit(reference)?;
        let listing = self.bytes(reference, &["ls-tree", "-r", "-z", &commit, "--", "."])?;
        let entries = listing
            .split(|byte| *byte == 0)
            .filter_map(tree_entry)
            .collect();
        Ok(GitTree {
            loader: self.clone(),
            reference: reference.to_owned(),
            entries,
        })
    }

    /// Reads selected tracked files at a local commit, relative to the workspace.
    ///
    /// # Errors
    ///
    /// Returns an error if Git cannot resolve the commit or read a selected file.
    pub fn files(
        &self,
        reference: &str,
        select: impl Fn(&Path) -> bool,
    ) -> Result<std::collections::BTreeMap<PathBuf, String>, BaselineError> {
        let commit = self.commit(reference)?;
        let listing = self.git(
            reference,
            &["ls-tree", "-r", "-z", "--name-only", &commit, "--", "."],
        )?;
        listing
            .split_terminator('\0')
            .map(Path::new)
            .filter(|path| select(path))
            .map(|path| {
                let text = self.git(
                    reference,
                    &["show", &format!("{commit}:./{}", path.display())],
                )?;
                Ok((path.to_owned(), text))
            })
            .collect()
    }

    fn commit(&self, reference: &str) -> Result<String, BaselineError> {
        let unresolved = || BaselineError::base(reference, "not a commit of this repository");
        if reference.is_empty() || reference.starts_with('-') {
            return Err(unresolved());
        }
        let peeled = format!("{reference}^{{commit}}");
        let commit = self
            .git(reference, &["rev-parse", "--verify", "--quiet", &peeled])
            .map_err(|_| unresolved())?;
        let commit = commit.trim();
        let is_hash = !commit.is_empty() && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
        if is_hash {
            Ok(commit.to_owned())
        } else {
            Err(unresolved())
        }
    }
}

/// An index of tracked files at an immutable local Git commit.
#[derive(Debug)]
pub struct GitTree {
    loader: GitBaseLoader,
    reference: String,
    entries: BTreeMap<PathBuf, TreeEntry>,
}

#[derive(Debug)]
struct TreeEntry {
    oid: String,
    mode: String,
}

fn tree_entry(record: &[u8]) -> Option<(PathBuf, TreeEntry)> {
    let tab = record.iter().position(|byte| *byte == b'\t')?;
    let header = std::str::from_utf8(record.get(..tab)?).ok()?;
    let mut fields = header.split_whitespace();
    let mode = fields.next()?.to_owned();
    let oid = fields.nth(1)?.to_owned();
    let path = std::str::from_utf8(record.get(tab + 1..)?).ok()?;
    Some((PathBuf::from(path), TreeEntry { oid, mode }))
}

impl GitTree {
    /// Reads a tracked regular file or returns `None` for an absent path.
    ///
    /// # Errors
    /// Returns an error for a symlink, submodule, or unreadable blob.
    pub fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        if path.ancestors().any(|part| {
            self.entries
                .get(part)
                .is_some_and(|entry| !matches!(entry.mode.as_str(), "100644" | "100755"))
        }) {
            return Err(io::Error::other(format!(
                "`{}` is a symlink or submodule, or crosses one",
                path.display()
            )));
        }
        self.entries
            .get(path)
            .map(|entry| {
                self.loader
                    .bytes(&self.reference, &["cat-file", "blob", &entry.oid])
            })
            .transpose()
            .map_err(io::Error::other)
    }
}

impl PartialEq for GitBaseLoader {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root
    }
}

impl Eq for GitBaseLoader {}

impl BaseLoader for GitBaseLoader {
    fn load(&self, reference: &str) -> Result<BaseSnapshot, BaselineError> {
        let commit = self.commit(reference)?;
        let dir = format!("{BASELINE_DIR}/");
        let listing = self.git(
            reference,
            &["ls-tree", "-r", "-z", "--name-only", &commit, "--", &dir],
        )?;
        let mut files = Vec::new();
        for path in listing.split('\0').filter(|path| !path.is_empty()) {
            let name = path.strip_prefix(&dir).ok_or_else(|| {
                BaselineError::base(reference, format!("`{path}` is outside `{dir}`"))
            })?;
            let text = self.git(reference, &["show", &format!("{commit}:./{path}")])?;
            files.push(EntryFile::new(name, text));
        }
        Ok(BaseSnapshot::new(reference, files))
    }
}
