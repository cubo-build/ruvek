// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic directory byte snapshots for verifying non-mutation guarantees.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Complete byte-level snapshot of regular files under a fixture directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectorySnapshot {
    files: BTreeMap<PathBuf, Vec<u8>>,
}

/// Differences observed between two [`DirectorySnapshot`] captures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryDiff {
    added: Vec<PathBuf>,
    removed: Vec<PathBuf>,
    modified: Vec<PathBuf>,
}

impl DirectoryDiff {
    /// Returns `true` when no file was added, removed, or modified.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }

    /// Files present only in the later snapshot.
    #[must_use]
    pub fn added(&self) -> &[PathBuf] {
        &self.added
    }

    /// Files present only in the earlier snapshot.
    #[must_use]
    pub fn removed(&self) -> &[PathBuf] {
        &self.removed
    }

    /// Files whose byte contents changed between snapshots.
    #[must_use]
    pub fn modified(&self) -> &[PathBuf] {
        &self.modified
    }
}

impl DirectorySnapshot {
    /// Captures all regular files under `root` without following symbolic links.
    ///
    /// # Errors
    /// Returns any filesystem I/O error encountered while traversing `root`.
    pub fn capture(root: &Path) -> io::Result<Self> {
        let mut files = BTreeMap::new();
        capture_dir(root, Path::new(""), &mut files)?;
        Ok(Self { files })
    }

    /// Number of captured files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Returns `true` if no files were present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Computes added, removed, and modified paths between `self` (before) and `after`.
    #[must_use]
    pub fn diff(&self, after: &Self) -> DirectoryDiff {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for (path, before_bytes) in &self.files {
            match after.files.get(path) {
                None => removed.push(path.clone()),
                Some(after_bytes) if after_bytes != before_bytes => modified.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in after.files.keys() {
            if !self.files.contains_key(path) {
                added.push(path.clone());
            }
        }

        DirectoryDiff {
            added,
            removed,
            modified,
        }
    }
}

fn capture_dir(
    root: &Path,
    relative: &Path,
    files: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> io::Result<()> {
    let current = if relative.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative)
    };
    let mut entries: Vec<_> = fs::read_dir(&current)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let file_type = entry.file_type()?;
        let rel_path = relative.join(entry.file_name());
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            capture_dir(root, &rel_path, files)?;
        } else if file_type.is_file() {
            let bytes = fs::read(entry.path())?;
            files.insert(rel_path, bytes);
        }
    }
    Ok(())
}
