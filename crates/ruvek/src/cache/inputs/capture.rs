// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Workspace-contained path capture, symlink escape guard, and settled-stat /
//! content revalidation.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::Path;

use super::digest::{Framer, InputDigest, digest_reader};
use super::model::{LocalFileMeta, PathKind, PathPresence, RelativePath, TrackedPath};
use super::settled_stat::{Scan, Settle, mode_of, stat_of};

const METADATA_DOMAIN: &str = "ruvek-cache-path-meta-v1";
const LISTING_DOMAIN: &str = "ruvek-cache-path-listing-v1";
const TREE_DOMAIN: &str = "ruvek-cache-path-tree-v1";

/// Error returned while capturing or validating workspace inputs.
#[derive(Debug)]
#[non_exhaustive]
pub enum InputError {
    /// Path was not a valid checkout-relative path.
    InvalidRelativePath,
    /// A symlink within the checkout escaped the checkout root.
    SymlinkEscape { path: RelativePath },
    /// Path existed with an unsupported filesystem entry type.
    UnsupportedFileType { path: RelativePath, kind: PathKind },
    /// Conflicting path kind or presence recorded for the same path.
    ConflictingPathRecord { path: RelativePath },
    /// Filesystem I/O failure while reading or inspecting a tracked path.
    Io {
        path: RelativePath,
        source: io::Error,
    },
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRelativePath => {
                f.write_str("input path must be a normalized checkout-relative path")
            }
            Self::SymlinkEscape { path } => {
                write!(
                    f,
                    "input path '{path}' escapes the checkout root via symlink"
                )
            }
            Self::UnsupportedFileType { path, kind } => {
                write!(
                    f,
                    "input path '{path}' has unsupported file type for kind '{}'",
                    kind.label()
                )
            }
            Self::ConflictingPathRecord { path } => {
                write!(f, "conflicting path kind or presence recorded for '{path}'")
            }
            Self::Io { path, source } => {
                write!(f, "I/O error while reading input path '{path}': {source}")
            }
        }
    }
}

impl std::error::Error for InputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidRelativePath
            | Self::SymlinkEscape { .. }
            | Self::UnsupportedFileType { .. }
            | Self::ConflictingPathRecord { .. } => None,
        }
    }
}

/// Strategy for revalidating recorded file inputs against a checkout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationMode {
    /// Always re-hash file bytes (never skip hashing via stat metadata).
    #[default]
    ContentAlways,
    /// Skip re-hashing only when local `FileStat` matches identically and
    /// `Settle` is proven settled on the current host boot.
    SettledStatAccelerated,
}

/// Result of revalidating one recorded [`TrackedPath`] against a checkout root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathValidation {
    Unchanged,
    Changed(&'static str),
    SymlinkEscape,
}

/// Captures a checkout-relative path (present or absent) without storing the
/// checkout root path in the resulting [`TrackedPath`].
///
/// # Errors
/// Returns [`InputError::SymlinkEscape`] if any component under `checkout_root`
/// is a symlink resolving outside `checkout_root`, or [`InputError::Io`] /
/// [`InputError::UnsupportedFileType`] on unreadable or incompatible entries.
pub fn capture_path(
    checkout_root: &Path,
    relative: RelativePath,
    kind: PathKind,
    scan: Option<&Scan>,
) -> Result<TrackedPath, InputError> {
    let canonical_root = fs::canonicalize(checkout_root).map_err(|source| InputError::Io {
        path: relative.clone(),
        source,
    })?;
    check_symlink_containment(&canonical_root, &relative)?;
    let full = canonical_root.join(relative.to_path_buf());
    match fs::metadata(&full) {
        Ok(meta) => {
            let (presence, local_meta) =
                capture_present(&canonical_root, &full, &relative, kind, &meta, scan)?;
            Ok(TrackedPath::new(relative, kind, presence, local_meta))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(TrackedPath::new(relative, kind, PathPresence::Absent, None))
        }
        Err(source) => Err(InputError::Io {
            path: relative,
            source,
        }),
    }
}

/// Revalidates `recorded` against `checkout_root`, returning whether it is
/// unchanged, changed (with a privacy-safe reason), or escaped via symlink.
pub(crate) fn revalidate_path(
    canonical_root: &Path,
    recorded: &TrackedPath,
    mode: ValidationMode,
) -> PathValidation {
    if check_symlink_containment(canonical_root, recorded.path()).is_err() {
        return PathValidation::SymlinkEscape;
    }
    let full = canonical_root.join(recorded.path().to_path_buf());
    match recorded.presence() {
        PathPresence::Absent => match fs::symlink_metadata(&full) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => PathValidation::Unchanged,
            Ok(_) => PathValidation::Changed("previously absent path now exists"),
            Err(_) => PathValidation::Changed("absent path could not be inspected"),
        },
        PathPresence::Present {
            content_digest,
            mode: recorded_mode,
            size: recorded_size,
        } => {
            let Ok(meta) = fs::metadata(&full) else {
                return PathValidation::Changed("recorded path is now absent or unreadable");
            };
            if mode == ValidationMode::SettledStatAccelerated
                && recorded.kind() == PathKind::File
                && let Some(local) = recorded.local_meta()
                && local.settle().can_reuse()
                && stat_of(&meta) == local.stat()
            {
                return PathValidation::Unchanged;
            }
            let Ok((current_presence, _)) = capture_present(
                canonical_root,
                &full,
                recorded.path(),
                recorded.kind(),
                &meta,
                None,
            ) else {
                return PathValidation::Changed("recorded path could not be re-read");
            };
            match current_presence {
                PathPresence::Present {
                    content_digest: cur_digest,
                    mode: cur_mode,
                    size: cur_size,
                } => {
                    if cur_digest != content_digest {
                        PathValidation::Changed("content digest changed")
                    } else if cur_size != recorded_size {
                        PathValidation::Changed("file size changed")
                    } else if cur_mode != recorded_mode {
                        PathValidation::Changed("file mode changed")
                    } else {
                        PathValidation::Unchanged
                    }
                }
                PathPresence::Absent => PathValidation::Changed("recorded path is now absent"),
            }
        }
    }
}

fn capture_present(
    canonical_root: &Path,
    full: &Path,
    relative: &RelativePath,
    kind: PathKind,
    meta: &Metadata,
    scan: Option<&Scan>,
) -> Result<(PathPresence, Option<LocalFileMeta>), InputError> {
    let stat = stat_of(meta);
    let settle = match (kind, scan) {
        (PathKind::File, Some(scan)) => scan.settle(stat),
        _ => Settle::Unsettled,
    };
    let (digest, size, mode) = match kind {
        PathKind::File => {
            if !meta.is_file() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let file = File::open(full).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            let digest = digest_reader(file).map_err(|source| InputError::Io {
                path: relative.clone(),
                source,
            })?;
            (digest, meta.len(), mode_of(meta))
        }
        PathKind::Metadata => {
            let mut framer = Framer::new(METADATA_DOMAIN);
            framer
                .number("size", meta.len())
                .number("mode", u64::from(mode_of(meta)))
                .number("is_dir", u64::from(meta.is_dir()));
            (framer.finish(), meta.len(), mode_of(meta))
        }
        PathKind::Listing => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let digest = hash_listing(canonical_root, full, relative)?;
            (digest, 0, mode_of(meta))
        }
        PathKind::Tree => {
            if !meta.is_dir() {
                return Err(InputError::UnsupportedFileType {
                    path: relative.clone(),
                    kind,
                });
            }
            let digest = hash_tree(canonical_root, full, relative)?;
            (digest, 0, mode_of(meta))
        }
    };
    Ok((
        PathPresence::Present {
            content_digest: digest,
            mode,
            size,
        },
        Some(LocalFileMeta::new(stat, settle)),
    ))
}

fn check_symlink_containment(
    canonical_root: &Path,
    relative: &RelativePath,
) -> Result<(), InputError> {
    let mut current = canonical_root.to_path_buf();
    for segment in relative.as_str().split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let inside = fs::canonicalize(&current)
                    .is_ok_and(|target| target.starts_with(canonical_root));
                if !inside {
                    return Err(InputError::SymlinkEscape {
                        path: relative.clone(),
                    });
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(InputError::Io {
                    path: relative.clone(),
                    source,
                });
            }
        }
    }
    Ok(())
}

fn hash_listing(
    canonical_root: &Path,
    dir: &Path,
    relative: &RelativePath,
) -> Result<InputDigest, InputError> {
    let mut entries: BTreeSet<Vec<Vec<u8>>> = BTreeSet::new();
    collect_listing_level(canonical_root, dir, relative, None, &mut entries)?;
    let mut framer = Framer::new(LISTING_DOMAIN);
    framer.number("count", entries.len() as u64);
    for segments in entries {
        framer.number("segment_count", segments.len() as u64);
        for seg in segments {
            framer.bytes("segment", &seg);
        }
    }
    Ok(framer.finish())
}

fn collect_listing_level(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    parent_name: Option<&[u8]>,
    out: &mut BTreeSet<Vec<Vec<u8>>>,
) -> Result<(), InputError> {
    let read_dir = fs::read_dir(dir).map_err(|source| InputError::Io {
        path: base_rel.clone(),
        source,
    })?;
    for entry in read_dir {
        let entry = entry.map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        let raw_name = entry.file_name().as_encoded_bytes().to_vec();
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            let inside = fs::canonicalize(&entry_path)
                .is_ok_and(|target| target.starts_with(canonical_root));
            if !inside {
                return Err(InputError::SymlinkEscape {
                    path: base_rel.clone(),
                });
            }
        }
        let key = match parent_name {
            None => vec![raw_name.clone()],
            Some(parent) => vec![parent.to_vec(), raw_name.clone()],
        };
        out.insert(key);
        if parent_name.is_none() && entry_path.is_dir() {
            collect_listing_level(canonical_root, &entry_path, base_rel, Some(&raw_name), out)?;
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum TreeEntry {
    Dir {
        segments: Vec<Vec<u8>>,
        mode: u32,
    },
    File {
        segments: Vec<Vec<u8>>,
        digest: InputDigest,
        mode: u32,
    },
}

fn hash_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
) -> Result<InputDigest, InputError> {
    let mut entries: Vec<TreeEntry> = Vec::new();
    collect_tree(canonical_root, dir, base_rel, &[], &mut entries)?;
    entries.sort();
    let mut framer = Framer::new(TREE_DOMAIN);
    framer.number("count", entries.len() as u64);
    for entry in entries {
        match entry {
            TreeEntry::Dir { segments, mode } => {
                framer
                    .text("entry_kind", "dir")
                    .number("segment_count", segments.len() as u64);
                for seg in segments {
                    framer.bytes("segment", &seg);
                }
                framer.number("mode", u64::from(mode));
            }
            TreeEntry::File {
                segments,
                digest,
                mode,
            } => {
                framer
                    .text("entry_kind", "file")
                    .number("segment_count", segments.len() as u64);
                for seg in segments {
                    framer.bytes("segment", &seg);
                }
                framer
                    .digest("digest", digest)
                    .number("mode", u64::from(mode));
            }
        }
    }
    Ok(framer.finish())
}

fn collect_tree(
    canonical_root: &Path,
    dir: &Path,
    base_rel: &RelativePath,
    prefix: &[Vec<u8>],
    out: &mut Vec<TreeEntry>,
) -> Result<(), InputError> {
    let read_dir = fs::read_dir(dir).map_err(|source| InputError::Io {
        path: base_rel.clone(),
        source,
    })?;
    for entry in read_dir {
        let entry = entry.map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        let raw_name = entry.file_name().as_encoded_bytes().to_vec();
        let entry_path = entry.path();
        let sym_meta = fs::symlink_metadata(&entry_path).map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        if sym_meta.file_type().is_symlink() {
            let inside = fs::canonicalize(&entry_path)
                .is_ok_and(|target| target.starts_with(canonical_root));
            if !inside {
                return Err(InputError::SymlinkEscape {
                    path: base_rel.clone(),
                });
            }
        }
        let mut segments = prefix.to_vec();
        segments.push(raw_name);
        let meta = fs::metadata(&entry_path).map_err(|source| InputError::Io {
            path: base_rel.clone(),
            source,
        })?;
        if meta.is_dir() {
            out.push(TreeEntry::Dir {
                segments: segments.clone(),
                mode: mode_of(&meta),
            });
            collect_tree(canonical_root, &entry_path, base_rel, &segments, out)?;
        } else if meta.is_file() {
            let file = File::open(&entry_path).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            let digest = digest_reader(file).map_err(|source| InputError::Io {
                path: base_rel.clone(),
                source,
            })?;
            out.push(TreeEntry::File {
                segments,
                digest,
                mode: mode_of(&meta),
            });
        } else {
            return Err(InputError::UnsupportedFileType {
                path: base_rel.clone(),
                kind: PathKind::Tree,
            });
        }
    }
    Ok(())
}
