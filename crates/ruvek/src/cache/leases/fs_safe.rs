// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Defensive path containment, symlink rejection, and directory/object identity pinning.
//!
//! Every managed root and entry path is validated component-by-component without
//! following symlinks. On Unix, directory and object `(dev, ino)` identities are
//! pinned and re-verified before each lock acquisition or mutation; across all
//! platforms, leased directories are additionally bound by a non-reusable
//! private marker file so inode reuse or directory recreation/swaps are
//! detected deterministically.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};

use super::error::LeaseError;

pub(crate) const LEASE_MARKER_NAME: &str = ".ruvek-lease-marker";

#[cfg(unix)]
mod platform_flags {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
        )
    ))]
    const O_NOFOLLOW: Option<i32> = Some(0o400_000);

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    const O_NOFOLLOW: Option<i32> = Some(0o100_000);

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    const O_NOFOLLOW: Option<i32> = Some(0x0100);

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "m68k",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    const O_NOFOLLOW: Option<i32> = None;

    pub(super) fn apply_nofollow(options: &mut OpenOptions) {
        if let Some(flag) = O_NOFOLLOW {
            options.custom_flags(flag);
        }
    }
}

#[cfg(not(unix))]
mod platform_flags {
    use std::fs::OpenOptions;

    pub(super) fn apply_nofollow(_options: &mut OpenOptions) {}
}

/// Platform-specific identity for pinning a validated directory across steps.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirIdentity;

/// Platform-specific filesystem metadata identity for a managed object.
///
/// On Unix this pairs `(dev, ino, is_dir)`; on all platforms this is combined
/// with a non-reusable ownership marker token inside the directory so inode
/// reuse (e.g. Linux ext4/tmpfs) and platforms without inode numbers (Windows)
/// cannot confuse a recreated or swapped directory with the original object.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObjectIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) is_dir: bool,
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObjectIdentity {
    pub(crate) is_dir: bool,
}

/// A validated real directory pinned to its platform identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedDir {
    pub(crate) path: PathBuf,
    pub(crate) id: DirIdentity,
}

/// Validates that `path` is an existing real directory with no `..` components
/// and no symlink along any prefix or leaf component.
pub(crate) fn validate_existing_dir(path: &Path) -> Result<ValidatedDir, LeaseError> {
    if path.as_os_str().is_empty() {
        return Err(LeaseError::path_escape(path, "root path cannot be empty"));
    }
    let mut normalized = PathBuf::new();
    let mut saw_any = false;
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(LeaseError::path_escape(
                    path,
                    "parent directory traversal ('..') is forbidden",
                ));
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {
                normalized.push(component.as_os_str());
                saw_any = true;
            }
            Component::Normal(part) => {
                // On Windows verbatim paths (`\\?\...`), `..` or embedded
                // separators can appear inside `Component::Normal`.
                if part == ".."
                    || part
                        .to_str()
                        .is_some_and(|s| s.contains('/') || s.contains('\\'))
                {
                    return Err(LeaseError::path_escape(
                        path,
                        "parent directory traversal ('..') or raw separator is forbidden",
                    ));
                }
                normalized.push(part);
                saw_any = true;
                let meta = fs::symlink_metadata(&normalized).map_err(|error| {
                    if error.kind() == io::ErrorKind::NotFound {
                        LeaseError::path_escape(&normalized, "directory component does not exist")
                    } else {
                        LeaseError::io("inspect directory component", error)
                    }
                })?;
                if meta.file_type().is_symlink() {
                    return Err(LeaseError::path_escape(
                        &normalized,
                        "symlink component is forbidden",
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(LeaseError::path_escape(
                        &normalized,
                        "path component is not a directory",
                    ));
                }
            }
        }
    }
    if !saw_any {
        return Err(LeaseError::path_escape(
            path,
            "root path has no concrete directory component",
        ));
    }
    let meta = fs::symlink_metadata(&normalized)
        .map_err(|error| LeaseError::io("inspect validated directory", error))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(LeaseError::path_escape(
            &normalized,
            "target is not a real directory",
        ));
    }
    Ok(ValidatedDir {
        path: normalized,
        id: identity_from_meta(&meta),
    })
}

/// Re-verifies that `dir` is still a symlink-free real directory with the same
/// pinned identity.
pub(crate) fn verify_dir_identity(dir: &ValidatedDir) -> Result<(), LeaseError> {
    let current = validate_existing_dir(&dir.path)?;
    if current.id != dir.id {
        return Err(LeaseError::path_escape(
            &dir.path,
            "directory identity changed concurrently",
        ));
    }
    Ok(())
}

/// Ensures `parent/child_name` exists as a real non-symlink directory and
/// returns its pinned [`ValidatedDir`].
pub(crate) fn ensure_real_subdir(
    parent: &ValidatedDir,
    child_name: &str,
) -> Result<ValidatedDir, LeaseError> {
    verify_dir_identity(parent)?;
    let path = parent.path.join(child_name);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(LeaseError::path_escape(
                    &path,
                    "expected real subdirectory, found symlink or non-directory",
                ));
            }
            Ok(ValidatedDir {
                path,
                id: identity_from_meta(&meta),
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&path).map_err(|err| LeaseError::io("create subdirectory", err))?;
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| LeaseError::io("inspect created subdirectory", err))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(LeaseError::path_escape(
                    &path,
                    "created subdirectory was replaced by symlink or non-directory",
                ));
            }
            Ok(ValidatedDir {
                path,
                id: identity_from_meta(&meta),
            })
        }
        Err(error) => Err(LeaseError::io("inspect subdirectory", error)),
    }
}

/// Validates that `relative` stays strictly within `root` without traversing
/// any symlink. If `allow_missing_leaf` is `true`, non-existent trailing
/// components are permitted while every existing ancestor must be a real
/// directory.
pub(crate) fn resolve_contained_path(
    root: &ValidatedDir,
    relative: &Path,
    allow_missing_leaf: bool,
) -> Result<PathBuf, LeaseError> {
    verify_dir_identity(root)?;
    let mut current = root.path.clone();
    let mut saw_normal = false;
    let components: Vec<Component<'_>> = relative.components().collect();
    for (idx, component) in components.iter().enumerate() {
        match component {
            Component::Normal(part) => {
                saw_normal = true;
                current.push(part);
                let is_leaf = idx + 1 == components.len();
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(LeaseError::path_escape(
                                &current,
                                "entry path traverses or targets a symlink",
                            ));
                        }
                        if !is_leaf && !meta.file_type().is_dir() {
                            return Err(LeaseError::path_escape(
                                &current,
                                "intermediate entry path component is not a directory",
                            ));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if !allow_missing_leaf {
                            return Err(LeaseError::io("inspect entry path", error));
                        }
                    }
                    Err(error) => return Err(LeaseError::io("inspect entry path", error)),
                }
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(LeaseError::path_escape(
                    relative,
                    "entry path must be a normalized relative path inside root",
                ));
            }
        }
    }
    if !saw_normal || !current.starts_with(&root.path) {
        return Err(LeaseError::path_escape(
            relative,
            "entry path does not stay within root",
        ));
    }
    Ok(current)
}

/// Inspects the persistent identity of a path without following symlinks.
/// Returns `Ok(None)` when the path does not exist.
pub(crate) fn inspect_object_identity(path: &Path) -> Result<Option<ObjectIdentity>, LeaseError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LeaseError::path_escape(path, "object path is a symlink"));
            }
            Ok(Some(object_identity_from_meta(&meta)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LeaseError::io("inspect object identity", error)),
    }
}

/// Returns `true` when relative paths `a` and `b` are equal, have an
/// ancestor/descendant relationship, or alias the same filesystem object under
/// `root` (including case-insensitive aliases on macOS/Windows and same
/// `(dev, ino)` identities on Unix).
pub(crate) fn paths_overlap_or_alias(root: &Path, a: &Path, b: &Path) -> Result<bool, LeaseError> {
    if a == b || a.starts_with(b) || b.starts_with(a) {
        return Ok(true);
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let a_fold = fold_relative_path(a);
        let b_fold = fold_relative_path(b);
        if a_fold == b_fold || a_fold.starts_with(&b_fold) || b_fold.starts_with(&a_fold) {
            return Ok(true);
        }
    }

    #[cfg(unix)]
    {
        let (a_ids, a_complete) = collect_prefix_identities(root, a)?;
        let (b_ids, b_complete) = collect_prefix_identities(root, b)?;
        if a_complete
            && let Some(a_leaf) = a_ids.last()
            && b_ids.contains(a_leaf)
        {
            return Ok(true);
        }
        if b_complete
            && let Some(b_leaf) = b_ids.last()
            && a_ids.contains(b_leaf)
        {
            return Ok(true);
        }
    }

    #[cfg(not(unix))]
    let _ = root;

    Ok(false)
}

/// Returns `true` when `ancestor` strictly encloses `descendant` on disk or by
/// relative path (including case-insensitive prefixes on macOS/Windows and
/// directory prefix identities on Unix), meaning removing `ancestor` would also
/// remove `descendant`.
pub(crate) fn entry_strictly_encloses(
    root: &Path,
    ancestor: &Path,
    descendant: &Path,
) -> Result<bool, LeaseError> {
    if descendant != ancestor && descendant.starts_with(ancestor) {
        return Ok(true);
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let a_fold = fold_relative_path(ancestor);
        let d_fold = fold_relative_path(descendant);
        if d_fold != a_fold && d_fold.starts_with(&a_fold) {
            return Ok(true);
        }
    }

    #[cfg(unix)]
    {
        let (a_ids, a_complete) = collect_prefix_identities(root, ancestor)?;
        let (d_ids, _) = collect_prefix_identities(root, descendant)?;
        if a_complete
            && d_ids.len() > a_ids.len()
            && let Some(a_leaf) = a_ids.last()
            && d_ids[..d_ids.len() - 1].contains(a_leaf)
        {
            return Ok(true);
        }
    }

    #[cfg(not(unix))]
    let _ = root;

    Ok(false)
}

/// Returns `true` when two distinct relative entry paths refer to the exact
/// same target location (case-folded path equality on macOS/Windows or
/// identical leaf `(dev, ino)` on Unix).
pub(crate) fn entry_same_target_alias(root: &Path, a: &Path, b: &Path) -> Result<bool, LeaseError> {
    if a == b {
        return Ok(false);
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if fold_relative_path(a) == fold_relative_path(b) {
            return Ok(true);
        }
    }

    #[cfg(unix)]
    {
        let (a_ids, a_complete) = collect_prefix_identities(root, a)?;
        let (b_ids, b_complete) = collect_prefix_identities(root, b)?;
        if a_complete
            && b_complete
            && let (Some(a_leaf), Some(b_leaf)) = (a_ids.last(), b_ids.last())
            && a_leaf == b_leaf
        {
            return Ok(true);
        }
    }

    #[cfg(not(unix))]
    let _ = root;

    Ok(false)
}

/// Computes the relative subpath of `descendant` inside `ancestor` when
/// `descendant` is strictly inside `ancestor` (including case-folded prefixes
/// on macOS/Windows).
pub(crate) fn relative_subpath_for_exclusion(
    ancestor: &Path,
    descendant: &Path,
) -> Option<PathBuf> {
    if descendant != ancestor
        && let Ok(rel) = descendant.strip_prefix(ancestor)
        && !rel.as_os_str().is_empty()
    {
        return Some(rel.to_path_buf());
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let a_fold = fold_relative_path(ancestor);
        let d_fold = fold_relative_path(descendant);
        if d_fold != a_fold && d_fold.starts_with(&a_fold) {
            let skip_count = ancestor.components().count();
            let mut rel = PathBuf::new();
            for comp in descendant.components().skip(skip_count) {
                rel.push(comp.as_os_str());
            }
            if !rel.as_os_str().is_empty() {
                return Some(rel);
            }
        }
    }

    None
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn fold_relative_path(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            folded.push(part.to_string_lossy().to_lowercase());
        }
    }
    folded
}

#[cfg(unix)]
fn collect_prefix_identities(
    root: &Path,
    rel: &Path,
) -> Result<(Vec<(u64, u64)>, bool), LeaseError> {
    use std::os::unix::fs::MetadataExt;

    let mut ids = Vec::new();
    let mut current = root.to_path_buf();
    for component in rel.components() {
        if let Component::Normal(part) = component {
            current.push(part);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(LeaseError::path_escape(
                            &current,
                            "path component is a symlink",
                        ));
                    }
                    ids.push((meta.dev(), meta.ino()));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((ids, false)),
                Err(error) => return Err(LeaseError::io("inspect prefix identity", error)),
            }
        }
    }
    let complete = !ids.is_empty();
    Ok((ids, complete))
}

/// Opens or atomically creates a single-link regular lockfile inside `dir`
/// without following symlinks.
pub(crate) fn open_or_create_lock_nofollow(
    dir: &ValidatedDir,
    name: &str,
) -> Result<File, LeaseError> {
    verify_dir_identity(dir)?;
    let path = dir.path.join(name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(LeaseError::path_escape(
                &path,
                "lockfile is a symlink or not a regular file",
            ));
        }
        Ok(_) => return open_existing_lock_nofollow(&path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(LeaseError::io("inspect lockfile", error)),
    }

    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    apply_lock_options(&mut options);
    match options.open(&path) {
        Ok(file) => {
            verify_single_link(&path, &file)?;
            Ok(file)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            open_existing_lock_nofollow(&path)
        }
        Err(error) => Err(LeaseError::io("create lockfile", error)),
    }
}

fn open_existing_lock_nofollow(path: &Path) -> Result<File, LeaseError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| LeaseError::io("inspect existing lockfile", error))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(LeaseError::path_escape(
            path,
            "lockfile is a symlink or not a regular file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(not(unix))]
    options.write(true);
    apply_lock_options(&mut options);
    let file = options
        .open(path)
        .map_err(|error| LeaseError::io("open lockfile", error))?;
    verify_single_link(path, &file)?;
    Ok(file)
}

fn apply_lock_options(options: &mut OpenOptions) {
    platform_flags::apply_nofollow(options);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
}

/// Creates a brand-new regular file without following symlinks.
pub(crate) fn create_new_file_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    platform_flags::apply_nofollow(&mut options);
    let file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "created handle is not a regular file",
        ));
    }
    Ok(file)
}

/// Reads a single-link regular file without following symlinks.
pub(crate) fn read_regular_file_nofollow(path: &Path) -> Result<String, LeaseError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| LeaseError::io("inspect regular file", error))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(LeaseError::path_escape(
            path,
            "expected regular file, found symlink or non-file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    platform_flags::apply_nofollow(&mut options);
    let mut file = options
        .open(path)
        .map_err(|error| LeaseError::io("open regular file", error))?;
    verify_single_link(path, &file)?;
    let mut buf = String::new();
    io::Read::read_to_string(&mut file, &mut buf)
        .map_err(|error| LeaseError::io("read regular file", error))?;
    Ok(buf)
}

/// Verifies that an opened handle is a regular file with a single hard link
/// on Unix so locking or reading cannot reach an external file through a hard
/// link.
pub(crate) fn verify_single_link(path: &Path, file: &File) -> Result<(), LeaseError> {
    let meta = file
        .metadata()
        .map_err(|error| LeaseError::io("inspect file handle", error))?;
    #[cfg(unix)]
    let links = std::os::unix::fs::MetadataExt::nlink(&meta);
    #[cfg(not(unix))]
    let links = 1;
    if meta.is_file() && links == 1 {
        Ok(())
    } else {
        Err(LeaseError::path_escape(
            path,
            "file is not a single-link regular file",
        ))
    }
}

/// Recursively sums the size of regular files under `path` without following
/// symlinks, excluding the internal lease ownership marker file so reported
/// payload sizes match build artifact contents exactly.
pub(crate) fn measure_tree_bytes(path: &Path) -> io::Result<u64> {
    measure_tree_bytes_excluding(path, &[])
}

/// Recursively sums the size of regular files under `path` without following
/// symlinks, excluding `.ruvek-lease-marker` and any relative subpaths listed
/// in `excluded_rel_subtrees` (such as separately registered descendant lease
/// directories).
pub(crate) fn measure_tree_bytes_excluding(
    path: &Path,
    excluded_rel_subtrees: &[PathBuf],
) -> io::Result<u64> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.file_type().is_file() {
        if path.file_name().and_then(|n| n.to_str()) == Some(LEASE_MARKER_NAME) {
            return Ok(0);
        }
        return Ok(meta.len());
    }
    if !meta.file_type().is_dir() {
        return Ok(0);
    }

    let mut total: u64 = 0;
    let mut stack = vec![(path.to_path_buf(), PathBuf::new())];
    while let Some((dir, rel_dir)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let child_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&file_name)
            } else {
                rel_dir.join(&file_name)
            };
            if is_excluded_rel_subtree(&child_rel, excluded_rel_subtrees) {
                continue;
            }
            let child_path = entry.path();
            let child_meta = fs::symlink_metadata(&child_path)?;
            if child_meta.file_type().is_symlink() {
                continue;
            }
            if child_meta.file_type().is_file() {
                if file_name == LEASE_MARKER_NAME {
                    continue;
                }
                total = total.saturating_add(child_meta.len());
            } else if child_meta.file_type().is_dir() {
                stack.push((child_path, child_rel));
            }
        }
    }
    Ok(total)
}

fn is_excluded_rel_subtree(candidate_rel: &Path, excluded_rel_subtrees: &[PathBuf]) -> bool {
    if excluded_rel_subtrees.is_empty() {
        return false;
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let candidate_folded = fold_relative_path(candidate_rel);

    for excluded in excluded_rel_subtrees {
        if excluded == candidate_rel {
            return true;
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if fold_relative_path(excluded) == candidate_folded {
            return true;
        }
    }
    false
}

/// Returns `true` if any nested subdirectory inside `dir_path` (at depth >= 1)
/// contains its own `.ruvek-lease-marker` entry.
pub(crate) fn has_nested_ownership_marker(dir_path: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Ok(false);
    }

    let mut stack = vec![(dir_path.to_path_buf(), false)];
    while let Some((dir, is_nested)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if is_nested && entry.file_name() == LEASE_MARKER_NAME {
                return Ok(true);
            }
            let child_path = entry.path();
            let child_meta = fs::symlink_metadata(&child_path)?;
            if !child_meta.file_type().is_symlink() && child_meta.file_type().is_dir() {
                stack.push((child_path, true));
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn identity_from_meta(meta: &fs::Metadata) -> DirIdentity {
    use std::os::unix::fs::MetadataExt;
    DirIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn identity_from_meta(_meta: &fs::Metadata) -> DirIdentity {
    DirIdentity
}

#[cfg(unix)]
fn object_identity_from_meta(meta: &fs::Metadata) -> ObjectIdentity {
    use std::os::unix::fs::MetadataExt;
    ObjectIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        is_dir: meta.file_type().is_dir(),
    }
}

#[cfg(not(unix))]
fn object_identity_from_meta(meta: &fs::Metadata) -> ObjectIdentity {
    ObjectIdentity {
        is_dir: meta.file_type().is_dir(),
    }
}
