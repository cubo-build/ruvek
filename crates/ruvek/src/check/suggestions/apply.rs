// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Source authorization, byte-range replacement, unified diff rendering, and atomic swap.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use super::sha256;
use super::{ByteReplacement, SuggestionError};
use crate::check::tools::normalize_path_with_roots;

const CONTEXT_LINES: usize = 3;

/// Returns `true` when `path` is a configuration, manifest, or non-Rust file
/// excluded from source suggestion edits.
pub(super) fn is_excluded_config_path(path: &Path) -> bool {
    let is_rs = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext == "rs");
    if !is_rs {
        return true;
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return true;
    };
    matches!(
        name,
        "Cargo.toml"
            | "Cargo.lock"
            | "ruvek.toml"
            | "clippy.toml"
            | ".clippy.toml"
            | "rustfmt.toml"
            | ".rustfmt.toml"
            | "rust-toolchain.toml"
            | "rust-toolchain"
    )
}

/// Authorize a suggestion target path under `root`, rejecting config repairs,
/// directory escapes, and symbolic links anywhere along the relative path.
pub(super) fn authorize_source_path(
    root: &Path,
    raw_path: &str,
) -> Result<(PathBuf, PathBuf), SuggestionError> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(SuggestionError::UnauthorizedSource {
            path: PathBuf::from(raw_path),
            reason: "empty or invalid source path".to_owned(),
        });
    }

    let canonical_root = fs::canonicalize(root).map_err(|error| SuggestionError::Io {
        path: Some(root.to_path_buf()),
        message: format!("could not resolve workspace root: {error}"),
    })?;

    let normalized = normalize_path_with_roots(raw_path, &[canonical_root.as_path()], root);
    if normalized.is_absolute()
        || normalized.has_root()
        || normalized == Path::new(".")
        || normalized.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(SuggestionError::UnauthorizedSource {
            path: normalized,
            reason: "source path escapes authorized workspace root".to_owned(),
        });
    }

    if is_excluded_config_path(&normalized) {
        return Err(SuggestionError::UnsupportedConfigRepair { path: normalized });
    }

    let mut current = canonical_root.clone();
    for component in normalized.components() {
        let Component::Normal(part) = component else {
            return Err(SuggestionError::UnauthorizedSource {
                path: normalized,
                reason: "source path contains disallowed path component".to_owned(),
            });
        };
        current.push(part);
        let meta = fs::symlink_metadata(&current).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                SuggestionError::UnauthorizedSource {
                    path: normalized.clone(),
                    reason: format!("authorized source does not exist: {error}"),
                }
            } else {
                SuggestionError::Io {
                    path: Some(normalized.clone()),
                    message: format!("could not inspect source path: {error}"),
                }
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SuggestionError::UnauthorizedSource {
                path: normalized,
                reason: "symbolic links are not authorized for suggestion edits".to_owned(),
            });
        }
    }

    let final_meta = fs::symlink_metadata(&current).map_err(|error| SuggestionError::Io {
        path: Some(normalized.clone()),
        message: format!("could not inspect target file: {error}"),
    })?;
    if !final_meta.file_type().is_file() {
        return Err(SuggestionError::UnauthorizedSource {
            path: normalized,
            reason: "target is not a regular file".to_owned(),
        });
    }

    let canonical_target = fs::canonicalize(&current).map_err(|error| SuggestionError::Io {
        path: Some(normalized.clone()),
        message: format!("could not canonicalize target file: {error}"),
    })?;
    if canonical_target.strip_prefix(&canonical_root).ok() != Some(normalized.as_path()) {
        return Err(SuggestionError::UnauthorizedSource {
            path: normalized,
            reason: "canonical target path does not match authorized workspace path".to_owned(),
        });
    }

    Ok((normalized, canonical_target))
}

/// Validate and sort byte replacements against `source`, rejecting empty sets,
/// reversed or out-of-bounds ranges, non-UTF-8 boundaries, and overlapping ranges.
pub(super) fn validate_and_sort_replacements(
    source: &str,
    mut replacements: Vec<ByteReplacement>,
    path: &Path,
) -> Result<Vec<ByteReplacement>, SuggestionError> {
    if replacements.is_empty() {
        return Err(SuggestionError::ConflictingRanges {
            path: path.to_path_buf(),
            reason: "suggestion contains no byte replacements".to_owned(),
        });
    }

    for item in &replacements {
        if item.byte_start > item.byte_end {
            return Err(SuggestionError::ConflictingRanges {
                path: path.to_path_buf(),
                reason: format!("reversed byte range {}..{}", item.byte_start, item.byte_end),
            });
        }
        if item.byte_end > source.len() {
            return Err(SuggestionError::ConflictingRanges {
                path: path.to_path_buf(),
                reason: format!(
                    "byte range {}..{} exceeds source length {}",
                    item.byte_start,
                    item.byte_end,
                    source.len()
                ),
            });
        }
        if !source.is_char_boundary(item.byte_start) || !source.is_char_boundary(item.byte_end) {
            return Err(SuggestionError::ConflictingRanges {
                path: path.to_path_buf(),
                reason: format!(
                    "byte range {}..{} does not align to UTF-8 character boundaries",
                    item.byte_start, item.byte_end
                ),
            });
        }
    }

    replacements.sort_by_key(|item| (item.byte_start, item.byte_end));

    for pair in replacements.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        if next.byte_start < prev.byte_end {
            return Err(SuggestionError::ConflictingRanges {
                path: path.to_path_buf(),
                reason: format!(
                    "overlapping byte ranges {}..{} and {}..{}",
                    prev.byte_start, prev.byte_end, next.byte_start, next.byte_end
                ),
            });
        }
        if prev.byte_start == prev.byte_end
            && next.byte_start == next.byte_end
            && prev.byte_start == next.byte_start
        {
            return Err(SuggestionError::ConflictingRanges {
                path: path.to_path_buf(),
                reason: format!(
                    "conflicting zero-width insertions at byte offset {}",
                    prev.byte_start
                ),
            });
        }
    }

    Ok(replacements)
}

/// Apply already-validated, sorted non-overlapping byte replacements to `source`.
pub(super) fn apply_replacements(
    source: &str,
    replacements: &[ByteReplacement],
    path: &Path,
) -> Result<Vec<u8>, SuggestionError> {
    let validated = validate_and_sort_replacements(source, replacements.to_vec(), path)?;
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for item in &validated {
        output.push_str(&source[cursor..item.byte_start]);
        output.push_str(&item.replacement);
        cursor = item.byte_end;
    }
    output.push_str(&source[cursor..]);
    Ok(output.into_bytes())
}

/// Render a deterministic unified diff between `original` and `proposed`.
pub(super) fn render_unified_diff(path: &Path, original: &str, proposed: &str) -> String {
    let display = path.to_string_lossy().replace('\\', "/");
    let old_lines: Vec<&str> = original.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = proposed.split_inclusive('\n').collect();

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_change_end = old_lines.len() - suffix;
    let new_change_end = new_lines.len() - suffix;

    let mut diff = String::new();
    let _ = writeln!(diff, "--- a/{display}");
    let _ = writeln!(diff, "+++ b/{display}");

    if prefix == old_change_end && prefix == new_change_end {
        return diff;
    }

    let ctx_start = prefix.saturating_sub(CONTEXT_LINES);
    let old_end = (old_change_end + CONTEXT_LINES).min(old_lines.len());
    let new_end = (new_change_end + CONTEXT_LINES).min(new_lines.len());

    let old_count = old_end - ctx_start;
    let new_count = new_end - ctx_start;
    let old_start = if old_count == 0 { 0 } else { ctx_start + 1 };
    let new_start = if new_count == 0 { 0 } else { ctx_start + 1 };
    let _ = writeln!(
        diff,
        "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
    );

    for line in &old_lines[ctx_start..prefix] {
        push_diff_line(&mut diff, ' ', line);
    }
    for line in &old_lines[prefix..old_change_end] {
        push_diff_line(&mut diff, '-', line);
    }
    for line in &new_lines[prefix..new_change_end] {
        push_diff_line(&mut diff, '+', line);
    }
    for line in &old_lines[old_change_end..old_end] {
        push_diff_line(&mut diff, ' ', line);
    }

    diff
}

fn push_diff_line(buf: &mut String, marker: char, line: &str) {
    buf.push(marker);
    buf.push_str(line);
    if !line.ends_with('\n') {
        buf.push('\n');
        buf.push_str("\\ No newline at end of file\n");
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn fingerprint_from_metadata(
    meta: &fs::Metadata,
    rel_path: &Path,
) -> Result<FileFingerprint, SuggestionError> {
    let modified = meta.modified().map_err(|error| SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message: format!("could not read target modification time: {error}"),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(FileFingerprint {
            len: meta.len(),
            modified,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(FileFingerprint {
            len: meta.len(),
            modified,
        })
    }
}

fn open_regular_no_follow(target_abs: &Path, rel_path: &Path) -> Result<File, SuggestionError> {
    let lstat = fs::symlink_metadata(target_abs).map_err(|error| SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message: format!("could not inspect target file: {error}"),
    })?;
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(SuggestionError::UnauthorizedSource {
            path: rel_path.to_path_buf(),
            reason: "target is no longer an authorized regular file".to_owned(),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW on macOS (0x0100) / Linux (0x20000); use platform constant via cfg.
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(target_os = "linux")]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        opts.custom_flags(O_NOFOLLOW);
    }

    let file = opts.open(target_abs).map_err(|error| SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message: format!("could not open target file: {error}"),
    })?;
    let fstat = file.metadata().map_err(|error| SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message: format!("could not inspect opened target file: {error}"),
    })?;
    if !fstat.file_type().is_file()
        || fingerprint_from_metadata(&fstat, rel_path)?
            != fingerprint_from_metadata(&lstat, rel_path)?
    {
        return Err(SuggestionError::SourceChanged {
            path: rel_path.to_path_buf(),
            expected_sha256: "locked-target".to_owned(),
            actual_sha256: "replaced-during-open".to_owned(),
        });
    }
    Ok(file)
}

fn read_and_verify_digest(
    file: &mut File,
    rel_path: &Path,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
) -> Result<(), SuggestionError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not read target file for verification: {error}"),
        })?;
    let actual_hash = sha256::digest(&bytes);
    if actual_hash == *proposed_sha256 {
        return Err(SuggestionError::AlreadyApplied {
            path: rel_path.to_path_buf(),
            sha256: sha256::to_hex(&actual_hash),
        });
    }
    if actual_hash != *expected_sha256 {
        return Err(SuggestionError::SourceChanged {
            path: rel_path.to_path_buf(),
            expected_sha256: sha256::to_hex(expected_sha256),
            actual_sha256: sha256::to_hex(&actual_hash),
        });
    }
    Ok(())
}

/// Atomically replace `target_abs` with `new_bytes` only if the authorized file remains
/// locked, regular, and byte-identical to `expected_sha256` both before writing the
/// sibling temp file and again immediately before `fs::rename` (failing closed on any doubt).
pub(super) fn atomic_replace_if_unchanged(
    target_abs: &Path,
    rel_path: &Path,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
    new_bytes: &[u8],
) -> Result<(), SuggestionError> {
    atomic_replace_if_unchanged_with_hook(
        target_abs,
        rel_path,
        expected_sha256,
        proposed_sha256,
        new_bytes,
        || {},
    )
}

pub(super) fn atomic_replace_if_unchanged_with_hook(
    target_abs: &Path,
    rel_path: &Path,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
    new_bytes: &[u8],
    after_temp_sync_hook: impl FnOnce(),
) -> Result<(), SuggestionError> {
    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    let parent = target_abs.parent().ok_or_else(|| SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message: "target file has no parent directory".to_owned(),
    })?;

    // Open and acquire a non-blocking exclusive lock on the live target file;
    // refuse immediately if another writer holds the lock.
    let mut locked_target = open_regular_no_follow(target_abs, rel_path)?;
    if let Err(error) = locked_target.try_lock() {
        return Err(SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("refusing swap because target file is busy or lock failed: {error}"),
        });
    }

    let initial_meta = locked_target
        .metadata()
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not read locked target metadata: {error}"),
        })?;
    let initial_fp = fingerprint_from_metadata(&initial_meta, rel_path)?;
    let permissions = initial_meta.permissions();
    read_and_verify_digest(
        &mut locked_target,
        rel_path,
        expected_sha256,
        proposed_sha256,
    )?;

    let (mut tmp_file, tmp_path) = loop {
        let candidate = parent.join(format!(
            ".ruvek-suggest-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (file, candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(SuggestionError::Io {
                    path: Some(candidate),
                    message: format!("could not create temporary swap file: {error}"),
                });
            }
        }
    };

    let mut guard = TempFileGuard::new(tmp_path.clone());
    tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.sync_all())
        .and_then(|()| tmp_file.set_permissions(permissions))
        .map_err(|error| SuggestionError::Io {
            path: Some(tmp_path.clone()),
            message: format!("could not write temporary swap file: {error}"),
        })?;
    drop(tmp_file);

    after_temp_sync_hook();

    // Final pre-rename verification: re-open by path without following symlinks and
    // verify inode/device/size/mtime AND exact content digest still match.
    let mut pre_rename_file = open_regular_no_follow(target_abs, rel_path)?;
    let pre_rename_meta = pre_rename_file
        .metadata()
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not re-inspect target before rename: {error}"),
        })?;
    let pre_rename_fp = fingerprint_from_metadata(&pre_rename_meta, rel_path)?;
    read_and_verify_digest(
        &mut pre_rename_file,
        rel_path,
        expected_sha256,
        proposed_sha256,
    )?;
    if pre_rename_fp != initial_fp {
        return Err(SuggestionError::SourceChanged {
            path: rel_path.to_path_buf(),
            expected_sha256: sha256::to_hex(expected_sha256),
            actual_sha256: "metadata-changed-before-rename".to_owned(),
        });
    }
    drop(pre_rename_file);

    #[cfg(windows)]
    drop(locked_target);

    fs::rename(&tmp_path, target_abs).map_err(|error| SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message: format!("atomic rename failed: {error}"),
    })?;
    guard.disarm();
    Ok(())
}
