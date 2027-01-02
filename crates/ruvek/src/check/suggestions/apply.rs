// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Source authorization, byte-range replacement, unified diff rendering, and atomic swap.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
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

/// Guard for our owned sibling temporary file.
///
/// Only unlinks `path` on [`Drop`] when `owned_fp` matches the current file at `path`
/// (or before any exchange has occurred), so foreign concurrent content is never deleted.
struct TempFileGuard {
    path: PathBuf,
    owned_fp: Option<FileFingerprint>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            owned_fp: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            armed: true,
        }
    }

    fn bind_owned(&mut self, fp: FileFingerprint) {
        self.owned_fp = Some(fp);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if !self.armed {
            return;
        }
        if let Some(expected_fp) = self.owned_fp {
            let matches_owned = fs::symlink_metadata(&self.path).ok().is_some_and(|meta| {
                !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && fingerprint_from_metadata(&meta, &self.path).ok() == Some(expected_fp)
            });
            if !matches_owned {
                return;
            }
        }
        let _ = fs::remove_file(&self.path);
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

impl FileFingerprint {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn same_file_identity(self, other: Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }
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
    file.seek(SeekFrom::Start(0))
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not seek target file for verification: {error}"),
        })?;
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

/// Atomically exchange two paths in the same directory so the displaced target inode
/// can be verified post-commit and rolled back if a concurrent rename occurred.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn atomic_exchange_paths(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::{CString, c_char, c_int};
    use std::os::unix::ffi::OsStrExt;

    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let to_c = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;

    #[cfg(target_os = "macos")]
    let rc = {
        const RENAME_SWAP: u32 = 0x0000_0002;
        unsafe extern "C" {
            fn renamex_np(from: *const c_char, to: *const c_char, flags: u32) -> c_int;
        }
        // SAFETY: `from_c` and `to_c` are valid NUL-terminated C strings for the call duration.
        unsafe { renamex_np(from_c.as_ptr(), to_c.as_ptr(), RENAME_SWAP) }
    };

    #[cfg(target_os = "linux")]
    let rc = {
        const AT_FDCWD: c_int = -100;
        const RENAME_EXCHANGE: u32 = 2;
        unsafe extern "C" {
            fn renameat2(
                olddirfd: c_int,
                oldpath: *const c_char,
                newdirfd: c_int,
                newpath: *const c_char,
                flags: u32,
            ) -> c_int;
        }
        // SAFETY: `from_c` and `to_c` are valid NUL-terminated C strings for the call duration.
        unsafe {
            renameat2(
                AT_FDCWD,
                from_c.as_ptr(),
                AT_FDCWD,
                to_c.as_ptr(),
                RENAME_EXCHANGE,
            )
        }
    };

    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) struct SwapTarget<'a> {
    pub(super) target_abs: &'a Path,
    pub(super) rel_path: &'a Path,
    pub(super) expected_sha256: &'a [u8; 32],
    pub(super) proposed_sha256: &'a [u8; 32],
}

pub(super) struct SwapHooks<AfterSync, BeforeCommit, BeforeRollback> {
    pub(super) after_temp_sync: AfterSync,
    pub(super) before_commit: BeforeCommit,
    pub(super) before_rollback: BeforeRollback,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) struct CommitExchangeHooks<AfterCommitSwap, BeforeRollback, BeforeRollbackSwap> {
    pub(super) after_commit_swap: AfterCommitSwap,
    pub(super) before_rollback: BeforeRollback,
    pub(super) before_rollback_swap: BeforeRollbackSwap,
}

struct PreparedSwap {
    _locked_target: File,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    initial_fp: FileFingerprint,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    tmp_path: PathBuf,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    proposed_fp: FileFingerprint,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    guard: TempFileGuard,
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    _guard: TempFileGuard,
}

pub(super) fn refuse_unsupported_atomic_exchange(
    rel_path: &Path,
    cause: Option<&io::Error>,
) -> SuggestionError {
    let message = match cause {
        Some(error) => format!(
            "refusing atomic swap on filesystem or platform without verified atomic exchange support: {error}"
        ),
        None => {
            "refusing atomic swap on platform without verified atomic exchange support".to_owned()
        }
    };
    SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message,
    }
}

/// Atomically replace `target_abs` with `new_bytes` only if the authorized file remains
/// locked, regular, and byte-identical to `expected_sha256` through commit, preserving
/// concurrent edits and atomic renames (failing closed on platforms without verified
/// atomic exchange support).
pub(super) fn atomic_replace_if_unchanged(
    target_abs: &Path,
    rel_path: &Path,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
    new_bytes: &[u8],
) -> Result<(), SuggestionError> {
    let target = SwapTarget {
        target_abs,
        rel_path,
        expected_sha256,
        proposed_sha256,
    };
    let hooks = SwapHooks {
        after_temp_sync: || {},
        before_commit: || {},
        before_rollback: || {},
    };
    atomic_replace_if_unchanged_with_hooks(&target, new_bytes, hooks)
}

pub(super) fn atomic_replace_if_unchanged_with_hooks<A, B, C>(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    hooks: SwapHooks<A, B, C>,
) -> Result<(), SuggestionError>
where
    A: FnOnce(),
    B: FnOnce(),
    C: FnOnce(),
{
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let SwapHooks {
            after_temp_sync,
            before_commit,
            before_rollback,
        } = hooks;
        atomic_replace_with_exchange(
            target,
            new_bytes,
            after_temp_sync,
            before_commit,
            CommitExchangeHooks {
                after_commit_swap: || {},
                before_rollback,
                before_rollback_swap: || {},
            },
            atomic_exchange_paths,
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let SwapHooks {
            after_temp_sync,
            before_commit,
            before_rollback,
        } = hooks;
        let prepared = prepare_locked_swap(target, new_bytes, after_temp_sync, before_commit)?;
        let _ = (prepared, before_rollback);
        Err(refuse_unsupported_atomic_exchange(target.rel_path, None))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn atomic_replace_with_exchange<A, B, C, D, F, E>(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    after_temp_sync: A,
    before_commit: B,
    commit_hooks: CommitExchangeHooks<C, D, F>,
    exchange: E,
) -> Result<(), SuggestionError>
where
    A: FnOnce(),
    B: FnOnce(),
    C: FnOnce(),
    D: FnOnce(),
    F: FnOnce(),
    E: FnMut(&Path, &Path) -> io::Result<()>,
{
    let prepared = prepare_locked_swap(target, new_bytes, after_temp_sync, before_commit)?;
    prepared.commit_with_exchange(target, commit_hooks, exchange)
}

fn prepare_locked_swap(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    after_temp_sync_hook: impl FnOnce(),
    before_commit_hook: impl FnOnce(),
) -> Result<PreparedSwap, SuggestionError> {
    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    let parent = target
        .target_abs
        .parent()
        .ok_or_else(|| SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: "target file has no parent directory".to_owned(),
        })?;

    // Open and acquire a non-blocking exclusive lock on the live target file;
    // refuse immediately if another writer holds the lock.
    let mut locked_target = open_regular_no_follow(target.target_abs, target.rel_path)?;
    if let Err(error) = locked_target.try_lock() {
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!("refusing swap because target file is busy or lock failed: {error}"),
        });
    }

    let initial_meta = locked_target
        .metadata()
        .map_err(|error| SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!("could not read locked target metadata: {error}"),
        })?;
    let initial_fp = fingerprint_from_metadata(&initial_meta, target.rel_path)?;
    let permissions = initial_meta.permissions();
    read_and_verify_digest(
        &mut locked_target,
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    )?;

    let (mut tmp_file, tmp_path) = loop {
        let candidate = parent.join(format!(
            ".ruvek-suggest-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut tmp_opts = OpenOptions::new();
        tmp_opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(target_os = "macos")]
            const O_NOFOLLOW: i32 = 0x0100;
            #[cfg(target_os = "linux")]
            const O_NOFOLLOW: i32 = 0x20000;
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            tmp_opts.custom_flags(O_NOFOLLOW);
        }
        match tmp_opts.open(&candidate) {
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
        .and_then(|()| tmp_file.set_permissions(permissions))
        .and_then(|()| tmp_file.sync_all())
        .map_err(|error| SuggestionError::Io {
            path: Some(tmp_path.clone()),
            message: format!("could not write temporary swap file: {error}"),
        })?;

    // Verify synced temporary file bytes and on-disk fingerprint before binding ownership.
    tmp_file
        .seek(SeekFrom::Start(0))
        .map_err(|error| SuggestionError::Io {
            path: Some(tmp_path.clone()),
            message: format!("could not seek temporary swap file for verification: {error}"),
        })?;
    let mut synced_bytes = Vec::with_capacity(new_bytes.len());
    tmp_file
        .read_to_end(&mut synced_bytes)
        .map_err(|error| SuggestionError::Io {
            path: Some(tmp_path.clone()),
            message: format!("could not read back temporary swap file: {error}"),
        })?;
    if sha256::digest(&synced_bytes) != *target.proposed_sha256 {
        return Err(SuggestionError::Io {
            path: Some(tmp_path.clone()),
            message: "temporary swap file digest mismatch after sync".to_owned(),
        });
    }

    let proposed_meta = tmp_file.metadata().map_err(|error| SuggestionError::Io {
        path: Some(tmp_path.clone()),
        message: format!("could not inspect temporary swap file: {error}"),
    })?;
    let proposed_lstat = fs::symlink_metadata(&tmp_path).map_err(|error| SuggestionError::Io {
        path: Some(tmp_path.clone()),
        message: format!("could not inspect temporary swap path on disk: {error}"),
    })?;
    let proposed_fp = fingerprint_from_metadata(&proposed_meta, &tmp_path)?;
    if proposed_lstat.file_type().is_symlink()
        || !proposed_lstat.file_type().is_file()
        || fingerprint_from_metadata(&proposed_lstat, &tmp_path)? != proposed_fp
    {
        return Err(SuggestionError::Io {
            path: Some(tmp_path.clone()),
            message: "temporary swap path changed during initialization".to_owned(),
        });
    }
    guard.bind_owned(proposed_fp);
    drop(tmp_file);

    after_temp_sync_hook();

    // Re-verify the live path's metadata AND locked handle bytes without opening a second handle.
    let live_lstat =
        fs::symlink_metadata(target.target_abs).map_err(|error| SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!("could not re-inspect target before commit: {error}"),
        })?;
    if live_lstat.file_type().is_symlink() || !live_lstat.file_type().is_file() {
        return Err(SuggestionError::UnauthorizedSource {
            path: target.rel_path.to_path_buf(),
            reason: "target is no longer an authorized regular file".to_owned(),
        });
    }
    let live_fp = fingerprint_from_metadata(&live_lstat, target.rel_path)?;
    if live_fp != initial_fp {
        return Err(SuggestionError::SourceChanged {
            path: target.rel_path.to_path_buf(),
            expected_sha256: sha256::to_hex(target.expected_sha256),
            actual_sha256: "replaced-or-modified-before-commit".to_owned(),
        });
    }
    read_and_verify_digest(
        &mut locked_target,
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    )?;

    before_commit_hook();

    // Re-verify our temporary swap file immediately before exchange so a tampered or replaced
    // temp path can never be installed onto `target_abs`.
    if !path_matches_fingerprint_and_digest(
        &tmp_path,
        target.rel_path,
        proposed_fp,
        target.proposed_sha256,
    ) {
        return Err(SuggestionError::Io {
            path: Some(tmp_path),
            message: "temporary swap file failed pre-commit verification".to_owned(),
        });
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        Ok(PreparedSwap {
            _locked_target: locked_target,
            initial_fp,
            tmp_path,
            proposed_fp,
            guard,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Ok(PreparedSwap {
            _locked_target: locked_target,
            _guard: guard,
        })
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl PreparedSwap {
    fn commit_with_exchange<C, D, F>(
        mut self,
        target: &SwapTarget<'_>,
        commit_hooks: CommitExchangeHooks<C, D, F>,
        mut exchange: impl FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<(), SuggestionError>
    where
        C: FnOnce(),
        D: FnOnce(),
        F: FnOnce(),
    {
        let CommitExchangeHooks {
            after_commit_swap,
            before_rollback,
            before_rollback_swap,
        } = commit_hooks;

        // 1st swap: atomically exchange `tmp_path` and `target_abs`.
        exchange(&self.tmp_path, target.target_abs).map_err(|error| {
            if error.kind() == io::ErrorKind::Unsupported {
                refuse_unsupported_atomic_exchange(target.rel_path, Some(&error))
            } else {
                SuggestionError::Io {
                    path: Some(target.rel_path.to_path_buf()),
                    message: format!(
                        "refusing swap because atomic exchange is unavailable or failed: {error}"
                    ),
                }
            }
        })?;

        after_commit_swap();

        // Verify the displaced inode at `tmp_path` still matches `initial_fp` and
        // `expected_sha256`.
        let displaced_ok = verify_displaced_matches(
            &self.tmp_path,
            target.rel_path,
            self.initial_fp,
            target.expected_sha256,
            target.proposed_sha256,
        );
        match displaced_ok {
            Ok(()) => {
                // Verify the proposed file (`self.proposed_fp` and `proposed_sha256`) is
                // effectively installed at `target_abs` before deleting the displaced original.
                if !path_matches_fingerprint_and_digest(
                    target.target_abs,
                    target.rel_path,
                    self.proposed_fp,
                    target.proposed_sha256,
                ) {
                    let same_installed_inode = path_has_same_file_identity(
                        target.target_abs,
                        target.rel_path,
                        self.proposed_fp,
                    );
                    if same_installed_inode {
                        // Our installed temp inode failed verification; restore displaced original.
                        if let Err(restore_err) = exchange(&self.tmp_path, target.target_abs) {
                            self.guard.disarm();
                            return Err(SuggestionError::Io {
                                path: Some(target.rel_path.to_path_buf()),
                                message: format!(
                                    "installed proposal failed post-swap verification and rollback failed ({restore_err}); original preserved at {}",
                                    self.tmp_path.display()
                                ),
                            });
                        }
                        if path_has_same_file_identity(
                            &self.tmp_path,
                            target.rel_path,
                            self.proposed_fp,
                        ) {
                            let _ = fs::remove_file(&self.tmp_path);
                            self.guard.disarm();
                            return Err(SuggestionError::Io {
                                path: Some(target.rel_path.to_path_buf()),
                                message: "installed proposal failed post-swap verification; restored original source".to_owned(),
                            });
                        }
                        // A concurrent edit raced into `target_abs` right before restore; 3rd swap
                        // puts the concurrent edit back at `target_abs` while preserving original.
                        self.guard.disarm();
                        if let Err(third_err) = exchange(&self.tmp_path, target.target_abs) {
                            return Err(SuggestionError::Io {
                                path: Some(target.rel_path.to_path_buf()),
                                message: format!(
                                    "installed proposal verification failed and third-swap recovery failed ({third_err}); displaced edit preserved at {}",
                                    self.tmp_path.display()
                                ),
                            });
                        }
                        return Err(SuggestionError::SourceChanged {
                            path: target.rel_path.to_path_buf(),
                            expected_sha256: sha256::to_hex(target.proposed_sha256),
                            actual_sha256: format!(
                                "concurrent-edit-during-restore-original-preserved-at-{}",
                                self.tmp_path.display()
                            ),
                        });
                    }

                    // A foreign concurrent edit replaced `target_abs` immediately after commit:
                    // keep the concurrent edit live and preserve displaced original at `tmp_path`.
                    self.guard.disarm();
                    return Err(SuggestionError::SourceChanged {
                        path: target.rel_path.to_path_buf(),
                        expected_sha256: sha256::to_hex(target.proposed_sha256),
                        actual_sha256: format!(
                            "replaced-after-commit-original-preserved-at-{}",
                            self.tmp_path.display()
                        ),
                    });
                }

                // Confirmed: displaced file was original AND our verified proposal is installed.
                let _ = fs::remove_file(&self.tmp_path);
                self.guard.disarm();
                Ok(())
            }
            Err(conflict_err) => {
                // `tmp_path` holds a concurrent edit (`concurrent_1`), NEVER delete it blindly.
                before_rollback();

                // Check whether `target_abs` still holds our `proposed_fp`. If a second
                // concurrent edit (`concurrent_2`) already replaced `target_abs`, keep
                // `concurrent_2` live at `target_abs` and preserve `concurrent_1` at `tmp_path`.
                let target_still_ours = path_matches_fingerprint_and_digest(
                    target.target_abs,
                    target.rel_path,
                    self.proposed_fp,
                    target.proposed_sha256,
                );
                if !target_still_ours {
                    self.guard.disarm();
                    return Err(conflict_err);
                }

                before_rollback_swap();

                // 2nd swap: attempt to swap `concurrent_1` back onto `target_abs`.
                if let Err(rollback_err) = exchange(&self.tmp_path, target.target_abs) {
                    self.guard.disarm();
                    return Err(SuggestionError::Io {
                        path: Some(target.rel_path.to_path_buf()),
                        message: format!(
                            "concurrent edit detected at commit and rollback failed ({rollback_err}); preserved at {}",
                            self.tmp_path.display()
                        ),
                    });
                }

                // Verify what landed in `tmp_path` after the rollback exchange:
                // - If it is our own `proposed_fp`, `TempFileGuard` safely removes it on drop.
                // - If a second concurrent edit (`concurrent_2`) raced into `target_abs` right
                //   before rollback, `tmp_path` now holds `concurrent_2`; 3rd swap restores it
                //   to `target_abs` and disarms `guard`, reporting the recoverable path if the
                //   3rd swap itself fails.
                if !path_matches_fingerprint_and_digest(
                    &self.tmp_path,
                    target.rel_path,
                    self.proposed_fp,
                    target.proposed_sha256,
                ) {
                    self.guard.disarm();
                    if let Err(recovery_err) = exchange(&self.tmp_path, target.target_abs) {
                        return Err(SuggestionError::Io {
                            path: Some(target.rel_path.to_path_buf()),
                            message: format!(
                                "concurrent edit detected during rollback and third-swap recovery failed ({recovery_err}); displaced edit preserved at {}",
                                self.tmp_path.display()
                            ),
                        });
                    }
                }
                Err(conflict_err)
            }
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn path_has_same_file_identity(path: &Path, rel_path: &Path, expected_fp: FileFingerprint) -> bool {
    fs::symlink_metadata(path)
        .ok()
        .filter(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
        .and_then(|meta| fingerprint_from_metadata(&meta, rel_path).ok())
        .is_some_and(|fp| fp.same_file_identity(expected_fp))
}

fn path_matches_fingerprint_and_digest(
    path: &Path,
    rel_path: &Path,
    expected_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
) -> bool {
    let Ok(mut file) = open_regular_no_follow(path, rel_path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if fingerprint_from_metadata(&meta, rel_path).ok() != Some(expected_fp) {
        return false;
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return false;
    }
    sha256::digest(&bytes) == *expected_sha256
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn verify_displaced_matches(
    displaced_path: &Path,
    rel_path: &Path,
    initial_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
) -> Result<(), SuggestionError> {
    let mut displaced_file = open_regular_no_follow(displaced_path, rel_path)?;
    let displaced_meta = displaced_file
        .metadata()
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not inspect displaced file after atomic exchange: {error}"),
        })?;
    let displaced_fp = fingerprint_from_metadata(&displaced_meta, rel_path)?;
    read_and_verify_digest(
        &mut displaced_file,
        rel_path,
        expected_sha256,
        proposed_sha256,
    )?;
    if displaced_fp != initial_fp {
        return Err(SuggestionError::SourceChanged {
            path: rel_path.to_path_buf(),
            expected_sha256: sha256::to_hex(expected_sha256),
            actual_sha256: "concurrent-rename-at-commit".to_owned(),
        });
    }
    Ok(())
}
