// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Source authorization, byte-range replacement, unified diff rendering, and atomic swap.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::Write;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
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
/// Never unlinks `path` on [`Drop`] when `owned` is `None` (before initial ownership is bound),
/// when disarmed, or when path/descriptor identity, link count (`nlink == 1`),
/// [`FileFingerprint`], and full SHA-256 digest cannot all be verified.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(super) struct TempFileGuard {
    path: PathBuf,
    owned: Option<(FileFingerprint, [u8; 32])>,
    armed: bool,
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
impl TempFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            owned: None,
            armed: true,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn bind_owned(&mut self, fp: FileFingerprint, sha256: [u8; 32]) {
        self.owned = Some((fp, sha256));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn disarm(&mut self) {
        self.armed = false;
    }

    /// Attempt to remove `self.path` only if `self.owned` is bound and path/descriptor identity,
    /// link count (`nlink == 1`), fingerprint, and full SHA-256 digest all match; always disarms
    /// [`Drop`] afterwards so an unverified file is preserved on disk.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn try_cleanup_owned(&mut self) -> bool {
        if !self.armed {
            return false;
        }
        self.armed = false;
        let Some((expected_fp, expected_sha256)) = self.owned else {
            return false;
        };
        remove_path_if_verified_owned(&self.path, expected_fp, &expected_sha256)
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some((expected_fp, expected_sha256)) = self.owned else {
            return;
        };
        let _ = remove_path_if_verified_owned(&self.path, expected_fp, &expected_sha256);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileFingerprint {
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
        return Err(SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: "target file changed or ceased to be a regular file during open".to_owned(),
        });
    }
    Ok(file)
}

fn read_and_verify_digest(
    file: &File,
    rel_path: &Path,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
) -> Result<(), SuggestionError> {
    let mut reader = file;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not seek target file for verification: {error}"),
        })?;
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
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
/// can be verified post-commit and rolled back if a concurrent modification occurred.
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
pub(super) struct PrepareSwapHooks<BeforeBind, AfterSync, BeforeCommit> {
    pub(super) before_temp_bind: BeforeBind,
    pub(super) after_temp_sync: AfterSync,
    pub(super) before_commit: BeforeCommit,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) struct CommitExchangeHooks<
    AfterCommitSwap,
    AfterInstalledCheck,
    BeforeRollback,
    BeforeRollbackSwap,
    AfterRollbackSwap,
> {
    pub(super) after_commit_swap: AfterCommitSwap,
    pub(super) after_installed_check: AfterInstalledCheck,
    pub(super) before_rollback: BeforeRollback,
    pub(super) before_rollback_swap: BeforeRollbackSwap,
    pub(super) after_rollback_swap: AfterRollbackSwap,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct RollbackHooks<BeforeRollback, BeforeRollbackSwap, AfterRollbackSwap> {
    before_rollback: BeforeRollback,
    before_rollback_swap: BeforeRollbackSwap,
    after_rollback_swap: AfterRollbackSwap,
}

struct LockedTargetFile(File);

impl LockedTargetFile {
    fn as_file(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedTargetFile {
    fn drop(&mut self) {
        // Release the OS advisory lock (`flock` / `UnlockFileEx`) explicitly before closing the
        // descriptor so a concurrent `fork` or `posix_spawn` in another thread of the process
        // cannot retain an open-file-description lock between `fork` and `execve`.
        let _ = self.0.unlock();
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct PreparedSwap {
    initial_fp: FileFingerprint,
    tmp_path: PathBuf,
    proposed_fp: FileFingerprint,
    guard: TempFileGuard,
    locked_target: LockedTargetFile,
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

fn lock_and_verify_initial_target(
    target: &SwapTarget<'_>,
) -> Result<(LockedTargetFile, FileFingerprint, fs::Permissions), SuggestionError> {
    if target.target_abs.parent().is_none() {
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: "target file has no parent directory".to_owned(),
        });
    }

    // Open and acquire a non-blocking advisory exclusive lock on the live target file;
    // refuse immediately if another cooperative writer holds the lock.
    let file = open_regular_no_follow(target.target_abs, target.rel_path)?;
    if let Err(error) = file.try_lock() {
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!("refusing swap because target file is busy or lock failed: {error}"),
        });
    }
    let locked_target = LockedTargetFile(file);

    let initial_meta = locked_target
        .as_file()
        .metadata()
        .map_err(|error| SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!("could not read locked target metadata: {error}"),
        })?;
    let initial_fp = fingerprint_from_metadata(&initial_meta, target.rel_path)?;
    let permissions = initial_meta.permissions();
    read_and_verify_digest(
        locked_target.as_file(),
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    )?;
    Ok((locked_target, initial_fp, permissions))
}

/// Atomically replace `target_abs` with `new_bytes` only if the authorized file remains
/// locked (`File::try_lock`), regular, and byte-identical to `expected_sha256` through commit,
/// re-verifying the installed proposal and then re-verifying path/descriptor identity, link
/// count (`nlink == 1`), fingerprint, and full SHA-256 bytes of the displaced original
/// immediately before unlinking it (failing closed on platforms or filesystems without
/// supported atomic exchange).
///
/// # Residual POSIX Advisory-Lock Limit
/// `File::try_lock` uses advisory OS locks without process-disruptive kernel file leases or
/// signal handlers, and POSIX `unlink` has no atomic compare-and-delete primitive. All edits,
/// renames, and truncations observed up to the final pre-unlink SHA-256 verification are
/// preserved without unlinking; late writes issued strictly after that final verification via
/// an external non-cooperating writable file descriptor opened before the atomic exchange are
/// outside user-space advisory-lock guarantees and are not claimed as prevented.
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
            PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync,
                before_commit,
            },
            CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback,
                before_rollback_swap: || {},
                after_rollback_swap: || {},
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
        let _ = (new_bytes, after_temp_sync, before_commit, before_rollback);
        let _locked = lock_and_verify_initial_target(target)?;
        Err(refuse_unsupported_atomic_exchange(target.rel_path, None))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn atomic_replace_with_exchange<B0, A, B, C, I, D, F, R, E>(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    prepare_hooks: PrepareSwapHooks<B0, A, B>,
    commit_hooks: CommitExchangeHooks<C, I, D, F, R>,
    exchange: E,
) -> Result<(), SuggestionError>
where
    B0: FnOnce(&Path),
    A: FnOnce(),
    B: FnOnce(),
    C: FnOnce(),
    I: FnOnce(),
    D: FnOnce(),
    F: FnOnce(),
    R: FnOnce(),
    E: FnMut(&Path, &Path) -> io::Result<()>,
{
    let prepared = prepare_locked_swap(target, new_bytes, prepare_hooks)?;
    prepared.commit_with_exchange(target, commit_hooks, exchange)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn cleanup_or_report_preserved(
    rel_path: &Path,
    guard: &mut TempFileGuard,
    error: SuggestionError,
) -> SuggestionError {
    if guard.try_cleanup_owned() {
        error
    } else {
        report_pre_swap_temp_failure(rel_path, &guard.path, &error.to_string())
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn report_pre_swap_temp_failure(rel_path: &Path, tmp_path: &Path, detail: &str) -> SuggestionError {
    if inspect_regular_identity(tmp_path).is_some() {
        SuggestionError::Io {
            path: Some(tmp_path.to_path_buf()),
            message: format!(
                "for `{}`: {detail}; divergent bytes preserved at {}",
                rel_path.display(),
                tmp_path.display()
            ),
        }
    } else {
        SuggestionError::Io {
            path: None,
            message: format!(
                "for `{}`: {detail}; temporary swap path is absent or not a regular file",
                rel_path.display()
            ),
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn classify_precommit_target_change(target: &SwapTarget<'_>) -> SuggestionError {
    if let Ok(live_file) = open_regular_no_follow(target.target_abs, target.rel_path)
        && let Err(
            change_err @ (SuggestionError::SourceChanged { .. }
            | SuggestionError::AlreadyApplied { .. }),
        ) = read_and_verify_digest(
            &live_file,
            target.rel_path,
            target.expected_sha256,
            target.proposed_sha256,
        )
    {
        return change_err;
    }
    SuggestionError::Io {
        path: Some(target.rel_path.to_path_buf()),
        message: "target file identity or metadata changed before commit".to_owned(),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn prepare_locked_swap<B0, A, B>(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    prepare_hooks: PrepareSwapHooks<B0, A, B>,
) -> Result<PreparedSwap, SuggestionError>
where
    B0: FnOnce(&Path),
    A: FnOnce(),
    B: FnOnce(),
{
    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    let PrepareSwapHooks {
        before_temp_bind,
        after_temp_sync,
        before_commit,
    } = prepare_hooks;

    let parent = target
        .target_abs
        .parent()
        .ok_or_else(|| SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: "target file has no parent directory".to_owned(),
        })?;

    let (locked_target, initial_fp, permissions) = lock_and_verify_initial_target(target)?;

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

    // Until `bind_owned` succeeds, `guard.owned` is `None` and `Drop` will never unlink `tmp_path`.
    let mut guard = TempFileGuard::new(tmp_path.clone());
    if let Err(error) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.set_permissions(permissions))
        .and_then(|()| tmp_file.sync_all())
    {
        return Err(report_pre_swap_temp_failure(
            target.rel_path,
            &tmp_path,
            &format!("could not write temporary swap file ({error})"),
        ));
    }

    before_temp_bind(&tmp_path);

    // Verify synced temporary file bytes and on-disk fingerprint before binding ownership.
    // On any failure before `bind_owned`, `guard` drops with `owned == None`, preserving
    // `tmp_path` on disk while reporting `Some(tmp_path)` only if verified present and regular.
    if let Err(error) = tmp_file.seek(SeekFrom::Start(0)) {
        return Err(report_pre_swap_temp_failure(
            target.rel_path,
            &tmp_path,
            &format!("could not seek temporary swap file for verification ({error})"),
        ));
    }
    let mut synced_bytes = Vec::with_capacity(new_bytes.len());
    if let Err(error) = tmp_file.read_to_end(&mut synced_bytes) {
        return Err(report_pre_swap_temp_failure(
            target.rel_path,
            &tmp_path,
            &format!("could not read back temporary swap file ({error})"),
        ));
    }
    if sha256::digest(&synced_bytes) != *target.proposed_sha256 {
        return Err(report_pre_swap_temp_failure(
            target.rel_path,
            &tmp_path,
            "temporary swap file digest mismatch before ownership bind",
        ));
    }

    let proposed_meta = match tmp_file.metadata() {
        Ok(meta) => meta,
        Err(error) => {
            return Err(report_pre_swap_temp_failure(
                target.rel_path,
                &tmp_path,
                &format!("could not inspect temporary swap file ({error})"),
            ));
        }
    };
    let proposed_lstat = match fs::symlink_metadata(&tmp_path) {
        Ok(meta) => meta,
        Err(error) => {
            return Err(report_pre_swap_temp_failure(
                target.rel_path,
                &tmp_path,
                &format!("could not inspect temporary swap path on disk ({error})"),
            ));
        }
    };
    let proposed_fp = match fingerprint_from_metadata(&proposed_meta, &tmp_path) {
        Ok(fp) => fp,
        Err(error) => {
            return Err(report_pre_swap_temp_failure(
                target.rel_path,
                &tmp_path,
                &error.to_string(),
            ));
        }
    };
    let proposed_lstat_fp = match fingerprint_from_metadata(&proposed_lstat, &tmp_path) {
        Ok(fp) => fp,
        Err(error) => {
            return Err(report_pre_swap_temp_failure(
                target.rel_path,
                &tmp_path,
                &error.to_string(),
            ));
        }
    };
    if proposed_lstat.file_type().is_symlink()
        || !proposed_lstat.file_type().is_file()
        || proposed_lstat_fp != proposed_fp
    {
        return Err(report_pre_swap_temp_failure(
            target.rel_path,
            &tmp_path,
            "temporary swap path changed before ownership bind",
        ));
    }
    guard.bind_owned(proposed_fp, *target.proposed_sha256);
    drop(tmp_file);

    after_temp_sync();

    // Re-verify the live path's metadata AND locked handle bytes without opening a second handle.
    let live_lstat = match fs::symlink_metadata(target.target_abs) {
        Ok(meta) => meta,
        Err(error) => {
            return Err(cleanup_or_report_preserved(
                target.rel_path,
                &mut guard,
                SuggestionError::Io {
                    path: Some(target.rel_path.to_path_buf()),
                    message: format!("could not re-inspect target before commit: {error}"),
                },
            ));
        }
    };
    if live_lstat.file_type().is_symlink() || !live_lstat.file_type().is_file() {
        return Err(cleanup_or_report_preserved(
            target.rel_path,
            &mut guard,
            SuggestionError::UnauthorizedSource {
                path: target.rel_path.to_path_buf(),
                reason: "target is no longer an authorized regular file".to_owned(),
            },
        ));
    }
    let live_fp = match fingerprint_from_metadata(&live_lstat, target.rel_path) {
        Ok(fp) => fp,
        Err(error) => {
            return Err(cleanup_or_report_preserved(
                target.rel_path,
                &mut guard,
                error,
            ));
        }
    };
    if live_fp != initial_fp {
        let change_err = classify_precommit_target_change(target);
        return Err(cleanup_or_report_preserved(
            target.rel_path,
            &mut guard,
            change_err,
        ));
    }
    if let Err(error) = read_and_verify_digest(
        locked_target.as_file(),
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    ) {
        return Err(cleanup_or_report_preserved(
            target.rel_path,
            &mut guard,
            error,
        ));
    }

    before_commit();

    // Re-verify our temporary swap file immediately before exchange so a tampered, truncated, or
    // replaced temp path can never be installed onto `target_abs` and divergent bytes are never
    // deleted by `TempFileGuard::drop`.
    if !path_matches_fingerprint_and_digest(
        &tmp_path,
        target.rel_path,
        proposed_fp,
        target.proposed_sha256,
    ) {
        guard.disarm();
        return Err(report_pre_swap_temp_failure(
            target.rel_path,
            &tmp_path,
            "temporary swap file failed pre-commit verification",
        ));
    }

    Ok(PreparedSwap {
        locked_target,
        initial_fp,
        tmp_path,
        proposed_fp,
        guard,
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VerifiedIdentity {
    dev: u64,
    ino: u64,
    sha256: [u8; 32],
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
enum InitialDisplacedState {
    Unchanged(VerifiedIdentity),
    Changed {
        displaced: VerifiedIdentity,
        error: SuggestionError,
    },
    Unverified(String),
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
enum DisplacedUnlinkFailure {
    /// Displaced original inode bytes changed after initial displaced check.
    DisplacedChanged(SuggestionError),
    /// Displaced original descriptor/link-count/metadata proof failed (for example, `nlink != 1`),
    /// while `tmp_path` still refers to the displaced original inode.
    VerificationIncomplete(String),
    /// `tmp_path` disappeared or no longer refers to the displaced original inode.
    TmpPathDiverged(String),
    /// `fs::remove_file` itself failed after pre-unlink checks.
    UnlinkFailed(String),
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl PreparedSwap {
    fn commit_with_exchange<C, I, D, F, R>(
        mut self,
        target: &SwapTarget<'_>,
        commit_hooks: CommitExchangeHooks<C, I, D, F, R>,
        mut exchange: impl FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<(), SuggestionError>
    where
        C: FnOnce(),
        I: FnOnce(),
        D: FnOnce(),
        F: FnOnce(),
        R: FnOnce(),
    {
        let CommitExchangeHooks {
            after_commit_swap,
            after_installed_check,
            before_rollback,
            before_rollback_swap,
            after_rollback_swap,
        } = commit_hooks;
        let rollback_hooks = RollbackHooks {
            before_rollback,
            before_rollback_swap,
            after_rollback_swap,
        };

        // 1st swap: atomically exchange `tmp_path` and `target_abs`.
        if let Err(error) = exchange(&self.tmp_path, target.target_abs) {
            let swap_err = if matches!(
                error.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) {
                refuse_unsupported_atomic_exchange(target.rel_path, Some(&error))
            } else {
                SuggestionError::Io {
                    path: Some(target.rel_path.to_path_buf()),
                    message: format!(
                        "refusing swap because atomic exchange is unavailable or failed: {error}"
                    ),
                }
            };
            return Err(cleanup_or_report_preserved(
                target.rel_path,
                &mut self.guard,
                swap_err,
            ));
        }

        after_commit_swap();

        // Identify the displaced file at `tmp_path` and check whether it matches
        // `(self.initial_fp, target.expected_sha256)`.
        match inspect_displaced_after_swap(
            &self.tmp_path,
            target.rel_path,
            self.initial_fp,
            target.expected_sha256,
            target.proposed_sha256,
        ) {
            InitialDisplacedState::Unverified(reason) => {
                self.guard.disarm();
                Err(report_unverified_recovery(target.rel_path, &reason))
            }
            InitialDisplacedState::Changed {
                displaced,
                error: conflict_err,
            } => self.rollback_or_preserve_displaced(
                target,
                displaced,
                conflict_err,
                rollback_hooks,
                &mut exchange,
            ),
            InitialDisplacedState::Unchanged(displaced) => {
                // Verify the exact validated proposal (`self.proposed_fp` and `proposed_sha256`)
                // is effectively installed at `target_abs` before final displaced re-verification.
                if !path_matches_fingerprint_and_digest(
                    target.target_abs,
                    target.rel_path,
                    self.proposed_fp,
                    target.proposed_sha256,
                ) {
                    // `target_abs` diverged after exchange (whether via atomic rename or via
                    // in-place truncation keeping the same inode). Never delete either file:
                    // keep the concurrent edit intact at `target_abs`, preserve the displaced
                    // original at `tmp_path`, and report `Some(tmp_path)` only if verified intact.
                    self.guard.disarm();
                    return Err(report_preserved_if_verified(
                        target.rel_path,
                        &self.tmp_path,
                        displaced,
                        "target file modified immediately after commit exchange",
                    ));
                }

                after_installed_check();

                // Immediately before any removal, re-validate path identity, locked descriptor
                // identity, link count (`nlink == 1`), fingerprint, and full SHA-256 bytes of
                // the displaced original so any write completed while verifying `target_abs`
                // (or missing link/metadata proof) prevents `unlink` and triggers recovery.
                match remove_displaced_if_verified_unchanged(
                    self.locked_target.as_file(),
                    &self.tmp_path,
                    self.initial_fp,
                    target,
                ) {
                    Ok(()) => {
                        self.guard.disarm();
                        Ok(())
                    }
                    Err(DisplacedUnlinkFailure::TmpPathDiverged(reason)) => {
                        // `tmp_path` disappeared or changed identity: never claim a recoverable
                        // original at `tmp_path` and never attempt removals or extra swaps.
                        self.guard.disarm();
                        Err(report_unverified_recovery(target.rel_path, &reason))
                    }
                    Err(DisplacedUnlinkFailure::UnlinkFailed(reason)) => {
                        self.guard.disarm();
                        Err(report_preserved_if_verified(
                            target.rel_path,
                            &self.tmp_path,
                            displaced,
                            &reason,
                        ))
                    }
                    Err(DisplacedUnlinkFailure::DisplacedChanged(conflict_err)) => {
                        match inspect_regular_identity(&self.tmp_path) {
                            Some(updated_id)
                                if updated_id.dev == self.initial_fp.dev
                                    && updated_id.ino == self.initial_fp.ino =>
                            {
                                self.rollback_or_preserve_displaced(
                                    target,
                                    updated_id,
                                    conflict_err,
                                    rollback_hooks,
                                    &mut exchange,
                                )
                            }
                            _ => {
                                self.guard.disarm();
                                Err(report_unverified_recovery(
                                    target.rel_path,
                                    &format!(
                                        "{conflict_err}; displaced temporary swap path disappeared or changed identity before rollback"
                                    ),
                                ))
                            }
                        }
                    }
                    Err(DisplacedUnlinkFailure::VerificationIncomplete(reason)) => {
                        match inspect_regular_identity(&self.tmp_path) {
                            Some(updated_id)
                                if updated_id.dev == self.initial_fp.dev
                                    && updated_id.ino == self.initial_fp.ino =>
                            {
                                let conflict_err = SuggestionError::Io {
                                    path: Some(target.rel_path.to_path_buf()),
                                    message: reason,
                                };
                                self.rollback_or_preserve_displaced(
                                    target,
                                    updated_id,
                                    conflict_err,
                                    rollback_hooks,
                                    &mut exchange,
                                )
                            }
                            _ => {
                                self.guard.disarm();
                                Err(report_unverified_recovery(
                                    target.rel_path,
                                    &format!(
                                        "{reason}; displaced temporary swap path disappeared or changed identity before rollback"
                                    ),
                                ))
                            }
                        }
                    }
                }
            }
        }
    }

    fn rollback_or_preserve_displaced<D, F, R>(
        &mut self,
        target: &SwapTarget<'_>,
        mut expected_displaced: VerifiedIdentity,
        conflict_err: SuggestionError,
        hooks: RollbackHooks<D, F, R>,
        exchange: &mut impl FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<(), SuggestionError>
    where
        D: FnOnce(),
        F: FnOnce(),
        R: FnOnce(),
    {
        let RollbackHooks {
            before_rollback,
            before_rollback_swap,
            after_rollback_swap,
        } = hooks;

        // `tmp_path` holds a concurrent or unverified displaced version; NEVER delete it blindly.
        before_rollback();

        // Confirm `tmp_path` still refers to the identified displaced inode before proceeding.
        match inspect_regular_identity(&self.tmp_path) {
            Some(current_id)
                if current_id.dev == expected_displaced.dev
                    && current_id.ino == expected_displaced.ino =>
            {
                expected_displaced = current_id;
            }
            _ => {
                self.guard.disarm();
                return Err(report_unverified_recovery(
                    target.rel_path,
                    &format!(
                        "{conflict_err}; displaced source at temporary path disappeared or changed identity before rollback"
                    ),
                ));
            }
        }

        // Check whether `target_abs` still holds our exact unmodified proposal
        // (`proposed_fp` and `proposed_sha256`). If a second concurrent edit
        // (`concurrent_2`, via rename or same-inode truncation) already altered
        // `target_abs`, keep `concurrent_2` live at `target_abs`, preserve
        // `tmp_path`, and report `Some(tmp_path)` only if verified intact.
        let target_still_ours = path_matches_fingerprint_and_digest(
            target.target_abs,
            target.rel_path,
            self.proposed_fp,
            target.proposed_sha256,
        );
        if !target_still_ours {
            self.guard.disarm();
            return Err(report_preserved_if_verified(
                target.rel_path,
                &self.tmp_path,
                expected_displaced,
                &conflict_err.to_string(),
            ));
        }

        before_rollback_swap();

        // Re-confirm `tmp_path` identity immediately before 2nd swap.
        match inspect_regular_identity(&self.tmp_path) {
            Some(current_id)
                if current_id.dev == expected_displaced.dev
                    && current_id.ino == expected_displaced.ino =>
            {
                expected_displaced = current_id;
            }
            _ => {
                self.guard.disarm();
                return Err(report_unverified_recovery(
                    target.rel_path,
                    &format!(
                        "{conflict_err}; displaced source at temporary path disappeared or changed identity immediately before rollback swap"
                    ),
                ));
            }
        }

        // Capture any concurrent target edit positively observed at `target_abs` immediately
        // before the 2nd swap so a 3rd swap is ONLY permitted when `tmp_path` after the 2nd swap
        // has proven pre-swap target origin AND still matches that exact `(dev, ino)` identity
        // and SHA-256 content.
        let proven_pre_swap2_target_edit = match inspect_regular_identity_and_fp(
            target.target_abs,
            target.rel_path,
        ) {
            Some((id, fp)) if fp == self.proposed_fp && id.sha256 == *target.proposed_sha256 => {
                None
            }
            Some((id, _)) => Some(id),
            None => {
                self.guard.disarm();
                return Err(report_preserved_if_verified(
                    target.rel_path,
                    &self.tmp_path,
                    expected_displaced,
                    &format!(
                        "{conflict_err}; target path disappeared or ceased to be a regular file before rollback swap"
                    ),
                ));
            }
        };

        // 2nd swap: attempt to restore the displaced version back onto `target_abs`.
        if let Err(rollback_err) = exchange(&self.tmp_path, target.target_abs) {
            self.guard.disarm();
            return Err(report_preserved_if_verified(
                target.rel_path,
                &self.tmp_path,
                expected_displaced,
                &format!(
                    "concurrent modification detected ({conflict_err}) and rollback failed ({rollback_err})"
                ),
            ));
        }

        after_rollback_swap();

        let restored_target_id = inspect_regular_identity(target.target_abs);
        let tmp_is_our_proposal = path_matches_fingerprint_and_digest(
            &self.tmp_path,
            target.rel_path,
            self.proposed_fp,
            target.proposed_sha256,
        );

        // Mere divergence of `tmp_path` from our proposal does NOT prove `tmp_path` came from
        // `target_abs`: the 2nd swap may already have restored `target_abs` while `tmp_path`
        // alone was replaced, modified, or deleted afterwards. Without proven origin at
        // `target_abs` before the 2nd swap AND matching `(dev, ino)` identity plus SHA-256
        // content still present at `tmp_path`, stop without any further exchange or removal,
        // preserve all versions on disk, and report unverified recovery (`path: None`).
        if !tmp_is_our_proposal && restored_target_id == Some(expected_displaced) {
            self.guard.disarm();
            let post_swap2_tmp_id = inspect_regular_identity(&self.tmp_path);
            let Some(proven_target_origin) = proven_pre_swap2_target_edit else {
                let reason = if post_swap2_tmp_id.is_none() {
                    "temporary swap path is absent or not a regular file after rollback without proven pre-rollback target origin"
                } else {
                    "temporary swap path diverged from proposal without proven pre-rollback target origin"
                };
                return Err(report_unverified_recovery(
                    target.rel_path,
                    &format!("{conflict_err}; {reason}"),
                ));
            };
            if post_swap2_tmp_id != Some(proven_target_origin) {
                let reason = match post_swap2_tmp_id {
                    None => {
                        "temporary swap path disappeared or ceased to be regular after rollback exchange"
                    }
                    Some(actual)
                        if actual.dev != proven_target_origin.dev
                            || actual.ino != proven_target_origin.ino =>
                    {
                        "temporary swap path identity no longer matches pre-rollback target edit"
                    }
                    Some(_) => "temporary swap path content diverged from pre-rollback target edit",
                };
                return Err(report_unverified_recovery(
                    target.rel_path,
                    &format!("{conflict_err}; {reason}"),
                ));
            }
            if let Err(recovery_err) = exchange(&self.tmp_path, target.target_abs) {
                return Err(report_preserved_if_verified(
                    target.rel_path,
                    &self.tmp_path,
                    proven_target_origin,
                    &format!(
                        "concurrent modification detected during rollback ({conflict_err}) and third-swap recovery failed ({recovery_err})"
                    ),
                ));
            }
            if inspect_regular_identity(target.target_abs) != Some(proven_target_origin) {
                return Err(report_unverified_recovery(
                    target.rel_path,
                    &format!(
                        "{conflict_err}; target identity or content could not be verified after third-swap recovery"
                    ),
                ));
            }
            return Err(report_preserved_if_verified(
                target.rel_path,
                &self.tmp_path,
                expected_displaced,
                &conflict_err.to_string(),
            ));
        }

        // Regular file presence alone never proves restoration: require `target_abs` to match both
        // the identified displaced `(dev, ino)` AND its exact SHA-256 content, while `tmp_path`
        // holds our unmodified proposal. On any uncertainty, preserve all files without removals
        // or additional swaps and report unverified recovery (`path: None`).
        if restored_target_id != Some(expected_displaced) || !tmp_is_our_proposal {
            self.guard.disarm();
            let reason = match restored_target_id {
                None => "restored target path is absent or not a regular file after rollback",
                Some(actual)
                    if actual.dev != expected_displaced.dev
                        || actual.ino != expected_displaced.ino =>
                {
                    "restored target path refers to a different file identity after rollback"
                }
                Some(actual) if actual.sha256 != expected_displaced.sha256 => {
                    "restored target content diverged from displaced source after rollback"
                }
                Some(_) => "temporary proposal file diverged after rollback",
            };
            return Err(report_unverified_recovery(
                target.rel_path,
                &format!("{conflict_err}; {reason}"),
            ));
        }

        if !self.guard.try_cleanup_owned() {
            return Err(report_unverified_recovery(
                target.rel_path,
                &format!(
                    "{conflict_err}; could not verify temporary proposal cleanup after rollback"
                ),
            ));
        }
        if inspect_regular_identity(target.target_abs) != Some(expected_displaced) {
            return Err(report_unverified_recovery(
                target.rel_path,
                &format!("{conflict_err}; target changed after temporary proposal cleanup"),
            ));
        }
        Err(report_verified_restoration(target.rel_path, &conflict_err))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn report_verified_restoration(restored_rel: &Path, conflict: &SuggestionError) -> SuggestionError {
    SuggestionError::Io {
        path: Some(restored_rel.to_path_buf()),
        message: format!(
            "{conflict}; recoverable source restored at {}",
            restored_rel.display()
        ),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn report_preserved_if_verified(
    rel_path: &Path,
    tmp_path: &Path,
    expected: VerifiedIdentity,
    detail: &str,
) -> SuggestionError {
    if inspect_regular_identity(tmp_path) == Some(expected) {
        SuggestionError::Io {
            path: Some(tmp_path.to_path_buf()),
            message: format!(
                "{detail}; divergent bytes preserved at {}",
                tmp_path.display()
            ),
        }
    } else {
        report_unverified_recovery(
            rel_path,
            &format!("{detail}; displaced source could not be verified at temporary swap path"),
        )
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn report_unverified_recovery(rel_path: &Path, detail: &str) -> SuggestionError {
    SuggestionError::Io {
        path: None,
        message: format!("recovery unverified for `{}`: {detail}", rel_path.display()),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn inspect_regular_identity(path: &Path) -> Option<VerifiedIdentity> {
    use std::os::unix::fs::MetadataExt;

    let pre_lstat = fs::symlink_metadata(path).ok()?;
    if pre_lstat.file_type().is_symlink() || !pre_lstat.file_type().is_file() {
        return None;
    }
    let file = open_regular_no_follow(path, path).ok()?;
    let fstat = file.metadata().ok()?;
    if !fstat.file_type().is_file()
        || fstat.dev() != pre_lstat.dev()
        || fstat.ino() != pre_lstat.ino()
    {
        return None;
    }
    let mut bytes = Vec::new();
    let mut reader = &file;
    reader.read_to_end(&mut bytes).ok()?;
    let post_lstat = fs::symlink_metadata(path).ok()?;
    if post_lstat.file_type().is_symlink()
        || !post_lstat.file_type().is_file()
        || post_lstat.dev() != fstat.dev()
        || post_lstat.ino() != fstat.ino()
        || post_lstat.len() != bytes.len() as u64
    {
        return None;
    }
    Some(VerifiedIdentity {
        dev: fstat.dev(),
        ino: fstat.ino(),
        sha256: sha256::digest(&bytes),
    })
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn remove_path_if_verified_owned(
    path: &Path,
    expected_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
) -> bool {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (path, expected_fp, expected_sha256);
        false
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::fs::MetadataExt;

        let Ok(file) = open_regular_no_follow(path, path) else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if !meta.file_type().is_file()
            || meta.nlink() != 1
            || fingerprint_from_metadata(&meta, path).ok() != Some(expected_fp)
        {
            return false;
        }
        let Ok(lstat) = fs::symlink_metadata(path) else {
            return false;
        };
        if lstat.file_type().is_symlink()
            || !lstat.file_type().is_file()
            || lstat.dev() != expected_fp.dev
            || lstat.ino() != expected_fp.ino
            || lstat.nlink() != 1
            || fingerprint_from_metadata(&lstat, path).ok() != Some(expected_fp)
        {
            return false;
        }
        let mut bytes = Vec::new();
        let mut reader = &file;
        if reader.read_to_end(&mut bytes).is_err() || sha256::digest(&bytes) != *expected_sha256 {
            return false;
        }
        let Ok(post_lstat) = fs::symlink_metadata(path) else {
            return false;
        };
        if post_lstat.file_type().is_symlink()
            || !post_lstat.file_type().is_file()
            || post_lstat.dev() != expected_fp.dev
            || post_lstat.ino() != expected_fp.ino
            || post_lstat.nlink() != 1
            || fingerprint_from_metadata(&post_lstat, path).ok() != Some(expected_fp)
        {
            return false;
        }
        fs::remove_file(path).is_ok()
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn remove_displaced_if_verified_unchanged(
    locked_file: &File,
    path: &Path,
    initial_fp: FileFingerprint,
    target: &SwapTarget<'_>,
) -> Result<(), DisplacedUnlinkFailure> {
    use std::os::unix::fs::MetadataExt;

    let pre_lstat = fs::symlink_metadata(path).map_err(|error| {
        DisplacedUnlinkFailure::TmpPathDiverged(format!(
            "could not inspect displaced temporary swap path before removal: {error}"
        ))
    })?;
    if pre_lstat.file_type().is_symlink()
        || !pre_lstat.file_type().is_file()
        || pre_lstat.dev() != initial_fp.dev
        || pre_lstat.ino() != initial_fp.ino
    {
        return Err(DisplacedUnlinkFailure::TmpPathDiverged(
            "displaced temporary swap path changed before removal".to_owned(),
        ));
    }

    if let Err(change_err) = read_and_verify_digest(
        locked_file,
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    ) {
        return Err(DisplacedUnlinkFailure::DisplacedChanged(change_err));
    }

    let meta = locked_file.metadata().map_err(|error| {
        DisplacedUnlinkFailure::VerificationIncomplete(format!(
            "could not inspect displaced source descriptor metadata before removal: {error}"
        ))
    })?;
    if !meta.file_type().is_file() || meta.dev() != initial_fp.dev || meta.ino() != initial_fp.ino {
        return Err(DisplacedUnlinkFailure::VerificationIncomplete(
            "displaced source descriptor identity could not be verified".to_owned(),
        ));
    }
    if meta.nlink() != 1 || pre_lstat.nlink() != 1 {
        return Err(DisplacedUnlinkFailure::VerificationIncomplete(format!(
            "refusing displaced source removal because link count is {} (expected 1)",
            meta.nlink()
        )));
    }
    let current_fp = fingerprint_from_metadata(&meta, target.rel_path)
        .map_err(|error| DisplacedUnlinkFailure::VerificationIncomplete(error.to_string()))?;
    if current_fp != initial_fp {
        return Err(DisplacedUnlinkFailure::VerificationIncomplete(
            "displaced source metadata changed after initial check".to_owned(),
        ));
    }

    let post_lstat = fs::symlink_metadata(path).map_err(|error| {
        DisplacedUnlinkFailure::TmpPathDiverged(format!(
            "could not re-inspect displaced temporary swap path before removal: {error}"
        ))
    })?;
    if post_lstat.file_type().is_symlink()
        || !post_lstat.file_type().is_file()
        || post_lstat.dev() != initial_fp.dev
        || post_lstat.ino() != initial_fp.ino
    {
        return Err(DisplacedUnlinkFailure::TmpPathDiverged(
            "displaced temporary swap path changed before removal".to_owned(),
        ));
    }
    if post_lstat.nlink() != 1 {
        return Err(DisplacedUnlinkFailure::VerificationIncomplete(format!(
            "refusing displaced source removal because link count is {} (expected 1)",
            post_lstat.nlink()
        )));
    }
    let post_lstat_fp = fingerprint_from_metadata(&post_lstat, target.rel_path)
        .map_err(|error| DisplacedUnlinkFailure::VerificationIncomplete(error.to_string()))?;
    if post_lstat_fp != initial_fp {
        return Err(DisplacedUnlinkFailure::VerificationIncomplete(
            "displaced temporary swap path metadata changed before removal".to_owned(),
        ));
    }

    fs::remove_file(path).map_err(|error| {
        DisplacedUnlinkFailure::UnlinkFailed(format!(
            "could not remove verified displaced temporary swap path: {error}"
        ))
    })?;
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn inspect_regular_identity_and_fp(
    path: &Path,
    rel_path: &Path,
) -> Option<(VerifiedIdentity, FileFingerprint)> {
    use std::os::unix::fs::MetadataExt;

    let pre_lstat = fs::symlink_metadata(path).ok()?;
    if pre_lstat.file_type().is_symlink() || !pre_lstat.file_type().is_file() {
        return None;
    }
    let file = open_regular_no_follow(path, rel_path).ok()?;
    let fstat = file.metadata().ok()?;
    if !fstat.file_type().is_file()
        || fstat.dev() != pre_lstat.dev()
        || fstat.ino() != pre_lstat.ino()
    {
        return None;
    }
    let fp = fingerprint_from_metadata(&fstat, rel_path).ok()?;
    let mut bytes = Vec::new();
    let mut reader = &file;
    reader.read_to_end(&mut bytes).ok()?;
    let post_lstat = fs::symlink_metadata(path).ok()?;
    if post_lstat.file_type().is_symlink()
        || !post_lstat.file_type().is_file()
        || post_lstat.dev() != fstat.dev()
        || post_lstat.ino() != fstat.ino()
        || post_lstat.len() != bytes.len() as u64
        || fingerprint_from_metadata(&post_lstat, rel_path).ok() != Some(fp)
    {
        return None;
    }
    let identity = VerifiedIdentity {
        dev: fstat.dev(),
        ino: fstat.ino(),
        sha256: sha256::digest(&bytes),
    };
    Some((identity, fp))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn path_matches_fingerprint_and_digest(
    path: &Path,
    rel_path: &Path,
    expected_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
) -> bool {
    matches!(
        inspect_regular_identity_and_fp(path, rel_path),
        Some((id, fp)) if fp == expected_fp && id.sha256 == *expected_sha256
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn inspect_displaced_after_swap(
    displaced_path: &Path,
    rel_path: &Path,
    initial_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
) -> InitialDisplacedState {
    use std::os::unix::fs::MetadataExt;

    let Ok(pre_lstat) = fs::symlink_metadata(displaced_path) else {
        return InitialDisplacedState::Unverified(
            "displaced source at temporary swap path is absent after atomic exchange".to_owned(),
        );
    };
    if pre_lstat.file_type().is_symlink() || !pre_lstat.file_type().is_file() {
        return InitialDisplacedState::Unverified(
            "displaced source at temporary swap path is not a regular file after atomic exchange"
                .to_owned(),
        );
    };
    let Ok(displaced_file) = open_regular_no_follow(displaced_path, rel_path) else {
        return InitialDisplacedState::Unverified(
            "could not open displaced source at temporary swap path after atomic exchange"
                .to_owned(),
        );
    };
    let Ok(displaced_meta) = displaced_file.metadata() else {
        return InitialDisplacedState::Unverified(
            "could not inspect displaced source metadata after atomic exchange".to_owned(),
        );
    };
    if !displaced_meta.file_type().is_file()
        || displaced_meta.dev() != pre_lstat.dev()
        || displaced_meta.ino() != pre_lstat.ino()
    {
        return InitialDisplacedState::Unverified(
            "displaced source at temporary swap path changed identity during inspection".to_owned(),
        );
    }
    let Ok(displaced_fp) = fingerprint_from_metadata(&displaced_meta, rel_path) else {
        return InitialDisplacedState::Unverified(
            "could not read displaced source modification time after atomic exchange".to_owned(),
        );
    };
    let mut bytes = Vec::new();
    let mut reader = &displaced_file;
    if reader.read_to_end(&mut bytes).is_err() {
        return InitialDisplacedState::Unverified(
            "could not read displaced source bytes after atomic exchange".to_owned(),
        );
    }
    let Ok(post_lstat) = fs::symlink_metadata(displaced_path) else {
        return InitialDisplacedState::Unverified(
            "displaced source at temporary swap path disappeared during inspection".to_owned(),
        );
    };
    if post_lstat.file_type().is_symlink()
        || !post_lstat.file_type().is_file()
        || post_lstat.dev() != displaced_meta.dev()
        || post_lstat.ino() != displaced_meta.ino()
        || post_lstat.len() != bytes.len() as u64
    {
        return InitialDisplacedState::Unverified(
            "displaced source at temporary swap path changed during inspection".to_owned(),
        );
    }

    let actual_hash = sha256::digest(&bytes);
    let displaced = VerifiedIdentity {
        dev: displaced_meta.dev(),
        ino: displaced_meta.ino(),
        sha256: actual_hash,
    };
    if actual_hash == *proposed_sha256 {
        return InitialDisplacedState::Changed {
            displaced,
            error: SuggestionError::AlreadyApplied {
                path: rel_path.to_path_buf(),
                sha256: sha256::to_hex(&actual_hash),
            },
        };
    }
    if actual_hash != *expected_sha256 {
        return InitialDisplacedState::Changed {
            displaced,
            error: SuggestionError::SourceChanged {
                path: rel_path.to_path_buf(),
                expected_sha256: sha256::to_hex(expected_sha256),
                actual_sha256: sha256::to_hex(&actual_hash),
            },
        };
    }
    if displaced_fp != initial_fp {
        return InitialDisplacedState::Changed {
            displaced,
            error: SuggestionError::Io {
                path: Some(rel_path.to_path_buf()),
                message: "target file identity or metadata changed concurrently at commit"
                    .to_owned(),
            },
        };
    }
    InitialDisplacedState::Unchanged(displaced)
}
