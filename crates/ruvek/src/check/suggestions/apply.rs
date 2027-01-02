// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Source authorization, byte-range replacement, unified diff rendering, and atomic swap.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
use std::io::Write;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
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

/// Policy for proving exclusive inode ownership before any `unlink` (`fs::remove_file`).
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug)]
pub(super) enum ExclusivityMode {
    /// Production mode: requires an active OS kernel write lease (`fcntl(F_SETLEASE, F_WRLCK)`).
    KernelLease,
    /// Deterministic unit-test mode for exercising post-probe swap and unlink windows across Unix.
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    Simulated {
        allow_probe: bool,
        allow_displaced_unlink: bool,
        allow_guard_unlink: bool,
    },
}

/// Guard for our owned sibling temporary file.
///
/// Never unlinks `path` on [`Drop`] when `owned` is `None` (before initial ownership is bound),
/// when disarmed, or when exclusive kernel-lease ownership and matching `(FileFingerprint, SHA-256)`
/// cannot be proven.
#[cfg(any(target_os = "linux", test))]
pub(super) struct TempFileGuard {
    path: PathBuf,
    owned: Option<(FileFingerprint, [u8; 32])>,
    exclusivity: ExclusivityMode,
    armed: bool,
}

#[cfg(any(target_os = "linux", test))]
impl TempFileGuard {
    pub(super) fn new(path: PathBuf, exclusivity: ExclusivityMode) -> Self {
        Self {
            path,
            owned: None,
            exclusivity,
            armed: true,
        }
    }

    pub(super) fn bind_owned(&mut self, fp: FileFingerprint, sha256: [u8; 32]) {
        self.owned = Some((fp, sha256));
    }

    #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
    fn disarm(&mut self) {
        self.armed = false;
    }

    /// Attempt to remove `self.path` only if `self.owned` is bound and exclusive ownership plus
    /// matching `(FileFingerprint, SHA-256)` are proven; always disarms `Drop` afterwards.
    #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
    fn try_cleanup_owned(&mut self) -> bool {
        if !self.armed {
            return false;
        }
        self.armed = false;
        let Some((expected_fp, expected_sha256)) = self.owned else {
            return false;
        };
        remove_path_if_proven_exclusively_owned(
            &self.path,
            expected_fp,
            &expected_sha256,
            self.exclusivity,
        )
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some((expected_fp, expected_sha256)) = self.owned else {
            return;
        };
        let _ = remove_path_if_proven_exclusively_owned(
            &self.path,
            expected_fp,
            &expected_sha256,
            self.exclusivity,
        );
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

pub(super) fn fingerprint_from_metadata(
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
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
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

/// Active kernel write lease (`fcntl(F_SETLEASE, F_WRLCK)`) proving that `file` is the sole open
/// file description on its inode and blocking concurrent `open`/`truncate` until [`Drop`].
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
struct KernelWriteLease<'a> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    ))]
    fd: std::os::fd::RawFd,
    _marker: std::marker::PhantomData<&'a File>,
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
impl Drop for KernelWriteLease<'_> {
    fn drop(&mut self) {
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        ))]
        {
            use std::ffi::c_int;
            const F_SETLEASE: c_int = 1024;
            const F_UNLCK: c_int = 2;
            unsafe extern "C" {
                fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
            }
            // SAFETY: `self.fd` remains open for `'a` (`PhantomData<&'a File>`).
            let _ = unsafe { fcntl(self.fd, F_SETLEASE, F_UNLCK) };
        }
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn acquire_kernel_write_lease(file: &File) -> io::Result<KernelWriteLease<'_>> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    ))]
    {
        use std::ffi::c_int;
        use std::os::fd::AsRawFd;
        const F_SETLEASE: c_int = 1024;
        const F_WRLCK: c_int = 1;
        unsafe extern "C" {
            fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        }
        let fd = file.as_raw_fd();
        // SAFETY: `fd` is a valid open descriptor borrowed from `file`.
        let rc = unsafe { fcntl(fd, F_SETLEASE, F_WRLCK) };
        if rc == 0 {
            Ok(KernelWriteLease {
                fd,
                _marker: std::marker::PhantomData,
            })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    {
        use std::ffi::c_int;
        use std::os::fd::AsRawFd;
        const F_SETLEASE: c_int = 106;
        const F_UNLCK: c_int = 2;
        const F_WRLCK: c_int = 3;
        unsafe extern "C" {
            fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        }
        let fd = file.as_raw_fd();
        // SAFETY: `fd` is a valid open descriptor borrowed from `file`.
        let rc = unsafe { fcntl(fd, F_SETLEASE, F_WRLCK) };
        if rc == 0 {
            let _ = unsafe { fcntl(fd, F_SETLEASE, F_UNLCK) };
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Darwin VFS lease semantics do not prove exclusive open-descriptor ownership",
            ))
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        ))
    ))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel write lease constants are not verified on this Linux architecture",
        ))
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

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
pub(super) struct PrepareSwapHooks<BeforeBind, AfterSync, BeforeCommit> {
    pub(super) before_temp_bind: BeforeBind,
    pub(super) after_temp_sync: AfterSync,
    pub(super) before_commit: BeforeCommit,
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
pub(super) struct CommitExchangeHooks<
    AfterCommitSwap,
    AfterInstalledCheck,
    BeforeRollback,
    BeforeRollbackSwap,
> {
    pub(super) after_commit_swap: AfterCommitSwap,
    pub(super) after_installed_check: AfterInstalledCheck,
    pub(super) before_rollback: BeforeRollback,
    pub(super) before_rollback_swap: BeforeRollbackSwap,
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
struct PreparedSwap {
    locked_target: File,
    initial_fp: FileFingerprint,
    tmp_path: PathBuf,
    proposed_fp: FileFingerprint,
    exclusivity: ExclusivityMode,
    guard: TempFileGuard,
}

pub(super) fn refuse_unsupported_atomic_exchange(
    rel_path: &Path,
    cause: Option<&io::Error>,
) -> SuggestionError {
    let message = match cause {
        Some(error) => format!(
            "refusing atomic swap on filesystem or platform without verified atomic exchange support and exclusive kernel file lease: {error}"
        ),
        None => {
            "refusing atomic swap on platform without verified atomic exchange support and exclusive kernel file lease".to_owned()
        }
    };
    SuggestionError::Io {
        path: Some(rel_path.to_path_buf()),
        message,
    }
}

fn lock_and_verify_initial_target(
    target: &SwapTarget<'_>,
) -> Result<(File, FileFingerprint, fs::Permissions), SuggestionError> {
    if target.target_abs.parent().is_none() {
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: "target file has no parent directory".to_owned(),
        });
    }

    // Open and acquire a non-blocking exclusive lock on the live target file;
    // refuse immediately if another cooperative writer holds the lock.
    let locked_target = open_regular_no_follow(target.target_abs, target.rel_path)?;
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
        &locked_target,
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    )?;
    Ok((locked_target, initial_fp, permissions))
}

/// Atomically replace `target_abs` with `new_bytes` only if the authorized file remains
/// locked, regular, byte-identical to `expected_sha256`, and provably free of concurrent open
/// descriptors through commit and cleanup (failing closed on platforms or filesystems without
/// both verified atomic exchange and kernel write leases).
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
    #[cfg(target_os = "linux")]
    {
        let SwapHooks {
            after_temp_sync,
            before_commit,
            before_rollback,
        } = hooks;
        atomic_replace_with_exchange(
            target,
            new_bytes,
            ExclusivityMode::KernelLease,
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
            },
            atomic_exchange_paths,
        )
    }

    #[cfg(not(target_os = "linux"))]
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

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
pub(super) fn atomic_replace_with_exchange<B0, A, B, C, I, D, F, E>(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    exclusivity: ExclusivityMode,
    prepare_hooks: PrepareSwapHooks<B0, A, B>,
    commit_hooks: CommitExchangeHooks<C, I, D, F>,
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
    E: FnMut(&Path, &Path) -> io::Result<()>,
{
    let prepared = prepare_locked_swap(target, new_bytes, exclusivity, prepare_hooks)?;
    prepared.commit_with_exchange(target, commit_hooks, exchange)
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn probe_exclusivity_before_temp(
    locked_target: &File,
    rel_path: &Path,
    exclusivity: ExclusivityMode,
) -> Result<(), SuggestionError> {
    match exclusivity {
        ExclusivityMode::KernelLease => match acquire_kernel_write_lease(locked_target) {
            Ok(lease) => {
                drop(lease);
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(SuggestionError::Io {
                path: Some(rel_path.to_path_buf()),
                message: format!(
                    "refusing swap because target file has concurrent open descriptors (kernel write lease busy: {error})"
                ),
            }),
            Err(error) => Err(refuse_unsupported_atomic_exchange(rel_path, Some(&error))),
        },
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        ExclusivityMode::Simulated { allow_probe, .. } => {
            if allow_probe {
                Ok(())
            } else {
                Err(refuse_unsupported_atomic_exchange(rel_path, None))
            }
        }
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn cleanup_or_report_preserved(
    guard: &mut TempFileGuard,
    error: SuggestionError,
) -> SuggestionError {
    if guard.try_cleanup_owned() {
        error
    } else {
        attach_preserved_path(error, &guard.path)
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn prepare_locked_swap<B0, A, B>(
    target: &SwapTarget<'_>,
    new_bytes: &[u8],
    exclusivity: ExclusivityMode,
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

    // Refuse before creating any sibling `.tmp` file if the platform/filesystem cannot prove
    // kernel-level exclusive open-descriptor ownership or if another open descriptor already exists.
    probe_exclusivity_before_temp(&locked_target, target.rel_path, exclusivity)?;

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
    let mut guard = TempFileGuard::new(tmp_path.clone(), exclusivity);
    if let Err(error) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.set_permissions(permissions))
        .and_then(|()| tmp_file.sync_all())
    {
        guard.disarm();
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!(
                "could not write temporary swap file ({error}); recoverable file preserved at {}",
                tmp_path.display()
            ),
        });
    }

    before_temp_bind(&tmp_path);

    // Verify synced temporary file bytes and on-disk fingerprint before binding ownership.
    // On any failure before `bind_owned`, preserve `tmp_path` on disk and report its path.
    if let Err(error) = tmp_file.seek(SeekFrom::Start(0)) {
        guard.disarm();
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!(
                "could not seek temporary swap file for verification ({error}); recoverable file preserved at {}",
                tmp_path.display()
            ),
        });
    }
    let mut synced_bytes = Vec::with_capacity(new_bytes.len());
    if let Err(error) = tmp_file.read_to_end(&mut synced_bytes) {
        guard.disarm();
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!(
                "could not read back temporary swap file ({error}); recoverable file preserved at {}",
                tmp_path.display()
            ),
        });
    }
    if sha256::digest(&synced_bytes) != *target.proposed_sha256 {
        guard.disarm();
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!(
                "temporary swap file digest mismatch before ownership bind; recoverable file preserved at {}",
                tmp_path.display()
            ),
        });
    }

    let proposed_meta = match tmp_file.metadata() {
        Ok(meta) => meta,
        Err(error) => {
            guard.disarm();
            return Err(SuggestionError::Io {
                path: Some(target.rel_path.to_path_buf()),
                message: format!(
                    "could not inspect temporary swap file ({error}); recoverable file preserved at {}",
                    tmp_path.display()
                ),
            });
        }
    };
    let proposed_lstat = match fs::symlink_metadata(&tmp_path) {
        Ok(meta) => meta,
        Err(error) => {
            guard.disarm();
            return Err(SuggestionError::Io {
                path: Some(target.rel_path.to_path_buf()),
                message: format!(
                    "could not inspect temporary swap path on disk ({error}); recoverable file preserved at {}",
                    tmp_path.display()
                ),
            });
        }
    };
    let proposed_fp = match fingerprint_from_metadata(&proposed_meta, &tmp_path) {
        Ok(fp) => fp,
        Err(error) => {
            guard.disarm();
            return Err(attach_preserved_path(error, &tmp_path));
        }
    };
    let proposed_lstat_fp = match fingerprint_from_metadata(&proposed_lstat, &tmp_path) {
        Ok(fp) => fp,
        Err(error) => {
            guard.disarm();
            return Err(attach_preserved_path(error, &tmp_path));
        }
    };
    if proposed_lstat.file_type().is_symlink()
        || !proposed_lstat.file_type().is_file()
        || proposed_lstat_fp != proposed_fp
    {
        guard.disarm();
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!(
                "temporary swap path changed before ownership bind; recoverable file preserved at {}",
                tmp_path.display()
            ),
        });
    }
    guard.bind_owned(proposed_fp, *target.proposed_sha256);
    drop(tmp_file);

    after_temp_sync();

    // Re-verify the live path's metadata AND locked handle bytes without opening a second handle.
    let live_lstat = match fs::symlink_metadata(target.target_abs) {
        Ok(meta) => meta,
        Err(error) => {
            return Err(cleanup_or_report_preserved(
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
            &mut guard,
            SuggestionError::UnauthorizedSource {
                path: target.rel_path.to_path_buf(),
                reason: "target is no longer an authorized regular file".to_owned(),
            },
        ));
    }
    let live_fp = match fingerprint_from_metadata(&live_lstat, target.rel_path) {
        Ok(fp) => fp,
        Err(error) => return Err(cleanup_or_report_preserved(&mut guard, error)),
    };
    if live_fp != initial_fp {
        return Err(cleanup_or_report_preserved(
            &mut guard,
            SuggestionError::SourceChanged {
                path: target.rel_path.to_path_buf(),
                expected_sha256: sha256::to_hex(target.expected_sha256),
                actual_sha256: "replaced-or-modified-before-commit".to_owned(),
            },
        ));
    }
    if let Err(error) = read_and_verify_digest(
        &locked_target,
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    ) {
        return Err(cleanup_or_report_preserved(&mut guard, error));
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
        return Err(SuggestionError::Io {
            path: Some(target.rel_path.to_path_buf()),
            message: format!(
                "temporary swap file failed pre-commit verification; divergent bytes preserved at {}",
                tmp_path.display()
            ),
        });
    }

    Ok(PreparedSwap {
        locked_target,
        initial_fp,
        tmp_path,
        proposed_fp,
        exclusivity,
        guard,
    })
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
enum DisplacedUnlinkFailure {
    /// Displaced original inode bytes or metadata changed after `verify_displaced_matches`.
    DisplacedChanged(SuggestionError),
    /// Exclusive open-descriptor ownership of the displaced original could not be proven.
    ExclusivityUnproven(String),
    /// `tmp_path` no longer refers to the displaced original inode or `unlink` itself failed.
    TmpPathDiverged(String),
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
impl PreparedSwap {
    fn commit_with_exchange<C, I, D, F>(
        mut self,
        target: &SwapTarget<'_>,
        commit_hooks: CommitExchangeHooks<C, I, D, F>,
        mut exchange: impl FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<(), SuggestionError>
    where
        C: FnOnce(),
        I: FnOnce(),
        D: FnOnce(),
        F: FnOnce(),
    {
        let CommitExchangeHooks {
            after_commit_swap,
            after_installed_check,
            before_rollback,
            before_rollback_swap,
        } = commit_hooks;

        // 1st swap: atomically exchange `tmp_path` and `target_abs`.
        if let Err(error) = exchange(&self.tmp_path, target.target_abs) {
            let swap_err = if error.kind() == io::ErrorKind::Unsupported {
                refuse_unsupported_atomic_exchange(target.rel_path, Some(&error))
            } else {
                SuggestionError::Io {
                    path: Some(target.rel_path.to_path_buf()),
                    message: format!(
                        "refusing swap because atomic exchange is unavailable or failed: {error}"
                    ),
                }
            };
            return Err(cleanup_or_report_preserved(&mut self.guard, swap_err));
        }

        after_commit_swap();

        // Verify the displaced inode at `tmp_path` matches `initial_fp` and `expected_sha256`
        // (dropping the temporary inspection descriptor before returning).
        let displaced_ok = verify_displaced_matches(
            &self.tmp_path,
            target.rel_path,
            self.initial_fp,
            target.expected_sha256,
            target.proposed_sha256,
        );
        match displaced_ok {
            Ok(()) => {
                // Verify the exact validated proposal (`self.proposed_fp` and `proposed_sha256`)
                // is effectively installed at `target_abs` before attempting displaced cleanup.
                if !path_matches_fingerprint_and_digest(
                    target.target_abs,
                    target.rel_path,
                    self.proposed_fp,
                    target.proposed_sha256,
                ) {
                    // `target_abs` diverged after exchange (whether via atomic rename or via
                    // in-place truncation keeping the same inode). Never delete either file:
                    // keep the concurrent edit intact at `target_abs`, preserve the displaced
                    // original at `tmp_path`, and report where the displaced bytes were saved.
                    self.guard.disarm();
                    return Err(SuggestionError::SourceChanged {
                        path: target.rel_path.to_path_buf(),
                        expected_sha256: sha256::to_hex(target.proposed_sha256),
                        actual_sha256: format!(
                            "modified-after-commit (divergent bytes preserved at {})",
                            self.tmp_path.display()
                        ),
                    });
                }

                after_installed_check();

                // Remove the displaced original ONLY while holding proven exclusive open-descriptor
                // ownership (`F_SETLEASE` `F_WRLCK`) AND re-verifying `(initial_fp, expected_sha256)`
                // under that active lease so an open-descriptor writer can never lose edits.
                match remove_open_file_if_proven_exclusively_owned(
                    &self.locked_target,
                    &self.tmp_path,
                    self.initial_fp,
                    target,
                    self.exclusivity,
                ) {
                    Ok(()) => {
                        self.guard.disarm();
                        Ok(())
                    }
                    Err(DisplacedUnlinkFailure::TmpPathDiverged(reason)) => {
                        self.guard.disarm();
                        Err(SuggestionError::Io {
                            path: Some(target.rel_path.to_path_buf()),
                            message: format!(
                                "{reason}; recoverable file preserved at {}",
                                self.tmp_path.display()
                            ),
                        })
                    }
                    Err(DisplacedUnlinkFailure::DisplacedChanged(conflict_err)) => self
                        .rollback_or_preserve_displaced(
                            target,
                            conflict_err,
                            before_rollback,
                            before_rollback_swap,
                            &mut exchange,
                        ),
                    Err(DisplacedUnlinkFailure::ExclusivityUnproven(reason)) => {
                        let conflict_err = SuggestionError::Io {
                            path: Some(target.rel_path.to_path_buf()),
                            message: format!(
                                "{reason}; recoverable source restored at {}",
                                target.rel_path.display()
                            ),
                        };
                        self.rollback_or_preserve_displaced(
                            target,
                            conflict_err,
                            before_rollback,
                            before_rollback_swap,
                            &mut exchange,
                        )
                    }
                }
            }
            Err(conflict_err) => self.rollback_or_preserve_displaced(
                target,
                conflict_err,
                before_rollback,
                before_rollback_swap,
                &mut exchange,
            ),
        }
    }

    fn rollback_or_preserve_displaced(
        &mut self,
        target: &SwapTarget<'_>,
        conflict_err: SuggestionError,
        before_rollback: impl FnOnce(),
        before_rollback_swap: impl FnOnce(),
        exchange: &mut impl FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<(), SuggestionError> {
        // `tmp_path` holds a concurrent or unprovably-owned version; NEVER delete it blindly.
        before_rollback();

        // Check whether `target_abs` still holds our exact unmodified proposal
        // (`proposed_fp` and `proposed_sha256`). If a second concurrent edit
        // (`concurrent_2`, via rename or same-inode truncation) already altered
        // `target_abs`, keep `concurrent_2` live at `target_abs`, preserve
        // `tmp_path`, and report where the displaced bytes were saved.
        let target_still_ours = path_matches_fingerprint_and_digest(
            target.target_abs,
            target.rel_path,
            self.proposed_fp,
            target.proposed_sha256,
        );
        if !target_still_ours {
            self.guard.disarm();
            return Err(attach_preserved_path(conflict_err, &self.tmp_path));
        }

        before_rollback_swap();

        // 2nd swap: attempt to restore the displaced version back onto `target_abs`.
        if let Err(rollback_err) = exchange(&self.tmp_path, target.target_abs) {
            self.guard.disarm();
            return Err(SuggestionError::Io {
                path: Some(target.rel_path.to_path_buf()),
                message: format!(
                    "concurrent edit or open descriptor detected at commit and rollback failed ({rollback_err}); divergent bytes preserved at {}",
                    self.tmp_path.display()
                ),
            });
        }

        // Verify what landed in `tmp_path` after the rollback exchange:
        // - If a second concurrent edit (`concurrent_2`, via rename or same-inode truncation)
        //   raced into `target_abs` right before rollback, `tmp_path` now holds `concurrent_2`;
        //   disarm `guard`, 3rd-swap `concurrent_2` back onto `target_abs` (leaving the first
        //   version preserved at `tmp_path`), and report `tmp_path`.
        // - Otherwise, remove our unused `proposed` file ONLY if exclusive ownership and digest
        //   are proven; if exclusive ownership cannot be proven, preserve `tmp_path` and report it.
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
                        "concurrent edit detected during rollback and third-swap recovery failed ({recovery_err}); divergent bytes preserved at {}",
                        self.tmp_path.display()
                    ),
                });
            }
            return Err(attach_preserved_path(conflict_err, &self.tmp_path));
        }

        Err(cleanup_or_report_preserved(&mut self.guard, conflict_err))
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn attach_preserved_path(error: SuggestionError, preserved_path: &Path) -> SuggestionError {
    let location = preserved_path.display();
    match error {
        SuggestionError::SourceChanged {
            path,
            expected_sha256,
            actual_sha256,
        } => SuggestionError::SourceChanged {
            path,
            expected_sha256,
            actual_sha256: format!("{actual_sha256} (divergent bytes preserved at {location})"),
        },
        SuggestionError::AlreadyApplied { path, sha256 } => SuggestionError::AlreadyApplied {
            path,
            sha256: format!("{sha256} (divergent bytes preserved at {location})"),
        },
        SuggestionError::Io { path, message } => SuggestionError::Io {
            path,
            message: format!("{message}; divergent bytes preserved at {location}"),
        },
        other => other,
    }
}

#[cfg(any(target_os = "linux", test))]
fn remove_path_if_proven_exclusively_owned(
    path: &Path,
    expected_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
    exclusivity: ExclusivityMode,
) -> bool {
    #[cfg(not(any(target_os = "linux", all(test, target_os = "macos"))))]
    {
        let _ = (path, expected_fp, expected_sha256, exclusivity);
        false
    }

    #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;

        let Ok(file) = open_regular_no_follow(path, path) else {
            return false;
        };
        let _lease = match exclusivity {
            ExclusivityMode::KernelLease => match acquire_kernel_write_lease(&file) {
                Ok(lease) => Some(lease),
                Err(_) => return false,
            },
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            ExclusivityMode::Simulated {
                allow_guard_unlink, ..
            } => {
                if !allow_guard_unlink {
                    return false;
                }
                None
            }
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
        {
            return false;
        }
        let mut bytes = Vec::new();
        let mut reader = &file;
        if reader.read_to_end(&mut bytes).is_err() || sha256::digest(&bytes) != *expected_sha256 {
            return false;
        }
        fs::remove_file(path).is_ok()
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn remove_open_file_if_proven_exclusively_owned(
    file: &File,
    path: &Path,
    initial_fp: FileFingerprint,
    target: &SwapTarget<'_>,
    exclusivity: ExclusivityMode,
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

    let _lease = match exclusivity {
        ExclusivityMode::KernelLease => match acquire_kernel_write_lease(file) {
            Ok(lease) => Some(lease),
            Err(error) => {
                if let Err(change_err) = read_and_verify_digest(
                    file,
                    target.rel_path,
                    target.expected_sha256,
                    target.proposed_sha256,
                ) {
                    return Err(DisplacedUnlinkFailure::DisplacedChanged(change_err));
                }
                return Err(DisplacedUnlinkFailure::ExclusivityUnproven(format!(
                    "refusing displaced source removal without proven exclusive kernel lease: {error}"
                )));
            }
        },
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        ExclusivityMode::Simulated {
            allow_displaced_unlink,
            ..
        } => {
            if !allow_displaced_unlink {
                if let Err(change_err) = read_and_verify_digest(
                    file,
                    target.rel_path,
                    target.expected_sha256,
                    target.proposed_sha256,
                ) {
                    return Err(DisplacedUnlinkFailure::DisplacedChanged(change_err));
                }
                return Err(DisplacedUnlinkFailure::ExclusivityUnproven(
                    "refusing displaced source removal without proven exclusive ownership"
                        .to_owned(),
                ));
            }
            None
        }
    };

    if let Err(change_err) = read_and_verify_digest(
        file,
        target.rel_path,
        target.expected_sha256,
        target.proposed_sha256,
    ) {
        return Err(DisplacedUnlinkFailure::DisplacedChanged(change_err));
    }

    let meta = file.metadata().map_err(|error| {
        DisplacedUnlinkFailure::ExclusivityUnproven(format!(
            "could not inspect leased displaced source metadata: {error}"
        ))
    })?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err(DisplacedUnlinkFailure::ExclusivityUnproven(format!(
            "displaced source link count is {} (expected 1)",
            meta.nlink()
        )));
    }
    let current_fp = fingerprint_from_metadata(&meta, target.rel_path)
        .map_err(DisplacedUnlinkFailure::DisplacedChanged)?;
    if current_fp != initial_fp {
        return Err(DisplacedUnlinkFailure::DisplacedChanged(
            SuggestionError::SourceChanged {
                path: target.rel_path.to_path_buf(),
                expected_sha256: sha256::to_hex(target.expected_sha256),
                actual_sha256: "metadata-changed-after-displaced-check".to_owned(),
            },
        ));
    }

    let post_lstat = fs::symlink_metadata(path).map_err(|error| {
        DisplacedUnlinkFailure::TmpPathDiverged(format!(
            "could not re-inspect displaced temporary swap path under lease: {error}"
        ))
    })?;
    if post_lstat.file_type().is_symlink()
        || !post_lstat.file_type().is_file()
        || post_lstat.dev() != initial_fp.dev
        || post_lstat.ino() != initial_fp.ino
        || post_lstat.nlink() != 1
    {
        return Err(DisplacedUnlinkFailure::TmpPathDiverged(
            "displaced temporary swap path changed or gained links under lease".to_owned(),
        ));
    }

    fs::remove_file(path).map_err(|error| {
        DisplacedUnlinkFailure::TmpPathDiverged(format!(
            "could not remove verified displaced temporary swap path: {error}"
        ))
    })?;
    Ok(())
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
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

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn verify_displaced_matches(
    displaced_path: &Path,
    rel_path: &Path,
    initial_fp: FileFingerprint,
    expected_sha256: &[u8; 32],
    proposed_sha256: &[u8; 32],
) -> Result<(), SuggestionError> {
    let displaced_file = open_regular_no_follow(displaced_path, rel_path)?;
    let displaced_meta = displaced_file
        .metadata()
        .map_err(|error| SuggestionError::Io {
            path: Some(rel_path.to_path_buf()),
            message: format!("could not inspect displaced file after atomic exchange: {error}"),
        })?;
    let displaced_fp = fingerprint_from_metadata(&displaced_meta, rel_path)?;
    read_and_verify_digest(&displaced_file, rel_path, expected_sha256, proposed_sha256)?;
    if displaced_fp != initial_fp {
        return Err(SuggestionError::SourceChanged {
            path: rel_path.to_path_buf(),
            expected_sha256: sha256::to_hex(expected_sha256),
            actual_sha256: "concurrent-rename-at-commit".to_owned(),
        });
    }
    Ok(())
}
