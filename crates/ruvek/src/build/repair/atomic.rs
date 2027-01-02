// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Recheck-and-atomic-replace helper with permission preservation and cleanup.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::error::Error;

const TEMP_ATTEMPTS: u32 = 32;
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteFault {
    CreateTemp,
    WriteTempPartial,
    SetPermissions,
    SyncTemp,
    Rename,
}

/// Expected on-disk state captured before an atomic replacement.
pub(super) struct ExpectedState<'a> {
    pub(super) workspace_root: &'a Path,
    pub(super) config_path: &'a Path,
    pub(super) expected_bytes: &'a [u8],
    pub(super) expected_permissions: Option<&'a Permissions>,
    #[cfg(unix)]
    pub(super) expected_identity: Option<(u64, u64)>,
}

/// Removes an uncommitted temporary staging file on drop.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Verifies `expected` against disk without mutating anything.
pub(super) fn recheck_target(expected: &ExpectedState<'_>) -> Result<Permissions, Error> {
    let dot_cargo = expected.workspace_root.join(".cargo");
    let dir_meta = fs::symlink_metadata(&dot_cargo).map_err(|source| Error::Read {
        path: dot_cargo.clone(),
        source,
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(Error::UnsafePath {
            path: dot_cargo,
            reason: "local `.cargo` directory changed or became a symlink",
        });
    }
    if expected.config_path.parent() != Some(dot_cargo.as_path()) {
        return Err(Error::UnsafePath {
            path: expected.config_path.to_path_buf(),
            reason: "repair target escapes `<workspace>/.cargo`",
        });
    }

    let meta = fs::symlink_metadata(expected.config_path).map_err(|source| Error::Read {
        path: expected.config_path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Error::UnsafePath {
            path: expected.config_path.to_path_buf(),
            reason: "local Cargo config is no longer a regular file",
        });
    }

    #[cfg(unix)]
    if let Some(expected_id) = expected.expected_identity {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != expected_id {
            return Err(Error::ConcurrentModification {
                path: expected.config_path.to_path_buf(),
            });
        }
    }

    if let Some(expected_perms) = expected.expected_permissions
        && meta.permissions() != *expected_perms
    {
        return Err(Error::ConcurrentModification {
            path: expected.config_path.to_path_buf(),
        });
    }

    let current = fs::read(expected.config_path).map_err(|source| Error::Read {
        path: expected.config_path.to_path_buf(),
        source,
    })?;
    if current != expected.expected_bytes {
        return Err(Error::ConcurrentModification {
            path: expected.config_path.to_path_buf(),
        });
    }

    Ok(meta.permissions())
}

/// Identity of the file installed by an atomic replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReplacedFile {
    #[cfg(unix)]
    pub(super) identity: (u64, u64),
}

/// Atomically replaces `expected.config_path` with `new_bytes` after rechecking
/// sources, original bytes, and file permissions.
pub(super) fn replace_atomically<F>(
    expected: &ExpectedState<'_>,
    new_bytes: &[u8],
    revalidate: F,
) -> Result<ReplacedFile, Error>
where
    F: Fn() -> Result<(), Error>,
{
    replace_atomically_inner(
        expected,
        new_bytes,
        revalidate,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
pub(super) fn replace_atomically_with_fault<F>(
    expected: &ExpectedState<'_>,
    new_bytes: &[u8],
    revalidate: F,
    fault: Option<WriteFault>,
) -> Result<ReplacedFile, Error>
where
    F: Fn() -> Result<(), Error>,
{
    replace_atomically_inner(expected, new_bytes, revalidate, fault)
}

fn replace_atomically_inner<F>(
    expected: &ExpectedState<'_>,
    new_bytes: &[u8],
    revalidate: F,
    #[cfg(test)] fault: Option<WriteFault>,
) -> Result<ReplacedFile, Error>
where
    F: Fn() -> Result<(), Error>,
{
    revalidate()?;
    let permissions = recheck_target(expected)?;
    let parent = expected
        .config_path
        .parent()
        .ok_or_else(|| Error::UnsafePath {
            path: expected.config_path.to_path_buf(),
            reason: "local Cargo config has no parent directory",
        })?;

    #[cfg(test)]
    if fault == Some(WriteFault::CreateTemp) {
        return Err(Error::Write {
            path: expected.config_path.to_path_buf(),
            stage: "create-temp",
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected create-temp failure",
            ),
        });
    }

    let (tmp_path, mut tmp_file) = create_unique_temp(parent, expected.config_path)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    #[cfg(test)]
    if fault == Some(WriteFault::SetPermissions) {
        return Err(Error::Write {
            path: tmp_path,
            stage: "set-permissions",
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected set-permissions failure",
            ),
        });
    }

    fs::set_permissions(&tmp_path, permissions).map_err(|source| Error::Write {
        path: tmp_path.clone(),
        stage: "set-permissions",
        source,
    })?;

    #[cfg(test)]
    if fault == Some(WriteFault::WriteTempPartial) {
        let half = new_bytes.len() / 2;
        let _ = tmp_file.write_all(&new_bytes[..half]);
        return Err(Error::Write {
            path: tmp_path,
            stage: "write-temp",
            source: io::Error::new(io::ErrorKind::WriteZero, "injected partial write failure"),
        });
    }

    tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.flush())
        .map_err(|source| Error::Write {
            path: tmp_path.clone(),
            stage: "write-temp",
            source,
        })?;

    #[cfg(test)]
    if fault == Some(WriteFault::SyncTemp) {
        return Err(Error::Write {
            path: tmp_path,
            stage: "sync-temp",
            source: io::Error::other("injected sync failure"),
        });
    }

    tmp_file.sync_all().map_err(|source| Error::Write {
        path: tmp_path.clone(),
        stage: "sync-temp",
        source,
    })?;
    #[cfg(unix)]
    let replaced_identity = {
        use std::os::unix::fs::MetadataExt;
        let meta = tmp_file.metadata().map_err(|source| Error::Write {
            path: tmp_path.clone(),
            stage: "stat-temp",
            source,
        })?;
        (meta.dev(), meta.ino())
    };
    drop(tmp_file);

    // Recheck sources, bytes, identity, and permissions immediately before rename.
    revalidate()?;
    let _ = recheck_target(expected)?;

    #[cfg(test)]
    if fault == Some(WriteFault::Rename) {
        return Err(Error::Write {
            path: expected.config_path.to_path_buf(),
            stage: "atomic-rename",
            source: io::Error::new(io::ErrorKind::PermissionDenied, "injected rename failure"),
        });
    }

    fs::rename(&tmp_path, expected.config_path).map_err(|source| Error::Write {
        path: expected.config_path.to_path_buf(),
        stage: "atomic-rename",
        source,
    })?;
    guard.disarm();
    Ok(ReplacedFile {
        #[cfg(unix)]
        identity: replaced_identity,
    })
}

fn create_unique_temp(parent: &Path, target: &Path) -> Result<(PathBuf, fs::File), Error> {
    let pid = std::process::id();
    for _ in 0..TEMP_ATTEMPTS {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".ruvek-repair-{pid}-{id}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(Error::Write {
                    path: target.to_path_buf(),
                    stage: "create-temp",
                    source,
                });
            }
        }
    }
    Err(Error::Write {
        path: target.to_path_buf(),
        stage: "create-temp",
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted temporary staging names",
        ),
    })
}
