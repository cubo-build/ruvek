// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Private lease metadata persistence and exclusive store locking.
//!
//! Lease records live under `<root>/.ruvek-leases/entries/` and are written
//! atomically via sibling temp files (`create_new` + `sync_all` + `rename`).
//! Each record carries a version header and a terminal `END` marker so
//! truncated or malformed files fail closed.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::error::{LeaseError, is_no_space};
use super::fs_safe::{
    ValidatedDir, create_new_file_nofollow, ensure_real_subdir, open_or_create_lock_nofollow,
    verify_dir_identity,
};

pub(crate) const PRIVATE_STORE_DIR: &str = ".ruvek-leases";
pub(crate) const ENTRIES_SUBDIR: &str = "entries";
pub(crate) const TRASH_SUBDIR: &str = "trash";
const STORE_LOCK_NAME: &str = "store.lock";
const FORMAT_HEADER: &str = "ruvek-cache-lease-v1";
const FORMAT_END: &str = "END";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Validated non-empty identifier for the worktree or checkout owning a lease.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId(String);

impl OwnerId {
    /// Creates a validated [`OwnerId`], rejecting empty strings or control
    /// characters that could corrupt line-oriented storage.
    ///
    /// # Errors
    /// Returns [`LeaseError::InvalidInput`] if `raw` is empty, whitespace-only,
    /// or contains control characters.
    pub fn new(raw: impl Into<String>) -> Result<Self, LeaseError> {
        let raw = raw.into();
        if raw.trim().is_empty() {
            return Err(LeaseError::invalid_input(
                "owner",
                "owner identifier cannot be empty",
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(LeaseError::invalid_input(
                "owner",
                "owner identifier cannot contain control characters",
            ));
        }
        Ok(Self(raw))
    }

    /// Underlying owner identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OwnerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated relative path of a managed entry strictly inside a lease root.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryPath(PathBuf);

impl EntryPath {
    /// Creates a validated [`EntryPath`], rejecting empty paths, absolute
    /// paths, `.` or `..` components, control characters, and paths targeting
    /// the private lease store directory itself.
    ///
    /// # Errors
    /// Returns [`LeaseError::PathEscape`] or [`LeaseError::InvalidInput`] if
    /// `raw` violates containment or normalization rules.
    pub fn new(raw: impl AsRef<Path>) -> Result<Self, LeaseError> {
        let raw = raw.as_ref();
        if raw.as_os_str().is_empty() {
            return Err(LeaseError::path_escape(raw, "entry path cannot be empty"));
        }
        let mut normalized = PathBuf::new();
        let mut saw_normal = false;
        let mut first_component: Option<String> = None;
        for component in raw.components() {
            match component {
                Component::Normal(part) => {
                    let Some(text) = part.to_str() else {
                        return Err(LeaseError::invalid_input(
                            "entry",
                            "entry path must be valid UTF-8",
                        ));
                    };
                    if text.is_empty() || text.chars().any(char::is_control) {
                        return Err(LeaseError::invalid_input(
                            "entry",
                            "entry path contains invalid characters",
                        ));
                    }
                    if first_component.is_none() {
                        first_component = Some(text.to_owned());
                    }
                    normalized.push(text);
                    saw_normal = true;
                }
                Component::ParentDir => {
                    return Err(LeaseError::path_escape(
                        raw,
                        "entry path cannot contain '..'",
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(LeaseError::path_escape(
                        raw,
                        "entry path must be relative to the managed root",
                    ));
                }
                Component::CurDir => {
                    return Err(LeaseError::path_escape(
                        raw,
                        "entry path cannot contain '.' components",
                    ));
                }
            }
        }
        if !saw_normal {
            return Err(LeaseError::path_escape(
                raw,
                "entry path has no concrete path component",
            ));
        }
        if first_component.as_deref() == Some(PRIVATE_STORE_DIR) {
            return Err(LeaseError::path_escape(
                raw,
                "entry path cannot target the private lease metadata store",
            ));
        }
        Ok(Self(normalized))
    }

    /// Underlying relative path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Canonical slash-separated UTF-8 string for deterministic storage.
    pub(crate) fn canonical_key(&self) -> String {
        self.0
            .components()
            .filter_map(|c| match c {
                Component::Normal(part) => part.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

impl fmt::Display for EntryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_key())
    }
}

/// Persisted metadata for a single leased build directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRecord {
    pub(crate) entry: EntryPath,
    pub(crate) owner: OwnerId,
    pub(crate) generation: u64,
    pub(crate) expires_at: SystemTime,
    pub(crate) size_bytes: u64,
    pub(crate) active: bool,
}

impl LeaseRecord {
    /// Relative entry path inside the managed root.
    #[must_use]
    pub fn entry(&self) -> &EntryPath {
        &self.entry
    }

    /// Owner recorded on this lease.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Monotonically increasing generation counter for this entry.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Expiry timestamp after which the lease is eligible for reclamation.
    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    /// Recorded size of the entry in bytes.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Returns `true` if the lease is marked active and has not expired at `now`.
    #[must_use]
    pub fn is_active_at(&self, now: SystemTime) -> bool {
        self.active && now < self.expires_at
    }

    /// Returns `true` if the lease is released or expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        !self.is_active_at(now)
    }
}

/// Exclusive OS lock guard over the private lease store.
///
/// Explicitly unlocks on [`Drop`] so forked child processes cannot inherit a
/// held lock through a duplicated file descriptor.
pub(crate) struct StoreLockGuard {
    file: File,
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Layout of the private store directories under `<root>/.ruvek-leases/`.
#[derive(Clone, Debug)]
pub(crate) struct PrivateStoreLayout {
    pub(crate) root: ValidatedDir,
    pub(crate) meta_dir: ValidatedDir,
    pub(crate) entries_dir: ValidatedDir,
    pub(crate) trash_dir: ValidatedDir,
}

impl PrivateStoreLayout {
    pub(crate) fn ensure(root: ValidatedDir) -> Result<Self, LeaseError> {
        let meta_dir = ensure_real_subdir(&root, PRIVATE_STORE_DIR)?;
        let entries_dir = ensure_real_subdir(&meta_dir, ENTRIES_SUBDIR)?;
        let trash_dir = ensure_real_subdir(&meta_dir, TRASH_SUBDIR)?;
        Ok(Self {
            root,
            meta_dir,
            entries_dir,
            trash_dir,
        })
    }

    pub(crate) fn verify(&self) -> Result<(), LeaseError> {
        verify_dir_identity(&self.root)?;
        verify_dir_identity(&self.meta_dir)?;
        verify_dir_identity(&self.entries_dir)?;
        verify_dir_identity(&self.trash_dir)?;
        Ok(())
    }

    /// Acquires the exclusive store lock, waiting if another thread or process
    /// holds it briefly.
    pub(crate) fn lock_exclusive(&self) -> Result<StoreLockGuard, LeaseError> {
        self.verify()?;
        let file = open_or_create_lock_nofollow(&self.meta_dir, STORE_LOCK_NAME)?;
        file.lock()
            .map_err(|error| LeaseError::io("lock private lease store", error))?;
        Ok(StoreLockGuard { file })
    }

    pub(crate) fn record_path(&self, entry: &EntryPath) -> PathBuf {
        let encoded = encode_hex(entry.canonical_key().as_bytes());
        self.entries_dir.path.join(format!("{encoded}.lease"))
    }

    pub(crate) fn read_record(&self, entry: &EntryPath) -> Result<Option<LeaseRecord>, LeaseError> {
        self.verify()?;
        let path = self.record_path(entry);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(LeaseError::path_escape(
                        &path,
                        "lease record is not a regular file",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(LeaseError::io("inspect lease record", error)),
        }
        let raw = fs::read_to_string(&path)
            .map_err(|error| LeaseError::io("read lease record", error))?;
        let record = decode_record(&path, &raw)?;
        if &record.entry != entry {
            return Err(LeaseError::CorruptRecord {
                path,
                detail: format!(
                    "record entry '{}' does not match expected '{}'",
                    record.entry, entry
                ),
            });
        }
        Ok(Some(record))
    }

    pub(crate) fn list_records(&self) -> Result<Vec<LeaseRecord>, LeaseError> {
        self.verify()?;
        let mut records = Vec::new();
        let read_dir = fs::read_dir(&self.entries_dir.path)
            .map_err(|error| LeaseError::io("read lease entries directory", error))?;
        for item in read_dir {
            let item = item.map_err(|error| LeaseError::io("iterate lease entries", error))?;
            let path = item.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".lease") || name.starts_with(".tmp-") {
                continue;
            }
            let meta = fs::symlink_metadata(&path)
                .map_err(|error| LeaseError::io("inspect lease record", error))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(LeaseError::path_escape(
                    &path,
                    "lease record is not a regular file",
                ));
            }
            let raw = fs::read_to_string(&path)
                .map_err(|error| LeaseError::io("read lease record", error))?;
            records.push(decode_record(&path, &raw)?);
        }
        records.sort_by(|a, b| a.entry.cmp(&b.entry));
        Ok(records)
    }

    pub(crate) fn write_record(&self, record: &LeaseRecord) -> Result<(), LeaseError> {
        self.verify()?;
        let final_path = self.record_path(&record.entry);
        let encoded = encode_record(record);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = self
            .entries_dir
            .path
            .join(format!(".tmp-{}-{seq}.lease", std::process::id()));

        let write_result = (|| -> io::Result<()> {
            let mut file = create_new_file_nofollow(&temp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp_path, &final_path)?;
            Ok(())
        })();

        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            if is_no_space(&error) {
                return Err(LeaseError::NoSpace {
                    path: final_path,
                    detail: error.to_string(),
                });
            }
            return Err(LeaseError::io("write lease record", error));
        }
        Ok(())
    }

    pub(crate) fn remove_record(&self, entry: &EntryPath) -> Result<(), LeaseError> {
        self.verify()?;
        let path = self.record_path(entry);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(LeaseError::io("remove lease record", error)),
        }
    }
}

fn encode_record(record: &LeaseRecord) -> String {
    let (secs, nanos) = system_time_to_epoch(record.expires_at);
    format!(
        "{FORMAT_HEADER}\nentry={}\nowner={}\ngeneration={}\nexpires_secs={secs}\nexpires_nanos={nanos}\nsize_bytes={}\nactive={}\n{FORMAT_END}\n",
        record.entry.canonical_key(),
        record.owner.as_str(),
        record.generation,
        record.size_bytes,
        if record.active { "1" } else { "0" },
    )
}

fn decode_record(path: &Path, raw: &str) -> Result<LeaseRecord, LeaseError> {
    let mut lines = raw.lines();
    let Some(header) = lines.next() else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "empty lease record".to_owned(),
        });
    };
    if header != FORMAT_HEADER {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: format!("unsupported header '{header}'"),
        });
    }

    let mut entry: Option<EntryPath> = None;
    let mut owner: Option<OwnerId> = None;
    let mut generation: Option<u64> = None;
    let mut expires_secs: Option<u64> = None;
    let mut expires_nanos: Option<u32> = None;
    let mut size_bytes: Option<u64> = None;
    let mut active: Option<bool> = None;
    let mut saw_end = false;

    for line in lines {
        if line == FORMAT_END {
            saw_end = true;
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(LeaseError::CorruptRecord {
                path: path.to_path_buf(),
                detail: format!("malformed line '{line}'"),
            });
        };
        match key {
            "entry" => {
                entry = Some(
                    EntryPath::new(value).map_err(|err| LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: format!("invalid entry path: {err}"),
                    })?,
                );
            }
            "owner" => {
                owner = Some(
                    OwnerId::new(value).map_err(|err| LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: format!("invalid owner: {err}"),
                    })?,
                );
            }
            "generation" => {
                generation =
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|err| LeaseError::CorruptRecord {
                                path: path.to_path_buf(),
                                detail: format!("invalid generation: {err}"),
                            })?,
                    );
            }
            "expires_secs" => {
                expires_secs =
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|err| LeaseError::CorruptRecord {
                                path: path.to_path_buf(),
                                detail: format!("invalid expires_secs: {err}"),
                            })?,
                    );
            }
            "expires_nanos" => {
                let nanos = value
                    .parse::<u32>()
                    .map_err(|err| LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: format!("invalid expires_nanos: {err}"),
                    })?;
                if nanos >= 1_000_000_000 {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "expires_nanos out of range".to_owned(),
                    });
                }
                expires_nanos = Some(nanos);
            }
            "size_bytes" => {
                size_bytes =
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|err| LeaseError::CorruptRecord {
                                path: path.to_path_buf(),
                                detail: format!("invalid size_bytes: {err}"),
                            })?,
                    );
            }
            "active" => {
                active = Some(match value {
                    "1" => true,
                    "0" => false,
                    _ => {
                        return Err(LeaseError::CorruptRecord {
                            path: path.to_path_buf(),
                            detail: format!("invalid active flag '{value}'"),
                        });
                    }
                });
            }
            other => {
                return Err(LeaseError::CorruptRecord {
                    path: path.to_path_buf(),
                    detail: format!("unknown field '{other}'"),
                });
            }
        }
    }

    if !saw_end {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing terminal END marker".to_owned(),
        });
    }

    let (
        Some(entry),
        Some(owner),
        Some(generation),
        Some(secs),
        Some(nanos),
        Some(size_bytes),
        Some(active),
    ) = (
        entry,
        owner,
        generation,
        expires_secs,
        expires_nanos,
        size_bytes,
        active,
    )
    else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing required fields".to_owned(),
        });
    };

    let expires_at = UNIX_EPOCH
        .checked_add(Duration::new(secs, nanos))
        .ok_or_else(|| LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "expiry timestamp overflow".to_owned(),
        })?;

    Ok(LeaseRecord {
        entry,
        owner,
        generation,
        expires_at,
        size_bytes,
        active,
    })
}

fn system_time_to_epoch(time: SystemTime) -> (u64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs(), duration.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
