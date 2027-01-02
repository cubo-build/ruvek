// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Lock-protected local filesystem state for cross-process build admission.
//!
//! Layout under `state_dir`:
//! - `admission.lock` — exclusive turnstile lock serializing scan, admit, queue, and release
//! - `holders/<id>.lock` — exclusive OS file lock held by the live reservation owner
//! - `holders/<id>.meta` — immutable reservation metadata readable while `.lock` is held
//! - `queue/<key>.lock` — exclusive OS file lock held by a live waiting client
//! - `queue/<key>.meta` — immutable waiter metadata readable while `.lock` is held

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::error::Error;
use super::ownership::{self, OwnerStatus};

const MAX_META_BYTES: u64 = 4096;
const META_VERSION: u32 = 1;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HolderRecord {
    pub(crate) id: u64,
    pub(crate) pid: u32,
    pub(crate) cpu_units: u32,
    pub(crate) memory_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WaiterRecord {
    pub(crate) key: String,
    pub(crate) pid: u32,
    pub(crate) cpu_units: u32,
    pub(crate) memory_bytes: u64,
}

#[derive(Debug, Default)]
pub(crate) struct ScanResult {
    pub(crate) active_holders: Vec<HolderRecord>,
    pub(crate) reclaimed_holders: Vec<HolderRecord>,
    pub(crate) unresolved_holders: usize,
    pub(crate) live_waiters: Vec<WaiterRecord>,
}

impl ScanResult {
    pub(crate) fn reserved_cpu(&self) -> u32 {
        self.active_holders
            .iter()
            .fold(0_u32, |acc, record| acc.saturating_add(record.cpu_units))
    }

    pub(crate) fn reserved_memory(&self) -> u64 {
        self.active_holders
            .iter()
            .fold(0_u64, |acc, record| acc.saturating_add(record.memory_bytes))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Store {
    #[cfg(test)]
    root: PathBuf,
    turnstile: PathBuf,
    holders_dir: PathBuf,
    queue_dir: PathBuf,
}

impl Store {
    pub(crate) fn open(root: PathBuf) -> Result<Self, Error> {
        reject_parent_traversal(&root)?;
        ensure_private_dir(&root)?;
        let holders_dir = root.join("holders");
        let queue_dir = root.join("queue");
        let turnstile = root.join("admission.lock");
        ensure_private_dir(&holders_dir)?;
        ensure_private_dir(&queue_dir)?;
        let _ = open_private_rw(&turnstile)?;
        Ok(Self {
            #[cfg(test)]
            root,
            turnstile,
            holders_dir,
            queue_dir,
        })
    }

    /// Acquire the exclusive turnstile lock serializing all state transitions.
    pub(crate) fn lock_turnstile(&self) -> Result<File, Error> {
        let file = open_private_rw(&self.turnstile)?;
        file.lock()
            .map_err(|source| Error::io("lock admission turnstile", source))?;
        Ok(file)
    }

    /// Scan all holders and waiters under the turnstile lock, reclaiming only
    /// entries whose exclusive lock is free AND whose owner process is confirmed dead.
    pub(crate) fn scan_and_reclaim(&self, _turnstile: &File) -> Result<ScanResult, Error> {
        let mut result = ScanResult::default();
        self.scan_holders(&mut result)?;
        self.scan_waiters(&mut result)?;
        Ok(result)
    }

    /// Create and lock a new holder entry under the turnstile lock.
    pub(crate) fn create_holder(
        &self,
        _turnstile: &File,
        cpu_units: u32,
        memory_bytes: u64,
    ) -> Result<(HolderRecord, File), Error> {
        let id = next_unique_id();
        let record = HolderRecord {
            id,
            pid: process::id(),
            cpu_units,
            memory_bytes,
        };
        let lock_path = self.holder_lock_path(id);
        let meta_path = self.holder_meta_path(id);

        let lock_file = open_private_rw(&lock_path)?;
        lock_file
            .lock()
            .map_err(|source| Error::io("lock holder reservation", source))?;

        if let Err(error) = write_holder_meta(&meta_path, &record) {
            drop(lock_file);
            let _ = fs::remove_file(&lock_path);
            return Err(error);
        }
        Ok((record, lock_file))
    }

    /// Release a holder entry under the turnstile lock.
    pub(crate) fn release_holder(&self, id: u64, lock_file: File) -> Result<(), Error> {
        let _turnstile = self.lock_turnstile()?;
        let meta_path = self.holder_meta_path(id);
        let lock_path = self.holder_lock_path(id);
        remove_if_exists(&meta_path)?;
        drop(lock_file);
        remove_if_exists(&lock_path)?;
        Ok(())
    }

    /// Create and lock a FIFO waiter entry under the turnstile lock.
    pub(crate) fn create_waiter(
        &self,
        _turnstile: &File,
        cpu_units: u32,
        memory_bytes: u64,
    ) -> Result<(WaiterRecord, File), Error> {
        let key = next_waiter_key();
        let record = WaiterRecord {
            key: key.clone(),
            pid: process::id(),
            cpu_units,
            memory_bytes,
        };
        let lock_path = self.waiter_lock_path(&key);
        let meta_path = self.waiter_meta_path(&key);

        let lock_file = open_private_rw(&lock_path)?;
        lock_file
            .lock()
            .map_err(|source| Error::io("lock queue waiter", source))?;

        if let Err(error) = write_waiter_meta(&meta_path, &record) {
            drop(lock_file);
            let _ = fs::remove_file(&lock_path);
            return Err(error);
        }
        Ok((record, lock_file))
    }

    /// Remove a waiter entry while already holding the turnstile lock.
    pub(crate) fn remove_waiter_locked(
        &self,
        _turnstile: &File,
        key: &str,
        lock_file: File,
    ) -> Result<(), Error> {
        let meta_path = self.waiter_meta_path(key);
        let lock_path = self.waiter_lock_path(key);
        remove_if_exists(&meta_path)?;
        drop(lock_file);
        remove_if_exists(&lock_path)?;
        Ok(())
    }

    fn scan_holders(&self, result: &mut ScanResult) -> Result<(), Error> {
        let entries = fs::read_dir(&self.holders_dir)
            .map_err(|source| Error::io("read admission holders directory", source))?;
        let mut meta_files = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| Error::io("read holder entry", source))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|source| Error::io("inspect holder entry", source))?;
            if file_type.is_symlink() {
                return Err(Error::UnsafePath {
                    path,
                    reason: "symlink inside holders directory",
                });
            }
            if !file_type.is_file() {
                continue;
            }
            if let Some(stem) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".meta"))
            {
                meta_files.push((stem.to_owned(), path));
            }
        }
        meta_files.sort_by(|a, b| a.0.cmp(&b.0));

        for (stem, meta_path) in meta_files {
            let lock_path = self.holders_dir.join(format!("{stem}.lock"));
            let record = read_holder_meta(&meta_path)?;
            if !lock_path.exists() {
                match ownership::check_owner(record.pid) {
                    OwnerStatus::Dead => {
                        remove_if_exists(&meta_path)?;
                        result.reclaimed_holders.push(record);
                    }
                    OwnerStatus::Alive | OwnerStatus::Uncertain => {
                        result.unresolved_holders += 1;
                        result.active_holders.push(record);
                    }
                }
                continue;
            }
            let lock_file = open_private_rw(&lock_path)?;
            match lock_file.try_lock() {
                Err(TryLockError::WouldBlock) => {
                    result.active_holders.push(record);
                }
                Err(TryLockError::Error(source)) => {
                    return Err(Error::io("probe holder lock", source));
                }
                Ok(()) => match ownership::check_owner(record.pid) {
                    OwnerStatus::Dead => {
                        remove_if_exists(&meta_path)?;
                        drop(lock_file);
                        remove_if_exists(&lock_path)?;
                        result.reclaimed_holders.push(record);
                    }
                    OwnerStatus::Alive | OwnerStatus::Uncertain => {
                        drop(lock_file);
                        result.unresolved_holders += 1;
                        result.active_holders.push(record);
                    }
                },
            }
        }
        Ok(())
    }

    fn scan_waiters(&self, result: &mut ScanResult) -> Result<(), Error> {
        let entries = fs::read_dir(&self.queue_dir)
            .map_err(|source| Error::io("read admission queue directory", source))?;
        let mut meta_files = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| Error::io("read waiter entry", source))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|source| Error::io("inspect waiter entry", source))?;
            if file_type.is_symlink() {
                return Err(Error::UnsafePath {
                    path,
                    reason: "symlink inside queue directory",
                });
            }
            if !file_type.is_file() {
                continue;
            }
            if let Some(stem) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".meta"))
            {
                meta_files.push((stem.to_owned(), path));
            }
        }
        meta_files.sort_by(|a, b| a.0.cmp(&b.0));

        for (stem, meta_path) in meta_files {
            let lock_path = self.queue_dir.join(format!("{stem}.lock"));
            let record = read_waiter_meta(&meta_path, &stem)?;
            if !lock_path.exists() {
                if ownership::check_owner(record.pid) == OwnerStatus::Dead {
                    remove_if_exists(&meta_path)?;
                } else {
                    result.live_waiters.push(record);
                }
                continue;
            }
            let lock_file = open_private_rw(&lock_path)?;
            match lock_file.try_lock() {
                Err(TryLockError::WouldBlock) => {
                    result.live_waiters.push(record);
                }
                Err(TryLockError::Error(source)) => {
                    return Err(Error::io("probe waiter lock", source));
                }
                Ok(()) => {
                    if ownership::check_owner(record.pid) == OwnerStatus::Dead {
                        remove_if_exists(&meta_path)?;
                        drop(lock_file);
                        remove_if_exists(&lock_path)?;
                    } else {
                        drop(lock_file);
                        result.live_waiters.push(record);
                    }
                }
            }
        }
        Ok(())
    }

    fn holder_lock_path(&self, id: u64) -> PathBuf {
        self.holders_dir.join(format!("{id:020}.lock"))
    }

    fn holder_meta_path(&self, id: u64) -> PathBuf {
        self.holders_dir.join(format!("{id:020}.meta"))
    }

    fn waiter_lock_path(&self, key: &str) -> PathBuf {
        self.queue_dir.join(format!("{key}.lock"))
    }

    fn waiter_meta_path(&self, key: &str) -> PathBuf {
        self.queue_dir.join(format!("{key}.meta"))
    }

    #[cfg(test)]
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
}

fn next_unique_id() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| d.as_secs());
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let pid_part = u64::from(process::id()) & 0xFFFF;
    (secs << 32) | (pid_part << 16) | (seq & 0xFFFF)
}

fn next_waiter_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:026}-{:010}-{seq:08}", process::id())
}

fn reject_parent_traversal(path: &Path) -> Result<(), Error> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Error::UnsafePath {
            path: path.to_path_buf(),
            reason: "path contains parent directory traversal",
        });
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Error::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "directory path is a symlink",
                });
            }
            if !meta.is_dir() {
                return Err(Error::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "expected directory path",
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            restrict_dir(&mut builder);
            builder
                .create(path)
                .map_err(|source| Error::io("create admission state directory", source))?;
            // Re-check after creation in case of a concurrent symlink race.
            let meta = fs::symlink_metadata(path)
                .map_err(|source| Error::io("verify admission state directory", source))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "state directory replaced by non-directory",
                });
            }
            Ok(())
        }
        Err(source) => Err(Error::io("inspect admission state directory", source)),
    }
}

fn open_private_rw(path: &Path) -> Result<File, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Error::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "file path is a symlink",
                });
            }
            if !meta.is_file() {
                return Err(Error::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "expected regular file",
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(Error::io("inspect admission state file", source)),
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    restrict_file(&mut options);
    options
        .open(path)
        .map_err(|source| Error::io("open admission state file", source))
}

fn write_holder_meta(path: &Path, record: &HolderRecord) -> Result<(), Error> {
    let mut file = open_private_rw(path)?;
    let content = format!(
        "version={META_VERSION}\nid={}\npid={}\ncpu={}\nmemory={}\n",
        record.id, record.pid, record.cpu_units, record.memory_bytes
    );
    file.set_len(0)
        .map_err(|source| Error::io("truncate holder metadata", source))?;
    file.write_all(content.as_bytes())
        .map_err(|source| Error::io("write holder metadata", source))?;
    file.sync_data()
        .map_err(|source| Error::io("sync holder metadata", source))?;
    Ok(())
}

fn read_holder_meta(path: &Path) -> Result<HolderRecord, Error> {
    let text = read_bounded_utf8(path)?;
    let mut version = None;
    let mut id = None;
    let mut pid = None;
    let mut cpu_units = None;
    let mut memory_bytes = None;

    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err(Error::CorruptState {
                path: path.to_path_buf(),
                reason: "malformed key=value line".to_owned(),
            });
        };
        match key {
            "version" => version = parse_field(path, key, value)?,
            "id" => id = parse_field(path, key, value)?,
            "pid" => pid = parse_field(path, key, value)?,
            "cpu" => cpu_units = parse_field(path, key, value)?,
            "memory" => memory_bytes = parse_field(path, key, value)?,
            _ => {
                return Err(Error::CorruptState {
                    path: path.to_path_buf(),
                    reason: format!("unknown metadata field `{key}`"),
                });
            }
        }
    }

    if version != Some(META_VERSION) {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "unsupported or missing metadata version".to_owned(),
        });
    }
    let (Some(id), Some(pid), Some(cpu_units), Some(memory_bytes)) =
        (id, pid, cpu_units, memory_bytes)
    else {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "missing required holder metadata fields".to_owned(),
        });
    };
    if cpu_units == 0 || memory_bytes == 0 {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "holder metadata has zero resource estimate".to_owned(),
        });
    }
    Ok(HolderRecord {
        id,
        pid,
        cpu_units,
        memory_bytes,
    })
}

fn write_waiter_meta(path: &Path, record: &WaiterRecord) -> Result<(), Error> {
    let mut file = open_private_rw(path)?;
    let content = format!(
        "version={META_VERSION}\npid={}\ncpu={}\nmemory={}\n",
        record.pid, record.cpu_units, record.memory_bytes
    );
    file.set_len(0)
        .map_err(|source| Error::io("truncate waiter metadata", source))?;
    file.write_all(content.as_bytes())
        .map_err(|source| Error::io("write waiter metadata", source))?;
    file.sync_data()
        .map_err(|source| Error::io("sync waiter metadata", source))?;
    Ok(())
}

fn read_waiter_meta(path: &Path, key: &str) -> Result<WaiterRecord, Error> {
    let text = read_bounded_utf8(path)?;
    let mut version = None;
    let mut pid = None;
    let mut cpu_units = None;
    let mut memory_bytes = None;

    for line in text.lines() {
        let Some((field, value)) = line.split_once('=') else {
            return Err(Error::CorruptState {
                path: path.to_path_buf(),
                reason: "malformed key=value line".to_owned(),
            });
        };
        match field {
            "version" => version = parse_field(path, field, value)?,
            "pid" => pid = parse_field(path, field, value)?,
            "cpu" => cpu_units = parse_field(path, field, value)?,
            "memory" => memory_bytes = parse_field(path, field, value)?,
            _ => {
                return Err(Error::CorruptState {
                    path: path.to_path_buf(),
                    reason: format!("unknown waiter metadata field `{field}`"),
                });
            }
        }
    }

    if version != Some(META_VERSION) {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "unsupported or missing waiter metadata version".to_owned(),
        });
    }
    let (Some(pid), Some(cpu_units), Some(memory_bytes)) = (pid, cpu_units, memory_bytes) else {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "missing required waiter metadata fields".to_owned(),
        });
    };
    Ok(WaiterRecord {
        key: key.to_owned(),
        pid,
        cpu_units,
        memory_bytes,
    })
}

fn read_bounded_utf8(path: &Path) -> Result<String, Error> {
    let file = File::open(path).map_err(|source| Error::io("open metadata file", source))?;
    let mut buf = Vec::new();
    file.take(MAX_META_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|source| Error::io("read metadata file", source))?;
    if buf.len() as u64 > MAX_META_BYTES {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "metadata file exceeds size limit".to_owned(),
        });
    }
    String::from_utf8(buf).map_err(|_| Error::CorruptState {
        path: path.to_path_buf(),
        reason: "metadata file is not valid UTF-8".to_owned(),
    })
}

fn parse_field<T: std::str::FromStr>(
    path: &Path,
    field: &str,
    value: &str,
) -> Result<Option<T>, Error> {
    value
        .parse::<T>()
        .map(Some)
        .map_err(|_| Error::CorruptState {
            path: path.to_path_buf(),
            reason: format!("invalid value for `{field}`"),
        })
}

fn remove_if_exists(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::io("remove admission state file", source)),
    }
}

#[cfg(unix)]
fn restrict_dir(builder: &mut DirBuilder) {
    use std::os::unix::fs::DirBuilderExt as _;
    builder.mode(0o700);
}

#[cfg(not(unix))]
fn restrict_dir(_builder: &mut DirBuilder) {}

#[cfg(unix)]
fn restrict_file(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn restrict_file(_options: &mut OpenOptions) {}
