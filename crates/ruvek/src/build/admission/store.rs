// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Lock-protected local filesystem state for cross-process build admission.
//!
//! Layout under `state_dir`:
//! - `admission.lock` — exclusive turnstile lock serializing scan, admit, queue, and release
//! - `budget.meta` — single shared budget enforced across all callers sharing `state_dir`
//! - `next_id` — monotonic non-truncating `u64` sequence counter updated atomically via temp+rename
//! - `holders/<id>.lock` — exclusive OS file lock held by the live reservation owner
//! - `holders/<id>.meta` — reservation metadata (owner, launch state, linked child tree)
//! - `queue/<key>.lock` — exclusive OS file lock held by a live waiting client
//! - `queue/<key>.meta` — waiter metadata readable while `.lock` is held

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};

use super::Budget;
use super::error::Error;
use super::ownership::{self, OwnerStatus};

const MAX_META_BYTES: u64 = 4096;
const META_VERSION: u32 = 1;
const SEQUENCE_FORMAT_HEADER: &str = "ruvek-admission-sequence-v1";

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Lifecycle state persisted on disk for an active holder reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaunchState {
    /// Reservation acquired without spawning a supervised child.
    Idle,
    /// Pending child spawn; fails closed if the holder crashes before recording the child.
    Spawning,
    /// Supervised child spawned and linked via `child_pid` / `child_pgid`.
    Running,
    /// Supervision finished with incomplete proof, surviving descendants, or post-spawn failure.
    Incomplete,
}

impl LaunchState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Spawning => "spawning",
            Self::Running => "running",
            Self::Incomplete => "incomplete",
        }
    }

    fn parse(path: &Path, value: &str) -> Result<Self, Error> {
        match value {
            "idle" => Ok(Self::Idle),
            "spawning" => Ok(Self::Spawning),
            "running" => Ok(Self::Running),
            "incomplete" => Ok(Self::Incomplete),
            _ => Err(Error::CorruptState {
                path: path.to_path_buf(),
                reason: format!("unknown launch_state `{value}`"),
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HolderRecord {
    pub(crate) id: u64,
    pub(crate) pid: u32,
    pub(crate) pgid: u32,
    pub(crate) tree_isolated: bool,
    pub(crate) cpu_units: u32,
    pub(crate) memory_bytes: u64,
    pub(crate) launch_state: LaunchState,
    pub(crate) child_pid: u32,
    pub(crate) child_pgid: u32,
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
    pub(crate) fn checked_reserved_cpu(&self) -> Option<u32> {
        self.active_holders
            .iter()
            .try_fold(0_u32, |acc, record| acc.checked_add(record.cpu_units))
    }

    pub(crate) fn checked_reserved_memory(&self) -> Option<u64> {
        self.active_holders
            .iter()
            .try_fold(0_u64, |acc, record| acc.checked_add(record.memory_bytes))
    }

    pub(crate) fn reserved_cpu(&self) -> u32 {
        self.checked_reserved_cpu().unwrap_or(u32::MAX)
    }

    pub(crate) fn reserved_memory(&self) -> u64 {
        self.checked_reserved_memory().unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Store {
    root: PathBuf,
    turnstile: PathBuf,
    budget_file: PathBuf,
    sequence_file: PathBuf,
    holders_dir: PathBuf,
    queue_dir: PathBuf,
    #[cfg(test)]
    fail_next_launch_write: Arc<AtomicBool>,
}

impl Store {
    pub(crate) fn open(root: PathBuf, budget: Budget) -> Result<Self, Error> {
        reject_parent_traversal(&root)?;
        ensure_private_dir(&root)?;
        let holders_dir = root.join("holders");
        let queue_dir = root.join("queue");
        let turnstile = root.join("admission.lock");
        let budget_file = root.join("budget.meta");
        let sequence_file = root.join("next_id");
        ensure_private_dir(&holders_dir)?;
        ensure_private_dir(&queue_dir)?;
        let _ = open_private_rw(&turnstile)?;

        let store = Self {
            root,
            turnstile,
            budget_file,
            sequence_file,
            holders_dir,
            queue_dir,
            #[cfg(test)]
            fail_next_launch_write: Arc::new(AtomicBool::new(false)),
        };
        let lock = store.lock_turnstile()?;
        store.ensure_single_budget(&lock, budget)?;
        Ok(store)
    }

    /// Acquire the exclusive turnstile lock serializing all state transitions.
    pub(crate) fn lock_turnstile(&self) -> Result<File, Error> {
        let file = open_private_rw(&self.turnstile)?;
        file.lock()
            .map_err(|source| Error::io("lock admission turnstile", source))?;
        Ok(file)
    }

    /// Scan all holders and waiters under the turnstile lock, reclaiming only
    /// entries whose lock file exists and is unlocked, whose launch state allows
    /// recovery (`Idle` or `Running` with linked tree), and whose owner process
    /// and tracked child tree are confirmed dead.
    pub(crate) fn scan_and_reclaim(&self, _turnstile: &File) -> Result<ScanResult, Error> {
        let mut result = ScanResult::default();
        self.scan_holders(&mut result)?;
        self.scan_waiters(&mut result)?;
        Ok(result)
    }

    /// Create and non-blockingly lock a new holder entry under the turnstile lock.
    pub(crate) fn create_holder(
        &self,
        turnstile: &File,
        cpu_units: u32,
        memory_bytes: u64,
    ) -> Result<(HolderRecord, File), Error> {
        let id = self.allocate_id(turnstile)?;
        let pid = process::id();
        let pgid = ownership::current_pgid();
        let tree_isolated = pgid > 1 && pgid == pid;
        let record = HolderRecord {
            id,
            pid,
            pgid,
            tree_isolated,
            cpu_units,
            memory_bytes,
            launch_state: LaunchState::Idle,
            child_pid: 0,
            child_pgid: 0,
        };
        let lock_path = self.holder_lock_path(id);
        let meta_path = self.holder_meta_path(id);

        let lock_file = create_private_new(&lock_path)?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                drop(lock_file);
                let _ = fs::remove_file(&lock_path);
                return Err(Error::CorruptState {
                    path: lock_path,
                    reason: "freshly allocated holder lock was already contended".to_owned(),
                });
            }
            Err(TryLockError::Error(source)) => {
                drop(lock_file);
                let _ = fs::remove_file(&lock_path);
                return Err(Error::io("lock holder reservation", source));
            }
        }

        if let Err(error) = write_holder_meta_atomic(&self.holders_dir, &meta_path, &record, false)
        {
            drop(lock_file);
            let _ = fs::remove_file(&lock_path);
            return Err(error);
        }
        Ok((record, lock_file))
    }

    /// Atomically update a holder's launch state and linked child tree under `admission.lock`.
    pub(crate) fn update_holder_launch_state(
        &self,
        id: u64,
        launch_state: LaunchState,
        child_pid: u32,
        child_pgid: u32,
    ) -> Result<(), Error> {
        let _turnstile = self.lock_turnstile()?;
        let meta_path = self.holder_meta_path(id);
        let mut record = read_holder_meta(&meta_path)?;
        record.launch_state = launch_state;
        record.child_pid = child_pid;
        record.child_pgid = child_pgid;
        #[cfg(test)]
        let inject_write_failure = self.fail_next_launch_write.swap(false, Ordering::SeqCst);
        #[cfg(not(test))]
        let inject_write_failure = false;
        write_holder_meta_atomic(&self.holders_dir, &meta_path, &record, inject_write_failure)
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

    /// Create and non-blockingly lock a FIFO waiter entry under the turnstile lock.
    pub(crate) fn create_waiter(
        &self,
        turnstile: &File,
        cpu_units: u32,
        memory_bytes: u64,
    ) -> Result<(WaiterRecord, File), Error> {
        let seq = self.allocate_id(turnstile)?;
        let pid = process::id();
        let key = format!("{seq:020}-{pid:010}");
        let record = WaiterRecord {
            key: key.clone(),
            pid,
            cpu_units,
            memory_bytes,
        };
        let lock_path = self.waiter_lock_path(&key);
        let meta_path = self.waiter_meta_path(&key);

        let lock_file = create_private_new(&lock_path)?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                drop(lock_file);
                let _ = fs::remove_file(&lock_path);
                return Err(Error::CorruptState {
                    path: lock_path,
                    reason: "freshly allocated waiter lock was already contended".to_owned(),
                });
            }
            Err(TryLockError::Error(source)) => {
                drop(lock_file);
                let _ = fs::remove_file(&lock_path);
                return Err(Error::io("lock queue waiter", source));
            }
        }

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

    fn ensure_single_budget(&self, _turnstile: &File, budget: Budget) -> Result<(), Error> {
        match fs::symlink_metadata(&self.budget_file) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(Error::UnsafePath {
                        path: self.budget_file.clone(),
                        reason: "budget metadata path is not a regular file",
                    });
                }
                let persisted = read_budget_meta(&self.budget_file)?;
                if persisted.0 != budget.max_cpu_units()
                    || persisted.1 != budget.max_memory_bytes()
                    || persisted.2 != budget.max_queue()
                {
                    return Err(Error::BudgetMismatch {
                        expected_cpu: persisted.0,
                        expected_memory: persisted.1,
                        expected_queue: persisted.2,
                        actual_cpu: budget.max_cpu_units(),
                        actual_memory: budget.max_memory_bytes(),
                        actual_queue: budget.max_queue(),
                    });
                }
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                write_budget_meta(&self.budget_file, budget)
            }
            Err(source) => Err(Error::io("inspect budget metadata", source)),
        }
    }

    /// Allocate the next monotonic `u64` ID under `admission.lock`, updating
    /// `next_id` atomically via temp+sync+rename and recovering cleanly if a
    /// previous write was interrupted or left behind stale `.tmp` files.
    fn allocate_id(&self, _turnstile: &File) -> Result<u64, Error> {
        cleanup_stale_temps(&self.root, ".next_id.")?;

        let persisted = match fs::symlink_metadata(&self.sequence_file) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(Error::UnsafePath {
                        path: self.sequence_file.clone(),
                        reason: "sequence counter path is not a regular file",
                    });
                }
                let text = read_bounded_utf8(&self.sequence_file)?;
                if text.is_empty() {
                    0
                } else {
                    parse_canonical_sequence_record(&text)
                        .map(|record| record.next_id)
                        .ok_or_else(|| Error::CorruptState {
                            path: self.sequence_file.clone(),
                            reason: "invalid sequence counter".to_owned(),
                        })?
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(source) => return Err(Error::io("inspect sequence counter", source)),
        };

        let existing_max = self.max_existing_sequence()?;
        let base = persisted.max(existing_max);
        let next = base.checked_add(1).ok_or_else(|| Error::CorruptState {
            path: self.sequence_file.clone(),
            reason: "sequence counter exhausted".to_owned(),
        })?;

        write_sequence_atomic(&self.root, &self.sequence_file, next)?;
        Ok(next)
    }

    fn max_existing_sequence(&self) -> Result<u64, Error> {
        let mut max_id = 0_u64;
        for entry in fs::read_dir(&self.holders_dir)
            .map_err(|source| Error::io("scan holders for sequence recovery", source))?
        {
            let entry = entry.map_err(|source| Error::io("read holder entry", source))?;
            let file_name = entry.file_name();
            if let Some(stem) = file_name.to_str().and_then(|name| {
                name.strip_suffix(".meta")
                    .or_else(|| name.strip_suffix(".lock"))
            }) && stem.len() == 20
                && stem.bytes().all(|b| b.is_ascii_digit())
                && let Ok(id) = stem.parse::<u64>()
            {
                max_id = max_id.max(id);
            }
        }
        for entry in fs::read_dir(&self.queue_dir)
            .map_err(|source| Error::io("scan queue for sequence recovery", source))?
        {
            let entry = entry.map_err(|source| Error::io("read queue entry", source))?;
            let file_name = entry.file_name();
            if let Some(stem) = file_name.to_str().and_then(|name| {
                name.strip_suffix(".meta")
                    .or_else(|| name.strip_suffix(".lock"))
            }) && let Some((seq_str, _)) = stem.split_once('-')
                && seq_str.len() == 20
                && seq_str.bytes().all(|b| b.is_ascii_digit())
                && let Ok(seq) = seq_str.parse::<u64>()
            {
                max_id = max_id.max(seq);
            }
        }
        Ok(max_id)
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
            let file_name = entry.file_name();
            if let Some(stem) = file_name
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

            // Never reclaim based on a missing lock file; fail closed.
            match fs::symlink_metadata(&lock_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(Error::UnsafePath {
                        path: lock_path,
                        reason: "holder lock path is a symlink",
                    });
                }
                Ok(meta) if !meta.is_file() => {
                    return Err(Error::UnsafePath {
                        path: lock_path,
                        reason: "holder lock path is not a regular file",
                    });
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    result.unresolved_holders += 1;
                    result.active_holders.push(record);
                    continue;
                }
                Err(source) => return Err(Error::io("inspect holder lock", source)),
            }

            let lock_file = open_existing_rw(&lock_path)?;
            match lock_file.try_lock() {
                Err(TryLockError::WouldBlock) => {
                    result.active_holders.push(record);
                }
                Err(TryLockError::Error(source)) => {
                    return Err(Error::io("probe holder lock", source));
                }
                Ok(()) => {
                    // Fail closed if a spawn was pending (unknown child) or reap was incomplete.
                    if matches!(
                        record.launch_state,
                        LaunchState::Spawning | LaunchState::Incomplete
                    ) {
                        drop(lock_file);
                        result.unresolved_holders += 1;
                        result.active_holders.push(record);
                        continue;
                    }
                    // A Running holder must carry a linked child_pid to prove tree cleanup.
                    if record.launch_state == LaunchState::Running && record.child_pid == 0 {
                        drop(lock_file);
                        result.unresolved_holders += 1;
                        result.active_holders.push(record);
                        continue;
                    }
                    match ownership::check_owner_and_tree(
                        record.pid,
                        record.pgid,
                        record.tree_isolated,
                        record.child_pid,
                        record.child_pgid,
                    ) {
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
                    }
                }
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
            let file_name = entry.file_name();
            if let Some(stem) = file_name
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

            // Never prune a waiter based on a missing lock file; fail closed.
            match fs::symlink_metadata(&lock_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(Error::UnsafePath {
                        path: lock_path,
                        reason: "waiter lock path is a symlink",
                    });
                }
                Ok(meta) if !meta.is_file() => {
                    return Err(Error::UnsafePath {
                        path: lock_path,
                        reason: "waiter lock path is not a regular file",
                    });
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    result.live_waiters.push(record);
                    continue;
                }
                Err(source) => return Err(Error::io("inspect waiter lock", source)),
            }

            let lock_file = open_existing_rw(&lock_path)?;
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

    #[cfg(test)]
    pub(crate) fn inject_next_launch_state_write_failure(&self) {
        self.fail_next_launch_write.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SequenceRecord {
    pid: u32,
    nonce: u64,
    next_id: u64,
}

pub(super) fn format_sequence_record(pid: u32, nonce: u64, next_id: u64) -> String {
    format!("format={SEQUENCE_FORMAT_HEADER}\npid={pid}\nnonce={nonce}\nnext_id={next_id}\n")
}

fn parse_canonical_nonzero_u32(value: &str) -> Option<u32> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    value.parse::<u32>().ok().filter(|&parsed| parsed > 0)
}

fn parse_canonical_nonzero_u64(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    value.parse::<u64>().ok().filter(|&parsed| parsed > 0)
}

fn parse_canonical_sequence_record(text: &str) -> Option<SequenceRecord> {
    let body = text.strip_suffix('\n')?;
    if body.contains('\r') {
        return None;
    }
    let mut lines = body.split('\n');
    let format_line = lines.next()?;
    let pid_line = lines.next()?;
    let nonce_line = lines.next()?;
    let next_line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    if format_line.strip_prefix("format=")? != SEQUENCE_FORMAT_HEADER {
        return None;
    }
    let pid = parse_canonical_nonzero_u32(pid_line.strip_prefix("pid=")?)?;
    let nonce = parse_canonical_nonzero_u64(nonce_line.strip_prefix("nonce=")?)?;
    let next_id = parse_canonical_nonzero_u64(next_line.strip_prefix("next_id=")?)?;
    Some(SequenceRecord {
        pid,
        nonce,
        next_id,
    })
}

struct AtomicWrite<'a> {
    dir: &'a Path,
    target: &'a Path,
    tmp_prefix: &'a str,
    pid: u32,
    nonce: u64,
}

fn write_sequence_atomic(dir: &Path, target: &Path, next_id: u64) -> Result<(), Error> {
    let pid = process::id();
    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let payload = format_sequence_record(pid, nonce, next_id);
    write_atomic_file(
        AtomicWrite {
            dir,
            target,
            tmp_prefix: ".next_id.",
            pid,
            nonce,
        },
        payload.as_bytes(),
        false,
    )
}

fn write_atomic_file(
    spec: AtomicWrite<'_>,
    bytes: &[u8],
    inject_write_failure: bool,
) -> Result<(), Error> {
    let tmp_path = spec.dir.join(format!(
        "{}{}.{}.tmp",
        spec.tmp_prefix, spec.pid, spec.nonce
    ));
    let mut file = create_private_new(&tmp_path)?;
    let write_result = if inject_write_failure {
        Err(io::Error::other(
            "injected temporary admission state write failure",
        ))
    } else {
        file.write_all(bytes).and_then(|()| file.sync_data())
    };
    if let Err(source) = write_result {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::io("write temporary admission state file", source));
    }
    drop(file);
    if let Err(source) = fs::rename(&tmp_path, spec.target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::io("atomically replace admission state file", source));
    }
    Ok(())
}

fn cleanup_stale_temps(dir: &Path, prefix: &str) -> Result<(), Error> {
    for entry in
        fs::read_dir(dir).map_err(|source| Error::io("scan state dir for temp files", source))?
    {
        let entry = entry.map_err(|source| Error::io("read state dir entry", source))?;
        let file_type = entry
            .file_type()
            .map_err(|source| Error::io("inspect state dir entry", source))?;
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(rest) = name
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(".tmp"))
        else {
            continue;
        };
        let Some((pid_str, nonce_str)) = rest.split_once('.') else {
            continue;
        };
        let (Some(pid), Some(nonce)) = (
            parse_canonical_nonzero_u32(pid_str),
            parse_canonical_nonzero_u64(nonce_str),
        ) else {
            continue;
        };
        if ownership::check_owner(pid) != OwnerStatus::Dead {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(text) = read_bounded_utf8(&path) else {
            continue;
        };
        let Some(record) = parse_canonical_sequence_record(&text) else {
            continue;
        };
        if record.pid == pid && record.nonce == nonce {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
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

fn open_existing_rw(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    options
        .open(path)
        .map_err(|source| Error::io("open existing lock file", source))
}

fn create_private_new(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    restrict_file(&mut options);
    options
        .open(path)
        .map_err(|source| Error::io("create exclusive admission state file", source))
}

fn write_budget_meta(path: &Path, budget: Budget) -> Result<(), Error> {
    let mut file = create_private_new(path)?;
    let content = format!(
        "version={META_VERSION}\nmax_cpu={}\nmax_memory={}\nmax_queue={}\n",
        budget.max_cpu_units(),
        budget.max_memory_bytes(),
        budget.max_queue()
    );
    file.write_all(content.as_bytes())
        .map_err(|source| Error::io("write budget metadata", source))?;
    file.sync_data()
        .map_err(|source| Error::io("sync budget metadata", source))?;
    Ok(())
}

fn read_budget_meta(path: &Path) -> Result<(u32, u64, usize), Error> {
    let text = read_bounded_utf8(path)?;
    let mut version = None;
    let mut max_cpu = None;
    let mut max_memory = None;
    let mut max_queue = None;

    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err(Error::CorruptState {
                path: path.to_path_buf(),
                reason: "malformed budget key=value line".to_owned(),
            });
        };
        match key {
            "version" => version = parse_field(path, key, value)?,
            "max_cpu" => max_cpu = parse_field(path, key, value)?,
            "max_memory" => max_memory = parse_field(path, key, value)?,
            "max_queue" => max_queue = parse_field(path, key, value)?,
            _ => {
                return Err(Error::CorruptState {
                    path: path.to_path_buf(),
                    reason: format!("unknown budget field `{key}`"),
                });
            }
        }
    }

    if version != Some(META_VERSION) {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "unsupported or missing budget metadata version".to_owned(),
        });
    }
    let (Some(max_cpu), Some(max_memory), Some(max_queue)) = (max_cpu, max_memory, max_queue)
    else {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "missing required budget metadata fields".to_owned(),
        });
    };
    if max_cpu == 0 || max_memory == 0 {
        return Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: "budget metadata has zero resource limit".to_owned(),
        });
    }
    Ok((max_cpu, max_memory, max_queue))
}

fn write_holder_meta_atomic(
    holders_dir: &Path,
    meta_path: &Path,
    record: &HolderRecord,
    inject_write_failure: bool,
) -> Result<(), Error> {
    let content = format!(
        "version={META_VERSION}\nid={}\npid={}\npgid={}\ntree_isolated={}\ncpu={}\nmemory={}\nlaunch_state={}\nchild_pid={}\nchild_pgid={}\n",
        record.id,
        record.pid,
        record.pgid,
        u8::from(record.tree_isolated),
        record.cpu_units,
        record.memory_bytes,
        record.launch_state.as_str(),
        record.child_pid,
        record.child_pgid,
    );
    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    write_atomic_file(
        AtomicWrite {
            dir: holders_dir,
            target: meta_path,
            tmp_prefix: ".holder.",
            pid: process::id(),
            nonce,
        },
        content.as_bytes(),
        inject_write_failure,
    )
}

fn read_holder_meta(path: &Path) -> Result<HolderRecord, Error> {
    let text = read_bounded_utf8(path)?;
    let mut version = None;
    let mut id = None;
    let mut pid = None;
    let mut pgid = None;
    let mut tree_isolated = None;
    let mut cpu_units = None;
    let mut memory_bytes = None;
    let mut launch_state = None;
    let mut child_pid = None;
    let mut child_pgid = None;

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
            "pgid" => pgid = parse_field(path, key, value)?,
            "tree_isolated" => tree_isolated = Some(parse_bool_flag(path, key, value)?),
            "cpu" => cpu_units = parse_field(path, key, value)?,
            "memory" => memory_bytes = parse_field(path, key, value)?,
            "launch_state" => launch_state = Some(LaunchState::parse(path, value)?),
            "child_pid" => child_pid = parse_field(path, key, value)?,
            "child_pgid" => child_pgid = parse_field(path, key, value)?,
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
    let (
        Some(id),
        Some(pid),
        Some(pgid),
        Some(tree_isolated),
        Some(cpu_units),
        Some(memory_bytes),
        Some(launch_state),
        Some(child_pid),
        Some(child_pgid),
    ) = (
        id,
        pid,
        pgid,
        tree_isolated,
        cpu_units,
        memory_bytes,
        launch_state,
        child_pid,
        child_pgid,
    )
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
        pgid,
        tree_isolated,
        cpu_units,
        memory_bytes,
        launch_state,
        child_pid,
        child_pgid,
    })
}

fn write_waiter_meta(path: &Path, record: &WaiterRecord) -> Result<(), Error> {
    let mut file = create_private_new(path)?;
    let content = format!(
        "version={META_VERSION}\npid={}\ncpu={}\nmemory={}\n",
        record.pid, record.cpu_units, record.memory_bytes
    );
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

fn parse_bool_flag(path: &Path, field: &str, value: &str) -> Result<bool, Error> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(Error::CorruptState {
            path: path.to_path_buf(),
            reason: format!("invalid boolean flag for `{field}`"),
        }),
    }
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
