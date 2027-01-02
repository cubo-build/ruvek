// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Private lease metadata persistence, store identity, monotonic generations,
//! non-reusable directory ownership markers, trash provenance receipts, and
//! exclusive store locking.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::error::{LeaseError, is_no_space};
use super::fs_safe::{
    LEASE_MARKER_NAME, ObjectIdentity, ValidatedDir, create_new_file_nofollow, ensure_real_subdir,
    open_or_create_lock_nofollow, read_regular_file_nofollow, verify_dir_identity,
};

pub(crate) const PRIVATE_STORE_DIR: &str = ".ruvek-leases";
pub(crate) const ENTRIES_SUBDIR: &str = "entries";
pub(crate) const TRASH_SUBDIR: &str = "trash";
const STORE_LOCK_NAME: &str = "store.lock";
const STORE_STATE_NAME: &str = "store.state";
const STORE_STATE_HEADER: &str = "ruvek-lease-store-v1";
const FORMAT_HEADER: &str = "ruvek-cache-lease-v1";
const MARKER_HEADER: &str = "ruvek-lease-marker-v1";
const TRASH_ORIGIN_HEADER: &str = "ruvek-lease-trash-v1";
const FORMAT_END: &str = "END";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static STORE_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static MARKER_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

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
    /// the private lease store directory (including case-insensitive aliases).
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
        if first_component
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(PRIVATE_STORE_DIR))
        {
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
    pub(crate) object_identity: Option<ObjectIdentity>,
    pub(crate) marker_token: Option<String>,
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

    /// Monotonically increasing generation counter, never reused across the store.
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

/// Non-reusable ownership marker persisted inside a leased directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnershipMarker {
    pub(crate) store_id: String,
    pub(crate) entry: EntryPath,
    pub(crate) generation: u64,
    pub(crate) token: String,
    pub(crate) prev_generation: Option<u64>,
    pub(crate) prev_token: Option<String>,
}

impl OwnershipMarker {
    fn matches_expected(
        &self,
        store_id: &str,
        entry: &EntryPath,
        expected_generation: u64,
        expected_token: &str,
        next_generation: Option<u64>,
    ) -> bool {
        if self.store_id != store_id || &self.entry != entry {
            return false;
        }
        if self.generation == expected_generation && self.token == expected_token {
            return true;
        }
        self.generation > expected_generation
            && next_generation.is_none_or(|next| self.generation < next)
            && self.prev_generation == Some(expected_generation)
            && self.prev_token.as_deref() == Some(expected_token)
    }
}

/// Persistent lifecycle stage of a private trash container recorded in
/// `<trash_name>.origin`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrashStage {
    /// Receipt written before `fs::rename` moves the live directory into
    /// `<trash>/payload`. An empty container in this stage means the rename
    /// never executed and the live lease record must be preserved.
    Prepared,
    /// Live directory was moved into `<trash>/payload` and verified post-move.
    Stashed,
    /// All non-marker payload entries were purged under lock; only unlinking
    /// `.ruvek-lease-marker` and removing the empty `payload` and container
    /// directories remain.
    PurgeFinalizing,
}

impl TrashStage {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Stashed => "stashed",
            Self::PurgeFinalizing => "purge_finalizing",
        }
    }

    fn parse(path: &Path, raw: &str) -> Result<Self, LeaseError> {
        match raw {
            "prepared" => Ok(Self::Prepared),
            "stashed" => Ok(Self::Stashed),
            "purge_finalizing" => Ok(Self::PurgeFinalizing),
            other => Err(LeaseError::CorruptRecord {
                path: path.to_path_buf(),
                detail: format!("unknown trash origin stage '{other}'"),
            }),
        }
    }
}

/// Persistent provenance receipt written alongside a stashed trash directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrashOrigin {
    pub(crate) store_id: String,
    pub(crate) trash_name: String,
    pub(crate) stage: TrashStage,
    pub(crate) entry: EntryPath,
    pub(crate) owner: OwnerId,
    pub(crate) generation: u64,
    pub(crate) size_bytes: u64,
    pub(crate) object_identity: Option<ObjectIdentity>,
    pub(crate) marker_token: Option<String>,
}

/// Persistent store state (root identity + monotonic generation counter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoreState {
    pub(crate) store_id: String,
    pub(crate) next_generation: u64,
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
    pub(crate) store_id: String,
}

impl PrivateStoreLayout {
    pub(crate) fn ensure(root: ValidatedDir) -> Result<Self, LeaseError> {
        let meta_dir = ensure_real_subdir(&root, PRIVATE_STORE_DIR)?;
        let entries_dir = ensure_real_subdir(&meta_dir, ENTRIES_SUBDIR)?;
        let trash_dir = ensure_real_subdir(&meta_dir, TRASH_SUBDIR)?;

        let mut layout = Self {
            root,
            meta_dir,
            entries_dir,
            trash_dir,
            store_id: String::new(),
        };

        let _guard = layout.lock_exclusive()?;
        let state = layout.load_or_init_state()?;
        layout.store_id = state.store_id;
        Ok(layout)
    }

    pub(crate) fn verify(&self) -> Result<(), LeaseError> {
        verify_dir_identity(&self.root)?;
        verify_dir_identity(&self.meta_dir)?;
        verify_dir_identity(&self.entries_dir)?;
        verify_dir_identity(&self.trash_dir)?;
        Ok(())
    }

    /// Verifies directory identities and confirms `store.state` still matches
    /// this layout's persistent `store_id`. Must be called under `store.lock`.
    pub(crate) fn verify_store_state(&self) -> Result<StoreState, LeaseError> {
        self.verify()?;
        let state = self.read_state()?;
        if state.store_id != self.store_id {
            return Err(LeaseError::PlanMismatch {
                detail: format!(
                    "store identity changed on disk (expected '{}', found '{}')",
                    self.store_id, state.store_id
                ),
            });
        }
        Ok(state)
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

    /// Allocates the next strictly increasing generation number for this store.
    /// Must be called while holding `store.lock`.
    pub(crate) fn allocate_generation(&self) -> Result<u64, LeaseError> {
        let mut state = self.verify_store_state()?;
        let allocated = state.next_generation;
        state.next_generation =
            state
                .next_generation
                .checked_add(1)
                .ok_or_else(|| LeaseError::InvalidInput {
                    field: "generation",
                    detail: "store generation counter overflowed u64".to_owned(),
                })?;
        self.write_state(&state)?;
        Ok(allocated)
    }

    /// Writes a non-reusable ownership marker inside `dir_path` so recreated or
    /// swapped directories cannot masquerade as the original object even when
    /// an OS reuses inode numbers.
    ///
    /// Preserves any preexisting foreign, symlinked, or hard-linked marker file
    /// at `.ruvek-lease-marker` by refusing to overwrite it.
    pub(crate) fn write_ownership_marker(
        &self,
        dir_path: &Path,
        entry: &EntryPath,
        generation: u64,
        expected_prior: Option<(u64, &str)>,
    ) -> Result<String, LeaseError> {
        let marker_path = dir_path.join(LEASE_MARKER_NAME);
        match fs::symlink_metadata(&marker_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(LeaseError::path_escape(
                        &marker_path,
                        "preexisting ownership marker is a symlink or non-file",
                    ));
                }
                let raw = read_regular_file_nofollow(&marker_path)?;
                let existing = decode_ownership_marker(&marker_path, &raw).map_err(|_| {
                    LeaseError::path_escape(
                        &marker_path,
                        "refusing to overwrite preexisting foreign ownership marker",
                    )
                })?;
                let next_generation = self.read_state()?.next_generation;
                let allowed = match expected_prior {
                    Some((prev_gen, prev_tok)) => existing.matches_expected(
                        &self.store_id,
                        entry,
                        prev_gen,
                        prev_tok,
                        Some(next_generation),
                    ),
                    None => existing.store_id == self.store_id && &existing.entry == entry,
                };
                if !allowed {
                    return Err(LeaseError::path_escape(
                        &marker_path,
                        "refusing to overwrite preexisting marker belonging to another owner or store",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(LeaseError::io(
                    "inspect preexisting ownership marker",
                    error,
                ));
            }
        }

        let token = generate_marker_token(&self.store_id, generation);
        let mut encoded = format!(
            "{MARKER_HEADER}\nstore_id={}\nentry={}\ngeneration={generation}\ntoken={token}\n",
            self.store_id,
            entry.canonical_key(),
        );
        if let Some((prev_gen, prev_tok)) = expected_prior {
            encoded.push_str(&format!(
                "prev_generation={prev_gen}\nprev_token={prev_tok}\n"
            ));
        }
        encoded.push_str(FORMAT_END);
        encoded.push('\n');
        atomic_write_file(dir_path, &marker_path, &encoded, "write ownership marker")?;
        Ok(token)
    }

    /// Reads and validates the ownership marker inside `dir_path` without
    /// following symlinks. Returns `Ok(false)` if the marker is missing or does
    /// not match the expected store, entry, generation, and token (including an
    /// uncommitted marker transition from `(generation, expected_token)`).
    pub(crate) fn verify_ownership_marker(
        &self,
        dir_path: &Path,
        entry: &EntryPath,
        generation: u64,
        expected_token: &str,
    ) -> Result<bool, LeaseError> {
        let marker_path = dir_path.join(LEASE_MARKER_NAME);
        match fs::symlink_metadata(&marker_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Ok(false);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(LeaseError::io("inspect ownership marker", error)),
        }
        let raw = match read_regular_file_nofollow(&marker_path) {
            Ok(raw) => raw,
            Err(LeaseError::PathEscape { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        let Ok(marker) = decode_ownership_marker(&marker_path, &raw) else {
            return Ok(false);
        };
        if marker.store_id == self.store_id
            && &marker.entry == entry
            && marker.generation == generation
            && marker.token == expected_token
        {
            return Ok(true);
        }
        let next_generation = self.read_state()?.next_generation;
        Ok(marker.matches_expected(
            &self.store_id,
            entry,
            generation,
            expected_token,
            Some(next_generation),
        ))
    }

    fn state_path(&self) -> PathBuf {
        self.meta_dir.path.join(STORE_STATE_NAME)
    }

    fn load_or_init_state(&self) -> Result<StoreState, LeaseError> {
        let path = self.state_path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(LeaseError::path_escape(
                        &path,
                        "store state is not a regular file",
                    ));
                }
                self.read_state()
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let state = StoreState {
                    store_id: generate_store_id(&self.root),
                    next_generation: 1,
                };
                self.write_state(&state)?;
                Ok(state)
            }
            Err(error) => Err(LeaseError::io("inspect store state", error)),
        }
    }

    fn read_state(&self) -> Result<StoreState, LeaseError> {
        let path = self.state_path();
        let raw = read_regular_file_nofollow(&path)?;
        decode_store_state(&path, &raw)
    }

    fn write_state(&self, state: &StoreState) -> Result<(), LeaseError> {
        let final_path = self.state_path();
        let encoded = format!(
            "{STORE_STATE_HEADER}\nstore_id={}\nnext_generation={}\n{FORMAT_END}\n",
            state.store_id, state.next_generation
        );
        atomic_write_file(
            &self.meta_dir.path,
            &final_path,
            &encoded,
            "write store state",
        )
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
        let raw = read_regular_file_nofollow(&path)?;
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
            let raw = read_regular_file_nofollow(&path)?;
            records.push(decode_record(&path, &raw)?);
        }
        records.sort_by(|a, b| a.entry.cmp(&b.entry));
        Ok(records)
    }

    pub(crate) fn write_record(&self, record: &LeaseRecord) -> Result<(), LeaseError> {
        self.verify()?;
        let final_path = self.record_path(&record.entry);
        let encoded = encode_record(record);
        atomic_write_file(
            &self.entries_dir.path,
            &final_path,
            &encoded,
            "write lease record",
        )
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

    pub(crate) fn trash_origin_path(&self, trash_name: &str) -> PathBuf {
        self.trash_dir.path.join(format!("{trash_name}.origin"))
    }

    pub(crate) fn write_trash_origin(&self, origin: &TrashOrigin) -> Result<PathBuf, LeaseError> {
        self.verify()?;
        let final_path = self.trash_origin_path(&origin.trash_name);
        let encoded = encode_trash_origin(origin);
        atomic_write_file(
            &self.trash_dir.path,
            &final_path,
            &encoded,
            "write trash origin receipt",
        )?;
        Ok(final_path)
    }

    pub(crate) fn read_trash_origin(&self, path: &Path) -> Result<TrashOrigin, LeaseError> {
        self.verify()?;
        let raw = read_regular_file_nofollow(path)?;
        decode_trash_origin(path, &raw)
    }

    pub(crate) fn remove_trash_origin(&self, trash_name: &str) -> Result<(), LeaseError> {
        self.verify()?;
        let path = self.trash_origin_path(trash_name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(LeaseError::io("remove trash origin receipt", error)),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_NEXT_ATOMIC_WRITE_OP: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn fail_next_atomic_write_with_no_space(operation: &'static str) {
    FAIL_NEXT_ATOMIC_WRITE_OP.with(|slot| slot.set(Some(operation)));
}

fn atomic_write_file(
    parent_dir: &Path,
    final_path: &Path,
    contents: &str,
    operation: &'static str,
) -> Result<(), LeaseError> {
    #[cfg(test)]
    if FAIL_NEXT_ATOMIC_WRITE_OP.with(|slot| {
        if slot.get() == Some(operation) {
            slot.set(None);
            true
        } else {
            false
        }
    }) {
        return Err(LeaseError::NoSpace {
            path: final_path.to_path_buf(),
            detail: format!("simulated ENOSPC during {operation}"),
        });
    }

    let mut created_temp: Option<(PathBuf, File)> = None;
    for _ in 0..64 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent_dir.join(format!(".tmp-{}-{seq}", std::process::id()));
        match create_new_file_nofollow(&candidate) {
            Ok(file) => {
                created_temp = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // Preserve any colliding foreign temp file; try a fresh name.
            }
            Err(error) => {
                if is_no_space(&error) {
                    return Err(LeaseError::NoSpace {
                        path: final_path.to_path_buf(),
                        detail: error.to_string(),
                    });
                }
                return Err(LeaseError::io(operation, error));
            }
        }
    }

    let Some((temp_path, mut file)) = created_temp else {
        return Err(LeaseError::io(
            operation,
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted unique temporary filenames without overwriting existing files",
            ),
        ));
    };

    let write_result = (|| -> io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, final_path)?;
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        if is_no_space(&error) {
            return Err(LeaseError::NoSpace {
                path: final_path.to_path_buf(),
                detail: error.to_string(),
            });
        }
        return Err(LeaseError::io(operation, error));
    }
    Ok(())
}

fn generate_store_id(root: &ValidatedDir) -> String {
    let (secs, nanos) = system_time_to_epoch(SystemTime::now());
    let seq = STORE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    #[cfg(unix)]
    let extra = format!("{:x}-{:x}", root.id.dev, root.id.ino);
    #[cfg(not(unix))]
    let extra = format!("{:x}", root.path.as_os_str().len());
    format!("s-{secs:x}-{nanos:x}-{pid:x}-{seq:x}-{extra}")
}

fn generate_marker_token(store_id: &str, generation: u64) -> String {
    let (secs, nanos) = system_time_to_epoch(SystemTime::now());
    let seq = MARKER_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("m-{store_id}-{generation:x}-{secs:x}-{nanos:x}-{pid:x}-{seq:x}")
}

fn decode_ownership_marker(path: &Path, raw: &str) -> Result<OwnershipMarker, LeaseError> {
    let mut lines = raw.lines();
    let Some(header) = lines.next() else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "empty ownership marker".to_owned(),
        });
    };
    if header != MARKER_HEADER {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: format!("unsupported marker header '{header}'"),
        });
    }
    let mut store_id: Option<String> = None;
    let mut entry: Option<EntryPath> = None;
    let mut generation: Option<u64> = None;
    let mut token: Option<String> = None;
    let mut prev_generation: Option<u64> = None;
    let mut prev_token: Option<String> = None;
    let mut saw_end = false;
    for line in lines {
        if line == FORMAT_END {
            saw_end = true;
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(LeaseError::CorruptRecord {
                path: path.to_path_buf(),
                detail: format!("malformed marker line '{line}'"),
            });
        };
        match key {
            "store_id" => store_id = Some(value.to_owned()),
            "entry" => {
                entry = Some(
                    EntryPath::new(value).map_err(|err| LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: format!("invalid marker entry: {err}"),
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
                                detail: format!("invalid marker generation: {err}"),
                            })?,
                    );
            }
            "token" => {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "invalid marker token".to_owned(),
                    });
                }
                token = Some(value.to_owned());
            }
            "prev_generation" => {
                prev_generation =
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|err| LeaseError::CorruptRecord {
                                path: path.to_path_buf(),
                                detail: format!("invalid marker prev_generation: {err}"),
                            })?,
                    );
            }
            "prev_token" => {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "invalid marker prev_token".to_owned(),
                    });
                }
                prev_token = Some(value.to_owned());
            }
            other => {
                return Err(LeaseError::CorruptRecord {
                    path: path.to_path_buf(),
                    detail: format!("unknown marker field '{other}'"),
                });
            }
        }
    }
    if !saw_end {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing END marker in ownership marker".to_owned(),
        });
    }
    let (Some(store_id), Some(entry), Some(generation), Some(token)) =
        (store_id, entry, generation, token)
    else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing required ownership marker fields".to_owned(),
        });
    };
    match (&prev_generation, &prev_token) {
        (None, None) => {}
        (Some(pg), Some(_)) if *pg < generation => {}
        _ => {
            return Err(LeaseError::CorruptRecord {
                path: path.to_path_buf(),
                detail: "inconsistent prior ownership marker fields".to_owned(),
            });
        }
    }
    Ok(OwnershipMarker {
        store_id,
        entry,
        generation,
        token,
        prev_generation,
        prev_token,
    })
}

fn decode_store_state(path: &Path, raw: &str) -> Result<StoreState, LeaseError> {
    let mut lines = raw.lines();
    let Some(header) = lines.next() else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "empty store state".to_owned(),
        });
    };
    if header != STORE_STATE_HEADER {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: format!("unsupported store state header '{header}'"),
        });
    }
    let mut store_id: Option<String> = None;
    let mut next_generation: Option<u64> = None;
    let mut saw_end = false;
    for line in lines {
        if line == FORMAT_END {
            saw_end = true;
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(LeaseError::CorruptRecord {
                path: path.to_path_buf(),
                detail: format!("malformed store state line '{line}'"),
            });
        };
        match key {
            "store_id" => {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "invalid store_id".to_owned(),
                    });
                }
                store_id = Some(value.to_owned());
            }
            "next_generation" => {
                let parsed = value
                    .parse::<u64>()
                    .map_err(|err| LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: format!("invalid next_generation: {err}"),
                    })?;
                if parsed == 0 {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "next_generation must be positive".to_owned(),
                    });
                }
                next_generation = Some(parsed);
            }
            other => {
                return Err(LeaseError::CorruptRecord {
                    path: path.to_path_buf(),
                    detail: format!("unknown store state field '{other}'"),
                });
            }
        }
    }
    if !saw_end {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing terminal END marker in store state".to_owned(),
        });
    }
    match (store_id, next_generation) {
        (Some(store_id), Some(next_generation)) => Ok(StoreState {
            store_id,
            next_generation,
        }),
        _ => Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing required store state fields".to_owned(),
        }),
    }
}

fn encode_object_identity(out: &mut String, id: Option<ObjectIdentity>) {
    if let Some(id) = id {
        #[cfg(unix)]
        {
            out.push_str(&format!("obj_dev={}\nobj_ino={}\n", id.dev, id.ino));
        }
        out.push_str(&format!(
            "obj_is_dir={}\n",
            if id.is_dir { "1" } else { "0" }
        ));
    }
}

fn encode_record(record: &LeaseRecord) -> String {
    let (secs, nanos) = system_time_to_epoch(record.expires_at);
    let mut out = format!(
        "{FORMAT_HEADER}\nentry={}\nowner={}\ngeneration={}\nexpires_secs={secs}\nexpires_nanos={nanos}\nsize_bytes={}\nactive={}\n",
        record.entry.canonical_key(),
        record.owner.as_str(),
        record.generation,
        record.size_bytes,
        if record.active { "1" } else { "0" },
    );
    encode_object_identity(&mut out, record.object_identity);
    if let Some(token) = &record.marker_token {
        out.push_str(&format!("marker_token={token}\n"));
    }
    out.push_str(FORMAT_END);
    out.push('\n');
    out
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
    let mut obj_dev: Option<u64> = None;
    let mut obj_ino: Option<u64> = None;
    let mut obj_is_dir: Option<bool> = None;
    let mut marker_token: Option<String> = None;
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
                active = Some(parse_bool_flag(path, "active", value)?);
            }
            "obj_dev" => {
                obj_dev = Some(
                    value
                        .parse::<u64>()
                        .map_err(|err| LeaseError::CorruptRecord {
                            path: path.to_path_buf(),
                            detail: format!("invalid obj_dev: {err}"),
                        })?,
                );
            }
            "obj_ino" => {
                obj_ino = Some(
                    value
                        .parse::<u64>()
                        .map_err(|err| LeaseError::CorruptRecord {
                            path: path.to_path_buf(),
                            detail: format!("invalid obj_ino: {err}"),
                        })?,
                );
            }
            "obj_is_dir" => {
                obj_is_dir = Some(parse_bool_flag(path, "obj_is_dir", value)?);
            }
            "marker_token" => {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "invalid marker_token".to_owned(),
                    });
                }
                marker_token = Some(value.to_owned());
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

    let object_identity = assemble_object_identity(path, obj_dev, obj_ino, obj_is_dir)?;

    Ok(LeaseRecord {
        entry,
        owner,
        generation,
        expires_at,
        size_bytes,
        active,
        object_identity,
        marker_token,
    })
}

fn encode_trash_origin(origin: &TrashOrigin) -> String {
    let mut out = format!(
        "{TRASH_ORIGIN_HEADER}\nstore_id={}\ntrash_name={}\nstage={}\nentry={}\nowner={}\ngeneration={}\nsize_bytes={}\n",
        origin.store_id,
        origin.trash_name,
        origin.stage.as_str(),
        origin.entry.canonical_key(),
        origin.owner.as_str(),
        origin.generation,
        origin.size_bytes,
    );
    encode_object_identity(&mut out, origin.object_identity);
    if let Some(token) = &origin.marker_token {
        out.push_str(&format!("marker_token={token}\n"));
    }
    out.push_str(FORMAT_END);
    out.push('\n');
    out
}

fn decode_trash_origin(path: &Path, raw: &str) -> Result<TrashOrigin, LeaseError> {
    let mut lines = raw.lines();
    let Some(header) = lines.next() else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "empty trash origin receipt".to_owned(),
        });
    };
    if header != TRASH_ORIGIN_HEADER {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: format!("unsupported trash origin header '{header}'"),
        });
    }

    let mut store_id: Option<String> = None;
    let mut trash_name: Option<String> = None;
    let mut stage: Option<TrashStage> = None;
    let mut entry: Option<EntryPath> = None;
    let mut owner: Option<OwnerId> = None;
    let mut generation: Option<u64> = None;
    let mut size_bytes: Option<u64> = None;
    let mut obj_dev: Option<u64> = None;
    let mut obj_ino: Option<u64> = None;
    let mut obj_is_dir: Option<bool> = None;
    let mut marker_token: Option<String> = None;
    let mut saw_end = false;

    for line in lines {
        if line == FORMAT_END {
            saw_end = true;
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(LeaseError::CorruptRecord {
                path: path.to_path_buf(),
                detail: format!("malformed trash origin line '{line}'"),
            });
        };
        match key {
            "store_id" => store_id = Some(value.to_owned()),
            "trash_name" => trash_name = Some(value.to_owned()),
            "stage" => {
                if stage.is_some() {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "duplicate stage field in trash origin receipt".to_owned(),
                    });
                }
                stage = Some(TrashStage::parse(path, value)?);
            }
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
            "obj_dev" => {
                obj_dev = Some(
                    value
                        .parse::<u64>()
                        .map_err(|err| LeaseError::CorruptRecord {
                            path: path.to_path_buf(),
                            detail: format!("invalid obj_dev: {err}"),
                        })?,
                );
            }
            "obj_ino" => {
                obj_ino = Some(
                    value
                        .parse::<u64>()
                        .map_err(|err| LeaseError::CorruptRecord {
                            path: path.to_path_buf(),
                            detail: format!("invalid obj_ino: {err}"),
                        })?,
                );
            }
            "obj_is_dir" => {
                obj_is_dir = Some(parse_bool_flag(path, "obj_is_dir", value)?);
            }
            "marker_token" => {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(LeaseError::CorruptRecord {
                        path: path.to_path_buf(),
                        detail: "invalid marker_token in trash origin".to_owned(),
                    });
                }
                marker_token = Some(value.to_owned());
            }
            other => {
                return Err(LeaseError::CorruptRecord {
                    path: path.to_path_buf(),
                    detail: format!("unknown trash origin field '{other}'"),
                });
            }
        }
    }

    if !saw_end {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing terminal END marker in trash origin receipt".to_owned(),
        });
    }

    let (
        Some(store_id),
        Some(trash_name),
        Some(entry),
        Some(owner),
        Some(generation),
        Some(size_bytes),
    ) = (store_id, trash_name, entry, owner, generation, size_bytes)
    else {
        return Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "missing required trash origin fields".to_owned(),
        });
    };

    let object_identity = assemble_object_identity(path, obj_dev, obj_ino, obj_is_dir)?;

    Ok(TrashOrigin {
        store_id,
        trash_name,
        stage: stage.unwrap_or(TrashStage::Stashed),
        entry,
        owner,
        generation,
        size_bytes,
        object_identity,
        marker_token,
    })
}

fn parse_bool_flag(path: &Path, field: &str, value: &str) -> Result<bool, LeaseError> {
    match value {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: format!("invalid {field} flag '{value}'"),
        }),
    }
}

#[cfg(unix)]
fn assemble_object_identity(
    path: &Path,
    obj_dev: Option<u64>,
    obj_ino: Option<u64>,
    obj_is_dir: Option<bool>,
) -> Result<Option<ObjectIdentity>, LeaseError> {
    match (obj_dev, obj_ino, obj_is_dir) {
        (None, None, None) => Ok(None),
        (Some(dev), Some(ino), Some(is_dir)) => Ok(Some(ObjectIdentity { dev, ino, is_dir })),
        _ => Err(LeaseError::CorruptRecord {
            path: path.to_path_buf(),
            detail: "incomplete object identity fields".to_owned(),
        }),
    }
}

#[cfg(not(unix))]
fn assemble_object_identity(
    _path: &Path,
    _obj_dev: Option<u64>,
    _obj_ino: Option<u64>,
    obj_is_dir: Option<bool>,
) -> Result<Option<ObjectIdentity>, LeaseError> {
    Ok(obj_is_dir.map(|is_dir| ObjectIdentity { is_dir }))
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
