// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Resource pool managing private disposable directories, loopback ports, ownership,
//! generation handoff, inter-pool lock exclusion, and post-reap cleanup.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use crate::build::process::{DescendantState, ProcessOutcome, TerminationProof};

use super::ports::{PortHandoff, ReservedPort, bind_loopback_ports};
use super::types::{
    AllocationRequest, Generation, IsolationNotice, LeaseId, LeaseRecovery, LeaseToken, OwnerId,
    PoolId, PortLeaseState, ResourceError,
};

const RUNS_SUBDIR: &str = "runs";
const SCRATCH_SUBDIR: &str = "scratch";
const TARGET_SUBDIR: &str = "target";
const METADATA_FILE: &str = "lease.meta";
const LOCK_FILE: &str = "lease.lock";

static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);

/// Exclusive OS-level advisory lock held for the lifetime of an active lease.
///
/// Prevents another pool instance (in the same or another process) sharing the same
/// synthetic root from recovering or removing an active run directory.
#[derive(Debug)]
struct LeaseLock {
    _file: File,
}

impl LeaseLock {
    fn acquire_exclusive(run_dir: &Path) -> Result<Self, io::Error> {
        let lock_path = run_dir.join(LOCK_FILE);
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            const LOCK_EX: i32 = 2;
            const LOCK_NB: i32 = 4;

            unsafe extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
            if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { _file: file })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&lock_path)?;
            Ok(Self { _file: file })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;
            Ok(Self { _file: file })
        }
    }
}

/// Immutable snapshot of an active resource lease's paths, ports, and ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseSnapshot {
    token: LeaseToken,
    run_dir: PathBuf,
    scratch_dir: PathBuf,
    target_dir: PathBuf,
    ports: Vec<u16>,
    port_states: Vec<PortLeaseState>,
    allocated_at: SystemTime,
    isolation: IsolationNotice,
}

impl LeaseSnapshot {
    /// Capability token for the current pool, owner, and generation.
    #[must_use]
    pub fn token(&self) -> &LeaseToken {
        &self.token
    }

    /// Pool identifier that owns this lease.
    #[must_use]
    pub const fn pool_id(&self) -> PoolId {
        self.token.pool_id()
    }

    /// Lease identifier.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.token.lease_id()
    }

    /// Current owner of the lease.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        self.token.owner()
    }

    /// Current generation of the lease.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.token.generation()
    }

    /// Private root directory containing `scratch/`, `target/`, `lease.meta`, and `lease.lock`.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Private disposable scratch directory allocated for this lease.
    #[must_use]
    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Private disposable target directory allocated for this lease.
    #[must_use]
    pub fn target_dir(&self) -> &Path {
        &self.target_dir
    }

    /// Allocated loopback port numbers preserving stable slot indices `0..N`.
    ///
    /// Use [`Self::port_states`] to distinguish ports still held by the pool from ports
    /// already handed off via [`ResourcePool::handoff_port`].
    #[must_use]
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Index-preserving state (`Held` vs `HandedOff`) for each allocated port slot.
    #[must_use]
    pub fn port_states(&self) -> &[PortLeaseState] {
        &self.port_states
    }

    /// Wall-clock timestamp recorded when this lease was allocated.
    #[must_use]
    pub const fn allocated_at(&self) -> SystemTime {
        self.allocated_at
    }

    /// Recovery handle bound to this lease's pool, ID, owner, generation, and directory.
    #[must_use]
    pub fn recovery_handle(&self) -> LeaseRecovery {
        LeaseRecovery::new(self.token.clone(), self.run_dir.clone(), self.allocated_at)
    }

    /// Explicit notice of the non-hermetic local isolation scope.
    #[must_use]
    pub const fn isolation(&self) -> IsolationNotice {
        self.isolation
    }
}

/// Summary returned when a lease is cleanly released.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseReceipt {
    pool_id: PoolId,
    lease_id: LeaseId,
    owner: OwnerId,
    generation: Generation,
    removed_dir: PathBuf,
    released_ports: Vec<u16>,
    handed_off_ports: Vec<u16>,
}

impl ReleaseReceipt {
    /// Pool identifier that released the lease.
    #[must_use]
    pub const fn pool_id(&self) -> PoolId {
        self.pool_id
    }

    /// Identifier of the released lease.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    /// Owner that authorized the release.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Generation that authorized the release.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Private run directory removed during release.
    #[must_use]
    pub fn removed_dir(&self) -> &Path {
        &self.removed_dir
    }

    /// Loopback port numbers whose listeners were actually held and dropped by the pool.
    #[must_use]
    pub fn released_ports(&self) -> &[u16] {
        &self.released_ports
    }

    /// Loopback port numbers whose listeners had already been handed off to a consumer
    /// before release (and therefore remain owned by that consumer, not released by the pool).
    #[must_use]
    pub fn handed_off_ports(&self) -> &[u16] {
        &self.handed_off_ports
    }
}

#[derive(Debug)]
struct ActiveLease {
    owner: OwnerId,
    generation: Generation,
    run_dir: PathBuf,
    scratch_dir: PathBuf,
    target_dir: PathBuf,
    ports: Vec<ReservedPort>,
    allocated_at: SystemTime,
    _lock: LeaseLock,
}

impl ActiveLease {
    fn snapshot(&self, pool_id: PoolId, lease_id: LeaseId) -> LeaseSnapshot {
        LeaseSnapshot {
            token: LeaseToken::new(pool_id, lease_id, self.owner.clone(), self.generation),
            run_dir: self.run_dir.clone(),
            scratch_dir: self.scratch_dir.clone(),
            target_dir: self.target_dir.clone(),
            ports: self.ports.iter().map(ReservedPort::port).collect(),
            port_states: self.ports.iter().map(ReservedPort::state).collect(),
            allocated_at: self.allocated_at,
            isolation: IsolationNotice::NonHermeticLocalResources,
        }
    }

    fn verify_token(&self, expected_pool: PoolId, token: &LeaseToken) -> Result<(), ResourceError> {
        if token.pool_id() != expected_pool {
            return Err(ResourceError::ForeignPool {
                lease_id: token.lease_id(),
                expected_pool,
                actual_pool: token.pool_id(),
            });
        }
        if self.owner != *token.owner() || self.generation != token.generation() {
            return Err(ResourceError::StaleOwner {
                lease_id: token.lease_id(),
                expected_owner: self.owner.clone(),
                expected_generation: self.generation,
                actual_owner: token.owner().clone(),
                actual_generation: token.generation(),
            });
        }
        Ok(())
    }
}

/// Thread-safe coordinator for private disposable directories and loopback port leases.
///
/// All state lives under the caller-provided synthetic root directory. Multiple
/// independent consumers may allocate, hand off, and release concurrently without
/// sharing directories or ports. Each pool instance has a unique [`PoolId`] so tokens
/// are isolated across pools even when owners or root paths match, and each active lease
/// holds an exclusive OS lockfile (`lease.lock`) preventing cross-pool deletion.
#[derive(Debug)]
pub struct ResourcePool {
    pool_id: PoolId,
    root: PathBuf,
    next_lease_id: AtomicU64,
    leases: Mutex<BTreeMap<LeaseId, ActiveLease>>,
}

impl ResourcePool {
    /// Opens a resource pool rooted at `root`.
    ///
    /// Rejects missing paths, non-directories, and symbolic links. Safe under
    /// concurrent `open` calls targeting the same synthetic root.
    ///
    /// # Errors
    /// Returns [`ResourceError::InvalidRoot`] when `root` cannot be validated as a real
    /// local directory.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, ResourceError> {
        let root = root.into();
        let meta = fs::symlink_metadata(&root).map_err(|error| ResourceError::InvalidRoot {
            path: root.clone(),
            reason: error.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(ResourceError::InvalidRoot {
                path: root,
                reason: "root directory must not be a symbolic link".to_owned(),
            });
        }
        if !meta.is_dir() {
            return Err(ResourceError::InvalidRoot {
                path: root,
                reason: "root path must be an existing directory".to_owned(),
            });
        }
        let canonical = fs::canonicalize(&root).map_err(|error| ResourceError::InvalidRoot {
            path: root.clone(),
            reason: error.to_string(),
        })?;
        let runs_dir = canonical.join(RUNS_SUBDIR);
        match fs::create_dir(&runs_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(ResourceError::InvalidRoot {
                    path: runs_dir,
                    reason: error.to_string(),
                });
            }
        }
        let runs_meta =
            fs::symlink_metadata(&runs_dir).map_err(|error| ResourceError::InvalidRoot {
                path: runs_dir.clone(),
                reason: error.to_string(),
            })?;
        if runs_meta.file_type().is_symlink() || !runs_meta.is_dir() {
            return Err(ResourceError::InvalidRoot {
                path: runs_dir,
                reason: "runs subdirectory must be a real directory".to_owned(),
            });
        }
        let pool_id = PoolId::new(NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed));
        Ok(Self {
            pool_id,
            root: canonical,
            next_lease_id: AtomicU64::new(1),
            leases: Mutex::new(BTreeMap::new()),
        })
    }

    /// Unique identifier for this pool instance.
    #[must_use]
    pub const fn pool_id(&self) -> PoolId {
        self.pool_id
    }

    /// Canonical synthetic root directory managed by this pool.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Number of currently active leases tracked by this pool.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Allocates private `scratch/` and `target/` directories plus bound loopback ports.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if port binding or directory creation fails. Any partial
    /// allocation is rolled back before returning.
    pub fn allocate(&self, request: AllocationRequest) -> Result<LeaseSnapshot, ResourceError> {
        let ports = bind_loopback_ports(request.port_count())?;
        let lease_id = LeaseId::new(self.next_lease_id.fetch_add(1, Ordering::Relaxed));
        let generation = Generation::INITIAL;
        let allocated_at = SystemTime::now();
        let run_dir = self.create_unique_run_dir(lease_id, request.owner(), generation)?;
        let scratch_dir = run_dir.join(SCRATCH_SUBDIR);
        let target_dir = run_dir.join(TARGET_SUBDIR);

        let token = LeaseToken::new(self.pool_id, lease_id, request.owner().clone(), generation);
        let lock = match create_lease_layout(&run_dir, &scratch_dir, &target_dir, &token, &ports) {
            Ok(lock) => lock,
            Err(error) => {
                let _ = fs::remove_dir_all(&run_dir);
                return Err(error);
            }
        };

        let active = ActiveLease {
            owner: request.owner().clone(),
            generation,
            run_dir,
            scratch_dir,
            target_dir,
            ports,
            allocated_at,
            _lock: lock,
        };
        let snapshot = active.snapshot(self.pool_id, lease_id);
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(lease_id, active);
        Ok(snapshot)
    }

    /// Returns a snapshot of an active lease if `token` matches this pool, owner, and generation.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`], or
    /// [`ResourceError::StaleOwner`].
    pub fn inspect(&self, token: &LeaseToken) -> Result<LeaseSnapshot, ResourceError> {
        self.verify_pool_id(token)?;
        let guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(self.pool_id, token)?;
        Ok(active.snapshot(self.pool_id, token.lease_id()))
    }

    /// Hands off ownership of an active lease to `new_owner`, advancing its generation.
    ///
    /// The previous [`LeaseToken`] becomes stale immediately and can no longer mutate,
    /// inspect, or release the lease. Fails closed with [`ResourceError::PortAlreadyHandedOff`]
    /// if any bound port listener was already extracted by the previous generation.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], [`ResourceError::PortAlreadyHandedOff`],
    /// [`ResourceError::GenerationOverflow`], or [`ResourceError::AllocationFailed`].
    pub fn handoff(
        &self,
        token: &LeaseToken,
        new_owner: OwnerId,
    ) -> Result<LeaseSnapshot, ResourceError> {
        self.verify_pool_id(token)?;
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get_mut(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(self.pool_id, token)?;
        if let Some(detached) = active.ports.iter().find(|slot| !slot.is_held()) {
            return Err(ResourceError::PortAlreadyHandedOff {
                lease_id: token.lease_id(),
                port: detached.port(),
            });
        }
        let next_gen = active
            .generation
            .next()
            .ok_or(ResourceError::GenerationOverflow {
                lease_id: token.lease_id(),
            })?;
        write_metadata(
            &active.run_dir,
            self.pool_id,
            token.lease_id(),
            &new_owner,
            next_gen,
            &active.ports,
        )?;
        active.owner = new_owner;
        active.generation = next_gen;
        Ok(active.snapshot(self.pool_id, token.lease_id()))
    }

    /// Hands off a bound loopback [`std::net::TcpListener`] at `port_index` to the caller.
    ///
    /// Returns `Ok(None)` if the listener at `port_index` was already handed off or out of range.
    /// Slot indices remain stable after handoff; inspect [`LeaseSnapshot::port_states`] to
    /// distinguish held vs handed-off slots.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`], or
    /// [`ResourceError::StaleOwner`].
    pub fn handoff_port(
        &self,
        token: &LeaseToken,
        port_index: usize,
    ) -> Result<Option<PortHandoff>, ResourceError> {
        self.verify_pool_id(token)?;
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get_mut(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(self.pool_id, token)?;
        let Some(slot) = active.ports.get_mut(port_index) else {
            return Ok(None);
        };
        let port = slot.port();
        let Some(listener) = slot.take_listener() else {
            return Ok(None);
        };
        Ok(Some(PortHandoff::new(
            token.lease_id(),
            active.owner.clone(),
            active.generation,
            port,
            listener,
        )))
    }

    /// Returns whether the pool still holds the bound listener for `port_index`.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`], or
    /// [`ResourceError::StaleOwner`].
    pub fn is_port_held(
        &self,
        token: &LeaseToken,
        port_index: usize,
    ) -> Result<bool, ResourceError> {
        self.verify_pool_id(token)?;
        let guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(self.pool_id, token)?;
        Ok(active
            .ports
            .get(port_index)
            .is_some_and(ReservedPort::is_held))
    }

    /// Returns `(slot_index, raw_fd)` for held loopback listeners on Unix.
    /// The descriptors remain `FD_CLOEXEC` in the parent process; only the target child's
    /// `pre_exec` hook clears `FD_CLOEXEC` after `fork()`.
    #[cfg(unix)]
    pub(crate) fn held_port_fds(
        &self,
        token: &LeaseToken,
    ) -> Result<Vec<(usize, i32)>, ResourceError> {
        self.verify_pool_id(token)?;
        let guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(self.pool_id, token)?;
        let mut fds = Vec::new();
        for (idx, slot) in active.ports.iter().enumerate() {
            if let Some(fd) = slot.raw_fd() {
                fds.push((idx, fd));
            }
        }
        Ok(fds)
    }

    /// Releases a lease only after verifying that supervised descendants are accounted for
    /// and termination proof is complete.
    ///
    /// # Errors
    /// Returns [`ResourceError::ReleaseBlockedByDescendants`] if descendants are still
    /// surviving or termination proof is incomplete, leaving the lease active so its
    /// directories and ports are not recycled prematurely.
    pub fn release_after_supervised(
        &self,
        token: &LeaseToken,
        outcome: &ProcessOutcome,
    ) -> Result<ReleaseReceipt, ResourceError> {
        let _ = self.inspect(token)?;
        verify_complete_outcome(token.lease_id(), outcome)?;
        self.release(token)
    }

    /// Recovers and releases an active lease in this local pool using its [`LeaseRecovery`]
    /// handle and a complete [`ProcessOutcome`] produced after the lease was allocated.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], [`ResourceError::ReleaseBlockedByDescendants`], or
    /// [`ResourceError::CleanupFailed`].
    pub fn recover_lease(
        &self,
        recovery: &LeaseRecovery,
        outcome: &ProcessOutcome,
    ) -> Result<ReleaseReceipt, ResourceError> {
        let snapshot = self.inspect(recovery.token())?;
        if snapshot.run_dir() != recovery.run_dir() {
            return Err(ResourceError::InvalidRoot {
                path: recovery.run_dir().to_path_buf(),
                reason: "recovery handle run_dir does not match active lease".to_owned(),
            });
        }
        verify_complete_outcome(recovery.lease_id(), outcome)?;
        verify_outcome_not_predating(recovery, outcome)?;
        self.release(recovery.token())
    }

    /// Releases an active lease, dropping any held loopback port listeners and OS lockfile,
    /// then removing its private disposable directory tree.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], or [`ResourceError::CleanupFailed`].
    pub fn release(&self, token: &LeaseToken) -> Result<ReleaseReceipt, ResourceError> {
        self.verify_pool_id(token)?;
        let active = {
            let mut guard = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let existing = guard
                .get(&token.lease_id())
                .ok_or(ResourceError::UnknownLease {
                    lease_id: token.lease_id(),
                })?;
            existing.verify_token(self.pool_id, token)?;
            guard
                .remove(&token.lease_id())
                .ok_or(ResourceError::UnknownLease {
                    lease_id: token.lease_id(),
                })?
        };

        let mut released_ports = Vec::new();
        let mut handed_off_ports = Vec::new();
        for slot in &active.ports {
            if slot.is_held() {
                released_ports.push(slot.port());
            } else {
                handed_off_ports.push(slot.port());
            }
        }
        // Drop held listeners and OS lockfile before removing files (required on Windows).
        drop(active.ports);
        drop(active._lock);

        remove_real_dir(&active.run_dir)?;

        Ok(ReleaseReceipt {
            pool_id: self.pool_id,
            lease_id: token.lease_id(),
            owner: active.owner,
            generation: active.generation,
            removed_dir: active.run_dir,
            released_ports,
            handed_off_ports,
        })
    }

    /// Recovers and removes an orphaned run directory under a shared `runs/` root after
    /// verifying:
    /// 1. Complete supervised termination proof (`AccountedFor` + `Complete`) that does not
    ///    predate the lease allocation;
    /// 2. Exclusive acquisition of `run_dir/lease.lock`, guaranteeing no other active pool
    ///    or process still holds the lease;
    /// 3. Exact match of `pool_id`, `lease_id`, `owner`, and `generation` in `lease.meta`.
    ///
    /// # Errors
    /// Returns [`ResourceError::ReleaseBlockedByDescendants`], [`ResourceError::StaleOwner`],
    /// [`ResourceError::InvalidRoot`], or [`ResourceError::CleanupFailed`].
    pub fn recover_orphaned_run(
        &self,
        recovery: &LeaseRecovery,
        outcome: &ProcessOutcome,
    ) -> Result<PathBuf, ResourceError> {
        verify_complete_outcome(recovery.lease_id(), outcome)?;
        verify_outcome_not_predating(recovery, outcome)?;

        let run_dir = recovery.run_dir();
        let meta = fs::symlink_metadata(run_dir).map_err(|error| ResourceError::InvalidRoot {
            path: run_dir.to_path_buf(),
            reason: error.to_string(),
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ResourceError::InvalidRoot {
                path: run_dir.to_path_buf(),
                reason: "recovery target must be a real directory".to_owned(),
            });
        }
        let canonical = fs::canonicalize(run_dir).map_err(|error| ResourceError::InvalidRoot {
            path: run_dir.to_path_buf(),
            reason: error.to_string(),
        })?;
        let runs_root = self.root.join(RUNS_SUBDIR);
        if canonical.parent() != Some(runs_root.as_path()) {
            return Err(ResourceError::InvalidRoot {
                path: canonical,
                reason: "recovery target is outside this pool's runs directory".to_owned(),
            });
        }

        // Refuse if this pool currently tracks the directory as active.
        {
            let guard = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((&active_id, _)) =
                guard.iter().find(|(_, active)| active.run_dir == canonical)
            {
                return Err(ResourceError::ReleaseBlockedByDescendants {
                    lease_id: active_id,
                    reason: "cannot recover a directory owned by an active lease in this pool"
                        .to_owned(),
                });
            }
        }

        // Enforce inter-pool exclusion via exclusive OS lock on `lease.lock`.
        let lock = LeaseLock::acquire_exclusive(&canonical).map_err(|error| {
            ResourceError::ReleaseBlockedByDescendants {
                lease_id: recovery.lease_id(),
                reason: format!("lease lock is still held by an active pool or process: {error}"),
            }
        })?;

        verify_metadata_matches(&canonical, recovery)?;

        // Release lock handle before removing directory tree (required on Windows).
        drop(lock);
        remove_real_dir(&canonical)?;
        Ok(canonical)
    }

    fn verify_pool_id(&self, token: &LeaseToken) -> Result<(), ResourceError> {
        if token.pool_id() != self.pool_id {
            return Err(ResourceError::ForeignPool {
                lease_id: token.lease_id(),
                expected_pool: self.pool_id,
                actual_pool: token.pool_id(),
            });
        }
        Ok(())
    }

    fn create_unique_run_dir(
        &self,
        lease_id: LeaseId,
        owner: &OwnerId,
        generation: Generation,
    ) -> Result<PathBuf, ResourceError> {
        let runs_dir = self.root.join(RUNS_SUBDIR);
        let pid = std::process::id();
        for attempt in 0..1024_u32 {
            let name = format!(
                "{}-pool{}-l{}-g{}-p{pid}-{attempt}",
                owner.as_str(),
                self.pool_id.get(),
                lease_id.get(),
                generation.get()
            );
            let candidate = runs_dir.join(name);
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(ResourceError::AllocationFailed {
                        path: candidate,
                        reason: error.to_string(),
                    });
                }
            }
        }
        Err(ResourceError::AllocationFailed {
            path: runs_dir,
            reason: "exhausted unique run directory attempts".to_owned(),
        })
    }
}

fn verify_complete_outcome(
    lease_id: LeaseId,
    outcome: &ProcessOutcome,
) -> Result<(), ResourceError> {
    if outcome.descendant_state() != DescendantState::AccountedFor
        || outcome.proof() != TerminationProof::Complete
    {
        return Err(ResourceError::ReleaseBlockedByDescendants {
            lease_id,
            reason: format!(
                "descendants={:?}, proof={:?}",
                outcome.descendant_state(),
                outcome.proof()
            ),
        });
    }
    Ok(())
}

fn verify_outcome_not_predating(
    recovery: &LeaseRecovery,
    outcome: &ProcessOutcome,
) -> Result<(), ResourceError> {
    if outcome.terminal_record().finished_at() < recovery.allocated_at() {
        return Err(ResourceError::ReleaseBlockedByDescendants {
            lease_id: recovery.lease_id(),
            reason: "supplied process outcome predates lease allocation".to_owned(),
        });
    }
    Ok(())
}

fn verify_metadata_matches(run_dir: &Path, recovery: &LeaseRecovery) -> Result<(), ResourceError> {
    let meta_path = run_dir.join(METADATA_FILE);
    let content = fs::read_to_string(&meta_path).map_err(|error| ResourceError::InvalidRoot {
        path: meta_path,
        reason: error.to_string(),
    })?;
    let mut fields = BTreeMap::new();
    for line in content.lines() {
        if let Some((key, value)) = line.split_once('=') {
            fields.insert(key, value);
        }
    }
    let expected_pool = recovery.pool_id().get().to_string();
    let expected_lease = recovery.lease_id().get().to_string();
    let expected_gen = recovery.generation().get().to_string();

    if fields.get("pool_id").copied() != Some(expected_pool.as_str())
        || fields.get("lease_id").copied() != Some(expected_lease.as_str())
    {
        return Err(ResourceError::InvalidRoot {
            path: run_dir.to_path_buf(),
            reason: "lease.meta pool_id/lease_id does not match recovery handle".to_owned(),
        });
    }
    let actual_owner = fields.get("owner").copied().unwrap_or_default();
    let actual_gen = fields
        .get("generation")
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(Generation::new);

    if actual_owner != recovery.owner().as_str() || actual_gen != Some(recovery.generation()) {
        let meta_owner = OwnerId::new(actual_owner).unwrap_or_else(|_| recovery.owner().clone());
        return Err(ResourceError::StaleOwner {
            lease_id: recovery.lease_id(),
            expected_owner: meta_owner,
            expected_generation: actual_gen.unwrap_or(Generation::INITIAL),
            actual_owner: recovery.owner().clone(),
            actual_generation: recovery.generation(),
        });
    }
    if fields.get("generation").copied() != Some(expected_gen.as_str()) {
        return Err(ResourceError::InvalidRoot {
            path: run_dir.to_path_buf(),
            reason: "lease.meta generation mismatch".to_owned(),
        });
    }
    Ok(())
}

fn remove_real_dir(path: &Path) -> Result<(), ResourceError> {
    if !path.exists() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path).map_err(|error| ResourceError::CleanupFailed {
        path: path.to_path_buf(),
        reason: error.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(ResourceError::CleanupFailed {
            path: path.to_path_buf(),
            reason: "refusing to remove symbolic link".to_owned(),
        });
    }
    fs::remove_dir_all(path).map_err(|error| ResourceError::CleanupFailed {
        path: path.to_path_buf(),
        reason: error.to_string(),
    })
}

fn create_lease_layout(
    run_dir: &Path,
    scratch_dir: &Path,
    target_dir: &Path,
    token: &LeaseToken,
    ports: &[ReservedPort],
) -> Result<LeaseLock, ResourceError> {
    fs::create_dir(scratch_dir).map_err(|error| ResourceError::AllocationFailed {
        path: scratch_dir.to_path_buf(),
        reason: error.to_string(),
    })?;
    fs::create_dir(target_dir).map_err(|error| ResourceError::AllocationFailed {
        path: target_dir.to_path_buf(),
        reason: error.to_string(),
    })?;
    let lock =
        LeaseLock::acquire_exclusive(run_dir).map_err(|error| ResourceError::AllocationFailed {
            path: run_dir.join(LOCK_FILE),
            reason: error.to_string(),
        })?;
    write_metadata(
        run_dir,
        token.pool_id(),
        token.lease_id(),
        token.owner(),
        token.generation(),
        ports,
    )?;
    Ok(lock)
}

fn write_metadata(
    run_dir: &Path,
    pool_id: PoolId,
    lease_id: LeaseId,
    owner: &OwnerId,
    generation: Generation,
    ports: &[ReservedPort],
) -> Result<(), ResourceError> {
    let meta_path = run_dir.join(METADATA_FILE);
    let port_list = ports
        .iter()
        .map(|slot| slot.port().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(
        "pool_id={}\nlease_id={}\nowner={}\ngeneration={}\nports={port_list}\nisolation={}\n",
        pool_id.get(),
        lease_id.get(),
        owner.as_str(),
        generation.get(),
        IsolationNotice::NonHermeticLocalResources.as_str(),
    );
    fs::write(&meta_path, body).map_err(|error| ResourceError::AllocationFailed {
        path: meta_path,
        reason: error.to_string(),
    })
}
