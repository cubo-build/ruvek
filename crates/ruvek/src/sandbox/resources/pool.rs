// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Resource pool managing private disposable directories, loopback ports, ownership,
//! generation handoff, inter-pool lock exclusion, and execution-bound post-reap cleanup.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::{Duration, Instant};

use crate::build::process::{
    CancellationToken, ContainmentMode, DescendantState, ProcessOutcome, ProcessPolicy,
    SupervisedRunError, TerminationReason,
};

use super::ports::{PortHandoff, ReservedPort, bind_loopback_ports};
#[cfg(unix)]
use super::runner::configure_child_only_port_inheritance_from_fds;
use super::runner::{
    apply_lease_env, default_supervised_runner, remove_retained_run, verify_command_pre_spawn,
};
use super::tree::{SpawnedTree, TreeStatus, verify_spawned_tree_dead};
use super::types::{
    AllocationRequest, ExecutionId, ExecutionProof, ExecutionProofInput, Generation,
    IsolationNotice, LeaseId, LeaseRecovery, LeaseToken, OwnerId, PoolId, PortLeaseState,
    ResourceError,
};

const RUNS_SUBDIR: &str = "runs";
const SCRATCH_SUBDIR: &str = "scratch";
const TARGET_SUBDIR: &str = "target";
const METADATA_FILE: &str = "lease.meta";
const METADATA_TMP_FILE: &str = "lease.meta.tmp";
const LOCK_FILE: &str = "lease.lock";
const RECOVERY_LOCK_FILE: &str = ".recovery.lock";

static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EXECUTION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_CLEANUP_NONCE: AtomicU64 = AtomicU64::new(1);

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
        Self::acquire_path_nonblocking(&run_dir.join(LOCK_FILE))
    }

    fn acquire_path_nonblocking(lock_path: &Path) -> Result<Self, io::Error> {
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
                .open(lock_path)?;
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
                .open(lock_path)?;
            Ok(Self { _file: file })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)?;
            Ok(Self { _file: file })
        }
    }

    fn acquire_path_blocking(lock_path: &Path) -> Result<Self, io::Error> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            const LOCK_EX: i32 = 2;
            const EINTR: i32 = 4;

            unsafe extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)?;
            loop {
                // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
                if unsafe { flock(file.as_raw_fd(), LOCK_EX) } == 0 {
                    return Ok(Self { _file: file });
                }
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(error);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;

            const ERROR_SHARING_VIOLATION: i32 = 32;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .share_mode(0)
                    .open(lock_path)
                {
                    Ok(file) => return Ok(Self { _file: file }),
                    Err(error)
                        if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self::acquire_path_nonblocking(lock_path)
        }
    }
}

/// Execution lifecycle state of a lease inside [`ResourcePool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaseExecutionState {
    /// No supervised child process has been launched in the current generation.
    Idle,
    /// A supervised execution is currently in progress (`supervise_lease` has not returned).
    /// All release, handoff, port-handoff, and recovery operations are strictly blocked.
    Running,
    /// Supervision finished in a terminal incomplete state (post-spawn supervision failure or
    /// incomplete termination proof); eligible for external-collection recovery only when a
    /// contained [`SpawnedTree`] was linked and OS-verified dead.
    TerminalIncomplete,
    /// The latest supervised execution completed with verified OS containment,
    /// `DescendantState::AccountedFor`, and `TerminationProof::Complete`.
    ProvenStopped,
    /// Lease is currently claimed for atomic filesystem directory removal.
    Releasing,
    /// Partial cleanup rollback failed to re-establish the OS `lease.lock`; resources
    /// remain quarantined against reuse/handoff until retry cleanup finishes removal.
    CleanupQuarantined { was_proven_stopped: bool },
}

#[derive(Clone, Debug)]
struct SavedExecutionState {
    exec_state: LeaseExecutionState,
    execution_id: Option<ExecutionId>,
    spawned_tree: Option<SpawnedTree>,
}

struct BeginSupervise {
    snapshot: LeaseSnapshot,
    saved: SavedExecutionState,
    execution_id: ExecutionId,
    #[cfg(unix)]
    held_fds: Vec<(usize, i32)>,
}

#[derive(Debug)]
pub(crate) enum SuperviseError {
    PreSpawn(ResourceError),
    PostSpawn {
        error: ResourceError,
        execution_id: ExecutionId,
        spawned_tree: Option<SpawnedTree>,
    },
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
    cleanup_staging_dir: Option<PathBuf>,
    scratch_dir: PathBuf,
    target_dir: PathBuf,
    ports: Vec<ReservedPort>,
    exec_state: LeaseExecutionState,
    execution_id: Option<ExecutionId>,
    spawned_tree: Option<SpawnedTree>,
    lock: Option<LeaseLock>,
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
            isolation: IsolationNotice::NonHermeticLocalResources,
        }
    }

    fn effective_disk_dir(&self) -> &Path {
        self.cleanup_staging_dir.as_deref().unwrap_or(&self.run_dir)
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

enum ReleaseClaimMode<'a> {
    IdleToken,
    Proof(&'a ExecutionProof),
    RetryProvenCleanup(&'a LeaseRecovery),
    ExternalCollection(&'a LeaseRecovery),
}

struct ClaimedRelease {
    lease_id: LeaseId,
    disk_dir: PathBuf,
    prev_state: LeaseExecutionState,
    consumed_proof: Option<ExecutionProof>,
    #[cfg(windows)]
    taken_lock: Option<LeaseLock>,
}

struct CleanupAttemptError {
    effective_dir: PathBuf,
    error: ResourceError,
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
            cleanup_staging_dir: None,
            scratch_dir,
            target_dir,
            ports,
            exec_state: LeaseExecutionState::Idle,
            execution_id: None,
            spawned_tree: None,
            lock: Some(lock),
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

    /// Builds a [`LeaseRecovery`] handle bound to a **terminated** supervised execution of
    /// `token` so direct callers of [`Self::supervise_lease`] can recover after a post-spawn
    /// failure or failed directory cleanup.
    ///
    /// Fails closed while the lease is `Idle`, while a supervised execution is still
    /// actively `Running`, or while directory removal is `Releasing`.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], or [`ResourceError::ReleaseBlockedByDescendants`].
    pub fn lease_recovery(&self, token: &LeaseToken) -> Result<LeaseRecovery, ResourceError> {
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
        match active.exec_state {
            LeaseExecutionState::Idle => {
                return Err(ResourceError::ReleaseBlockedByDescendants {
                    lease_id: token.lease_id(),
                    reason: "idle lease has no failed execution to recover; use `release` instead"
                        .to_owned(),
                });
            }
            LeaseExecutionState::Running => {
                return Err(ResourceError::ReleaseBlockedByDescendants {
                    lease_id: token.lease_id(),
                    reason:
                        "cannot create recovery handle while supervised execution is still running"
                            .to_owned(),
                });
            }
            LeaseExecutionState::Releasing => {
                return Err(ResourceError::ReleaseBlockedByDescendants {
                    lease_id: token.lease_id(),
                    reason: "lease directory cleanup is already in progress".to_owned(),
                });
            }
            LeaseExecutionState::TerminalIncomplete
            | LeaseExecutionState::ProvenStopped
            | LeaseExecutionState::CleanupQuarantined { .. } => {}
        }
        if active.execution_id.is_none() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: "lease has no recorded supervised execution identity".to_owned(),
            });
        }
        Ok(LeaseRecovery::new(
            token.clone(),
            active.execution_id,
            active.spawned_tree.clone(),
            active.run_dir.clone(),
            None,
            None,
        ))
    }

    /// Hands off ownership of an idle or proven-stopped active lease to `new_owner`,
    /// advancing its generation and resetting execution tracking for the new generation.
    ///
    /// Fails closed if `token` is foreign or stale, if any port listener was already
    /// extracted ([`ResourceError::PortAlreadyHandedOff`]), or if the lease is actively
    /// running, incomplete, releasing, or quarantined ([`ResourceError::ReleaseBlockedByDescendants`]).
    ///
    /// # Errors
    /// Returns [`ResourceError`] on any ownership, port-handoff, or execution-state violation.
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
        if !matches!(
            active.exec_state,
            LeaseExecutionState::Idle | LeaseExecutionState::ProvenStopped
        ) || active.cleanup_staging_dir.is_some()
        {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: "cannot hand off lease while supervised descendants lack termination proof"
                    .to_owned(),
            });
        }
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
            active.effective_disk_dir(),
            MetadataRecord {
                pool_id: self.pool_id,
                lease_id: token.lease_id(),
                owner: &new_owner,
                generation: next_gen,
                execution_id: None,
                spawned_tree: None,
                ports: &active.ports,
            },
        )?;
        active.owner = new_owner;
        active.generation = next_gen;
        active.exec_state = LeaseExecutionState::Idle;
        active.execution_id = None;
        active.spawned_tree = None;
        Ok(active.snapshot(self.pool_id, token.lease_id()))
    }

    /// Hands off a bound loopback [`std::net::TcpListener`] at `port_index` to the caller.
    ///
    /// Returns `Ok(None)` if the listener at `port_index` was already handed off or out of range.
    /// Fails closed with [`ResourceError::ReleaseBlockedByDescendants`] while a supervised
    /// execution is active, incomplete, releasing, or quarantined so held listeners cannot be
    /// extracted and dropped before descendants stop.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], or [`ResourceError::ReleaseBlockedByDescendants`].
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
        if !matches!(
            active.exec_state,
            LeaseExecutionState::Idle | LeaseExecutionState::ProvenStopped
        ) {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason:
                    "cannot hand off port listener while supervised execution is active or awaiting termination proof"
                        .to_owned(),
            });
        }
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

    /// Runs `command` under process supervision bound to `token`, returning both the
    /// [`ProcessOutcome`] and a single-use, execution-bound [`ExecutionProof`].
    ///
    /// Links the spawned child process tree synchronously on launch via
    /// [`crate::build::process`] supervision and distinguishes proven absence of spawn
    /// from post-spawn failures without relying on `errno` heuristics.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if `token` is invalid, the lease is already running or
    /// awaiting proof, or spawning/supervising fails.
    pub fn supervise_lease(
        &self,
        token: &LeaseToken,
        command: Command,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<(ProcessOutcome, ExecutionProof), ResourceError> {
        self.supervise_lease_internal(token, command, policy, cancel, default_supervised_runner)
            .map_err(|failure| match failure {
                SuperviseError::PreSpawn(error) | SuperviseError::PostSpawn { error, .. } => error,
            })
    }

    pub(crate) fn supervise_lease_internal<F>(
        &self,
        token: &LeaseToken,
        mut command: Command,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
        runner: F,
    ) -> Result<(ProcessOutcome, ExecutionProof), SuperviseError>
    where
        F: FnOnce(
            Command,
            &ProcessPolicy,
            &CancellationToken,
            &mut dyn FnMut(u32, bool) -> io::Result<()>,
        ) -> Result<ProcessOutcome, SupervisedRunError>,
    {
        self.precheck_supervise_token(token)
            .map_err(SuperviseError::PreSpawn)?;
        verify_command_pre_spawn(&command).map_err(SuperviseError::PreSpawn)?;

        let started = self
            .begin_supervised_execution(token)
            .map_err(SuperviseError::PreSpawn)?;
        apply_lease_env(&mut command, &started.snapshot);

        #[cfg(unix)]
        configure_child_only_port_inheritance_from_fds(&started.held_fds, &mut command);

        let allow_breakaway = policy.allow_breakaway();
        let mut recorded_tree: Option<SpawnedTree> = None;
        let mut on_spawn = |child_pid: u32, actually_contained: bool| -> io::Result<()> {
            let tree = SpawnedTree::from_spawn(child_pid, actually_contained, allow_breakaway);
            recorded_tree = Some(tree.clone());
            self.record_spawned_tree(token, started.execution_id, tree)
        };

        let outcome = match runner(command, policy, cancel, &mut on_spawn) {
            Ok(outcome) => outcome,
            Err(SupervisedRunError::SpawnFailed(io_error)) => {
                let resource_error = ResourceError::SpawnFailed {
                    reason: io_error.to_string(),
                };
                if let Err(meta_error) =
                    self.restore_pre_spawn_state(token, started.execution_id, started.saved)
                {
                    return Err(SuperviseError::PostSpawn {
                        error: ResourceError::SpawnFailed {
                            reason: format!(
                                "{io_error}; failed to restore lease metadata after pre-spawn error: {meta_error}"
                            ),
                        },
                        execution_id: started.execution_id,
                        spawned_tree: None,
                    });
                }
                return Err(SuperviseError::PreSpawn(resource_error));
            }
            Err(SupervisedRunError::PostSpawnFailed(io_error)) => {
                let tree =
                    self.mark_terminal_incomplete(token, started.execution_id, recorded_tree);
                return Err(SuperviseError::PostSpawn {
                    error: ResourceError::SpawnFailed {
                        reason: io_error.to_string(),
                    },
                    execution_id: started.execution_id,
                    spawned_tree: tree,
                });
            }
        };

        if recorded_tree.is_none()
            && let Some(pid) = outcome.pid()
        {
            recorded_tree = Some(SpawnedTree::from_spawn(
                pid,
                policy.containment() == ContainmentMode::Isolated,
                allow_breakaway,
            ));
        }
        if let Some(tracked) = outcome.tracked_tree() {
            recorded_tree = recorded_tree.map(|tree| tree.with_tracked_tree(tracked));
        }
        let tree_contained = recorded_tree
            .as_ref()
            .is_some_and(|tree| tree.tree_contained);

        let proof = ExecutionProof::new(ExecutionProofInput {
            token: token.clone(),
            execution_id: started.execution_id,
            run_dir: started.snapshot.run_dir().to_path_buf(),
            pid: outcome.pid(),
            tree_contained,
            reason: outcome.reason(),
            descendant_state: outcome.descendant_state(),
            proof: outcome.proof(),
        });
        if cfg!(unix)
            && !proof.is_complete()
            && outcome.descendant_state() == DescendantState::Unknown
        {
            recorded_tree = recorded_tree.map(SpawnedTree::mark_tree_incomplete);
        }
        self.finish_supervised_execution(
            token,
            started.execution_id,
            recorded_tree,
            proof.is_complete(),
        );
        Ok((outcome, proof))
    }

    /// Releases an **idle** lease (one that has not launched a supervised child process in
    /// the current generation).
    ///
    /// Fails closed with [`ResourceError::ReleaseBlockedByDescendants`] once a supervised
    /// execution has run in the current generation; use [`Self::release_with_proof`] with
    /// the single-use [`ExecutionProof`] from that exact execution instead.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], [`ResourceError::ReleaseBlockedByDescendants`], or
    /// [`ResourceError::CleanupFailed`].
    pub fn release(&self, token: &LeaseToken) -> Result<ReleaseReceipt, ResourceError> {
        self.claim_and_release(token, ReleaseClaimMode::IdleToken)
    }

    /// Releases a lease using a single-use [`ExecutionProof`] minted specifically for the
    /// lease's latest supervised execution.
    ///
    /// Atomically validates and claims the lease under a single lock, rejecting proofs from
    /// other pools, other leases, stale owners/generations, earlier executions in the same
    /// generation, already-consumed proofs, mismatched run directories, incomplete proofs,
    /// active in-flight executions, or childless pre-cancelled proofs on an incomplete lease.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if proof validation or atomic directory cleanup fails.
    pub fn release_with_proof(
        &self,
        proof: &ExecutionProof,
    ) -> Result<ReleaseReceipt, ResourceError> {
        self.verify_pool_id(proof.token())?;
        if !proof.is_complete() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: proof.lease_id(),
                reason: format!(
                    "descendants={:?}, proof={:?}",
                    proof.descendant_state(),
                    proof.termination_proof()
                ),
            });
        }
        self.claim_and_release(proof.token(), ReleaseClaimMode::Proof(proof))
    }

    /// Retries directory cleanup for a retained lease whose latest supervised execution
    /// already achieved complete descendant termination proof.
    ///
    /// Fails closed with [`ResourceError::ReleaseBlockedByDescendants`] if descendant
    /// termination was not proved complete, if supervision is still running, or if a newer
    /// execution started.
    ///
    /// # Errors
    /// Returns [`ResourceError`] on any ownership, execution-identity, proof, or cleanup failure.
    pub fn retry_lease_cleanup(
        &self,
        recovery: &LeaseRecovery,
    ) -> Result<ReleaseReceipt, ResourceError> {
        self.claim_and_release(
            recovery.token(),
            ReleaseClaimMode::RetryProvenCleanup(recovery),
        )
    }

    /// Recovers and releases a retained terminal-failure lease after the caller has
    /// externally collected its contained process tree.
    ///
    /// Fails closed if supervision is still actively running, if `recovery` does not match
    /// the latest [`ExecutionId`], if no contained process tree was recorded (including
    /// `ContainmentMode::Uncontained` or breakaway runs), if the direct child or any
    /// descendant in its isolated process group is still alive, or if atomic directory
    /// removal fails.
    ///
    /// # Errors
    /// Returns [`ResourceError`] on any ownership, execution-identity, containment,
    /// tree-liveness, or cleanup failure.
    pub fn recover_after_external_collection(
        &self,
        recovery: &LeaseRecovery,
    ) -> Result<ReleaseReceipt, ResourceError> {
        self.claim_and_release(
            recovery.token(),
            ReleaseClaimMode::ExternalCollection(recovery),
        )
    }

    /// Recovers and atomically removes an orphaned run directory under a shared `runs/`
    /// root using a single-use [`ExecutionProof`] bound to that exact execution after verifying:
    /// 1. Complete termination proof (`AccountedFor` + `Complete`) with an observed child PID
    ///    and an unconsumed [`ExecutionProof`];
    /// 2. Exclusive acquisition of the root recovery lock and `run_dir/lease.lock`,
    ///    guaranteeing no active pool or process still owns the lease;
    /// 3. Exact match of `pool_id`, `lease_id`, `owner`, `generation`, and `execution_id`
    ///    in `lease.meta`.
    ///
    /// # Errors
    /// Returns [`ResourceError::ReleaseBlockedByDescendants`], [`ResourceError::StaleOwner`],
    /// [`ResourceError::InvalidRoot`], or [`ResourceError::CleanupFailed`].
    pub fn recover_orphaned_run(&self, proof: &ExecutionProof) -> Result<PathBuf, ResourceError> {
        if !proof.is_complete() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: proof.lease_id(),
                reason: format!(
                    "descendants={:?}, proof={:?}",
                    proof.descendant_state(),
                    proof.termination_proof()
                ),
            });
        }
        if proof.pid().is_none() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: proof.lease_id(),
                reason: "orphan recovery requires a proof with an observed supervised child PID"
                    .to_owned(),
            });
        }
        if proof.is_consumed() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: proof.lease_id(),
                reason: "execution proof has already been consumed".to_owned(),
            });
        }

        let recovery_lock = LeaseLock::acquire_path_blocking(&self.root.join(RECOVERY_LOCK_FILE))
            .map_err(|error| ResourceError::CleanupFailed {
            path: self.root.join(RECOVERY_LOCK_FILE),
            reason: format!("failed to acquire root recovery lock: {error}"),
        })?;

        let run_dir = proof.run_dir();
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

        {
            let guard = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((&active_id, _)) = guard.iter().find(|(_, active)| {
                active.run_dir == canonical || active.effective_disk_dir() == canonical
            }) {
                return Err(ResourceError::ReleaseBlockedByDescendants {
                    lease_id: active_id,
                    reason: "cannot recover a directory owned by an active lease in this pool"
                        .to_owned(),
                });
            }
        }

        let lease_lock = LeaseLock::acquire_exclusive(&canonical).map_err(|error| {
            ResourceError::ReleaseBlockedByDescendants {
                lease_id: proof.lease_id(),
                reason: format!("lease lock is still held by an active pool or process: {error}"),
            }
        })?;

        verify_metadata_matches(&canonical, proof)?;

        if !proof.try_consume() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: proof.lease_id(),
                reason: "execution proof has already been consumed".to_owned(),
            });
        }

        #[cfg(windows)]
        drop(lease_lock);

        if let Err(attempt) = atomic_remove_run_dir(&runs_root, &canonical) {
            proof.unconsume();
            return Err(attempt.error);
        }

        #[cfg(not(windows))]
        drop(lease_lock);
        drop(recovery_lock);
        Ok(canonical)
    }

    fn precheck_supervise_token(&self, token: &LeaseToken) -> Result<(), ResourceError> {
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
        if !matches!(
            active.exec_state,
            LeaseExecutionState::Idle | LeaseExecutionState::ProvenStopped
        ) || active.cleanup_staging_dir.is_some()
        {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason:
                    "lease already has a supervised execution running or awaiting termination proof"
                        .to_owned(),
            });
        }
        Ok(())
    }

    fn begin_supervised_execution(
        &self,
        token: &LeaseToken,
    ) -> Result<BeginSupervise, ResourceError> {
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
        if !matches!(
            active.exec_state,
            LeaseExecutionState::Idle | LeaseExecutionState::ProvenStopped
        ) || active.cleanup_staging_dir.is_some()
        {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason:
                    "lease already has a supervised execution running or awaiting termination proof"
                        .to_owned(),
            });
        }

        let execution_id =
            ExecutionId::from_nonzero(NEXT_EXECUTION_ID.fetch_add(1, Ordering::Relaxed));
        write_metadata(
            active.effective_disk_dir(),
            MetadataRecord {
                pool_id: self.pool_id,
                lease_id: token.lease_id(),
                owner: &active.owner,
                generation: active.generation,
                execution_id: Some(execution_id),
                spawned_tree: None,
                ports: &active.ports,
            },
        )?;

        #[cfg(unix)]
        let held_fds = {
            let mut fds = Vec::new();
            for (idx, slot) in active.ports.iter().enumerate() {
                if let Some(fd) = slot.raw_fd() {
                    fds.push((idx, fd));
                }
            }
            fds
        };

        let saved = SavedExecutionState {
            exec_state: active.exec_state,
            execution_id: active.execution_id,
            spawned_tree: active.spawned_tree.clone(),
        };
        active.exec_state = LeaseExecutionState::Running;
        active.execution_id = Some(execution_id);
        active.spawned_tree = None;
        let snapshot = active.snapshot(self.pool_id, token.lease_id());

        Ok(BeginSupervise {
            snapshot,
            saved,
            execution_id,
            #[cfg(unix)]
            held_fds,
        })
    }

    fn record_spawned_tree(
        &self,
        token: &LeaseToken,
        execution_id: ExecutionId,
        tree: SpawnedTree,
    ) -> io::Result<()> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get_mut(&token.lease_id())
            .ok_or_else(|| io::Error::other("lease missing while linking spawned process tree"))?;
        if active.verify_token(self.pool_id, token).is_err()
            || active.execution_id != Some(execution_id)
            || active.exec_state != LeaseExecutionState::Running
        {
            return Err(io::Error::other(
                "lease execution identity changed while linking spawned process tree",
            ));
        }
        active.spawned_tree = Some(tree);
        write_metadata(
            active.effective_disk_dir(),
            MetadataRecord {
                pool_id: self.pool_id,
                lease_id: token.lease_id(),
                owner: &active.owner,
                generation: active.generation,
                execution_id: Some(execution_id),
                spawned_tree: active.spawned_tree.as_ref(),
                ports: &active.ports,
            },
        )
        .map_err(|error| io::Error::other(error.to_string()))
    }

    fn restore_pre_spawn_state(
        &self,
        token: &LeaseToken,
        attempted_id: ExecutionId,
        saved: SavedExecutionState,
    ) -> Result<(), ResourceError> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.get_mut(&token.lease_id())
            && active.verify_token(self.pool_id, token).is_ok()
            && active.execution_id == Some(attempted_id)
        {
            if let Err(meta_error) = write_metadata(
                active.effective_disk_dir(),
                MetadataRecord {
                    pool_id: self.pool_id,
                    lease_id: token.lease_id(),
                    owner: &active.owner,
                    generation: active.generation,
                    execution_id: saved.execution_id,
                    spawned_tree: saved.spawned_tree.as_ref(),
                    ports: &active.ports,
                },
            ) {
                active.exec_state = LeaseExecutionState::TerminalIncomplete;
                return Err(meta_error);
            }
            active.exec_state = saved.exec_state;
            active.execution_id = saved.execution_id;
            active.spawned_tree = saved.spawned_tree;
        }
        Ok(())
    }

    fn mark_terminal_incomplete(
        &self,
        token: &LeaseToken,
        execution_id: ExecutionId,
        fallback_tree: Option<SpawnedTree>,
    ) -> Option<SpawnedTree> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.get_mut(&token.lease_id())
            && active.verify_token(self.pool_id, token).is_ok()
            && active.execution_id == Some(execution_id)
        {
            if active.spawned_tree.is_none() {
                active.spawned_tree = fallback_tree;
            }
            active.exec_state = LeaseExecutionState::TerminalIncomplete;
            return active.spawned_tree.clone();
        }
        fallback_tree
    }

    fn finish_supervised_execution(
        &self,
        token: &LeaseToken,
        execution_id: ExecutionId,
        tree: Option<SpawnedTree>,
        is_complete: bool,
    ) {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.get_mut(&token.lease_id())
            && active.verify_token(self.pool_id, token).is_ok()
            && active.execution_id == Some(execution_id)
        {
            if let Some(updated_tree) = tree {
                active.spawned_tree = Some(updated_tree);
            }
            active.exec_state = if is_complete {
                LeaseExecutionState::ProvenStopped
            } else {
                LeaseExecutionState::TerminalIncomplete
            };
        }
    }

    fn claim_and_release(
        &self,
        token: &LeaseToken,
        mode: ReleaseClaimMode<'_>,
    ) -> Result<ReleaseReceipt, ResourceError> {
        self.verify_pool_id(token)?;
        let claimed = self.claim_lease_for_release(token, mode)?;

        #[cfg(windows)]
        drop(claimed.taken_lock);

        let runs_dir = self.root.join(RUNS_SUBDIR);
        if let Err(attempt) = atomic_remove_run_dir(&runs_dir, &claimed.disk_dir) {
            if let Some(proof) = &claimed.consumed_proof {
                proof.unconsume();
            }
            let mut guard = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let returned_error = if let Some(active) = guard.get_mut(&claimed.lease_id) {
                let was_proven_stopped = matches!(
                    claimed.prev_state,
                    LeaseExecutionState::ProvenStopped
                        | LeaseExecutionState::CleanupQuarantined {
                            was_proven_stopped: true
                        }
                );
                let rename_stranded = if attempt.effective_dir == active.run_dir {
                    active.cleanup_staging_dir = None;
                    false
                } else {
                    active.cleanup_staging_dir = Some(attempt.effective_dir.clone());
                    true
                };
                #[cfg(windows)]
                let (lock_failed, final_error) = if active.lock.is_none() {
                    match LeaseLock::acquire_exclusive(&attempt.effective_dir) {
                        Ok(reacquired) => {
                            active.lock = Some(reacquired);
                            (false, attempt.error)
                        }
                        Err(lock_error) => (
                            true,
                            append_lock_reacquire_failure(
                                attempt.error,
                                &attempt.effective_dir,
                                &lock_error,
                            ),
                        ),
                    }
                } else {
                    (false, attempt.error)
                };
                #[cfg(not(windows))]
                let (lock_failed, final_error) = (false, attempt.error);

                active.exec_state = if rename_stranded || lock_failed {
                    LeaseExecutionState::CleanupQuarantined { was_proven_stopped }
                } else {
                    claimed.prev_state
                };
                final_error
            } else {
                attempt.error
            };
            return Err(returned_error);
        }

        let removed = {
            let mut guard = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .remove(&claimed.lease_id)
                .ok_or(ResourceError::UnknownLease {
                    lease_id: claimed.lease_id,
                })?
        };

        let mut released_ports = Vec::new();
        let mut handed_off_ports = Vec::new();
        for slot in &removed.ports {
            if slot.is_held() {
                released_ports.push(slot.port());
            } else {
                handed_off_ports.push(slot.port());
            }
        }
        drop(removed.ports);
        drop(removed.lock);
        remove_retained_run(self.pool_id, claimed.lease_id);

        Ok(ReleaseReceipt {
            pool_id: self.pool_id,
            lease_id: claimed.lease_id,
            owner: removed.owner,
            generation: removed.generation,
            removed_dir: removed.run_dir,
            released_ports,
            handed_off_ports,
        })
    }

    fn claim_lease_for_release(
        &self,
        token: &LeaseToken,
        mode: ReleaseClaimMode<'_>,
    ) -> Result<ClaimedRelease, ResourceError> {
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

        if active.exec_state == LeaseExecutionState::Releasing {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: "lease directory cleanup is already in progress".to_owned(),
            });
        }
        if active.exec_state == LeaseExecutionState::Running {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason:
                    "cannot release or recover lease while supervised execution is still running"
                        .to_owned(),
            });
        }

        let mut consumed_proof: Option<ExecutionProof> = None;
        match mode {
            ReleaseClaimMode::IdleToken => {
                let is_idle_retryable = active.exec_state == LeaseExecutionState::Idle
                    || (matches!(
                        active.exec_state,
                        LeaseExecutionState::CleanupQuarantined { .. }
                    ) && active.execution_id.is_none());
                if !is_idle_retryable {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: token.lease_id(),
                        reason:
                            "cannot release supervised lease without the execution proof for its latest run"
                                .to_owned(),
                    });
                }
            }
            ReleaseClaimMode::Proof(proof) => {
                if active.run_dir != proof.run_dir() {
                    return Err(ResourceError::InvalidRoot {
                        path: proof.run_dir().to_path_buf(),
                        reason: "execution proof run_dir does not match active lease".to_owned(),
                    });
                }
                if active.execution_id != Some(proof.execution_id()) {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: proof.lease_id(),
                        reason: format!(
                            "execution proof belongs to execution {}, not active execution {:?}",
                            proof.execution_id(),
                            active.execution_id.map(ExecutionId::get)
                        ),
                    });
                }
                if active.exec_state == LeaseExecutionState::TerminalIncomplete
                    && proof.pid().is_none()
                    && proof.reason() == TerminationReason::Cancelled
                {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: proof.lease_id(),
                        reason: "cannot release an incomplete lease with a childless pre-cancelled outcome".to_owned(),
                    });
                }
                if !proof.try_consume() {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: proof.lease_id(),
                        reason: "execution proof has already been consumed".to_owned(),
                    });
                }
                consumed_proof = Some(proof.clone());
            }
            ReleaseClaimMode::RetryProvenCleanup(recovery) => {
                if active.run_dir != recovery.run_dir() {
                    return Err(ResourceError::InvalidRoot {
                        path: recovery.run_dir().to_path_buf(),
                        reason: "recovery handle run_dir does not match active lease".to_owned(),
                    });
                }
                let is_idle_pre_spawn_retry = active.execution_id.is_none()
                    && recovery.execution_id().is_none()
                    && matches!(
                        active.exec_state,
                        LeaseExecutionState::Idle | LeaseExecutionState::CleanupQuarantined { .. }
                    );
                if !is_idle_pre_spawn_retry {
                    if active.execution_id.is_none()
                        || active.execution_id != recovery.execution_id()
                    {
                        return Err(ResourceError::ReleaseBlockedByDescendants {
                            lease_id: recovery.lease_id(),
                            reason: "recovery handle does not match active lease execution"
                                .to_owned(),
                        });
                    }
                    if !matches!(
                        active.exec_state,
                        LeaseExecutionState::ProvenStopped
                            | LeaseExecutionState::CleanupQuarantined {
                                was_proven_stopped: true
                            }
                    ) {
                        return Err(ResourceError::ReleaseBlockedByDescendants {
                            lease_id: recovery.lease_id(),
                            reason:
                                "cannot retry cleanup without complete descendant termination proof; use external collection recovery after reaping contained descendants"
                                    .to_owned(),
                        });
                    }
                    if let Some(proof) = recovery.complete_proof() {
                        if !proof.try_consume() {
                            return Err(ResourceError::ReleaseBlockedByDescendants {
                                lease_id: recovery.lease_id(),
                                reason: "execution proof has already been consumed".to_owned(),
                            });
                        }
                        consumed_proof = Some(proof.clone());
                    }
                }
            }
            ReleaseClaimMode::ExternalCollection(recovery) => {
                if active.run_dir != recovery.run_dir() {
                    return Err(ResourceError::InvalidRoot {
                        path: recovery.run_dir().to_path_buf(),
                        reason: "recovery handle run_dir does not match active lease".to_owned(),
                    });
                }
                if active.exec_state == LeaseExecutionState::Idle
                    || active.execution_id.is_none()
                    || active.execution_id != recovery.execution_id()
                {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: recovery.lease_id(),
                        reason: "recovery handle does not match active lease execution".to_owned(),
                    });
                }

                let already_proven = matches!(
                    active.exec_state,
                    LeaseExecutionState::ProvenStopped
                        | LeaseExecutionState::CleanupQuarantined {
                            was_proven_stopped: true
                        }
                );
                if !already_proven {
                    let Some(tree) = active.spawned_tree.as_ref() else {
                        return Err(ResourceError::ReleaseBlockedByDescendants {
                            lease_id: recovery.lease_id(),
                            reason:
                                "cannot recover incomplete lease without a recorded spawned process tree"
                                    .to_owned(),
                        });
                    };
                    if recovery.spawned_tree() != Some(tree) {
                        return Err(ResourceError::ReleaseBlockedByDescendants {
                            lease_id: recovery.lease_id(),
                            reason:
                                "recovery handle tree identity does not match active lease process tree"
                                    .to_owned(),
                        });
                    }
                    if !tree.tree_contained || tree.child_pid == 0 || !tree.tree_complete {
                        return Err(ResourceError::ReleaseBlockedByDescendants {
                            lease_id: recovery.lease_id(),
                            reason:
                                "cannot prove external descendant collection for an uncontained, incomplete, or breakaway process tree"
                                    .to_owned(),
                        });
                    }
                    match verify_spawned_tree_dead(tree) {
                        TreeStatus::Dead => {}
                        TreeStatus::Alive => {
                            return Err(ResourceError::ReleaseBlockedByDescendants {
                                lease_id: recovery.lease_id(),
                                reason: format!(
                                    "cannot recover lease while spawned process tree (child PID {}) is still alive",
                                    tree.child_pid
                                ),
                            });
                        }
                        TreeStatus::Unprovable => {
                            return Err(ResourceError::ReleaseBlockedByDescendants {
                                lease_id: recovery.lease_id(),
                                reason: format!(
                                    "cannot prove spawned process tree (child PID {}) has been completely collected",
                                    tree.child_pid
                                ),
                            });
                        }
                    }
                }

                if let Some(proof) = recovery.complete_proof()
                    && proof.try_consume()
                {
                    consumed_proof = Some(proof.clone());
                }
            }
        }

        let prev_state = active.exec_state;
        let disk_dir = active.effective_disk_dir().to_path_buf();
        active.exec_state = LeaseExecutionState::Releasing;
        Ok(ClaimedRelease {
            lease_id: token.lease_id(),
            disk_dir,
            prev_state,
            consumed_proof,
            #[cfg(windows)]
            taken_lock: active.lock.take(),
        })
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
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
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

#[cfg(any(windows, test))]
fn append_lock_reacquire_failure(
    error: ResourceError,
    disk_dir: &Path,
    lock_error: &io::Error,
) -> ResourceError {
    match error {
        ResourceError::CleanupFailed { path, reason } => ResourceError::CleanupFailed {
            path,
            reason: format!(
                "{reason}; failed to re-acquire exclusive lease.lock on `{}`: {lock_error}",
                disk_dir.display()
            ),
        },
        other => ResourceError::CleanupFailed {
            path: disk_dir.to_path_buf(),
            reason: format!(
                "{other}; failed to re-acquire exclusive lease.lock on `{}`: {lock_error}",
                disk_dir.display()
            ),
        },
    }
}

fn verify_metadata_matches(run_dir: &Path, proof: &ExecutionProof) -> Result<(), ResourceError> {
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
    let expected_pool = proof.pool_id().get().to_string();
    let expected_lease = proof.lease_id().get().to_string();

    if fields.get("pool_id").copied() != Some(expected_pool.as_str())
        || fields.get("lease_id").copied() != Some(expected_lease.as_str())
    {
        return Err(ResourceError::InvalidRoot {
            path: run_dir.to_path_buf(),
            reason: "lease.meta pool_id/lease_id does not match execution proof".to_owned(),
        });
    }
    let actual_owner = fields.get("owner").copied().unwrap_or_default();
    let actual_gen = fields
        .get("generation")
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(Generation::new);

    if actual_owner != proof.owner().as_str() || actual_gen != Some(proof.generation()) {
        let meta_owner = OwnerId::new(actual_owner).unwrap_or_else(|_| proof.owner().clone());
        return Err(ResourceError::StaleOwner {
            lease_id: proof.lease_id(),
            expected_owner: meta_owner,
            expected_generation: actual_gen.unwrap_or(Generation::INITIAL),
            actual_owner: proof.owner().clone(),
            actual_generation: proof.generation(),
        });
    }

    let actual_exec = fields
        .get("execution_id")
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(ExecutionId::new);
    if actual_exec != Some(proof.execution_id()) {
        return Err(ResourceError::ReleaseBlockedByDescendants {
            lease_id: proof.lease_id(),
            reason: format!(
                "lease.meta execution_id {:?} does not match execution proof {}",
                actual_exec.map(ExecutionId::get),
                proof.execution_id()
            ),
        });
    }
    Ok(())
}

fn remove_dir_all_path(path: &Path) -> io::Result<()> {
    fs::remove_dir_all(path)
}

fn atomic_remove_run_dir(runs_dir: &Path, disk_dir: &Path) -> Result<(), CleanupAttemptError> {
    atomic_remove_run_dir_with(runs_dir, disk_dir, remove_dir_all_path)
}

fn atomic_remove_run_dir_with<R>(
    runs_dir: &Path,
    disk_dir: &Path,
    remove_fn: R,
) -> Result<(), CleanupAttemptError>
where
    R: FnOnce(&Path) -> io::Result<()>,
{
    let meta = fs::symlink_metadata(disk_dir).map_err(|error| CleanupAttemptError {
        effective_dir: disk_dir.to_path_buf(),
        error: ResourceError::CleanupFailed {
            path: disk_dir.to_path_buf(),
            reason: error.to_string(),
        },
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CleanupAttemptError {
            effective_dir: disk_dir.to_path_buf(),
            error: ResourceError::CleanupFailed {
                path: disk_dir.to_path_buf(),
                reason: "refusing to remove non-directory or symbolic link".to_owned(),
            },
        });
    }

    let pid = std::process::id();
    let staging = loop {
        let nonce = NEXT_CLEANUP_NONCE.fetch_add(1, Ordering::Relaxed);
        let candidate = runs_dir.join(format!(".removing-p{pid}-{nonce}"));
        if fs::symlink_metadata(&candidate).is_err() {
            break candidate;
        }
    };

    fs::rename(disk_dir, &staging).map_err(|error| CleanupAttemptError {
        effective_dir: disk_dir.to_path_buf(),
        error: ResourceError::CleanupFailed {
            path: disk_dir.to_path_buf(),
            reason: error.to_string(),
        },
    })?;

    match fs::symlink_metadata(&staging) {
        Ok(staged_meta) if !staged_meta.file_type().is_symlink() && staged_meta.is_dir() => {}
        Ok(_) => {
            return Err(rollback_staging_rename(
                &staging,
                disk_dir,
                "refusing to remove symbolic link or non-directory",
            ));
        }
        Err(error) => {
            return Err(rollback_staging_rename(
                &staging,
                disk_dir,
                &error.to_string(),
            ));
        }
    }

    if let Err(error) = remove_fn(&staging) {
        return Err(rollback_staging_rename(
            &staging,
            disk_dir,
            &error.to_string(),
        ));
    }
    Ok(())
}

fn rollback_staging_rename(
    staging: &Path,
    original_dir: &Path,
    primary_reason: &str,
) -> CleanupAttemptError {
    if fs::symlink_metadata(staging).is_err() {
        return CleanupAttemptError {
            effective_dir: original_dir.to_path_buf(),
            error: ResourceError::CleanupFailed {
                path: original_dir.to_path_buf(),
                reason: primary_reason.to_owned(),
            },
        };
    }

    match fs::rename(staging, original_dir) {
        Ok(()) => CleanupAttemptError {
            effective_dir: original_dir.to_path_buf(),
            error: ResourceError::CleanupFailed {
                path: original_dir.to_path_buf(),
                reason: primary_reason.to_owned(),
            },
        },
        Err(restore_error) => CleanupAttemptError {
            effective_dir: staging.to_path_buf(),
            error: ResourceError::CleanupFailed {
                path: staging.to_path_buf(),
                reason: format!(
                    "{primary_reason}; rollback rename from `{}` to `{}` failed: {restore_error}",
                    staging.display(),
                    original_dir.display()
                ),
            },
        },
    }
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
        MetadataRecord {
            pool_id: token.pool_id(),
            lease_id: token.lease_id(),
            owner: token.owner(),
            generation: token.generation(),
            execution_id: None,
            spawned_tree: None,
            ports,
        },
    )?;
    Ok(lock)
}

struct MetadataRecord<'a> {
    pool_id: PoolId,
    lease_id: LeaseId,
    owner: &'a OwnerId,
    generation: Generation,
    execution_id: Option<ExecutionId>,
    spawned_tree: Option<&'a SpawnedTree>,
    ports: &'a [ReservedPort],
}

fn write_metadata(run_dir: &Path, record: MetadataRecord<'_>) -> Result<(), ResourceError> {
    let meta_path = run_dir.join(METADATA_FILE);
    let tmp_path = run_dir.join(METADATA_TMP_FILE);
    let port_list = record
        .ports
        .iter()
        .map(|slot| slot.port().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let exec_raw = record.execution_id.map_or(0, ExecutionId::get);
    let (child_pid, child_pgid, tree_contained) = match record.spawned_tree {
        Some(tree) => (tree.child_pid, tree.child_pgid, tree.tree_contained),
        None => (0, 0, false),
    };
    let body = format!(
        "pool_id={}\nlease_id={}\nowner={}\ngeneration={}\nexecution_id={exec_raw}\nchild_pid={child_pid}\nchild_pgid={child_pgid}\ntree_contained={tree_contained}\nports={port_list}\nisolation={}\n",
        record.pool_id.get(),
        record.lease_id.get(),
        record.owner.as_str(),
        record.generation.get(),
        IsolationNotice::NonHermeticLocalResources.as_str(),
    );
    fs::write(&tmp_path, body).map_err(|error| ResourceError::AllocationFailed {
        path: tmp_path.clone(),
        reason: error.to_string(),
    })?;
    fs::rename(&tmp_path, &meta_path).map_err(|error| {
        let _ = fs::remove_file(&tmp_path);
        ResourceError::AllocationFailed {
            path: meta_path,
            reason: error.to_string(),
        }
    })
}

#[cfg(test)]
pub(crate) fn probe_lease_locked(run_dir: &Path) -> bool {
    LeaseLock::acquire_exclusive(run_dir).is_err()
}

#[cfg(test)]
pub(crate) fn test_partial_rollback_rename_failure(
    runs_dir: &Path,
    disk_dir: &Path,
) -> Result<(), (PathBuf, ResourceError)> {
    let original = disk_dir.to_path_buf();
    atomic_remove_run_dir_with(runs_dir, disk_dir, |_staged| {
        // Occupy `original` with a non-empty directory so `fs::rename(staging, original)` fails
        // deterministically on both Unix (`ENOTEMPTY`/`EEXIST`) and Windows (`AlreadyExists`).
        fs::create_dir(&original)?;
        fs::write(original.join("blocker.txt"), "occupied")?;
        Err(io::Error::other("simulated partial remove_dir_all failure"))
    })
    .map_err(|attempt| (attempt.effective_dir, attempt.error))
}

#[cfg(test)]
pub(crate) fn test_format_lock_reacquire_error(
    error: ResourceError,
    disk_dir: &Path,
) -> ResourceError {
    let lock_err = io::Error::new(io::ErrorKind::PermissionDenied, "lock held externally");
    append_lock_reacquire_failure(error, disk_dir, &lock_err)
}
