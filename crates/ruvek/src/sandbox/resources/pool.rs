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
    CancellationToken, ProcessOutcome, ProcessPolicy, TerminationReason, run_supervised,
};

use super::ports::{PortHandoff, ReservedPort, bind_loopback_ports};
#[cfg(unix)]
use super::runner::configure_child_only_port_inheritance_from_fds;
use super::runner::{
    apply_lease_env, is_proven_pre_spawn_io_error, remove_retained_run, verify_command_pre_spawn,
};
use super::types::{
    AllocationRequest, ExecutionId, ExecutionProof, Generation, IsolationNotice, LeaseId,
    LeaseRecovery, LeaseToken, OwnerId, PoolId, PortLeaseState, ResourceError,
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
    /// A supervised child process was launched (or attempted) and has not yet produced
    /// complete termination proof; direct token release, generation handoff, port handoff,
    /// and unverified cleanup retries are blocked.
    AwaitingProof,
    /// The latest supervised execution for this lease completed with verified
    /// `DescendantState::AccountedFor` and `TerminationProof::Complete`.
    ProvenStopped,
    /// Lease is currently claimed for atomic filesystem directory removal.
    Releasing,
}

#[derive(Clone, Copy, Debug)]
struct SavedExecutionState {
    exec_state: LeaseExecutionState,
    execution_id: Option<ExecutionId>,
    observed_pid: Option<u32>,
}

struct BeginSupervise {
    snapshot: LeaseSnapshot,
    saved: SavedExecutionState,
    execution_id: ExecutionId,
    #[cfg(unix)]
    held_fds: Vec<(usize, i32)>,
}

pub(crate) enum SuperviseError {
    PreSpawn(ResourceError),
    PostSpawn {
        error: ResourceError,
        execution_id: ExecutionId,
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
    scratch_dir: PathBuf,
    target_dir: PathBuf,
    ports: Vec<ReservedPort>,
    exec_state: LeaseExecutionState,
    execution_id: Option<ExecutionId>,
    observed_pid: Option<u32>,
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
    run_dir: PathBuf,
    prev_state: LeaseExecutionState,
    consumed_proof: Option<ExecutionProof>,
    #[cfg(windows)]
    taken_lock: Option<LeaseLock>,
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
            scratch_dir,
            target_dir,
            ports,
            exec_state: LeaseExecutionState::Idle,
            execution_id: None,
            observed_pid: None,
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

    /// Builds a [`LeaseRecovery`] handle bound to the active supervised execution of `token`
    /// so direct callers of [`Self::supervise_lease`] can recover after a post-spawn error.
    ///
    /// # Errors
    /// Returns [`ResourceError::ForeignPool`], [`ResourceError::UnknownLease`],
    /// [`ResourceError::StaleOwner`], or [`ResourceError::ReleaseBlockedByDescendants`] if
    /// the lease is idle (no supervised execution to recover).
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
        if active.exec_state == LeaseExecutionState::Idle || active.execution_id.is_none() {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: "idle lease has no supervised execution to recover; use `release` instead"
                    .to_owned(),
            });
        }
        Ok(LeaseRecovery::new(
            token.clone(),
            active.execution_id,
            active.observed_pid,
            active.run_dir.clone(),
            None,
            None,
        ))
    }

    /// Hands off ownership of an idle or proven-stopped active lease to `new_owner`,
    /// advancing its generation and resetting execution tracking for the new generation.
    ///
    /// Fails closed if `token` is foreign or stale, if any port listener was already
    /// extracted ([`ResourceError::PortAlreadyHandedOff`]), or if a supervised child is
    /// still running / awaiting termination proof ([`ResourceError::ReleaseBlockedByDescendants`]).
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
        if matches!(
            active.exec_state,
            LeaseExecutionState::AwaitingProof | LeaseExecutionState::Releasing
        ) {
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
            &active.run_dir,
            MetadataRecord {
                pool_id: self.pool_id,
                lease_id: token.lease_id(),
                owner: &new_owner,
                generation: next_gen,
                execution_id: None,
                ports: &active.ports,
            },
        )?;
        active.owner = new_owner;
        active.generation = next_gen;
        active.exec_state = LeaseExecutionState::Idle;
        active.execution_id = None;
        active.observed_pid = None;
        Ok(active.snapshot(self.pool_id, token.lease_id()))
    }

    /// Hands off a bound loopback [`std::net::TcpListener`] at `port_index` to the caller.
    ///
    /// Returns `Ok(None)` if the listener at `port_index` was already handed off or out of range.
    /// Fails closed with [`ResourceError::ReleaseBlockedByDescendants`] while a supervised
    /// execution is active or awaiting termination proof so held listeners cannot be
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
        if matches!(
            active.exec_state,
            LeaseExecutionState::AwaitingProof | LeaseExecutionState::Releasing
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
    /// Pre-spawn failures (respecting `command`'s `env`, `PATH`, and `current_dir`, as well
    /// as kernel `exec`/`CreateProcessW` launch rejections before any child runs) leave the
    /// lease in its prior state rather than poisoning it into `AwaitingProof`.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if `token` is invalid, the lease is already awaiting proof,
    /// or spawning/supervising fails.
    pub fn supervise_lease(
        &self,
        token: &LeaseToken,
        command: Command,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<(ProcessOutcome, ExecutionProof), ResourceError> {
        self.supervise_lease_internal(token, command, policy, cancel, run_supervised)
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
        F: FnOnce(Command, &ProcessPolicy, &CancellationToken) -> io::Result<ProcessOutcome>,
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

        let outcome = match runner(command, policy, cancel) {
            Ok(outcome) => outcome,
            Err(io_error) => {
                let resource_error = ResourceError::SpawnFailed {
                    reason: io_error.to_string(),
                };
                if is_proven_pre_spawn_io_error(&io_error) {
                    self.restore_pre_spawn_state(token, started.execution_id, started.saved);
                    return Err(SuperviseError::PreSpawn(resource_error));
                }
                // Fail closed on post-spawn or unproven errors: keep `AwaitingProof` and
                // `started.execution_id` so sockets, lockfile, and directories remain retained.
                return Err(SuperviseError::PostSpawn {
                    error: resource_error,
                    execution_id: started.execution_id,
                });
            }
        };

        let proof = ExecutionProof::new(
            token.clone(),
            started.execution_id,
            started.snapshot.run_dir().to_path_buf(),
            outcome.pid(),
            outcome.reason(),
            outcome.descendant_state(),
            outcome.proof(),
        );
        self.record_execution_outcome(
            token,
            started.execution_id,
            outcome.pid(),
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
    /// or childless pre-cancelled proofs on a lease awaiting proof.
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
    /// termination was not proved complete or if a newer execution started.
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

    /// Recovers and releases a retained lease after the caller has externally collected or
    /// verified termination of unproved descendants.
    ///
    /// Fails closed if `recovery` does not match the latest [`ExecutionId`], if the
    /// recorded direct child PID is still alive in the OS, or if atomic directory removal
    /// fails.
    ///
    /// # Errors
    /// Returns [`ResourceError`] on any ownership, execution-identity, liveness, or cleanup failure.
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

        if let Err(error) = atomic_remove_run_dir(&runs_root, &canonical) {
            proof.unconsume();
            return Err(error);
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
        if matches!(
            active.exec_state,
            LeaseExecutionState::AwaitingProof | LeaseExecutionState::Releasing
        ) {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: "lease already has a supervised execution awaiting termination proof"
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
        if matches!(
            active.exec_state,
            LeaseExecutionState::AwaitingProof | LeaseExecutionState::Releasing
        ) {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: "lease already has a supervised execution awaiting termination proof"
                    .to_owned(),
            });
        }

        let execution_id =
            ExecutionId::from_nonzero(NEXT_EXECUTION_ID.fetch_add(1, Ordering::Relaxed));
        write_metadata(
            &active.run_dir,
            MetadataRecord {
                pool_id: self.pool_id,
                lease_id: token.lease_id(),
                owner: &active.owner,
                generation: active.generation,
                execution_id: Some(execution_id),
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
            observed_pid: active.observed_pid,
        };
        active.exec_state = LeaseExecutionState::AwaitingProof;
        active.execution_id = Some(execution_id);
        active.observed_pid = None;
        let snapshot = active.snapshot(self.pool_id, token.lease_id());

        Ok(BeginSupervise {
            snapshot,
            saved,
            execution_id,
            #[cfg(unix)]
            held_fds,
        })
    }

    fn restore_pre_spawn_state(
        &self,
        token: &LeaseToken,
        attempted_id: ExecutionId,
        saved: SavedExecutionState,
    ) {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.get_mut(&token.lease_id())
            && active.verify_token(self.pool_id, token).is_ok()
            && active.execution_id == Some(attempted_id)
        {
            let _ = write_metadata(
                &active.run_dir,
                MetadataRecord {
                    pool_id: self.pool_id,
                    lease_id: token.lease_id(),
                    owner: &active.owner,
                    generation: active.generation,
                    execution_id: saved.execution_id,
                    ports: &active.ports,
                },
            );
            active.exec_state = saved.exec_state;
            active.execution_id = saved.execution_id;
            active.observed_pid = saved.observed_pid;
        }
    }

    fn record_execution_outcome(
        &self,
        token: &LeaseToken,
        execution_id: ExecutionId,
        pid: Option<u32>,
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
            active.observed_pid = pid;
            if is_complete {
                active.exec_state = LeaseExecutionState::ProvenStopped;
            }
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
        if let Err(cleanup_error) = atomic_remove_run_dir(&runs_dir, &claimed.run_dir) {
            if let Some(proof) = &claimed.consumed_proof {
                proof.unconsume();
            }
            let mut guard = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(active) = guard.get_mut(&claimed.lease_id) {
                active.exec_state = claimed.prev_state;
                #[cfg(windows)]
                if active.lock.is_none() && active.run_dir.is_dir() {
                    active.lock = LeaseLock::acquire_exclusive(&active.run_dir).ok();
                }
            }
            return Err(cleanup_error);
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

        let mut consumed_proof: Option<ExecutionProof> = None;
        match mode {
            ReleaseClaimMode::IdleToken => {
                if active.exec_state != LeaseExecutionState::Idle {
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
                if active.exec_state == LeaseExecutionState::AwaitingProof
                    && proof.pid().is_none()
                    && proof.reason() == TerminationReason::Cancelled
                {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: proof.lease_id(),
                        reason: "cannot release a lease awaiting proof with a childless pre-cancelled outcome".to_owned(),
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
                if active.execution_id.is_none() || active.execution_id != recovery.execution_id() {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: recovery.lease_id(),
                        reason: "recovery handle does not match active lease execution".to_owned(),
                    });
                }
                if active.exec_state != LeaseExecutionState::ProvenStopped {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: recovery.lease_id(),
                        reason:
                            "cannot retry cleanup without complete descendant termination proof; use external collection recovery after reaping descendants"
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
                let pid_to_check = active.observed_pid.or(recovery.observed_pid());
                if let Some(pid) = pid_to_check
                    && is_os_process_alive(pid)
                {
                    return Err(ResourceError::ReleaseBlockedByDescendants {
                        lease_id: recovery.lease_id(),
                        reason: format!(
                            "cannot recover lease while direct child PID {pid} is still alive"
                        ),
                    });
                }
                if let Some(proof) = recovery.complete_proof()
                    && proof.try_consume()
                {
                    consumed_proof = Some(proof.clone());
                }
            }
        }

        let prev_state = active.exec_state;
        active.exec_state = LeaseExecutionState::Releasing;
        Ok(ClaimedRelease {
            lease_id: token.lease_id(),
            run_dir: active.run_dir.clone(),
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

fn atomic_remove_run_dir(runs_dir: &Path, run_dir: &Path) -> Result<(), ResourceError> {
    let meta = fs::symlink_metadata(run_dir).map_err(|error| ResourceError::CleanupFailed {
        path: run_dir.to_path_buf(),
        reason: error.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ResourceError::CleanupFailed {
            path: run_dir.to_path_buf(),
            reason: "refusing to remove non-directory or symbolic link".to_owned(),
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

    fs::rename(run_dir, &staging).map_err(|error| ResourceError::CleanupFailed {
        path: run_dir.to_path_buf(),
        reason: error.to_string(),
    })?;

    match fs::symlink_metadata(&staging) {
        Ok(staged_meta) if !staged_meta.file_type().is_symlink() && staged_meta.is_dir() => {}
        Ok(_) => {
            let _ = fs::rename(&staging, run_dir);
            return Err(ResourceError::CleanupFailed {
                path: run_dir.to_path_buf(),
                reason: "refusing to remove symbolic link or non-directory".to_owned(),
            });
        }
        Err(error) => {
            return Err(ResourceError::CleanupFailed {
                path: run_dir.to_path_buf(),
                reason: error.to_string(),
            });
        }
    }

    if let Err(error) = fs::remove_dir_all(&staging) {
        if fs::symlink_metadata(&staging).is_ok() && fs::symlink_metadata(run_dir).is_err() {
            let _ = fs::rename(&staging, run_dir);
        }
        return Err(ResourceError::CleanupFailed {
            path: run_dir.to_path_buf(),
            reason: error.to_string(),
        });
    }
    Ok(())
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
    let body = format!(
        "pool_id={}\nlease_id={}\nowner={}\ngeneration={}\nexecution_id={exec_raw}\nports={port_list}\nisolation={}\n",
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

#[cfg(unix)]
fn is_os_process_alive(pid: u32) -> bool {
    const ESRCH: i32 = 3;
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    if raw_pid <= 1 {
        return false;
    }
    // SAFETY: `kill(raw_pid, 0)` probes process existence without delivering a signal.
    let rc = unsafe { kill(raw_pid, 0) };
    if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(ESRCH) {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = fs::read(format!("/proc/{raw_pid}/stat"))
        && let Some((_, fields)) = String::from_utf8_lossy(&stat).rsplit_once(") ")
        && fields.starts_with("Z ")
    {
        return false;
    }
    #[cfg(not(target_os = "linux"))]
    if let Ok(output) = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &raw_pid.to_string()])
        .env("LC_ALL", "C")
        .output()
        && output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .trim()
            .starts_with('Z')
    {
        return false;
    }
    true
}

#[cfg(windows)]
fn is_os_process_alive(pid: u32) -> bool {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(handle: Handle, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    if pid == 0 {
        return false;
    }
    // SAFETY: Opening a Win32 process handle with query and synchronize access.
    let handle = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !handle.is_null() {
        // SAFETY: `handle` is valid; zero timeout polls process completion non-blockingly.
        let wait_rc = unsafe { WaitForSingleObject(handle, 0) };
        // SAFETY: Closing the owned handle once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        return wait_rc == WAIT_TIMEOUT;
    }
    if io::Error::last_os_error().raw_os_error() != Some(ERROR_ACCESS_DENIED) {
        return false;
    }
    // SAFETY: Fallback when `SYNCHRONIZE` is denied on a live privileged process.
    let query_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if query_handle.is_null() {
        return io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
    }
    let mut code: u32 = 0;
    // SAFETY: `query_handle` is valid and `code` is an initialized stack variable.
    let ok = unsafe { GetExitCodeProcess(query_handle, &raw mut code) };
    // SAFETY: Closing the owned handle once.
    unsafe {
        let _ = CloseHandle(query_handle);
    }
    ok != 0 && code == STILL_ACTIVE
}

#[cfg(not(any(unix, windows)))]
fn is_os_process_alive(_pid: u32) -> bool {
    true
}

#[cfg(test)]
pub(crate) fn probe_lease_locked(run_dir: &Path) -> bool {
    LeaseLock::acquire_exclusive(run_dir).is_err()
}
