// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Resource pool managing private disposable directories, loopback ports, ownership,
//! generation handoff, and post-reap cleanup.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::build::process::{DescendantState, ProcessOutcome, TerminationProof};

#[cfg(unix)]
use super::ports::InheritedFd;
use super::ports::{PortHandoff, ReservedPort, bind_loopback_ports};
use super::types::{
    AllocationRequest, Generation, IsolationNotice, LeaseId, LeaseToken, OwnerId, PoolId,
    ResourceError,
};

const RUNS_SUBDIR: &str = "runs";
const SCRATCH_SUBDIR: &str = "scratch";
const TARGET_SUBDIR: &str = "target";
const METADATA_FILE: &str = "lease.meta";

static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);

/// Immutable snapshot of an active resource lease's paths, ports, and ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseSnapshot {
    token: LeaseToken,
    run_dir: PathBuf,
    scratch_dir: PathBuf,
    target_dir: PathBuf,
    ports: Vec<u16>,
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

    /// Private root directory containing `scratch/`, `target/`, and `lease.meta`.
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

    /// Bound loopback port numbers currently held by this lease.
    #[must_use]
    pub fn ports(&self) -> &[u16] {
        &self.ports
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
}

impl ActiveLease {
    fn snapshot(&self, pool_id: PoolId, lease_id: LeaseId) -> LeaseSnapshot {
        LeaseSnapshot {
            token: LeaseToken::new(pool_id, lease_id, self.owner.clone(), self.generation),
            run_dir: self.run_dir.clone(),
            scratch_dir: self.scratch_dir.clone(),
            target_dir: self.target_dir.clone(),
            ports: self
                .ports
                .iter()
                .filter(|slot| slot.is_held())
                .map(ReservedPort::port)
                .collect(),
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
/// are isolated across pools even when owners or root paths match.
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
        if let Err(error) = create_lease_layout(&run_dir, &scratch_dir, &target_dir, &token, &ports)
        {
            let _ = fs::remove_dir_all(&run_dir);
            return Err(error);
        }

        let active = ActiveLease {
            owner: request.owner().clone(),
            generation,
            run_dir,
            scratch_dir,
            target_dir,
            ports,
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
    /// Once extracted, the port is no longer held by the pool and cannot be assigned to a
    /// subsequent generation or reported as released by the pool.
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

    /// Duplicates held loopback listener descriptors for inheritance by a supervised child.
    #[cfg(unix)]
    pub(crate) fn dup_inheritable_port_fds(
        &self,
        token: &LeaseToken,
    ) -> Result<Vec<(usize, InheritedFd)>, ResourceError> {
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
            if let Some(inherited) = slot.dup_inheritable_fd()? {
                fds.push((idx, inherited));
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
        // Verify pool and ownership first so foreign/stale tokens always fail closed.
        let _ = self.inspect(token)?;
        if outcome.descendant_state() != DescendantState::AccountedFor
            || outcome.proof() != TerminationProof::Complete
        {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: token.lease_id(),
                reason: format!(
                    "descendants={:?}, proof={:?}",
                    outcome.descendant_state(),
                    outcome.proof()
                ),
            });
        }
        self.release(token)
    }

    /// Releases an active lease, dropping any held loopback port listeners and removing
    /// its private disposable directory tree.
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
        // Drop held listeners explicitly before removing files so ports are released promptly.
        drop(active.ports);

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

    /// Recovers and removes an orphaned run directory under this pool's shared `runs/`
    /// root after independent supervised termination proof is supplied.
    ///
    /// Refuses symlinks, paths outside `root/runs/`, directories without `lease.meta`,
    /// directories currently owned by an active lease in this pool, and any call whose
    /// `outcome` does not prove `DescendantState::AccountedFor` and
    /// `TerminationProof::Complete`.
    ///
    /// # Errors
    /// Returns [`ResourceError::ReleaseBlockedByDescendants`], [`ResourceError::InvalidRoot`],
    /// or [`ResourceError::CleanupFailed`].
    pub fn recover_stopped_run(
        &self,
        run_dir: &Path,
        outcome: &ProcessOutcome,
    ) -> Result<PathBuf, ResourceError> {
        if outcome.descendant_state() != DescendantState::AccountedFor
            || outcome.proof() != TerminationProof::Complete
        {
            return Err(ResourceError::ReleaseBlockedByDescendants {
                lease_id: LeaseId::new(0),
                reason: format!(
                    "cannot recover `{}` without complete termination proof (descendants={:?}, proof={:?})",
                    run_dir.display(),
                    outcome.descendant_state(),
                    outcome.proof()
                ),
            });
        }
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
        if !canonical.join(METADATA_FILE).is_file() {
            return Err(ResourceError::InvalidRoot {
                path: canonical,
                reason: "recovery target is missing lease.meta".to_owned(),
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
) -> Result<(), ResourceError> {
    fs::create_dir(scratch_dir).map_err(|error| ResourceError::AllocationFailed {
        path: scratch_dir.to_path_buf(),
        reason: error.to_string(),
    })?;
    fs::create_dir(target_dir).map_err(|error| ResourceError::AllocationFailed {
        path: target_dir.to_path_buf(),
        reason: error.to_string(),
    })?;
    write_metadata(
        run_dir,
        token.pool_id(),
        token.lease_id(),
        token.owner(),
        token.generation(),
        ports,
    )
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
        .filter(|slot| slot.is_held())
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
