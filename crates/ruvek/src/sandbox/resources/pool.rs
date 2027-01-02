// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Resource pool managing private disposable directories, loopback ports, ownership,
//! generation handoff, and post-reap cleanup.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::build::process::{DescendantState, ProcessOutcome, TerminationProof};

use super::ports::{PortHandoff, ReservedPort, bind_loopback_ports};
use super::types::{
    AllocationRequest, Generation, IsolationNotice, LeaseId, LeaseToken, OwnerId, ResourceError,
};

const RUNS_SUBDIR: &str = "runs";
const SCRATCH_SUBDIR: &str = "scratch";
const TARGET_SUBDIR: &str = "target";
const METADATA_FILE: &str = "lease.meta";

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
    /// Capability token for the current owner and generation.
    #[must_use]
    pub fn token(&self) -> &LeaseToken {
        &self.token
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

    /// Bound loopback port numbers reserved for this lease.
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
    lease_id: LeaseId,
    owner: OwnerId,
    generation: Generation,
    removed_dir: PathBuf,
    released_ports: Vec<u16>,
}

impl ReleaseReceipt {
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

    /// Loopback port numbers released back to the OS.
    #[must_use]
    pub fn released_ports(&self) -> &[u16] {
        &self.released_ports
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
    fn snapshot(&self, lease_id: LeaseId) -> LeaseSnapshot {
        LeaseSnapshot {
            token: LeaseToken::new(lease_id, self.owner.clone(), self.generation),
            run_dir: self.run_dir.clone(),
            scratch_dir: self.scratch_dir.clone(),
            target_dir: self.target_dir.clone(),
            ports: self.ports.iter().map(ReservedPort::port).collect(),
            isolation: IsolationNotice::NonHermeticLocalResources,
        }
    }

    fn verify_token(&self, token: &LeaseToken) -> Result<(), ResourceError> {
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
/// sharing directories or ports.
#[derive(Debug)]
pub struct ResourcePool {
    root: PathBuf,
    next_lease_id: AtomicU64,
    leases: Mutex<BTreeMap<LeaseId, ActiveLease>>,
}

impl ResourcePool {
    /// Opens a resource pool rooted at `root`.
    ///
    /// Rejects missing paths, non-directories, and symbolic links.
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
        if let Ok(runs_meta) = fs::symlink_metadata(&runs_dir) {
            if runs_meta.file_type().is_symlink() || !runs_meta.is_dir() {
                return Err(ResourceError::InvalidRoot {
                    path: runs_dir,
                    reason: "runs subdirectory must be a real directory".to_owned(),
                });
            }
        } else {
            fs::create_dir(&runs_dir).map_err(|error| ResourceError::InvalidRoot {
                path: runs_dir,
                reason: error.to_string(),
            })?;
        }
        Ok(Self {
            root: canonical,
            next_lease_id: AtomicU64::new(1),
            leases: Mutex::new(BTreeMap::new()),
        })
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

        if let Err(error) = create_lease_layout(
            &run_dir,
            &scratch_dir,
            &target_dir,
            lease_id,
            request.owner(),
            generation,
            &ports,
        ) {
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
        let snapshot = active.snapshot(lease_id);
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(lease_id, active);
        Ok(snapshot)
    }

    /// Returns a snapshot of an active lease if `token` matches the current owner and generation.
    ///
    /// # Errors
    /// Returns [`ResourceError::UnknownLease`] or [`ResourceError::StaleOwner`].
    pub fn inspect(&self, token: &LeaseToken) -> Result<LeaseSnapshot, ResourceError> {
        let guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(token)?;
        Ok(active.snapshot(token.lease_id()))
    }

    /// Hands off ownership of an active lease to `new_owner`, advancing its generation.
    ///
    /// The previous [`LeaseToken`] becomes stale immediately and can no longer mutate,
    /// inspect, or release the lease.
    ///
    /// # Errors
    /// Returns [`ResourceError::UnknownLease`], [`ResourceError::StaleOwner`],
    /// [`ResourceError::GenerationOverflow`], or [`ResourceError::AllocationFailed`] if
    /// updating lease metadata fails.
    pub fn handoff(
        &self,
        token: &LeaseToken,
        new_owner: OwnerId,
    ) -> Result<LeaseSnapshot, ResourceError> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get_mut(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(token)?;
        let next_gen = active
            .generation
            .next()
            .ok_or(ResourceError::GenerationOverflow {
                lease_id: token.lease_id(),
            })?;
        write_metadata(
            &active.run_dir,
            token.lease_id(),
            &new_owner,
            next_gen,
            &active.ports,
        )?;
        active.owner = new_owner;
        active.generation = next_gen;
        Ok(active.snapshot(token.lease_id()))
    }

    /// Hands off a bound loopback [`std::net::TcpListener`] at `port_index` to the caller.
    ///
    /// Returns `Ok(None)` if the listener at `port_index` was already handed off or out of range.
    ///
    /// # Errors
    /// Returns [`ResourceError::UnknownLease`] or [`ResourceError::StaleOwner`].
    pub fn handoff_port(
        &self,
        token: &LeaseToken,
        port_index: usize,
    ) -> Result<Option<PortHandoff>, ResourceError> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get_mut(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(token)?;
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
    /// Returns [`ResourceError::UnknownLease`] or [`ResourceError::StaleOwner`].
    pub fn is_port_held(
        &self,
        token: &LeaseToken,
        port_index: usize,
    ) -> Result<bool, ResourceError> {
        let guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard
            .get(&token.lease_id())
            .ok_or(ResourceError::UnknownLease {
                lease_id: token.lease_id(),
            })?;
        active.verify_token(token)?;
        Ok(active
            .ports
            .get(port_index)
            .is_some_and(ReservedPort::is_held))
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
        // Verify ownership first so stale owners always get StaleOwner.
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
    /// Returns [`ResourceError::UnknownLease`], [`ResourceError::StaleOwner`], or
    /// [`ResourceError::CleanupFailed`].
    pub fn release(&self, token: &LeaseToken) -> Result<ReleaseReceipt, ResourceError> {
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
            existing.verify_token(token)?;
            guard
                .remove(&token.lease_id())
                .ok_or(ResourceError::UnknownLease {
                    lease_id: token.lease_id(),
                })?
        };

        let released_ports: Vec<u16> = active.ports.iter().map(ReservedPort::port).collect();
        // Drop listeners explicitly before removing files so ports are released promptly.
        drop(active.ports);

        if active.run_dir.exists() {
            let meta = fs::symlink_metadata(&active.run_dir).map_err(|error| {
                ResourceError::CleanupFailed {
                    path: active.run_dir.clone(),
                    reason: error.to_string(),
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(ResourceError::CleanupFailed {
                    path: active.run_dir,
                    reason: "refusing to remove symbolic link".to_owned(),
                });
            }
            fs::remove_dir_all(&active.run_dir).map_err(|error| ResourceError::CleanupFailed {
                path: active.run_dir.clone(),
                reason: error.to_string(),
            })?;
        }

        Ok(ReleaseReceipt {
            lease_id: token.lease_id(),
            owner: active.owner,
            generation: active.generation,
            removed_dir: active.run_dir,
            released_ports,
        })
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
                "{}-l{}-g{}-p{pid}-{attempt}",
                owner.as_str(),
                lease_id.get(),
                generation.get()
            );
            let candidate = runs_dir.join(name);
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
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

fn create_lease_layout(
    run_dir: &Path,
    scratch_dir: &Path,
    target_dir: &Path,
    lease_id: LeaseId,
    owner: &OwnerId,
    generation: Generation,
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
    write_metadata(run_dir, lease_id, owner, generation, ports)
}

fn write_metadata(
    run_dir: &Path,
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
        "lease_id={}\nowner={}\ngeneration={}\nports={port_list}\nisolation={}\n",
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
