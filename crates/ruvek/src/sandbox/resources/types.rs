// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Owned value types, identifiers, proofs, and errors for sandbox resource leases.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::build::process::{DescendantState, TerminationProof, TerminationReason};

use super::pool::{ReleaseReceipt, ResourcePool};
use super::runner::{get_retained_pool, has_retained_pool};
use super::tree::SpawnedTree;

/// Maximum length accepted for an [`OwnerId`].
pub const MAX_OWNER_LEN: usize = 64;

/// Maximum number of loopback ports that may be reserved in a single lease.
pub const MAX_PORTS_PER_LEASE: usize = 32;

/// Validated owner identifier attached to a resource lease.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId(String);

impl OwnerId {
    /// Creates a validated owner identifier.
    ///
    /// Accepts 1..=64 ASCII alphanumeric, `-`, `_`, or `.` characters, and rejects
    /// `.` or `..` segments so owner names are safe in directory labels.
    ///
    /// # Errors
    /// Returns [`ResourceError::InvalidOwner`] when the identifier is empty, too long,
    /// or contains disallowed characters.
    pub fn new(raw: impl Into<String>) -> Result<Self, ResourceError> {
        let value = raw.into();
        if value.is_empty() || value.len() > MAX_OWNER_LEN {
            return Err(ResourceError::InvalidOwner {
                owner: value,
                reason: format!("owner must be between 1 and {MAX_OWNER_LEN} bytes"),
            });
        }
        if value == "." || value == ".." || value.contains("..") {
            return Err(ResourceError::InvalidOwner {
                owner: value,
                reason: "owner must not contain path traversal segments".to_owned(),
            });
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ResourceError::InvalidOwner {
                owner: value,
                reason: "owner may only contain ASCII alphanumeric, `-`, `_`, or `.`".to_owned(),
            });
        }
        Ok(Self(value))
    }

    /// Borrows the validated owner identifier string.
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

/// Unique identifier assigned to each [`super::ResourcePool`] instance.
///
/// Prevents a [`LeaseToken`] minted by one pool from being accepted by another pool
/// even when both pools share the same owner name, lease counter, or root directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolId(u64);

impl PoolId {
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Raw numeric pool identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PoolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Monotonic ownership generation for a resource lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u64);

impl Generation {
    /// Initial generation assigned when a lease is created.
    pub const INITIAL: Self = Self(1);

    /// Creates a generation from a raw non-zero counter.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// Raw numeric generation value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the next monotonic generation, failing closed on overflow.
    pub(crate) const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique identifier for a lease within a [`super::ResourcePool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(u64);

impl LeaseId {
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Raw numeric lease identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Capability token binding a pool ID and lease ID to a specific owner and generation.
///
/// Only the holder of the current generation's token from the originating pool can
/// inspect, hand off, or release an idle lease.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LeaseToken {
    pool_id: PoolId,
    lease_id: LeaseId,
    owner: OwnerId,
    generation: Generation,
}

impl LeaseToken {
    pub(crate) fn new(
        pool_id: PoolId,
        lease_id: LeaseId,
        owner: OwnerId,
        generation: Generation,
    ) -> Self {
        Self {
            pool_id,
            lease_id,
            owner,
            generation,
        }
    }

    /// Identifier of the pool that minted this token.
    #[must_use]
    pub const fn pool_id(&self) -> PoolId {
        self.pool_id
    }

    /// Identifier of the lease this token refers to.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    /// Owner recorded when this token was issued.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Generation recorded when this token was issued.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }
}

/// State of one indexed loopback port slot within a [`super::LeaseSnapshot`].
///
/// Preserves stable slot indices across [`super::ResourcePool::handoff_port`] calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PortLeaseState {
    /// Listener is still held by the pool and will be dropped on release.
    Held(u16),
    /// Listener was handed off to a consumer and is no longer held by the pool.
    HandedOff(u16),
}

impl PortLeaseState {
    /// Port number associated with this slot.
    #[must_use]
    pub const fn port(self) -> u16 {
        match self {
            Self::Held(port) | Self::HandedOff(port) => port,
        }
    }

    /// Returns `true` if the pool still holds the bound listener for this slot.
    #[must_use]
    pub const fn is_held(self) -> bool {
        matches!(self, Self::Held(_))
    }
}

/// Monotonic identifier assigned to each supervised execution on a lease.
///
/// Binds an [`ExecutionProof`] and [`LeaseRecovery`] to one specific supervised run so
/// a proof from execution `A` cannot release or recover a subsequent execution `B`
/// even within the same pool, lease, owner, and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExecutionId(u64);

impl ExecutionId {
    /// Creates an execution identifier from a raw non-zero counter.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    pub(crate) const fn from_nonzero(value: u64) -> Self {
        debug_assert!(value != 0);
        Self(value)
    }

    /// Raw numeric execution identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Single-use, unforgeable supervised termination proof bound to one exact lease execution.
///
/// Can only be minted by [`super::ResourcePool::supervise_lease`] (or [`super::run_in_pool`])
/// for the exact `(pool_id, lease_id, owner, generation, execution_id, run_dir)` that ran
/// the supervised child, preventing earlier proofs in the same generation, unrelated
/// commands, or childless pre-cancelled outcomes from releasing an active lease.
#[derive(Clone, Debug)]
pub struct ExecutionProof {
    token: LeaseToken,
    execution_id: ExecutionId,
    run_dir: PathBuf,
    pid: Option<u32>,
    tree_contained: bool,
    reason: TerminationReason,
    descendant_state: DescendantState,
    proof: TerminationProof,
    consumed: Arc<AtomicBool>,
}

pub(crate) struct ExecutionProofInput {
    pub(crate) token: LeaseToken,
    pub(crate) execution_id: ExecutionId,
    pub(crate) run_dir: PathBuf,
    pub(crate) pid: Option<u32>,
    pub(crate) tree_contained: bool,
    pub(crate) reason: TerminationReason,
    pub(crate) descendant_state: DescendantState,
    pub(crate) proof: TerminationProof,
}

impl PartialEq for ExecutionProof {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
            && self.execution_id == other.execution_id
            && self.run_dir == other.run_dir
            && self.pid == other.pid
            && self.tree_contained == other.tree_contained
            && self.reason == other.reason
            && self.descendant_state == other.descendant_state
            && self.proof == other.proof
    }
}

impl Eq for ExecutionProof {}

impl ExecutionProof {
    pub(crate) fn new(input: ExecutionProofInput) -> Self {
        Self {
            token: input.token,
            execution_id: input.execution_id,
            run_dir: input.run_dir,
            pid: input.pid,
            tree_contained: input.tree_contained,
            reason: input.reason,
            descendant_state: input.descendant_state,
            proof: input.proof,
            consumed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Capability token of the lease this proof belongs to.
    #[must_use]
    pub fn token(&self) -> &LeaseToken {
        &self.token
    }

    /// Originating pool identifier.
    #[must_use]
    pub const fn pool_id(&self) -> PoolId {
        self.token.pool_id()
    }

    /// Lease identifier.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.token.lease_id()
    }

    /// Owner recorded when the supervised run executed.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        self.token.owner()
    }

    /// Generation recorded when the supervised run executed.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.token.generation()
    }

    /// Unique identifier of the supervised execution that produced this proof.
    #[must_use]
    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    /// Private run directory bound to this execution.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Direct child PID observed by the supervisor, or `None` if pre-cancelled before spawn.
    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Primary termination reason observed for this execution.
    #[must_use]
    pub const fn reason(&self) -> TerminationReason {
        self.reason
    }

    /// Descendant state observed for this execution.
    #[must_use]
    pub const fn descendant_state(&self) -> DescendantState {
        self.descendant_state
    }

    /// Termination proof observed for this execution.
    #[must_use]
    pub const fn termination_proof(&self) -> TerminationProof {
        self.proof
    }

    /// Returns `true` only when OS tree containment was verified (or no child spawned),
    /// descendants were accounted for, and termination proof is complete.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        (self.pid.is_none() || self.tree_contained)
            && matches!(self.descendant_state, DescendantState::AccountedFor)
            && matches!(self.proof, TerminationProof::Complete)
    }

    /// Returns `true` if this single-use proof has already been consumed to release or recover a lease.
    #[must_use]
    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    pub(crate) fn try_consume(&self) -> bool {
        self.consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn unconsume(&self) {
        self.consumed.store(false, Ordering::Release);
    }
}

/// Recovery handle retained when a supervised run ends in `CleanupIncomplete`.
///
/// For [`super::execute_run`], the owning [`ResourcePool`] is also pinned in a
/// process-wide retained registry so bound loopback sockets and the OS `lease.lock`
/// remain held even after [`super::RunReport`] (and this handle) is dropped, until
/// explicit recovery succeeds via [`Self::retry_cleanup`] or
/// [`Self::recover_after_external_collection`].
#[derive(Clone, Debug)]
pub struct LeaseRecovery {
    token: LeaseToken,
    execution_id: Option<ExecutionId>,
    spawned_tree: Option<SpawnedTree>,
    run_dir: PathBuf,
    complete_proof: Option<ExecutionProof>,
    retained_pool: Option<Arc<ResourcePool>>,
}

impl PartialEq for LeaseRecovery {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
            && self.execution_id == other.execution_id
            && self.spawned_tree == other.spawned_tree
            && self.run_dir == other.run_dir
    }
}

impl Eq for LeaseRecovery {}

impl LeaseRecovery {
    pub(crate) fn new(
        token: LeaseToken,
        execution_id: Option<ExecutionId>,
        spawned_tree: Option<SpawnedTree>,
        run_dir: PathBuf,
        complete_proof: Option<ExecutionProof>,
        retained_pool: Option<Arc<ResourcePool>>,
    ) -> Self {
        Self {
            token,
            execution_id,
            spawned_tree,
            run_dir,
            complete_proof,
            retained_pool,
        }
    }

    /// Capability token identifying the retained lease.
    #[must_use]
    pub fn token(&self) -> &LeaseToken {
        &self.token
    }

    /// Originating pool identifier.
    #[must_use]
    pub const fn pool_id(&self) -> PoolId {
        self.token.pool_id()
    }

    /// Lease identifier.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.token.lease_id()
    }

    /// Owner recorded for this lease.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        self.token.owner()
    }

    /// Generation recorded for this lease.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.token.generation()
    }

    /// Supervised execution identifier bound to this recovery handle, if one started.
    #[must_use]
    pub const fn execution_id(&self) -> Option<ExecutionId> {
        self.execution_id
    }

    /// Direct child PID recorded when the supervised run spawned, if known.
    #[must_use]
    pub fn observed_pid(&self) -> Option<u32> {
        self.spawned_tree.as_ref().map(|tree| tree.child_pid)
    }

    /// Returns `true` if a spawned process tree with verified OS containment was recorded.
    #[must_use]
    pub fn tree_contained(&self) -> bool {
        self.spawned_tree
            .as_ref()
            .is_some_and(|tree| tree.tree_contained)
    }

    pub(crate) fn spawned_tree(&self) -> Option<&SpawnedTree> {
        self.spawned_tree.as_ref()
    }

    /// Private run directory path retained pending proven collection.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Returns `true` if this handle or the process-wide retained registry is actively
    /// holding the owning pool (sockets + lockfile).
    #[must_use]
    pub fn holds_pool(&self) -> bool {
        self.retained_pool.is_some() || has_retained_pool(self.pool_id(), self.lease_id())
    }

    pub(crate) fn complete_proof(&self) -> Option<&ExecutionProof> {
        self.complete_proof.as_ref()
    }

    /// Retries directory cleanup and releases a retained [`super::execute_run`] lease
    /// whose supervised execution **already** achieved complete descendant termination
    /// proof (for example, after repairing a transient filesystem cleanup error).
    ///
    /// Fails closed with [`ResourceError::ReleaseBlockedByDescendants`] if descendant
    /// termination was never proved complete.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if the pool is unknown, descendant termination was not
    /// proved, a newer execution superseded this handle, or filesystem cleanup still fails.
    pub fn retry_cleanup(&self) -> Result<ReleaseReceipt, ResourceError> {
        let pool = self
            .retained_pool
            .clone()
            .or_else(|| get_retained_pool(self.pool_id(), self.lease_id()))
            .ok_or(ResourceError::UnknownLease {
                lease_id: self.lease_id(),
            })?;
        pool.retry_lease_cleanup(self)
    }

    /// Retries directory cleanup in caller-owned `pool` when descendant termination was
    /// already proved complete.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if `pool` does not own this lease, descendant termination
    /// was not proved, a newer execution superseded this handle, or cleanup still fails.
    pub fn retry_cleanup_in(&self, pool: &ResourcePool) -> Result<ReleaseReceipt, ResourceError> {
        pool.retry_lease_cleanup(self)
    }

    /// Releases a retained [`super::execute_run`] lease after the caller has externally
    /// collected or confirmed termination of unproved descendants.
    ///
    /// Fails closed if the recorded direct child PID is still alive in the OS, if a newer
    /// execution superseded this handle in the same generation, or if atomic directory
    /// removal fails (for example, while an open handle remains inside `run_dir` on Windows).
    ///
    /// # Errors
    /// Returns [`ResourceError`] if ownership/execution identity fails validation, the
    /// recorded child PID is still alive, or directory cleanup fails.
    pub fn recover_after_external_collection(&self) -> Result<ReleaseReceipt, ResourceError> {
        let pool = self
            .retained_pool
            .clone()
            .or_else(|| get_retained_pool(self.pool_id(), self.lease_id()))
            .ok_or(ResourceError::UnknownLease {
                lease_id: self.lease_id(),
            })?;
        pool.recover_after_external_collection(self)
    }

    /// Releases a retained lease in caller-owned `pool` after external descendant collection.
    ///
    /// # Errors
    /// Returns [`ResourceError`] if ownership/execution identity fails validation, the
    /// recorded child PID is still alive, or directory cleanup fails.
    pub fn recover_after_external_collection_in(
        &self,
        pool: &ResourcePool,
    ) -> Result<ReleaseReceipt, ResourceError> {
        pool.recover_after_external_collection(self)
    }
}

/// Explicit statement of the isolation boundary provided by resource allocation.
///
/// Allocating private directories and loopback ports prevents accidental collisions
/// between cooperating runs; it does **not** establish hermetic OS or container isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IsolationNotice {
    /// Local ownership of private synthetic directories and loopback ports only.
    /// Does not restrict filesystem visibility, outbound network, or OS namespaces.
    NonHermeticLocalResources,
}

impl IsolationNotice {
    /// Stable machine-readable identifier for reports and environment variables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonHermeticLocalResources => "non_hermetic_local_resources",
        }
    }
}

impl fmt::Display for IsolationNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parameters requested when allocating a private resource lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationRequest {
    owner: OwnerId,
    port_count: usize,
}

impl AllocationRequest {
    /// Creates an allocation request for `owner` with zero bound ports by default.
    #[must_use]
    pub fn new(owner: OwnerId) -> Self {
        Self {
            owner,
            port_count: 0,
        }
    }

    /// Requests `port_count` bound loopback ports (up to [`MAX_PORTS_PER_LEASE`]).
    #[must_use]
    pub const fn with_ports(mut self, port_count: usize) -> Self {
        self.port_count = port_count;
        self
    }

    /// Requested owner identifier.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Number of loopback ports requested.
    #[must_use]
    pub const fn port_count(&self) -> usize {
        self.port_count
    }
}

/// Machine-readable category for [`ResourceError`], distinguishing allocation and
/// ownership errors from child test failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    InvalidOwner,
    InvalidRoot,
    PortLimitExceeded,
    PortBindFailed,
    PortAlreadyHandedOff,
    AllocationFailed,
    ForeignPool,
    StaleOwner,
    UnknownLease,
    GenerationOverflow,
    ReleaseBlocked,
    CleanupFailed,
    SpawnFailed,
}

impl ErrorKind {
    /// Stable snake_case identifier used in JSON reports and CLI diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidOwner => "invalid_owner",
            Self::InvalidRoot => "invalid_root",
            Self::PortLimitExceeded => "port_limit_exceeded",
            Self::PortBindFailed => "port_bind_failed",
            Self::PortAlreadyHandedOff => "port_already_handed_off",
            Self::AllocationFailed => "allocation_failed",
            Self::ForeignPool => "foreign_pool",
            Self::StaleOwner => "stale_owner",
            Self::UnknownLease => "unknown_lease",
            Self::GenerationOverflow => "generation_overflow",
            Self::ReleaseBlocked => "release_blocked",
            Self::CleanupFailed => "cleanup_failed",
            Self::SpawnFailed => "spawn_failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Owned errors returned by sandbox resource allocation, handoff, execution, and release.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResourceError {
    /// Owner name failed validation.
    InvalidOwner { owner: String, reason: String },
    /// Pool root directory is missing, not a directory, or is a symbolic link.
    InvalidRoot { path: PathBuf, reason: String },
    /// Requested port count exceeded [`MAX_PORTS_PER_LEASE`].
    PortLimitExceeded { requested: usize, max: usize },
    /// Binding a local loopback port failed.
    PortBindFailed { reason: String },
    /// A bound port listener was already extracted and cannot be assigned to a new generation.
    PortAlreadyHandedOff { lease_id: LeaseId, port: u16 },
    /// Creating private scratch/target directories or metadata failed.
    AllocationFailed { path: PathBuf, reason: String },
    /// A token or proof minted by a different [`super::ResourcePool`] was presented.
    ForeignPool {
        lease_id: LeaseId,
        expected_pool: PoolId,
        actual_pool: PoolId,
    },
    /// A stale owner or outdated generation attempted to mutate or release a lease.
    StaleOwner {
        lease_id: LeaseId,
        expected_owner: OwnerId,
        expected_generation: Generation,
        actual_owner: OwnerId,
        actual_generation: Generation,
    },
    /// Referenced lease does not exist or was already released.
    UnknownLease { lease_id: LeaseId },
    /// Generation counter reached `u64::MAX`.
    GenerationOverflow { lease_id: LeaseId },
    /// Release or recovery was refused because descendants were not proved stopped or another pool owns the lease.
    ReleaseBlockedByDescendants { lease_id: LeaseId, reason: String },
    /// Removing disposable directories failed during release.
    CleanupFailed { path: PathBuf, reason: String },
    /// Spawning or supervising the child command failed.
    SpawnFailed { reason: String },
}

impl ResourceError {
    /// Machine-readable error category.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::InvalidOwner { .. } => ErrorKind::InvalidOwner,
            Self::InvalidRoot { .. } => ErrorKind::InvalidRoot,
            Self::PortLimitExceeded { .. } => ErrorKind::PortLimitExceeded,
            Self::PortBindFailed { .. } => ErrorKind::PortBindFailed,
            Self::PortAlreadyHandedOff { .. } => ErrorKind::PortAlreadyHandedOff,
            Self::AllocationFailed { .. } => ErrorKind::AllocationFailed,
            Self::ForeignPool { .. } => ErrorKind::ForeignPool,
            Self::StaleOwner { .. } => ErrorKind::StaleOwner,
            Self::UnknownLease { .. } => ErrorKind::UnknownLease,
            Self::GenerationOverflow { .. } => ErrorKind::GenerationOverflow,
            Self::ReleaseBlockedByDescendants { .. } => ErrorKind::ReleaseBlocked,
            Self::CleanupFailed { .. } => ErrorKind::CleanupFailed,
            Self::SpawnFailed { .. } => ErrorKind::SpawnFailed,
        }
    }

    /// Exit code returned by the CLI when this resource error occurs (always `2`,
    /// distinguishing infrastructure/allocation failures from exit-1 test failures).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        2
    }
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOwner { owner, reason } => {
                write!(f, "invalid sandbox owner `{owner}`: {reason}")
            }
            Self::InvalidRoot { path, reason } => {
                write!(f, "invalid sandbox root `{}`: {reason}", path.display())
            }
            Self::PortLimitExceeded { requested, max } => {
                write!(
                    f,
                    "requested {requested} sandbox loopback ports, exceeding limit {max}"
                )
            }
            Self::PortBindFailed { reason } => {
                write!(f, "failed to bind sandbox loopback port: {reason}")
            }
            Self::PortAlreadyHandedOff { lease_id, port } => write!(
                f,
                "cannot hand off sandbox lease {lease_id}: loopback port {port} listener was already extracted"
            ),
            Self::AllocationFailed { path, reason } => {
                write!(
                    f,
                    "failed to allocate sandbox directory `{}`: {reason}",
                    path.display()
                )
            }
            Self::ForeignPool {
                lease_id,
                expected_pool,
                actual_pool,
            } => write!(
                f,
                "sandbox token for lease {lease_id} belongs to pool {actual_pool}, not pool {expected_pool}"
            ),
            Self::StaleOwner {
                lease_id,
                expected_owner,
                expected_generation,
                actual_owner,
                actual_generation,
            } => write!(
                f,
                "stale owner `{actual_owner}` (generation {actual_generation}) cannot access lease {lease_id} owned by `{expected_owner}` (generation {expected_generation})"
            ),
            Self::UnknownLease { lease_id } => {
                write!(f, "sandbox lease {lease_id} is unknown or already released")
            }
            Self::GenerationOverflow { lease_id } => {
                write!(
                    f,
                    "generation counter overflow for sandbox lease {lease_id}"
                )
            }
            Self::ReleaseBlockedByDescendants { lease_id, reason } => {
                write!(
                    f,
                    "refused to release sandbox lease {lease_id} before descendants stopped: {reason}"
                )
            }
            Self::CleanupFailed { path, reason } => {
                write!(
                    f,
                    "failed to clean sandbox directory `{}`: {reason}",
                    path.display()
                )
            }
            Self::SpawnFailed { reason } => {
                write!(f, "failed to spawn supervised sandbox command: {reason}")
            }
        }
    }
}

impl std::error::Error for ResourceError {}
