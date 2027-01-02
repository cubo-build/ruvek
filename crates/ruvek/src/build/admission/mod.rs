// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded local build admission by estimated CPU and memory under a local lock.
//!
//! # Enforced Granularity
//!
//! Admission is enforced at [`AdmissionGranularity::CommandInvocation`] granularity:
//! each admitted reservation covers one supervised build or compiler command
//! (for example, a `cargo +stable check`/`build`/`test` invocation or synthetic
//! build child) from before process spawn until [`crate::build::process::run_supervised`]
//! has proved complete termination and reaped the contained descendant tree.
//!
//! Before spawning a child, the reservation persists a pending `spawning` state
//! and disarms `Drop`-based release. Only proven absence of spawn or proven
//! complete termination and descendant reap releases the reservation; any
//! retention write failure, post-spawn supervision error, surviving descendant,
//! or incomplete termination proof retains the reservation fail-closed on disk.
//!
//! Because Cargo itself may spawn multiple internal `rustc` workers, callers
//! invoking Cargo through [`AdmissionGate::run_supervised`] should align Cargo's
//! job count (`-j <cpu_units>` or `CARGO_BUILD_JOBS=<cpu_units>`) with the
//! reserved [`AdmissionRequest::cpu_units`]. This module does not interpose
//! individual `rustc` invocations via `RUSTC_WRAPPER`.
//!
//! # Ownership and Crash Recovery
//!
//! Every live reservation holds an exclusive OS file lock (`File::try_lock`) on
//! its holder entry in the local state directory alongside metadata recording
//! the owner PID, process group, launch state, and linked supervised child tree
//! (`child_pid` and distinct `child_pgid` on Unix). Under the turnstile lock
//! (`admission.lock`), stale holder entries are reclaimed **only** when:
//! 1. the holder lock file exists and its exclusive OS lock is acquired without blocking,
//! 2. the launch state is not `spawning` or `incomplete`, and
//! 3. both the recorded owner PID and any linked child/process-group tree
//!    (including a supervised Unix child in a separate process group reparented
//!    to PID 1 after holder crash) are verified dead by the OS.

mod error;
mod ownership;
mod store;

#[cfg(test)]
mod tests;

use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::build::process::{
    CancellationToken, DescendantState, ProcessOutcome, ProcessPolicy, SupervisedRunError,
    TerminationProof, run_supervised_with_on_spawn,
};

pub use error::Error;
use store::{LaunchState, Store};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(15);
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Granularity at which local build admission reservations are enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionGranularity {
    /// One reservation covers a single supervised build or compiler command
    /// invocation from launch through descendant reap.
    CommandInvocation,
}

/// Shared local resource budget and queue bound for an [`AdmissionGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    max_cpu_units: u32,
    max_memory_bytes: u64,
    max_queue: usize,
    poll_interval: Duration,
}

impl Budget {
    /// Create a validated admission budget.
    ///
    /// # Errors
    /// Returns [`Error::InvalidBudget`] if `max_cpu_units` or `max_memory_bytes` is zero.
    pub fn new(max_cpu_units: u32, max_memory_bytes: u64, max_queue: usize) -> Result<Self, Error> {
        if max_cpu_units == 0 {
            return Err(Error::InvalidBudget {
                reason: "max_cpu_units must be at least 1",
            });
        }
        if max_memory_bytes == 0 {
            return Err(Error::InvalidBudget {
                reason: "max_memory_bytes must be at least 1",
            });
        }
        Ok(Self {
            max_cpu_units,
            max_memory_bytes,
            max_queue,
            poll_interval: DEFAULT_POLL_INTERVAL,
        })
    }

    /// Override the wait polling interval (clamped to at least 1 ms).
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(MIN_POLL_INTERVAL);
        self
    }

    /// Maximum concurrently reserved CPU units.
    #[must_use]
    pub const fn max_cpu_units(self) -> u32 {
        self.max_cpu_units
    }

    /// Maximum concurrently reserved memory in bytes.
    #[must_use]
    pub const fn max_memory_bytes(self) -> u64 {
        self.max_memory_bytes
    }

    /// Maximum number of waiting clients allowed in the queue simultaneously.
    #[must_use]
    pub const fn max_queue(self) -> usize {
        self.max_queue
    }

    /// Poll interval used while waiting in the bounded queue.
    #[must_use]
    pub const fn poll_interval(self) -> Duration {
        self.poll_interval
    }
}

/// Estimated CPU and memory required by one build command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionRequest {
    cpu_units: u32,
    memory_bytes: u64,
}

impl AdmissionRequest {
    /// Create a validated resource reservation request.
    ///
    /// # Errors
    /// Returns [`Error::InvalidRequest`] if `cpu_units` or `memory_bytes` is zero.
    pub fn new(cpu_units: u32, memory_bytes: u64) -> Result<Self, Error> {
        if cpu_units == 0 {
            return Err(Error::InvalidRequest {
                reason: "cpu_units must be at least 1",
            });
        }
        if memory_bytes == 0 {
            return Err(Error::InvalidRequest {
                reason: "memory_bytes must be at least 1",
            });
        }
        Ok(Self {
            cpu_units,
            memory_bytes,
        })
    }

    /// Estimated CPU units requested.
    #[must_use]
    pub const fn cpu_units(self) -> u32 {
        self.cpu_units
    }

    /// Estimated memory in bytes requested.
    #[must_use]
    pub const fn memory_bytes(self) -> u64 {
        self.memory_bytes
    }
}

/// Wait and recovery telemetry reported when a reservation is granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitReport {
    waited: Duration,
    was_queued: bool,
    polls: u64,
    queue_position_on_entry: Option<usize>,
    reclaimed_holders: usize,
}

impl WaitReport {
    /// Total elapsed time spent waiting for admission.
    #[must_use]
    pub const fn waited(self) -> Duration {
        self.waited
    }

    /// Whether the request had to wait in the bounded queue before admission.
    #[must_use]
    pub const fn was_queued(self) -> bool {
        self.was_queued
    }

    /// Number of wait cycles observed before admission was granted.
    #[must_use]
    pub const fn polls(self) -> u64 {
        self.polls
    }

    /// 1-based queue position when the client entered the wait queue, if queued.
    #[must_use]
    pub const fn queue_position_on_entry(self) -> Option<usize> {
        self.queue_position_on_entry
    }

    /// Number of confirmed-dead holders reclaimed during this admission attempt.
    #[must_use]
    pub const fn reclaimed_holders(self) -> usize {
        self.reclaimed_holders
    }
}

/// Point-in-time observability snapshot of the local admission pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolSnapshot {
    active_holders: usize,
    reserved_cpu: u32,
    reserved_memory: u64,
    queued_waiters: usize,
    unresolved_holders: usize,
    max_cpu: u32,
    max_memory: u64,
    max_queue: usize,
    granularity: AdmissionGranularity,
}

impl PoolSnapshot {
    /// Number of active reservations currently counted against the budget.
    #[must_use]
    pub const fn active_holders(self) -> usize {
        self.active_holders
    }

    /// Total CPU units currently reserved.
    #[must_use]
    pub const fn reserved_cpu(self) -> u32 {
        self.reserved_cpu
    }

    /// Total memory bytes currently reserved.
    #[must_use]
    pub const fn reserved_memory(self) -> u64 {
        self.reserved_memory
    }

    /// Number of live clients currently waiting in the bounded queue.
    #[must_use]
    pub const fn queued_waiters(self) -> usize {
        self.queued_waiters
    }

    /// Number of holder entries whose ownership or tree reap could not be proved complete.
    #[must_use]
    pub const fn unresolved_holders(self) -> usize {
        self.unresolved_holders
    }

    /// Configured maximum CPU units.
    #[must_use]
    pub const fn max_cpu(self) -> u32 {
        self.max_cpu
    }

    /// Configured maximum memory bytes.
    #[must_use]
    pub const fn max_memory(self) -> u64 {
        self.max_memory
    }

    /// Configured maximum wait queue length.
    #[must_use]
    pub const fn max_queue(self) -> usize {
        self.max_queue
    }

    /// Enforced admission granularity.
    #[must_use]
    pub const fn granularity(self) -> AdmissionGranularity {
        self.granularity
    }
}

/// Outcome of an explicit stale-holder reclamation pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclamationReport {
    reclaimed_holders: usize,
    reclaimed_cpu: u32,
    reclaimed_memory: u64,
    unresolved_holders: usize,
}

impl ReclamationReport {
    /// Number of dead holders reclaimed.
    #[must_use]
    pub const fn reclaimed_holders(self) -> usize {
        self.reclaimed_holders
    }

    /// Total CPU units freed by reclaiming confirmed-dead holders.
    #[must_use]
    pub const fn reclaimed_cpu(self) -> u32 {
        self.reclaimed_cpu
    }

    /// Total memory bytes freed by reclaiming confirmed-dead holders.
    #[must_use]
    pub const fn reclaimed_memory(self) -> u64 {
        self.reclaimed_memory
    }

    /// Number of holder entries left in place because ownership or reap was not resolved.
    #[must_use]
    pub const fn unresolved_holders(self) -> usize {
        self.unresolved_holders
    }
}

/// Active CPU and memory reservation held until explicitly released or dropped.
#[derive(Debug)]
pub struct Reservation {
    store: Store,
    id: u64,
    request: AdmissionRequest,
    wait: WaitReport,
    lock_file: Option<File>,
    release_on_drop: bool,
}

impl Reservation {
    /// Unique identifier of this reservation.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Resource estimate reserved by this holder.
    #[must_use]
    pub const fn request(&self) -> AdmissionRequest {
        self.request
    }

    /// Wait and recovery telemetry recorded when this reservation was granted.
    #[must_use]
    pub const fn wait_report(&self) -> WaitReport {
        self.wait
    }

    /// Granularity enforced by this reservation.
    #[must_use]
    pub const fn granularity(&self) -> AdmissionGranularity {
        AdmissionGranularity::CommandInvocation
    }

    /// Explicitly release the reservation under the local admission lock.
    ///
    /// # Errors
    /// Returns [`Error::Io`] if releasing the on-disk reservation fails.
    pub fn release(mut self) -> Result<(), Error> {
        self.release_on_drop = false;
        if let Some(lock_file) = self.lock_file.take() {
            self.store.release_holder(self.id, lock_file)?;
        }
        Ok(())
    }

    /// Persist `launch_state=spawning` and disarm automatic `Drop` release only
    /// AFTER `Spawning` is persisted on disk. If persisting `Spawning` fails,
    /// no child has been spawned, so `release_on_drop` stays true and the `Idle`
    /// reservation is released cleanly.
    fn begin_supervised_launch(&mut self) -> Result<(), Error> {
        self.store
            .update_holder_launch_state(self.id, LaunchState::Spawning, 0, 0)?;
        self.release_on_drop = false;
        Ok(())
    }

    /// Retain the reservation fail-closed on disk without releasing it on drop.
    fn retain_incomplete(mut self, child_pid: u32, child_pgid: u32) -> Result<(), Error> {
        self.release_on_drop = false;
        let result = self.store.update_holder_launch_state(
            self.id,
            LaunchState::Incomplete,
            child_pid,
            child_pgid,
        );
        // Drop the file handle without removing `.meta` or `.lock`, even if
        // persisting `Incomplete` failed (the prior `Spawning`/`Running` state
        // already fails closed on disk).
        let _ = self.lock_file.take();
        result
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.release_on_drop
            && let Some(lock_file) = self.lock_file.take()
        {
            let _ = self.store.release_holder(self.id, lock_file);
        }
    }
}

/// Result of running a supervised build command through [`AdmissionGate::run_supervised`].
#[derive(Debug)]
pub struct AdmittedRun {
    reservation_id: u64,
    request: AdmissionRequest,
    wait: WaitReport,
    outcome: ProcessOutcome,
    granularity: AdmissionGranularity,
    reservation_released: bool,
}

impl AdmittedRun {
    /// Unique identifier of the reservation that guarded this run.
    #[must_use]
    pub const fn reservation_id(&self) -> u64 {
        self.reservation_id
    }

    /// Resource estimate reserved for this run.
    #[must_use]
    pub const fn request(&self) -> AdmissionRequest {
        self.request
    }

    /// Wait and recovery telemetry recorded before the command launched.
    #[must_use]
    pub const fn wait_report(&self) -> WaitReport {
        self.wait
    }

    /// Process supervision outcome from [`crate::build::process::run_supervised`].
    #[must_use]
    pub const fn outcome(&self) -> &ProcessOutcome {
        &self.outcome
    }

    /// Enforced admission granularity.
    #[must_use]
    pub const fn granularity(&self) -> AdmissionGranularity {
        self.granularity
    }

    /// Returns `true` only when the reservation was released after complete
    /// termination and descendant reap proof; `false` when retained fail-closed.
    #[must_use]
    pub const fn reservation_released(&self) -> bool {
        self.reservation_released
    }
}

/// Local lock-backed build admission gate coordinating CPU, memory, and queue bounds.
#[derive(Clone, Debug)]
pub struct AdmissionGate {
    store: Store,
    budget: Budget,
}

impl AdmissionGate {
    /// Open or initialize a local admission gate backed by `state_dir`.
    ///
    /// # Errors
    /// Returns [`Error::UnsafePath`] if `state_dir` contains symlinks or parent
    /// traversal, [`Error::BudgetMismatch`] if `state_dir` is already bound to a
    /// different budget, or [`Error::Io`] if directory/lock initialization fails.
    pub fn open(state_dir: impl Into<PathBuf>, budget: Budget) -> Result<Self, Error> {
        let store = Store::open(state_dir.into(), budget)?;
        Ok(Self { store, budget })
    }

    /// Configured budget enforced by this gate.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }

    /// Granularity enforced by this gate.
    #[must_use]
    pub const fn granularity(&self) -> AdmissionGranularity {
        AdmissionGranularity::CommandInvocation
    }

    /// Inspect current occupancy and queue depth under the local turnstile lock.
    ///
    /// # Errors
    /// Returns an error if the lock or state files cannot be read or are corrupt.
    pub fn snapshot(&self) -> Result<PoolSnapshot, Error> {
        let turnstile = self.store.lock_turnstile()?;
        let scan = self.store.scan_and_reclaim(&turnstile)?;
        Ok(PoolSnapshot {
            active_holders: scan.active_holders.len(),
            reserved_cpu: scan.reserved_cpu(),
            reserved_memory: scan.reserved_memory(),
            queued_waiters: scan.live_waiters.len(),
            unresolved_holders: scan.unresolved_holders,
            max_cpu: self.budget.max_cpu_units,
            max_memory: self.budget.max_memory_bytes,
            max_queue: self.budget.max_queue,
            granularity: AdmissionGranularity::CommandInvocation,
        })
    }

    /// Explicitly scan for and reclaim confirmed-dead holders under the local lock.
    ///
    /// # Errors
    /// Returns an error if the lock or state files cannot be read or are corrupt.
    pub fn reclaim_stale(&self) -> Result<ReclamationReport, Error> {
        let turnstile = self.store.lock_turnstile()?;
        let scan = self.store.scan_and_reclaim(&turnstile)?;
        let reclaimed_cpu = scan
            .reclaimed_holders
            .iter()
            .fold(0_u32, |acc, r| acc.saturating_add(r.cpu_units));
        let reclaimed_memory = scan
            .reclaimed_holders
            .iter()
            .fold(0_u64, |acc, r| acc.saturating_add(r.memory_bytes));
        Ok(ReclamationReport {
            reclaimed_holders: scan.reclaimed_holders.len(),
            reclaimed_cpu,
            reclaimed_memory,
            unresolved_holders: scan.unresolved_holders,
        })
    }

    /// Attempt immediate admission without entering the wait queue.
    ///
    /// # Errors
    /// Returns [`Error::ExceedsCapacity`] if `request` exceeds the configured budget,
    /// or an I/O / state error if the local lock cannot be read.
    pub fn try_acquire(&self, request: AdmissionRequest) -> Result<Option<Reservation>, Error> {
        self.check_capacity(request)?;
        let turnstile = self.store.lock_turnstile()?;
        let scan = self.store.scan_and_reclaim(&turnstile)?;
        if scan.live_waiters.is_empty() && self.fits(&scan, request) {
            let (record, lock_file) =
                self.store
                    .create_holder(&turnstile, request.cpu_units, request.memory_bytes)?;
            let wait = WaitReport {
                waited: Duration::ZERO,
                was_queued: false,
                polls: 0,
                queue_position_on_entry: None,
                reclaimed_holders: scan.reclaimed_holders.len(),
            };
            return Ok(Some(Reservation {
                store: self.store.clone(),
                id: record.id,
                request,
                wait,
                lock_file: Some(lock_file),
                release_on_drop: true,
            }));
        }
        Ok(None)
    }

    /// Reserve CPU and memory under the local lock, waiting in the bounded FIFO
    /// queue until resources fit or `cancel` is triggered.
    ///
    /// # Errors
    /// - [`Error::ExceedsCapacity`] when `request` exceeds the configured budget.
    /// - [`Error::QueueFull`] when resources are busy and the wait queue is saturated.
    /// - [`Error::Cancelled`] when `cancel` is triggered before admission.
    pub fn acquire(
        &self,
        request: AdmissionRequest,
        cancel: &CancellationToken,
    ) -> Result<Reservation, Error> {
        self.check_capacity(request)?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled {
                waited: Duration::ZERO,
            });
        }

        let started = Instant::now();
        let mut total_reclaimed: usize;
        let mut waiter_guard: WaiterGuard;
        let queue_position: usize;

        {
            let turnstile = self.store.lock_turnstile()?;
            // Revalidate cancellation after acquiring the turnstile lock.
            if cancel.is_cancelled() {
                return Err(Error::Cancelled {
                    waited: started.elapsed(),
                });
            }

            let scan = self.store.scan_and_reclaim(&turnstile)?;
            total_reclaimed = scan.reclaimed_holders.len();

            if scan.live_waiters.is_empty() && self.fits(&scan, request) {
                let (record, lock_file) = self.store.create_holder(
                    &turnstile,
                    request.cpu_units,
                    request.memory_bytes,
                )?;
                let wait = WaitReport {
                    waited: started.elapsed(),
                    was_queued: false,
                    polls: 0,
                    queue_position_on_entry: None,
                    reclaimed_holders: total_reclaimed,
                };
                return Ok(Reservation {
                    store: self.store.clone(),
                    id: record.id,
                    request,
                    wait,
                    lock_file: Some(lock_file),
                    release_on_drop: true,
                });
            }

            if scan.live_waiters.len() >= self.budget.max_queue {
                return Err(Error::QueueFull {
                    max_queue: self.budget.max_queue,
                    queued: scan.live_waiters.len(),
                });
            }

            let (waiter_record, waiter_lock) =
                self.store
                    .create_waiter(&turnstile, request.cpu_units, request.memory_bytes)?;
            queue_position = scan.live_waiters.len() + 1;
            waiter_guard = WaiterGuard {
                store: self.store.clone(),
                key: waiter_record.key,
                lock_file: Some(waiter_lock),
            };
        }

        let mut polls = 0_u64;
        loop {
            if cancel.is_cancelled() {
                waiter_guard.remove()?;
                return Err(Error::Cancelled {
                    waited: started.elapsed(),
                });
            }

            thread::sleep(self.budget.poll_interval);
            polls = polls.saturating_add(1);

            let turnstile = self.store.lock_turnstile()?;
            // Revalidate cancellation under the turnstile lock before admitting.
            if cancel.is_cancelled() {
                waiter_guard.remove_locked(&turnstile)?;
                return Err(Error::Cancelled {
                    waited: started.elapsed(),
                });
            }

            let scan = self.store.scan_and_reclaim(&turnstile)?;
            total_reclaimed = total_reclaimed.saturating_add(scan.reclaimed_holders.len());

            let is_head = scan
                .live_waiters
                .first()
                .is_some_and(|front| front.key == waiter_guard.key);

            if is_head && self.fits(&scan, request) {
                let (record, lock_file) = self.store.create_holder(
                    &turnstile,
                    request.cpu_units,
                    request.memory_bytes,
                )?;
                waiter_guard.remove_locked(&turnstile)?;
                let wait = WaitReport {
                    waited: started.elapsed(),
                    was_queued: true,
                    polls,
                    queue_position_on_entry: Some(queue_position),
                    reclaimed_holders: total_reclaimed,
                };
                return Ok(Reservation {
                    store: self.store.clone(),
                    id: record.id,
                    request,
                    wait,
                    lock_file: Some(lock_file),
                    release_on_drop: true,
                });
            }
        }
    }

    /// Admit `request`, persist pending launch state before spawning `command`
    /// under [`crate::build::process::run_supervised`], link the spawned child
    /// tree on disk, and release the reservation only on proven absence of spawn
    /// or proven complete termination and descendant reap.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPolicy`] if `policy` permits process breakaway,
    /// an admission error if the request cannot be admitted or is cancelled
    /// while waiting, or [`Error::Io`] if process supervision fails.
    pub fn run_supervised(
        &self,
        request: AdmissionRequest,
        command: Command,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<AdmittedRun, Error> {
        self.check_capacity(request)?;
        validate_supervised_policy(policy)?;

        let mut reservation = self.acquire(request, cancel)?;
        let reservation_id = reservation.id();
        let wait = reservation.wait_report();
        let granularity = reservation.granularity();

        // Persist pending `spawning` state BEFORE spawn; disarm `Drop` only once persisted.
        reservation.begin_supervised_launch()?;

        let allow_breakaway = policy.allow_breakaway();
        let store_for_spawn = self.store.clone();
        let mut spawned = false;
        let mut tree_contained = false;
        let mut linked_child_pid = 0_u32;
        let mut linked_child_pgid = 0_u32;

        let outcome = match run_supervised_with_on_spawn(
            command,
            policy,
            cancel,
            |child_pid, actually_contained| {
                spawned = true;
                tree_contained = actually_contained && (!cfg!(windows) || !allow_breakaway);
                linked_child_pid = child_pid;
                linked_child_pgid = if cfg!(unix) && tree_contained {
                    child_pid
                } else {
                    0
                };
                let next_state = if tree_contained {
                    LaunchState::Running
                } else {
                    // Without verified OS containment, crash recovery cannot prove tree cleanup.
                    LaunchState::Incomplete
                };
                store_for_spawn
                    .update_holder_launch_state(
                        reservation_id,
                        next_state,
                        linked_child_pid,
                        linked_child_pgid,
                    )
                    .map_err(|error| io::Error::other(error.to_string()))
            },
        ) {
            Ok(outcome) => outcome,
            Err(SupervisedRunError::SpawnFailed(source)) => {
                // Proven absence of spawn: safe to release the reservation.
                reservation.release()?;
                return Err(Error::io("supervise admitted build command", source));
            }
            Err(SupervisedRunError::PostSpawnFailed(source)) => {
                // Child was already spawned; never release on Drop or error.
                let _ = reservation.retain_incomplete(linked_child_pid, linked_child_pgid);
                return Err(Error::io("supervise admitted build command", source));
            }
        };

        let reap_complete = can_release_after_supervision(ReleaseProofInput {
            spawned,
            tree_contained,
            stdout_eof: outcome.stdout().eof_reached(),
            stderr_eof: outcome.stderr().eof_reached(),
            proof: outcome.proof(),
            descendant_state: outcome.descendant_state(),
        });

        if reap_complete {
            reservation.release()?;
        } else {
            reservation.retain_incomplete(linked_child_pid, linked_child_pgid)?;
        }

        Ok(AdmittedRun {
            reservation_id,
            request,
            wait,
            outcome,
            granularity,
            reservation_released: reap_complete,
        })
    }

    fn check_capacity(&self, request: AdmissionRequest) -> Result<(), Error> {
        if request.cpu_units > self.budget.max_cpu_units
            || request.memory_bytes > self.budget.max_memory_bytes
        {
            return Err(Error::ExceedsCapacity {
                requested_cpu: request.cpu_units,
                max_cpu: self.budget.max_cpu_units,
                requested_memory: request.memory_bytes,
                max_memory: self.budget.max_memory_bytes,
            });
        }
        Ok(())
    }

    fn fits(&self, scan: &store::ScanResult, request: AdmissionRequest) -> bool {
        let Some(next_cpu) = scan
            .checked_reserved_cpu()
            .and_then(|used| used.checked_add(request.cpu_units))
        else {
            return false;
        };
        let Some(next_memory) = scan
            .checked_reserved_memory()
            .and_then(|used| used.checked_add(request.memory_bytes))
        else {
            return false;
        };
        next_cpu <= self.budget.max_cpu_units && next_memory <= self.budget.max_memory_bytes
    }
}

fn validate_supervised_policy(policy: &ProcessPolicy) -> Result<(), Error> {
    if policy.allow_breakaway() {
        return Err(Error::InvalidPolicy {
            reason: "process breakaway is not permitted under build admission",
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ReleaseProofInput {
    pub(crate) spawned: bool,
    pub(crate) tree_contained: bool,
    pub(crate) stdout_eof: bool,
    pub(crate) stderr_eof: bool,
    pub(crate) proof: TerminationProof,
    pub(crate) descendant_state: DescendantState,
}

pub(crate) fn can_release_after_supervision(input: ReleaseProofInput) -> bool {
    (!input.spawned || input.tree_contained)
        && input.stdout_eof
        && input.stderr_eof
        && input.proof == TerminationProof::Complete
        && input.descendant_state == DescendantState::AccountedFor
}

struct WaiterGuard {
    store: Store,
    key: String,
    lock_file: Option<File>,
}

impl WaiterGuard {
    fn remove(&mut self) -> Result<(), Error> {
        if let Some(lock_file) = self.lock_file.take() {
            let turnstile = self.store.lock_turnstile()?;
            self.store
                .remove_waiter_locked(&turnstile, &self.key, lock_file)?;
        }
        Ok(())
    }

    fn remove_locked(&mut self, turnstile: &File) -> Result<(), Error> {
        if let Some(lock_file) = self.lock_file.take() {
            self.store
                .remove_waiter_locked(turnstile, &self.key, lock_file)?;
        }
        Ok(())
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Some(lock_file) = self.lock_file.take()
            && let Ok(turnstile) = self.store.lock_turnstile()
        {
            let _ = self
                .store
                .remove_waiter_locked(&turnstile, &self.key, lock_file);
        }
    }
}
