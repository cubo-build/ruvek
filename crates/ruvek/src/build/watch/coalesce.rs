// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded watch event queue, debounce window, and single-pending-generation coalescer.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::{RestartTrigger, WorkspaceFingerprint};

/// Input event delivered into a watch session.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchEvent {
    /// A workspace path changed (created, modified, renamed, or deleted).
    Changed(PathBuf),
    /// One or more filesystem events were dropped; a full workspace rescan is required.
    Overflow,
    /// Graceful shutdown requested.
    Shutdown,
}

/// Result of submitting an event to a bounded [`WatchEventSender`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendOutcome {
    /// Event was enqueued without overflow.
    Accepted,
    /// Queue was at capacity; event was folded into a full-rescan overflow flag.
    Overflowed,
    /// Session has already closed or begun shutting down.
    Closed,
}

/// Thread-safe, bounded handle for delivering filesystem and shutdown events to a watch session.
#[derive(Clone, Debug)]
pub struct WatchEventSender {
    inner: Arc<EventChannel>,
}

impl WatchEventSender {
    pub(crate) fn new(max_event_queue: usize) -> (Self, Arc<EventChannel>) {
        let inner = Arc::new(EventChannel::new(max_event_queue));
        (
            Self {
                inner: Arc::clone(&inner),
            },
            inner,
        )
    }

    /// Submit a [`WatchEvent`] without blocking indefinitely.
    ///
    /// When the bounded queue is full, `Changed` events are folded into an overflow flag so
    /// the watch loop performs a full workspace rescan instead of silently dropping changes.
    pub fn send(&self, event: WatchEvent) -> SendOutcome {
        let mut guard = self.inner.lock_state();
        if guard.closed || guard.shutdown_requested {
            return SendOutcome::Closed;
        }
        let outcome = match event {
            WatchEvent::Shutdown => {
                guard.shutdown_requested = true;
                guard.shutdown_pending = true;
                SendOutcome::Accepted
            }
            WatchEvent::Overflow => {
                guard.overflow = true;
                guard.pending_paths.clear();
                SendOutcome::Accepted
            }
            WatchEvent::Changed(path) => {
                if guard.overflow {
                    guard.dropped_while_overflow += 1;
                    SendOutcome::Overflowed
                } else if guard.pending_paths.len() >= self.inner.max_event_queue {
                    guard.overflow = true;
                    guard.pending_paths.clear();
                    guard.dropped_while_overflow += 1;
                    SendOutcome::Overflowed
                } else {
                    guard.pending_paths.push(path);
                    SendOutcome::Accepted
                }
            }
        };
        guard.last_event_at = Some(Instant::now());
        self.inner.notify.notify_all();
        outcome
    }

    /// Convenience helper to report a changed workspace path.
    pub fn notify_changed(&self, path: impl Into<PathBuf>) -> SendOutcome {
        self.send(WatchEvent::Changed(path.into()))
    }

    /// Convenience helper to signal that one or more upstream events were dropped.
    pub fn notify_overflow(&self) -> SendOutcome {
        self.send(WatchEvent::Overflow)
    }

    /// Request graceful shutdown of the watch loop and any active supervised process tree.
    pub fn shutdown(&self) -> SendOutcome {
        self.send(WatchEvent::Shutdown)
    }
}

#[derive(Debug)]
pub(crate) struct EventChannel {
    max_event_queue: usize,
    state: Mutex<ChannelState>,
    notify: Condvar,
}

#[derive(Debug, Default)]
pub(crate) struct ChannelState {
    pub(crate) pending_paths: Vec<PathBuf>,
    pub(crate) overflow: bool,
    pub(crate) dropped_while_overflow: usize,
    pub(crate) shutdown_requested: bool,
    pub(crate) shutdown_pending: bool,
    pub(crate) closed: bool,
    pub(crate) last_event_at: Option<Instant>,
    pub(crate) active_done: bool,
}

#[derive(Debug, Default)]
pub(crate) struct DrainedInbox {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) overflow: bool,
    pub(crate) dropped_while_overflow: usize,
    pub(crate) shutdown: bool,
    pub(crate) active_done: bool,
}

impl DrainedInbox {
    pub(crate) fn has_change_signal(&self) -> bool {
        self.overflow || !self.paths.is_empty()
    }
}

impl EventChannel {
    fn new(max_event_queue: usize) -> Self {
        Self {
            max_event_queue: max_event_queue.max(1),
            state: Mutex::new(ChannelState::default()),
            notify: Condvar::new(),
        }
    }

    pub(crate) fn lock_state(&self) -> MutexGuard<'_, ChannelState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn mark_active_done(&self) {
        let mut guard = self.lock_state();
        guard.active_done = true;
        self.notify.notify_all();
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.lock_state().shutdown_requested
    }

    pub(crate) fn close(&self) {
        let mut guard = self.lock_state();
        guard.closed = true;
        self.notify.notify_all();
    }

    pub(crate) fn drain_or_wait(&self, deadline: Option<Instant>) -> DrainedInbox {
        let mut guard = self.lock_state();
        loop {
            let ready = guard.shutdown_pending
                || guard.overflow
                || !guard.pending_paths.is_empty()
                || guard.active_done;
            if ready {
                return take_inbox(&mut guard);
            }
            match deadline {
                Some(until) => {
                    let now = Instant::now();
                    if now >= until {
                        return DrainedInbox::default();
                    }
                    let wait = until.saturating_duration_since(now);
                    let (next_guard, _) = self
                        .notify
                        .wait_timeout(guard, wait)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next_guard;
                }
                None => {
                    guard = self
                        .notify
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
        }
    }
}

fn take_inbox(guard: &mut ChannelState) -> DrainedInbox {
    let drained = DrainedInbox {
        paths: std::mem::take(&mut guard.pending_paths),
        overflow: guard.overflow,
        dropped_while_overflow: guard.dropped_while_overflow,
        shutdown: guard.shutdown_pending,
        active_done: guard.active_done,
    };
    guard.overflow = false;
    guard.dropped_while_overflow = 0;
    guard.shutdown_pending = false;
    guard.active_done = false;
    drained
}

/// A single pending generation waiting to replace the active generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingGeneration {
    pub(crate) fingerprint: WorkspaceFingerprint,
    pub(crate) trigger: RestartTrigger,
}

/// Action returned when debounce settles and the workspace must be inspected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SettledScan {
    FullRescan,
    Incremental(Vec<PathBuf>),
}

/// Deterministic coalescing and single-pending-generation scheduler.
#[derive(Debug)]
pub(crate) struct Coalescer {
    debounce: Duration,
    max_dirty_paths: usize,
    dirty_paths: BTreeSet<PathBuf>,
    rescan_required: bool,
    debounce_deadline: Option<Instant>,
    pending: Option<PendingGeneration>,
    coalesced_events: usize,
    superseded_pending: usize,
    max_pending_observed: usize,
}

impl Coalescer {
    pub(crate) fn new(debounce: Duration, max_dirty_paths: usize) -> Self {
        Self {
            debounce,
            max_dirty_paths: max_dirty_paths.max(1),
            dirty_paths: BTreeSet::new(),
            rescan_required: false,
            debounce_deadline: None,
            pending: None,
            coalesced_events: 0,
            superseded_pending: 0,
            max_pending_observed: 0,
        }
    }

    pub(crate) fn record_inbox(&mut self, inbox: &DrainedInbox, now: Instant) {
        if !inbox.has_change_signal() {
            return;
        }
        let already_dirty = self.debounce_deadline.is_some();
        let incoming_count =
            inbox.paths.len() + usize::from(inbox.overflow) + inbox.dropped_while_overflow;
        if already_dirty {
            self.coalesced_events += incoming_count;
        } else if incoming_count > 1 {
            self.coalesced_events += incoming_count - 1;
        }
        if inbox.overflow {
            self.rescan_required = true;
            self.dirty_paths.clear();
        } else if !self.rescan_required {
            for path in &inbox.paths {
                if !self.dirty_paths.contains(path)
                    && self.dirty_paths.len() >= self.max_dirty_paths
                {
                    self.rescan_required = true;
                    self.dirty_paths.clear();
                    break;
                }
                self.dirty_paths.insert(path.clone());
            }
        }
        self.debounce_deadline = Some(now + self.debounce);
    }

    pub(crate) fn debounce_deadline(&self) -> Option<Instant> {
        self.debounce_deadline
    }

    pub(crate) fn take_settled(&mut self, now: Instant) -> Option<SettledScan> {
        let deadline = self.debounce_deadline?;
        if now < deadline {
            return None;
        }
        self.debounce_deadline = None;
        if self.rescan_required {
            self.rescan_required = false;
            self.dirty_paths.clear();
            Some(SettledScan::FullRescan)
        } else {
            let paths: Vec<PathBuf> = std::mem::take(&mut self.dirty_paths).into_iter().collect();
            Some(SettledScan::Incremental(paths))
        }
    }

    /// Store at most one pending generation, superseding any older pending slot.
    pub(crate) fn set_pending(&mut self, next: PendingGeneration) {
        if self.pending.replace(next).is_some() {
            self.superseded_pending += 1;
        }
        self.max_pending_observed = self.max_pending_observed.max(1);
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn take_pending(&mut self) -> Option<PendingGeneration> {
        self.pending.take()
    }

    pub(crate) fn clear_pending_for_shutdown(&mut self) {
        if self.pending.take().is_some() {
            self.superseded_pending += 1;
        }
        self.debounce_deadline = None;
        self.dirty_paths.clear();
        self.rescan_required = false;
    }

    pub(crate) fn coalesced_events(&self) -> usize {
        self.coalesced_events
    }

    pub(crate) fn superseded_pending(&self) -> usize {
        self.superseded_pending
    }

    pub(crate) fn max_pending_observed(&self) -> usize {
        self.max_pending_observed
    }
}
