// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generation-tagged readiness events and thread-safe notification channel.

use std::collections::VecDeque;
use std::fmt;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const MAX_BUFFERED_EVENTS: usize = 256;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Non-zero monotonic identifier tying a readiness event to one supervised process generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessGeneration(NonZeroU64);

impl ProcessGeneration {
    /// Construct a generation from a raw non-zero integer.
    pub fn from_raw(raw: u64) -> Option<Self> {
        NonZeroU64::new(raw).map(Self)
    }

    /// Return the underlying non-zero generation identifier.
    pub fn raw(self) -> u64 {
        self.0.get()
    }

    pub(crate) fn allocate() -> Self {
        let raw = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        Self(NonZeroU64::new(raw).expect("process generation counter overflowed"))
    }
}

impl fmt::Display for ProcessGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gen#{}", self.0)
    }
}

/// Consumer-declared readiness event tied to a specific [`ProcessGeneration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessEvent {
    generation: ProcessGeneration,
    detail: Option<String>,
}

impl ReadinessEvent {
    /// Create a readiness event bound to `generation`.
    pub fn new(generation: ProcessGeneration) -> Self {
        Self {
            generation,
            detail: None,
        }
    }

    /// Attach an optional diagnostic detail label (for example, an endpoint or phase name).
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Generation identifier this readiness event belongs to.
    pub fn generation(&self) -> ProcessGeneration {
        self.generation
    }

    /// Optional consumer detail label attached to this event.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

/// Result of publishing a [`ReadinessEvent`] into a [`ReadinessChannel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublishStatus {
    /// Event was queued and active waiters were notified.
    Delivered,
    /// Channel is already closed; the event was not queued.
    Closed,
}

#[derive(Debug, Default)]
struct ChannelState {
    next_seq: u64,
    events: VecDeque<(u64, Instant, ReadinessEvent)>,
    closed: bool,
}

#[derive(Debug, Default)]
struct ChannelInner {
    state: Mutex<ChannelState>,
    wake: Condvar,
    active_waiters: AtomicUsize,
}

/// Thread-safe, bounded event channel for delivering generation-tagged readiness signals.
#[derive(Clone, Debug, Default)]
pub struct ReadinessChannel {
    inner: Arc<ChannelInner>,
}

pub(crate) enum PollEvent {
    Ready {
        event: ReadinessEvent,
        published_at: Instant,
    },
    Closed,
    Pending,
}

pub(crate) struct WaiterGuard<'a> {
    channel: &'a ReadinessChannel,
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.channel
            .inner
            .active_waiters
            .fetch_sub(1, Ordering::SeqCst);
    }
}

impl ReadinessChannel {
    /// Create an empty, open readiness channel.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish a readiness event, recording its monotonic publication instant, and wake waiters.
    pub fn publish(&self, event: ReadinessEvent) -> PublishStatus {
        self.publish_at(event, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn publish_with_timestamp(
        &self,
        event: ReadinessEvent,
        published_at: Instant,
    ) -> PublishStatus {
        self.publish_at(event, published_at)
    }

    fn publish_at(&self, event: ReadinessEvent, published_at: Instant) -> PublishStatus {
        let mut state = self.lock_state();
        if state.closed {
            return PublishStatus::Closed;
        }
        let seq = state.next_seq;
        state.next_seq = state.next_seq.saturating_add(1);
        if state.events.len() >= MAX_BUFFERED_EVENTS {
            state.events.pop_front();
        }
        state.events.push_back((seq, published_at, event));
        drop(state);
        self.inner.wake.notify_all();
        PublishStatus::Delivered
    }

    /// Close the channel and wake all blocked waiters so no waiting task survives teardown.
    pub fn close(&self) {
        let mut state = self.lock_state();
        state.closed = true;
        drop(state);
        self.inner.wake.notify_all();
    }

    /// Returns `true` if [`Self::close`] has been called.
    pub fn is_closed(&self) -> bool {
        self.lock_state().closed
    }

    /// Number of readiness waits currently active on this channel.
    pub fn active_waiters(&self) -> usize {
        self.inner.active_waiters.load(Ordering::SeqCst)
    }

    pub(crate) fn enter_wait(&self) -> WaiterGuard<'_> {
        self.inner.active_waiters.fetch_add(1, Ordering::SeqCst);
        WaiterGuard { channel: self }
    }

    pub(crate) fn poll_now(
        &self,
        expected: ProcessGeneration,
        cursor: &mut u64,
        stale_count: &mut usize,
    ) -> PollEvent {
        let state = self.lock_state();
        Self::scan_events(&state, expected, cursor, stale_count)
    }

    pub(crate) fn wait_for_update(
        &self,
        expected: ProcessGeneration,
        cursor: &mut u64,
        stale_count: &mut usize,
        timeout: Duration,
    ) -> PollEvent {
        let state = self.lock_state();
        match Self::scan_events(&state, expected, cursor, stale_count) {
            PollEvent::Pending if !timeout.is_zero() => {
                let (state, wait_result) = self
                    .inner
                    .wake
                    .wait_timeout(state, timeout)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let polled = Self::scan_events(&state, expected, cursor, stale_count);
                if wait_result.timed_out() && matches!(polled, PollEvent::Pending) {
                    PollEvent::Pending
                } else {
                    polled
                }
            }
            other => other,
        }
    }

    fn scan_events(
        state: &ChannelState,
        expected: ProcessGeneration,
        cursor: &mut u64,
        stale_count: &mut usize,
    ) -> PollEvent {
        for (seq, published_at, event) in &state.events {
            if *seq < *cursor {
                continue;
            }
            *cursor = seq.saturating_add(1);
            if event.generation() == expected {
                return PollEvent::Ready {
                    event: event.clone(),
                    published_at: *published_at,
                };
            }
            *stale_count = stale_count.saturating_add(1);
        }
        if state.closed {
            PollEvent::Closed
        } else {
            PollEvent::Pending
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ChannelState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
