// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Snapshot of heap allocations observed during one measured scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocMetrics {
    pub alloc_count: usize,
    pub alloc_bytes: usize,
    pub peak_live_bytes: usize,
}

/// Counting global allocator wrapping `std::alloc::System`.
pub struct TrackingAllocator {
    active: AtomicBool,
    alloc_count: AtomicUsize,
    alloc_bytes: AtomicUsize,
    live_bytes: AtomicUsize,
    peak_live_bytes: AtomicUsize,
}

impl Default for TrackingAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl TrackingAllocator {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            alloc_count: AtomicUsize::new(0),
            alloc_bytes: AtomicUsize::new(0),
            live_bytes: AtomicUsize::new(0),
            peak_live_bytes: AtomicUsize::new(0),
        }
    }

    /// Measure heap allocations performed synchronously inside `work`.
    /// Callers should serialize measurements (e.g. with `--test-threads=1` or a mutex).
    pub fn measure<R>(&self, work: impl FnOnce() -> R) -> (R, AllocMetrics) {
        self.alloc_count.store(0, Ordering::SeqCst);
        self.alloc_bytes.store(0, Ordering::SeqCst);
        self.live_bytes.store(0, Ordering::SeqCst);
        self.peak_live_bytes.store(0, Ordering::SeqCst);
        self.active.store(true, Ordering::SeqCst);
        let result = work();
        self.active.store(false, Ordering::SeqCst);
        let metrics = AllocMetrics {
            alloc_count: self.alloc_count.load(Ordering::SeqCst),
            alloc_bytes: self.alloc_bytes.load(Ordering::SeqCst),
            peak_live_bytes: self.peak_live_bytes.load(Ordering::SeqCst),
        };
        (result, metrics)
    }

    fn record_alloc(&self, size: usize) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        self.alloc_count.fetch_add(1, Ordering::Relaxed);
        self.alloc_bytes.fetch_add(size, Ordering::Relaxed);
        let live = self.live_bytes.fetch_add(size, Ordering::Relaxed) + size;
        let mut peak = self.peak_live_bytes.load(Ordering::Relaxed);
        while live > peak {
            match self.peak_live_bytes.compare_exchange_weak(
                peak,
                live,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }

    fn record_dealloc(&self, size: usize) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        let mut live = self.live_bytes.load(Ordering::Relaxed);
        loop {
            let next = live.saturating_sub(size);
            match self.live_bytes.compare_exchange_weak(
                live,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => live = actual,
            }
        }
    }
}

// SAFETY: Delegates all allocation operations directly to `std::alloc::System`
// and updates only lock-free atomics.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded to `System::alloc` with identical `layout`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record_dealloc(layout.size());
        // SAFETY: forwarded to `System::dealloc` with identical `ptr` and `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded to `System::alloc_zeroed` with identical `layout`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded to `System::realloc` with identical arguments.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.record_dealloc(layout.size());
            self.record_alloc(new_size);
        }
        new_ptr
    }
}
