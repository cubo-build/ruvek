// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Concurrent bounded output draining for supervised child streams.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::StreamCapture;

const CHUNK_SIZE: usize = 4096;

/// Shared activity and overflow state across concurrent stdout and stderr readers.
pub(super) struct StreamMonitor {
    last_activity: Mutex<Instant>,
    limit_exceeded: AtomicBool,
    wake: Condvar,
}

impl StreamMonitor {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            last_activity: Mutex::new(now),
            limit_exceeded: AtomicBool::new(false),
            wake: Condvar::new(),
        }
    }

    pub(super) fn record_activity(&self) {
        let mut last = self
            .last_activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *last = Instant::now();
    }

    pub(super) fn last_activity(&self) -> Instant {
        *self
            .last_activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn mark_limit_exceeded(&self) {
        self.limit_exceeded.store(true, Ordering::SeqCst);
        let _guard = self
            .last_activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.wake.notify_all();
    }

    pub(super) fn limit_exceeded(&self) -> bool {
        self.limit_exceeded.load(Ordering::SeqCst)
    }

    pub(super) fn wait_timeout(&self, timeout: Duration) {
        if timeout.is_zero() || self.limit_exceeded() {
            return;
        }
        let guard = self
            .last_activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = self
            .wake
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Handle to a background stream drainer thread.
pub(super) struct StreamDrainer {
    handle: Option<JoinHandle<StreamCapture>>,
}

impl StreamDrainer {
    pub(super) fn spawn<R>(
        reader: R,
        max_bytes: usize,
        monitor: Arc<StreamMonitor>,
    ) -> io::Result<Self>
    where
        R: Read + Send + 'static,
    {
        let handle = thread::Builder::new().spawn(move || drain(reader, max_bytes, &monitor))?;
        Ok(Self {
            handle: Some(handle),
        })
    }

    pub(super) fn join(mut self) -> StreamCapture {
        match self.handle.take() {
            Some(handle) => handle.join().unwrap_or_else(|_| StreamCapture::empty()),
            None => StreamCapture::empty(),
        }
    }
}

/// Drains `reader` until EOF, retaining at most `max_bytes` and preserving the truncation marker.
pub(super) fn drain<R: Read>(
    mut reader: R,
    max_bytes: usize,
    monitor: &StreamMonitor,
) -> StreamCapture {
    let mut bytes = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut truncated = false;
    let mut chunk = [0_u8; CHUNK_SIZE];

    loop {
        let count = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        monitor.record_activity();
        total_bytes = total_bytes.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));

        if !truncated {
            let remaining = max_bytes.saturating_sub(bytes.len());
            if count <= remaining {
                bytes.extend_from_slice(&chunk[..count]);
            } else {
                if remaining > 0 {
                    bytes.extend_from_slice(&chunk[..remaining]);
                }
                truncated = true;
                monitor.mark_limit_exceeded();
            }
        }
    }

    StreamCapture::new(bytes, truncated, total_bytes)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Instant;

    use super::{StreamMonitor, drain};

    #[test]
    fn drains_exact_bound_without_truncation() {
        let monitor = StreamMonitor::new(Instant::now());
        let data = b"hello world\n";
        let capture = drain(Cursor::new(data), data.len(), &monitor);
        assert_eq!(capture.bytes(), data);
        assert!(!capture.truncated());
        assert_eq!(capture.total_bytes(), u64::try_from(data.len()).unwrap());
        assert!(!monitor.limit_exceeded());
    }

    #[test]
    fn truncates_after_apparent_success_line_and_preserves_marker() {
        let monitor = StreamMonitor::new(Instant::now());
        let data = b"test result: ok.\nEXTRA_OUTPUT_BEYOND_CAP";
        let capture = drain(Cursor::new(data), 17, &monitor);
        assert_eq!(capture.bytes(), b"test result: ok.\n");
        assert!(capture.truncated());
        assert!(capture.has_truncation_marker());
        assert_eq!(capture.total_bytes(), u64::try_from(data.len()).unwrap());
        assert!(monitor.limit_exceeded());
    }

    #[test]
    fn zero_cap_truncates_on_first_byte() {
        let monitor = StreamMonitor::new(Instant::now());
        let capture = drain(Cursor::new(b"x"), 0, &monitor);
        assert!(capture.bytes().is_empty());
        assert!(capture.truncated());
        assert_eq!(capture.total_bytes(), 1);
        assert!(monitor.limit_exceeded());
    }
}
