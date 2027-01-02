// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Concurrent bounded output draining for supervised child streams.

use std::io::{self, Read};
use std::mem;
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

#[derive(Default)]
struct SharedBuffer {
    bytes: Vec<u8>,
    truncated: bool,
    total_bytes: u64,
    finished: bool,
}

/// Handle to a background stream drainer thread with bounded completion wait.
pub(super) struct StreamDrainer {
    shared: Arc<(Mutex<SharedBuffer>, Condvar)>,
    handle: Option<JoinHandle<()>>,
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
        let shared = Arc::new((Mutex::new(SharedBuffer::default()), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new().spawn(move || {
            drain_into(reader, max_bytes, &monitor, &worker_shared);
        })?;
        Ok(Self {
            shared,
            handle: Some(handle),
        })
    }

    /// Waits up to `timeout` for EOF, returning `(capture, eof_reached)`.
    ///
    /// If another process still holds the write end of the pipe after `timeout`,
    /// returns the bytes captured so far with `eof_reached = false` instead of
    /// blocking indefinitely.
    pub(super) fn finish_within(mut self, timeout: Duration) -> (StreamCapture, bool) {
        let (lock, done) = &*self.shared;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut guard, _) = done
            .wait_timeout_while(guard, timeout, |buf| !buf.finished)
            .unwrap_or_else(PoisonError::into_inner);
        if guard.finished {
            let capture = StreamCapture::new(
                mem::take(&mut guard.bytes),
                guard.truncated,
                guard.total_bytes,
            );
            drop(guard);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            (capture, true)
        } else {
            let capture =
                StreamCapture::new(guard.bytes.clone(), guard.truncated, guard.total_bytes);
            drop(guard);
            let _ = self.handle.take();
            (capture, false)
        }
    }
}

fn drain_into<R: Read>(
    mut reader: R,
    max_bytes: usize,
    monitor: &StreamMonitor,
    shared: &(Mutex<SharedBuffer>, Condvar),
) {
    let mut chunk = [0_u8; CHUNK_SIZE];

    loop {
        let count = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        monitor.record_activity();

        let mut newly_truncated = false;
        {
            let mut buf = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
            buf.total_bytes = buf
                .total_bytes
                .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));

            if !buf.truncated {
                let remaining = max_bytes.saturating_sub(buf.bytes.len());
                if count <= remaining {
                    buf.bytes.extend_from_slice(&chunk[..count]);
                } else {
                    if remaining > 0 {
                        buf.bytes.extend_from_slice(&chunk[..remaining]);
                    }
                    buf.truncated = true;
                    newly_truncated = true;
                }
            }
        }
        if newly_truncated {
            monitor.mark_limit_exceeded();
        }
    }

    let mut buf = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
    buf.finished = true;
    shared.1.notify_all();
}

#[cfg(test)]
fn drain<R: Read>(reader: R, max_bytes: usize, monitor: &StreamMonitor) -> StreamCapture {
    let shared = (Mutex::new(SharedBuffer::default()), Condvar::new());
    drain_into(reader, max_bytes, monitor, &shared);
    let mut buf = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
    StreamCapture::new(mem::take(&mut buf.bytes), buf.truncated, buf.total_bytes)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use super::{StreamDrainer, StreamMonitor, drain};

    struct HeldPipeReader {
        prefix: Option<Vec<u8>>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Read for HeldPipeReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(prefix) = self.prefix.take() {
                let count = prefix.len().min(buf.len());
                buf[..count].copy_from_slice(&prefix[..count]);
                return Ok(count);
            }
            let (lock, condvar) = &*self.release;
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = condvar
                .wait_while(guard, |released| !*released)
                .unwrap_or_else(PoisonError::into_inner);
            Ok(0)
        }
    }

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

    #[test]
    fn finish_within_bounds_wait_when_writer_stays_open() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let reader = HeldPipeReader {
            prefix: Some(b"prefix\n".to_vec()),
            release: Arc::clone(&release),
        };
        let monitor = Arc::new(StreamMonitor::new(Instant::now()));
        let drainer = StreamDrainer::spawn(reader, 1024, monitor).unwrap();

        let start = Instant::now();
        let (capture, eof) = drainer.finish_within(Duration::from_millis(60));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bounded drain exceeded timeout: {:?}",
            start.elapsed()
        );
        assert!(!eof);
        assert_eq!(capture.bytes(), b"prefix\n");
        assert!(!capture.truncated());

        // Release the reader thread cleanly so no background thread lingers.
        let mut released = release.0.lock().unwrap_or_else(PoisonError::into_inner);
        *released = true;
        release.1.notify_all();
    }
}
