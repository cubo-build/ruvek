// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Concurrent bounded output draining for supervised child streams.

use std::io::{self, Read};
use std::mem;
use std::process::{ChildStderr, ChildStdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::StreamCapture;

const CHUNK_SIZE: usize = 4096;
const READER_STOP_GRACE: Duration = Duration::from_millis(100);
const READER_STOP_POLL: Duration = Duration::from_millis(2);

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
        drop(
            self.wake
                .wait_timeout_while(guard, timeout, |_| !self.limit_exceeded())
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

/// OS pipe source whose blocking read can be cancelled when post-exit drain expires.
pub(super) trait PipeSource: Read + Send + 'static {
    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd;

    #[cfg(windows)]
    fn cancel_handle(&self) -> platform::CancelHandle;
}

impl PipeSource for ChildStdout {
    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd as _;
        self.as_raw_fd()
    }

    #[cfg(windows)]
    fn cancel_handle(&self) -> platform::CancelHandle {
        use std::os::windows::io::AsRawHandle as _;
        platform::CancelHandle(self.as_raw_handle())
    }
}

impl PipeSource for ChildStderr {
    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd as _;
        self.as_raw_fd()
    }

    #[cfg(windows)]
    fn cancel_handle(&self) -> platform::CancelHandle {
        use std::os::windows::io::AsRawHandle as _;
        platform::CancelHandle(self.as_raw_handle())
    }
}

#[cfg(test)]
impl PipeSource for io::PipeReader {
    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd as _;
        self.as_raw_fd()
    }

    #[cfg(windows)]
    fn cancel_handle(&self) -> platform::CancelHandle {
        use std::os::windows::io::AsRawHandle as _;
        platform::CancelHandle(self.as_raw_handle())
    }
}

#[derive(Default)]
struct SharedBuffer {
    bytes: Vec<u8>,
    truncated: bool,
    total_bytes: u64,
    eof_reached: bool,
    finished: bool,
}

#[derive(Default)]
struct SharedDrain {
    buffer: Mutex<SharedBuffer>,
    done: Condvar,
    stopped: AtomicBool,
}

/// Handle to a background stream drainer thread with bounded completion wait.
pub(super) struct StreamDrainer {
    shared: Arc<SharedDrain>,
    handle: Option<JoinHandle<()>>,
    canceller: Option<platform::PipeCanceller>,
}

impl StreamDrainer {
    pub(super) fn spawn<P>(
        pipe: P,
        max_bytes: usize,
        monitor: Arc<StreamMonitor>,
    ) -> io::Result<Self>
    where
        P: PipeSource,
    {
        let (watcher, canceller) = platform::prepare_pipe(&pipe)?;
        let shared = Arc::new(SharedDrain::default());
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new().spawn(move || {
            drain_into(pipe, max_bytes, &monitor, &worker_shared, Some(watcher));
        })?;
        Ok(Self {
            shared,
            handle: Some(handle),
            canceller: Some(canceller),
        })
    }

    #[cfg(test)]
    pub(super) fn spawn_reader<R>(
        reader: R,
        max_bytes: usize,
        monitor: Arc<StreamMonitor>,
    ) -> io::Result<Self>
    where
        R: Read + Send + 'static,
    {
        let shared = Arc::new(SharedDrain::default());
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new().spawn(move || {
            drain_into(reader, max_bytes, &monitor, &worker_shared, None);
        })?;
        Ok(Self {
            shared,
            handle: Some(handle),
            canceller: None,
        })
    }

    #[cfg(test)]
    fn buffered_len(&self) -> usize {
        self.shared
            .buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bytes
            .len()
    }

    /// Waits until `deadline` for EOF, returning `(capture, eof_reached)`.
    ///
    /// If another process still holds the write end of the pipe at `deadline`,
    /// cancels the background OS pipe read, joins the worker thread so reader
    /// threads do not accumulate, and returns the bytes captured so far with
    /// `eof_reached = false`.
    pub(super) fn finish_until(mut self, deadline: Option<Instant>) -> (StreamCapture, bool) {
        let shared = Arc::clone(&self.shared);
        let mut guard = shared.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.finished {
            if let Some(target) = deadline {
                let remaining = target.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    (guard, _) = shared
                        .done
                        .wait_timeout_while(guard, remaining, |buf| !buf.finished)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            } else {
                guard = shared
                    .done
                    .wait_while(guard, |buf| !buf.finished)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }

        if !guard.finished {
            guard = cancel_worker(&shared, &mut self.canceller, self.handle.as_ref(), guard);
        }

        if guard.finished {
            let eof = guard.eof_reached;
            let capture = StreamCapture::with_eof(
                mem::take(&mut guard.bytes),
                guard.truncated,
                guard.total_bytes,
                eof,
            );
            drop(guard);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            (capture, eof)
        } else {
            let capture = StreamCapture::with_eof(
                guard.bytes.clone(),
                guard.truncated,
                guard.total_bytes,
                false,
            );
            drop(guard);
            let _ = self.handle.take();
            (capture, false)
        }
    }

    #[cfg(test)]
    pub(super) fn finish_within(self, timeout: Duration) -> (StreamCapture, bool) {
        self.finish_until(Instant::now().checked_add(timeout))
    }
}

impl Drop for StreamDrainer {
    fn drop(&mut self) {
        if self.handle.is_none() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let guard = shared.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        let guard = cancel_worker(&shared, &mut self.canceller, self.handle.as_ref(), guard);
        let finished = guard.finished;
        drop(guard);
        if finished
            && let Some(handle) = self.handle.take()
        {
            let _ = handle.join();
        }
    }
}

fn cancel_worker<'a>(
    shared: &'a SharedDrain,
    canceller: &mut Option<platform::PipeCanceller>,
    handle: Option<&JoinHandle<()>>,
    mut guard: MutexGuard<'a, SharedBuffer>,
) -> MutexGuard<'a, SharedBuffer> {
    shared.stopped.store(true, Ordering::SeqCst);
    let Some(mut pipe_canceller) = canceller.take() else {
        return guard;
    };
    let stop_deadline = Instant::now() + READER_STOP_GRACE;
    while !guard.finished {
        pipe_canceller.cancel(handle);
        let step = stop_deadline
            .saturating_duration_since(Instant::now())
            .min(READER_STOP_POLL);
        if step.is_zero() {
            break;
        }
        (guard, _) = shared
            .done
            .wait_timeout_while(guard, step, |buf| !buf.finished)
            .unwrap_or_else(PoisonError::into_inner);
    }
    guard
}

fn drain_into<R: Read>(
    mut reader: R,
    max_bytes: usize,
    monitor: &StreamMonitor,
    shared: &SharedDrain,
    watcher: Option<platform::PipeWatcher>,
) {
    let mut chunk = [0_u8; CHUNK_SIZE];
    let mut eof_reached = false;

    loop {
        if let Some(ref pipe_watcher) = watcher {
            if !pipe_watcher.wait_ready(&shared.stopped) {
                break;
            }
        } else if shared.stopped.load(Ordering::SeqCst) {
            break;
        }

        let count = match reader.read(&mut chunk) {
            Ok(0) => {
                eof_reached = true;
                break;
            }
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        monitor.record_activity();

        let mut newly_truncated = false;
        {
            let mut buf = shared.buffer.lock().unwrap_or_else(PoisonError::into_inner);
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

    if let Some(ref pipe_watcher) = watcher {
        pipe_watcher.before_close();
    }
    drop(watcher);
    drop(reader);

    let mut buf = shared.buffer.lock().unwrap_or_else(PoisonError::into_inner);
    buf.eof_reached = eof_reached;
    buf.finished = true;
    shared.done.notify_all();
}

#[cfg(unix)]
mod platform {
    use std::ffi::{c_int, c_short};
    use std::io::{self, PipeReader, PipeWriter};
    use std::os::fd::{AsRawFd as _, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    use super::PipeSource;

    #[cfg(target_os = "linux")]
    type Nfds = std::ffi::c_ulong;

    #[cfg(not(target_os = "linux"))]
    type Nfds = std::ffi::c_uint;

    const POLLIN: c_short = 0x0001;
    const POLLERR: c_short = 0x0008;
    const POLLHUP: c_short = 0x0010;
    const POLLNVAL: c_short = 0x0020;

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    unsafe extern "C" {
        fn poll(fds: *mut PollFd, nfds: Nfds, timeout: c_int) -> c_int;
    }

    pub(super) struct PipeWatcher {
        pipe_fd: RawFd,
        wake_reader: PipeReader,
    }

    pub(super) struct PipeCanceller {
        wake_writer: Option<PipeWriter>,
    }

    pub(super) fn prepare_pipe<P: PipeSource>(
        pipe: &P,
    ) -> io::Result<(PipeWatcher, PipeCanceller)> {
        let (wake_reader, wake_writer) = io::pipe()?;
        let watcher = PipeWatcher {
            pipe_fd: pipe.raw_fd(),
            wake_reader,
        };
        let canceller = PipeCanceller {
            wake_writer: Some(wake_writer),
        };
        Ok((watcher, canceller))
    }

    impl PipeWatcher {
        pub(super) fn wait_ready(&self, stopped: &AtomicBool) -> bool {
            let wake_fd = self.wake_reader.as_raw_fd();
            loop {
                if stopped.load(Ordering::SeqCst) {
                    return false;
                }
                let mut fds = [
                    PollFd {
                        fd: self.pipe_fd,
                        events: POLLIN,
                        revents: 0,
                    },
                    PollFd {
                        fd: wake_fd,
                        events: POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: `fds` points to 2 valid stack `PollFd` entries for live descriptors
                // owned by this drainer thread (`self.pipe_fd` and `self.wake_reader`).
                let rc = unsafe { poll(fds.as_mut_ptr(), 2, -1) };
                if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return false;
                }
                if stopped.load(Ordering::SeqCst) {
                    return false;
                }
                if (fds[0].revents & POLLNVAL) != 0 {
                    return false;
                }
                if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                    return true;
                }
                if fds[1].revents != 0 {
                    return false;
                }
            }
        }

        pub(super) fn before_close(&self) {}
    }

    impl PipeCanceller {
        pub(super) fn cancel(&mut self, _handle: Option<&JoinHandle<()>>) {
            drop(self.wake_writer.take());
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle as _;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;

    use super::PipeSource;

    type RawHandle = *mut c_void;

    #[derive(Clone, Copy)]
    pub(super) struct CancelHandle(pub(super) RawHandle);

    // SAFETY: Windows kernel `HANDLE` tokens are process-wide descriptors safe to pass to
    // `CancelIoEx` from another thread while `slot` keeps the handle alive until cleared.
    unsafe impl Send for CancelHandle {}

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelIoEx(file: RawHandle, overlapped: *mut c_void) -> i32;
        fn CancelSynchronousIo(thread: RawHandle) -> i32;
    }

    pub(super) struct PipeWatcher {
        slot: Arc<Mutex<Option<CancelHandle>>>,
    }

    pub(super) struct PipeCanceller {
        slot: Arc<Mutex<Option<CancelHandle>>>,
    }

    pub(super) fn prepare_pipe<P: PipeSource>(
        pipe: &P,
    ) -> io::Result<(PipeWatcher, PipeCanceller)> {
        let slot = Arc::new(Mutex::new(Some(pipe.cancel_handle())));
        let watcher = PipeWatcher {
            slot: Arc::clone(&slot),
        };
        let canceller = PipeCanceller { slot };
        Ok((watcher, canceller))
    }

    impl PipeWatcher {
        pub(super) fn wait_ready(&self, stopped: &AtomicBool) -> bool {
            if stopped.load(Ordering::SeqCst) {
                return false;
            }
            self.slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
        }

        pub(super) fn before_close(&self) {
            let mut guard = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            *guard = None;
        }
    }

    impl PipeCanceller {
        pub(super) fn cancel(&mut self, handle: Option<&JoinHandle<()>>) {
            {
                let guard = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(pipe_handle) = *guard {
                    // SAFETY: `pipe_handle.0` remains open until the worker thread clears
                    // `*self.slot = None` under this same mutex in `before_close`.
                    unsafe {
                        let _ = CancelIoEx(pipe_handle.0, ptr::null_mut());
                    }
                }
            }
            if let Some(join_handle) = handle {
                // SAFETY: `join_handle` owns a valid live thread `HANDLE` until joined or dropped.
                unsafe {
                    let _ = CancelSynchronousIo(join_handle.as_raw_handle());
                }
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    use super::PipeSource;

    pub(super) struct PipeWatcher;
    pub(super) struct PipeCanceller;

    pub(super) fn prepare_pipe<P: PipeSource>(
        _pipe: &P,
    ) -> io::Result<(PipeWatcher, PipeCanceller)> {
        Ok((PipeWatcher, PipeCanceller))
    }

    impl PipeWatcher {
        pub(super) fn wait_ready(&self, stopped: &AtomicBool) -> bool {
            !stopped.load(Ordering::SeqCst)
        }

        pub(super) fn before_close(&self) {}
    }

    impl PipeCanceller {
        pub(super) fn cancel(&mut self, _handle: Option<&JoinHandle<()>>) {}
    }
}

#[cfg(test)]
fn drain<R: Read>(reader: R, max_bytes: usize, monitor: &StreamMonitor) -> StreamCapture {
    let shared = SharedDrain::default();
    drain_into(reader, max_bytes, monitor, &shared, None);
    let mut buf = shared.buffer.lock().unwrap_or_else(PoisonError::into_inner);
    StreamCapture::with_eof(
        mem::take(&mut buf.bytes),
        buf.truncated,
        buf.total_bytes,
        buf.eof_reached,
    )
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read, Write};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use std::thread;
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
            drop(
                condvar
                    .wait_while(guard, |released| !*released)
                    .unwrap_or_else(PoisonError::into_inner),
            );
            Ok(0)
        }
    }

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("broken stream"))
        }
    }

    #[test]
    fn drains_exact_bound_without_truncation() {
        let monitor = StreamMonitor::new(Instant::now());
        let data = b"hello world\n";
        let capture = drain(Cursor::new(data), data.len(), &monitor);
        assert_eq!(capture.bytes(), data);
        assert!(!capture.truncated());
        assert!(capture.eof_reached());
        assert!(capture.is_complete());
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
        assert!(capture.eof_reached());
        assert!(!capture.is_complete());
        assert_eq!(capture.total_bytes(), u64::try_from(data.len()).unwrap());
        assert!(monitor.limit_exceeded());
    }

    #[test]
    fn zero_cap_truncates_on_first_byte() {
        let monitor = StreamMonitor::new(Instant::now());
        let capture = drain(Cursor::new(b"x"), 0, &monitor);
        assert!(capture.bytes().is_empty());
        assert!(capture.truncated());
        assert!(capture.eof_reached());
        assert!(!capture.is_complete());
        assert_eq!(capture.total_bytes(), 1);
        assert!(monitor.limit_exceeded());
    }

    #[test]
    fn read_error_marks_capture_incomplete_without_eof() {
        let monitor = StreamMonitor::new(Instant::now());
        let capture = drain(FailingReader, 64, &monitor);
        assert!(capture.bytes().is_empty());
        assert!(!capture.truncated());
        assert!(!capture.eof_reached());
        assert!(!capture.is_complete());
    }

    #[test]
    fn finish_within_bounds_wait_when_writer_stays_open() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let reader = HeldPipeReader {
            prefix: Some(b"prefix\n".to_vec()),
            release: Arc::clone(&release),
        };
        let monitor = Arc::new(StreamMonitor::new(Instant::now()));
        let drainer = StreamDrainer::spawn_reader(reader, 1024, monitor).unwrap();

        let start = Instant::now();
        let (capture, eof) = drainer.finish_within(Duration::from_millis(60));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bounded drain exceeded timeout: {:?}",
            start.elapsed()
        );
        assert!(!eof);
        assert!(!capture.eof_reached());
        assert!(!capture.is_complete());
        assert_eq!(capture.bytes(), b"prefix\n");
        assert!(!capture.truncated());

        // Release the reader thread cleanly so no background thread lingers.
        let mut released = release.0.lock().unwrap_or_else(PoisonError::into_inner);
        *released = true;
        release.1.notify_all();
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn finish_until_cancels_os_pipe_readers_within_shared_budget() {
        let (out_reader, mut out_writer) = io::pipe().unwrap();
        let (err_reader, mut err_writer) = io::pipe().unwrap();
        out_writer.write_all(b"stdout-prefix\n").unwrap();
        err_writer.write_all(b"stderr-prefix\n").unwrap();

        let monitor = Arc::new(StreamMonitor::new(Instant::now()));
        let out_drainer = StreamDrainer::spawn(out_reader, 1024, Arc::clone(&monitor)).unwrap();
        let err_drainer = StreamDrainer::spawn(err_reader, 1024, monitor).unwrap();

        let ready_deadline = Instant::now() + Duration::from_secs(5);
        while out_drainer.buffered_len() < b"stdout-prefix\n".len()
            || err_drainer.buffered_len() < b"stderr-prefix\n".len()
        {
            assert!(
                Instant::now() < ready_deadline,
                "pipe drainers did not read initial prefixes before deadline"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let start = Instant::now();
        let budget = Duration::from_millis(80);
        let deadline = start.checked_add(budget);
        let (out_capture, out_eof) = out_drainer.finish_until(deadline);
        let (err_capture, err_eof) = err_drainer.finish_until(deadline);

        assert!(
            start.elapsed() < Duration::from_secs(2),
            "shared post-exit drain exceeded budget: {:?}",
            start.elapsed()
        );
        assert!(!out_eof);
        assert!(!err_eof);
        assert!(!out_capture.eof_reached());
        assert!(!err_capture.eof_reached());
        assert!(!out_capture.is_complete());
        assert!(!err_capture.is_complete());
        assert_eq!(out_capture.bytes(), b"stdout-prefix\n");
        assert_eq!(err_capture.bytes(), b"stderr-prefix\n");

        // Both background reader threads must have exited and closed their read ends
        // while the writers are still alive.
        assert!(out_writer.write_all(b"late-stdout\n").is_err());
        assert!(err_writer.write_all(b"late-stderr\n").is_err());
    }
}
