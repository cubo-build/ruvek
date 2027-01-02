// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Error types for local build admission control.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

/// Errors returned by [`super::AdmissionGate`] and its configuration types.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Configured budget parameters are invalid (for example, zero CPU or memory).
    InvalidBudget { reason: &'static str },
    /// State directory is already bound to a different shared admission budget.
    BudgetMismatch {
        expected_cpu: u32,
        expected_memory: u64,
        expected_queue: usize,
        actual_cpu: u32,
        actual_memory: u64,
        actual_queue: usize,
    },
    /// Admission request parameters are invalid (for example, zero CPU or memory).
    InvalidRequest { reason: &'static str },
    /// Process supervision policy is incompatible with bounded build admission.
    InvalidPolicy { reason: &'static str },
    /// Request exceeds the gate's total configured CPU or memory capacity.
    ExceedsCapacity {
        requested_cpu: u32,
        max_cpu: u32,
        requested_memory: u64,
        max_memory: u64,
    },
    /// The admission wait queue is at capacity and cannot accept another waiter.
    QueueFull { max_queue: usize, queued: usize },
    /// A waiting client was cancelled before a reservation could be granted.
    Cancelled { waited: Duration },
    /// State directory or entry path is unsafe (for example, symlink or parent traversal).
    UnsafePath { path: PathBuf, reason: &'static str },
    /// On-disk admission state could not be parsed or failed integrity checks.
    CorruptState { path: PathBuf, reason: String },
    /// Underlying filesystem or process supervision I/O error.
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl Error {
    pub(crate) fn io(context: &'static str, source: io::Error) -> Self {
        Self::Io { context, source }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget { reason } => write!(f, "invalid admission budget: {reason}"),
            Self::BudgetMismatch {
                expected_cpu,
                expected_memory,
                expected_queue,
                actual_cpu,
                actual_memory,
                actual_queue,
            } => write!(
                f,
                "admission budget mismatch: state directory enforces ({expected_cpu} cpu, {expected_memory} bytes, queue {expected_queue}), caller requested ({actual_cpu} cpu, {actual_memory} bytes, queue {actual_queue})"
            ),
            Self::InvalidRequest { reason } => write!(f, "invalid admission request: {reason}"),
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid admission process policy: {reason}")
            }
            Self::ExceedsCapacity {
                requested_cpu,
                max_cpu,
                requested_memory,
                max_memory,
            } => write!(
                f,
                "admission request ({requested_cpu} cpu, {requested_memory} bytes) exceeds budget ({max_cpu} cpu, {max_memory} bytes)"
            ),
            Self::QueueFull { max_queue, queued } => write!(
                f,
                "admission queue is saturated ({queued}/{max_queue} waiters)"
            ),
            Self::Cancelled { waited } => write!(
                f,
                "admission cancelled after waiting {} ms",
                waited.as_millis()
            ),
            Self::UnsafePath { path, reason } => {
                write!(
                    f,
                    "unsafe admission state path {}: {reason}",
                    path.display()
                )
            }
            Self::CorruptState { path, reason } => {
                write!(f, "corrupt admission state at {}: {reason}", path.display())
            }
            Self::Io { context, source } => write!(f, "admission failed to {context}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
