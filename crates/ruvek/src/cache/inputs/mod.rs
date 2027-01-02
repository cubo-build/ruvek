// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Input-aware cache invalidation bound to completion receipts.
//!
//! A matching source tree can still hide changes to environment variables,
//! previously absent files, same-size byte replacements with preserved
//! timestamps, or terminal color settings. This module:
//!
//! - Separates **declared** and **observed** reads per process
//!   ([`ProcessInputRecord`]), including absent paths and environment names.
//! - Captures execution inputs immutably at run time via [`run_tracked_target`]
//!   into [`CapturedProcessInputs`] bound before spawn to [`ToolSettings`],
//!   [`crate::build::process::ProcessPolicy`], and the supervised `run_id`,
//!   while refusing transient `A -> B -> A` mid-run mutations lacking stable
//!   proof.
//! - Fingerprints content and relevant [`ToolSettings`] separately from
//!   checkout paths ([`PortableIdentity`]) so equivalent checkouts share a
//!   matching portable key.
//! - Never stores or prints raw environment values, tool flags, extra values,
//!   free-form effect tags, or private checkout paths in fingerprints,
//!   receipts, or [`InvalidationReport`] explanations.
//! - Refuses unknown or unfingerprinted effects as uncacheable
//!   ([`UncacheableReason::UnknownEffect`],
//!   [`UncacheableReason::UnfingerprintedEffect`]) and exposes the first
//!   mismatched [`InputClass`].
//! - Binds cacheable entries to execution-matched verified completion receipts
//!   from [`crate::cache::completion`] ([`InputReceipt::certify`]).

pub mod capture;
pub mod decision;
pub mod digest;
pub mod model;
pub mod settled_stat;

pub use capture::{InputError, TrackedRunSpec, ValidationMode, capture_path, run_tracked_target};
pub use decision::{
    CacheDecision, InputClass, InputMismatch, InputReceipt, InputSnapshot, InvalidationReport,
    PortableIdentity, UncacheableReason, evaluate_cache, revalidate_against_workspace,
};
pub use digest::InputDigest;
pub use model::{
    CapturedProcessInputs, ColorMode, EffectKind, EnvValueFingerprint, ExecutionBinding,
    LocalFileMeta, ObservedEffect, PathKind, PathPresence, ProcessInputRecord, RelativePath,
    ToolSettings, TrackedPath, UnknownEffectKind, normalize_env_name,
};
pub use settled_stat::{FileStat, Scan, Settle, Timestamp};
