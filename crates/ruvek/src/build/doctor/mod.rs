//! Read-only cache-compatibility diagnostics across two resolved build plans.
//!
//! Compares two [`Plan`] values without modifying files or executing project
//! compiler wrappers. Absolute user paths and sensitive values are redacted,
//! intentionally normalized worktree paths are listed separately from
//! incompatible fields, and timed-out or unreadable probes return partial
//! evidence without asserting compatibility.

mod disk;
mod inspect;
mod private;
mod probe;
mod redact;
mod toolchain;
mod units;

#[cfg(test)]
mod tests;

use std::fmt;
use std::time::Duration;

use crate::build::cargo::{Mode, Plan};

use disk::probe_disk;
use inspect::{EffectiveRustflags, extract};
use redact::{
    features_label, flag_summary, path_label, profile_label, same_path, target_rustflags_summary,
    targets_label, wrapper_label,
};
use toolchain::{ToolchainInfo, probe_toolchain};
use units::{GIB, gib};

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_MAX_PROBE_BYTES: u64 = 64 * 1024;
const DEFAULT_MIN_FREE_BYTES: u64 = GIB;

/// Configuration for bounded diagnostic probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    probe_timeout: Duration,
    max_probe_bytes: u64,
    min_free_bytes: u64,
}

impl Options {
    /// Creates default bounded probe options.
    pub const fn new() -> Self {
        Self {
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            max_probe_bytes: DEFAULT_MAX_PROBE_BYTES,
            min_free_bytes: DEFAULT_MIN_FREE_BYTES,
        }
    }

    /// Sets the wall-clock timeout applied to each external probe.
    pub const fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    /// Sets the maximum output size captured from each external probe.
    pub const fn with_max_probe_bytes(mut self, max_bytes: u64) -> Self {
        self.max_probe_bytes = max_bytes;
        self
    }

    /// Sets the minimum free disk space required on each target root's volume.
    pub const fn with_min_free_bytes(mut self, min_free_bytes: u64) -> Self {
        self.min_free_bytes = min_free_bytes;
        self
    }

    /// Configured wall-clock timeout per probe.
    pub const fn probe_timeout(&self) -> Duration {
        self.probe_timeout
    }

    /// Configured maximum output bytes per probe.
    pub const fn max_probe_bytes(&self) -> u64 {
        self.max_probe_bytes
    }

    /// Configured minimum free disk bytes required on each target volume.
    pub const fn min_free_bytes(&self) -> u64 {
        self.min_free_bytes
    }
}

impl Default for Options {
    fn default() -> Self {
        Self::new()
    }
}

/// Overall compatibility verdict for two resolved build plans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Compatibility {
    /// All compared fields and bounded probes agreed with no unknown probes.
    Compatible,
    /// At least one field or probe proved a cache-miss or incompatibility reason.
    Incompatible,
    /// No incompatibility was proven, but one or more probes were incomplete.
    Unknown,
}

/// Build input or environment dimension compared between two plans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Field {
    Mode,
    Profile,
    Features,
    TargetTriple,
    Flags,
    Wrappers,
    TargetRoot,
    Host,
    Toolchain,
    Disk,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Mode => "mode",
            Self::Profile => "profile",
            Self::Features => "features",
            Self::TargetTriple => "target-triple",
            Self::Flags => "flags",
            Self::Wrappers => "wrappers",
            Self::TargetRoot => "target-root",
            Self::Host => "host",
            Self::Toolchain => "toolchain",
            Self::Disk => "disk",
        };
        f.write_str(name)
    }
}

/// Path category intentionally normalized relative to each checkout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PathKind {
    WorkspaceRoot,
    WorkingDirectory,
    Manifest,
    TargetRoot,
}

/// Explanation of a checkout-specific path that was intentionally normalized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedPath {
    kind: PathKind,
    left: String,
    right: String,
    reason: String,
}

impl NormalizedPath {
    /// Which path role was normalized.
    pub fn kind(&self) -> PathKind {
        self.kind
    }

    /// Redacted normalized representation on the left plan.
    pub fn left(&self) -> &str {
        &self.left
    }

    /// Redacted normalized representation on the right plan.
    pub fn right(&self) -> &str {
        &self.right
    }

    /// Explanation of why this path difference is normalized.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// A proven difference that prevents cache reuse or build compatibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    field: Field,
    left: String,
    right: String,
    reason: String,
}

impl Mismatch {
    /// Which field caused the incompatibility.
    pub fn field(&self) -> Field {
        self.field
    }

    /// Redacted left-side value.
    pub fn left(&self) -> &str {
        &self.left
    }

    /// Redacted right-side value.
    pub fn right(&self) -> &str {
        &self.right
    }

    /// Human-readable explanation of the miss reason.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Which plan a probe belonged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Side {
    Left,
    Right,
}

/// Which bounded external probe produced an unknown result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProbeKind {
    Config,
    Toolchain,
    Disk,
}

/// Why a bounded probe could not prove compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum UnknownReason {
    TimedOut,
    UnreadableDirectory,
    NotADirectory,
    ProbeFailed,
    UnparseableOutput,
}

/// Evidence of a probe that did not complete cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownProbe {
    side: Side,
    probe: ProbeKind,
    reason: UnknownReason,
    detail: String,
}

impl UnknownProbe {
    /// Which plan was being probed.
    pub fn side(&self) -> Side {
        self.side
    }

    /// Which probe failed to complete.
    pub fn probe(&self) -> ProbeKind {
        self.probe
    }

    /// Categorized reason the probe is unknown.
    pub fn reason(&self) -> UnknownReason {
        self.reason
    }

    /// Redacted diagnostic detail.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Read-only comparison report for two resolved build plans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    compatibility: Compatibility,
    normalized_paths: Vec<NormalizedPath>,
    incompatible: Vec<Mismatch>,
    unknown: Vec<UnknownProbe>,
}

impl Report {
    /// Overall verdict. Never [`Compatibility::Compatible`] when any probe is unknown.
    pub fn compatibility(&self) -> Compatibility {
        self.compatibility
    }

    /// Returns `true` only when all fields and probes proved compatible.
    pub fn is_compatible(&self) -> bool {
        self.compatibility == Compatibility::Compatible
    }

    /// Paths intentionally normalized across checkouts.
    pub fn normalized_paths(&self) -> &[NormalizedPath] {
        &self.normalized_paths
    }

    /// Proven incompatible fields / cache-miss reasons.
    pub fn incompatible(&self) -> &[Mismatch] {
        &self.incompatible
    }

    /// Probes that timed out, failed, or hit unreadable directories.
    pub fn unknown(&self) -> &[UnknownProbe] {
        &self.unknown
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verdict = match self.compatibility {
            Compatibility::Compatible => "compatible",
            Compatibility::Incompatible => "incompatible",
            Compatibility::Unknown => "unknown (partial evidence)",
        };
        writeln!(f, "compatibility: {verdict}")?;
        for path in &self.normalized_paths {
            writeln!(
                f,
                "normalized {:?}: {} vs {} ({})",
                path.kind, path.left, path.right, path.reason
            )?;
        }
        for mismatch in &self.incompatible {
            writeln!(
                f,
                "incompatible {}: {} vs {} ({})",
                mismatch.field, mismatch.left, mismatch.right, mismatch.reason
            )?;
        }
        for unknown in &self.unknown {
            writeln!(
                f,
                "unknown {:?} {:?} ({:?}): {}",
                unknown.side, unknown.probe, unknown.reason, unknown.detail
            )?;
        }
        Ok(())
    }
}

/// Compares two resolved build plans using default bounded probe options.
pub fn compare(left: &Plan, right: &Plan) -> Report {
    compare_with(left, right, &Options::new())
}

/// Compares two resolved build plans using explicit bounded probe options.
pub fn compare_with(left: &Plan, right: &Plan, options: &Options) -> Report {
    let mut normalized_paths = Vec::new();
    let mut incompatible = Vec::new();
    let mut unknown = Vec::new();

    let left_toolchain = probe_toolchain(left, options);
    let right_toolchain = probe_toolchain(right, options);
    let left_host = left_toolchain.as_ref().ok().map(|tc| tc.host.as_str());
    let right_host = right_toolchain.as_ref().ok().map(|tc| tc.host.as_str());

    compare_paths(left, right, &mut normalized_paths, &mut incompatible);
    compare_plan_fields(
        left,
        right,
        left_host,
        right_host,
        &mut incompatible,
        &mut unknown,
    );
    compare_toolchains(
        left_toolchain,
        right_toolchain,
        &mut incompatible,
        &mut unknown,
    );
    compare_disks(left, right, options, &mut incompatible, &mut unknown);

    let compatibility = if !incompatible.is_empty() {
        Compatibility::Incompatible
    } else if !unknown.is_empty() {
        Compatibility::Unknown
    } else {
        Compatibility::Compatible
    };

    Report {
        compatibility,
        normalized_paths,
        incompatible,
        unknown,
    }
}

fn compare_paths(
    left: &Plan,
    right: &Plan,
    normalized_paths: &mut Vec<NormalizedPath>,
    incompatible: &mut Vec<Mismatch>,
) {
    if !same_path(left.workspace(), right.workspace()) {
        normalized_paths.push(NormalizedPath {
            kind: PathKind::WorkspaceRoot,
            left: "<workspace>".into(),
            right: "<workspace>".into(),
            reason: "distinct checkout roots are normalized to <workspace>".into(),
        });
    }

    let left_dir = path_label(left.directory(), left.workspace());
    let right_dir = path_label(right.directory(), right.workspace());
    if !same_path(left.directory(), right.directory()) && left_dir == right_dir {
        normalized_paths.push(NormalizedPath {
            kind: PathKind::WorkingDirectory,
            left: left_dir,
            right: right_dir,
            reason: "working directories match relative to each checkout root".into(),
        });
    }

    let left_manifest = path_label(left.manifest(), left.workspace());
    let right_manifest = path_label(right.manifest(), right.workspace());
    if !same_path(left.manifest(), right.manifest()) && left_manifest == right_manifest {
        normalized_paths.push(NormalizedPath {
            kind: PathKind::Manifest,
            left: left_manifest,
            right: right_manifest,
            reason: "manifest paths match relative to each checkout root".into(),
        });
    }

    let left_target = path_label(left.target_directory(), left.workspace());
    let right_target = path_label(right.target_directory(), right.workspace());
    if same_path(left.target_identity(), right.target_identity()) {
        if !same_path(left.target_directory(), right.target_directory())
            || left_target != right_target
        {
            normalized_paths.push(NormalizedPath {
                kind: PathKind::TargetRoot,
                left: left_target,
                right: right_target,
                reason: "target roots resolve to the same directory identity".into(),
            });
        }
    } else if left_target == right_target && left_target.starts_with("<workspace>") {
        normalized_paths.push(NormalizedPath {
            kind: PathKind::TargetRoot,
            left: left_target,
            right: right_target,
            reason: "checkout-local target roots match relative to each workspace".into(),
        });
    } else {
        incompatible.push(Mismatch {
            field: Field::TargetRoot,
            left: left_target,
            right: right_target,
            reason: "target roots point to different locations after normalization".into(),
        });
    }
}

fn compare_plan_fields(
    left: &Plan,
    right: &Plan,
    left_host: Option<&str>,
    right_host: Option<&str>,
    incompatible: &mut Vec<Mismatch>,
    unknown: &mut Vec<UnknownProbe>,
) {
    if left.mode() != right.mode() {
        incompatible.push(Mismatch {
            field: Field::Mode,
            left: mode_label(left.mode()).into(),
            right: mode_label(right.mode()).into(),
            reason: "Cargo subcommand modes differ".into(),
        });
    }

    if left.profile() != right.profile() {
        incompatible.push(Mismatch {
            field: Field::Profile,
            left: profile_label(left.profile()),
            right: profile_label(right.profile()),
            reason: "Cargo build profiles differ".into(),
        });
    }

    if left.features() != right.features() {
        incompatible.push(Mismatch {
            field: Field::Features,
            left: features_label(left.features()),
            right: features_label(right.features()),
            reason: "selected Cargo features differ".into(),
        });
    }

    let (left_settings, left_unknowns) = extract(left, left_host);
    let (right_settings, right_unknowns) = extract(right, right_host);

    for (reason, detail) in left_unknowns {
        unknown.push(UnknownProbe {
            side: Side::Left,
            probe: ProbeKind::Config,
            reason,
            detail,
        });
    }
    for (reason, detail) in right_unknowns {
        unknown.push(UnknownProbe {
            side: Side::Right,
            probe: ProbeKind::Config,
            reason,
            detail,
        });
    }

    if let (Some(left_targets), Some(right_targets)) = (
        &left_settings.target_triples,
        &right_settings.target_triples,
    ) && left_targets != right_targets
    {
        incompatible.push(Mismatch {
            field: Field::TargetTriple,
            left: targets_label(left_targets),
            right: targets_label(right_targets),
            reason: "selected target triples differ".into(),
        });
    }

    if let (Some(left_flags), Some(right_flags)) = (
        &left_settings.effective_rustflags,
        &right_settings.effective_rustflags,
    ) && left_flags != right_flags
    {
        let per_target = matches!(
            (left_flags, right_flags),
            (EffectiveRustflags::PerTarget(_), _) | (_, EffectiveRustflags::PerTarget(_))
        );
        incompatible.push(Mismatch {
            field: Field::Flags,
            left: effective_rustflags_summary(left_flags),
            right: effective_rustflags_summary(right_flags),
            reason: if per_target {
                "effective per-target rustflags differ"
            } else {
                "effective rustflags differ"
            }
            .into(),
        });
    }

    if left_settings.cargo_flags != right_settings.cargo_flags {
        incompatible.push(Mismatch {
            field: Field::Flags,
            left: flag_summary("cargo-args", &left_settings.cargo_flags),
            right: flag_summary("cargo-args", &right_settings.cargo_flags),
            reason: "effective Cargo flags differ".into(),
        });
    }

    if left_settings.rustc_wrapper != right_settings.rustc_wrapper
        || left_settings.rustc_workspace_wrapper != right_settings.rustc_workspace_wrapper
    {
        incompatible.push(Mismatch {
            field: Field::Wrappers,
            left: wrapper_label(
                left_settings.rustc_wrapper.as_deref(),
                left_settings.rustc_workspace_wrapper.as_deref(),
            ),
            right: wrapper_label(
                right_settings.rustc_wrapper.as_deref(),
                right_settings.rustc_workspace_wrapper.as_deref(),
            ),
            reason: "configured compiler wrappers differ".into(),
        });
    }
}

fn effective_rustflags_summary(flags: &EffectiveRustflags) -> String {
    match flags {
        EffectiveRustflags::Uniform(items) => flag_summary("rustflags", items),
        EffectiveRustflags::PerTarget(map) => target_rustflags_summary(map),
    }
}

fn compare_toolchains(
    left_probe: Result<ToolchainInfo, (UnknownReason, String)>,
    right_probe: Result<ToolchainInfo, (UnknownReason, String)>,
    incompatible: &mut Vec<Mismatch>,
    unknown: &mut Vec<UnknownProbe>,
) {
    if let Err((reason, detail)) = &left_probe {
        unknown.push(UnknownProbe {
            side: Side::Left,
            probe: ProbeKind::Toolchain,
            reason: *reason,
            detail: detail.clone(),
        });
    }
    if let Err((reason, detail)) = &right_probe {
        unknown.push(UnknownProbe {
            side: Side::Right,
            probe: ProbeKind::Toolchain,
            reason: *reason,
            detail: detail.clone(),
        });
    }

    if let (Ok(left_tc), Ok(right_tc)) = (left_probe, right_probe) {
        if left_tc.host != right_tc.host {
            incompatible.push(Mismatch {
                field: Field::Host,
                left: left_tc.host.clone(),
                right: right_tc.host.clone(),
                reason: "rustc host triples differ".into(),
            });
        }
        if left_tc.channel != right_tc.channel
            || left_tc.release != right_tc.release
            || left_tc.commit_hash != right_tc.commit_hash
        {
            incompatible.push(Mismatch {
                field: Field::Toolchain,
                left: left_tc.summary(),
                right: right_tc.summary(),
                reason: "resolved Rust toolchains differ".into(),
            });
        }
    }
}

fn compare_disks(
    left: &Plan,
    right: &Plan,
    options: &Options,
    incompatible: &mut Vec<Mismatch>,
    unknown: &mut Vec<UnknownProbe>,
) {
    let left_disk = probe_disk(left, options);
    let right_disk = probe_disk(right, options);

    if let Err((reason, detail)) = &left_disk {
        unknown.push(UnknownProbe {
            side: Side::Left,
            probe: ProbeKind::Disk,
            reason: *reason,
            detail: detail.clone(),
        });
    }
    if let Err((reason, detail)) = &right_disk {
        unknown.push(UnknownProbe {
            side: Side::Right,
            probe: ProbeKind::Disk,
            reason: *reason,
            detail: detail.clone(),
        });
    }

    let min_free = options.min_free_bytes();
    let left_low = left_disk
        .as_ref()
        .ok()
        .is_some_and(|info| info.free_bytes < min_free);
    let right_low = right_disk
        .as_ref()
        .ok()
        .is_some_and(|info| info.free_bytes < min_free);

    if left_low || right_low {
        let format_side = |res: &Result<disk::DiskInfo, (UnknownReason, String)>| match res {
            Ok(info) => format!("{} free", gib(info.free_bytes)),
            Err(_) => "unknown".into(),
        };
        incompatible.push(Mismatch {
            field: Field::Disk,
            left: format_side(&left_disk),
            right: format_side(&right_disk),
            reason: format!(
                "available disk space is below the {} minimum",
                gib(min_free)
            ),
        });
    }
}

fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Check => "check",
        Mode::Test => "test",
        Mode::Build => "build",
    }
}
