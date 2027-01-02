// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Synthetic Rust workspace corpus and frozen independent query set.
//!
//! Every expected declaration location is frozen statically and cross-checked
//! against Ruvek's revision-aware symbol index (`ruvek::project::symbols`, #47)
//! in the integration tests.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Category of a frozen navigation query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKind {
    /// Exact symbol identifier lookup (control requirement).
    ExactSymbol,
    /// Multi-term natural-language / intent navigation query.
    Intent,
}

impl QueryKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactSymbol => "exact",
            Self::Intent => "intent",
        }
    }
}

/// One frozen benchmark query with its independently expected declaration location.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrozenQuery {
    pub id: &'static str,
    pub kind: QueryKind,
    pub query: &'static str,
    pub expected_qualified_name: &'static str,
    pub expected_path: &'static str,
    pub expected_line: usize,
}

/// Frozen exact-name and intent queries for the clean synthetic `synth_nav` workspace.
pub const FROZEN_QUERIES: &[FrozenQuery] = &[
    // Exact-name control queries (must resolve to known declarations under both methods).
    FrozenQuery {
        id: "Q01-exact-manifest",
        kind: QueryKind::ExactSymbol,
        query: "parse_manifest_members",
        expected_qualified_name: "synth_nav::manifest::parse_manifest_members",
        expected_path: "src/manifest.rs",
        expected_line: 10,
    },
    FrozenQuery {
        id: "Q02-exact-revision",
        kind: QueryKind::ExactSymbol,
        query: "verify_revision_freshness",
        expected_qualified_name: "synth_nav::revision::verify_revision_freshness",
        expected_path: "src/revision.rs",
        expected_line: 10,
    },
    FrozenQuery {
        id: "Q03-exact-digest",
        kind: QueryKind::ExactSymbol,
        query: "compute_snapshot_digest",
        expected_qualified_name: "synth_nav::revision::compute_snapshot_digest",
        expected_path: "src/revision.rs",
        expected_line: 25,
    },
    FrozenQuery {
        id: "Q04-exact-external",
        kind: QueryKind::ExactSymbol,
        query: "reject_ambiguous_location",
        expected_qualified_name: "synth_nav::external::reject_ambiguous_location",
        expected_path: "src/external.rs",
        expected_line: 11,
    },
    FrozenQuery {
        id: "Q05-exact-normalize",
        kind: QueryKind::ExactSymbol,
        query: "normalize_module_path",
        expected_qualified_name: "synth_nav::manifest::normalize_module_path",
        expected_path: "src/manifest.rs",
        expected_line: 25,
    },
    FrozenQuery {
        id: "Q06-exact-cfg-filter",
        kind: QueryKind::ExactSymbol,
        query: "filter_active_symbols",
        expected_qualified_name: "synth_nav::search_ops::filter_active_symbols",
        expected_path: "src/search_ops.rs",
        expected_line: 10,
    },
    // Multi-term intent queries (user describes behavior rather than exact identifier).
    FrozenQuery {
        id: "Q07-intent-members",
        kind: QueryKind::Intent,
        query: "workspace package members cargo toml",
        expected_qualified_name: "synth_nav::manifest::parse_manifest_members",
        expected_path: "src/manifest.rs",
        expected_line: 10,
    },
    FrozenQuery {
        id: "Q08-intent-stale",
        kind: QueryKind::Intent,
        query: "detect stale snapshot fingerprint drift",
        expected_qualified_name: "synth_nav::revision::verify_revision_freshness",
        expected_path: "src/revision.rs",
        expected_line: 10,
    },
    FrozenQuery {
        id: "Q09-intent-digest",
        kind: QueryKind::Intent,
        query: "deterministic content hash snapshot",
        expected_qualified_name: "synth_nav::revision::compute_snapshot_digest",
        expected_path: "src/revision.rs",
        expected_line: 25,
    },
    FrozenQuery {
        id: "Q10-intent-ambiguous",
        kind: QueryKind::Intent,
        query: "ambiguous provider conflict location hint",
        expected_qualified_name: "synth_nav::external::reject_ambiguous_location",
        expected_path: "src/external.rs",
        expected_line: 11,
    },
    FrozenQuery {
        id: "Q11-intent-relpath",
        kind: QueryKind::Intent,
        query: "collapse dot segments relative module",
        expected_qualified_name: "synth_nav::manifest::normalize_module_path",
        expected_path: "src/manifest.rs",
        expected_line: 25,
    },
    FrozenQuery {
        id: "Q12-intent-inactive-cfg",
        kind: QueryKind::Intent,
        query: "exclude inactive conditional compilation items",
        expected_qualified_name: "synth_nav::search_ops::filter_active_symbols",
        expected_path: "src/search_ops.rs",
        expected_line: 10,
    },
];

const CARGO_TOML: &str = r#"[package]
name = "synth_nav"
version = "0.1.0"
edition = "2024"
"#;

const LIB_RS: &str = r#"//! Synthetic workspace fixture for local search evaluation.

pub mod external;
pub mod manifest;
pub mod revision;
pub mod search_ops;

/// Top-level facade combining manifest discovery and revision checks.
pub fn summarize_workspace(root: &str) -> String {
    let members = manifest::parse_manifest_members(root);
    let digest = revision::compute_snapshot_digest(&members);
    format!("members={} digest={digest}", members.len())
}
"#;

const MANIFEST_RS: &str = r#"//! Cargo manifest parsing and relative module path normalization.

/// Represents one discovered workspace package member.
pub struct PackageMember {
    pub name: String,
    pub path: String,
}

/// Parses workspace package members from a Cargo.toml table.
pub fn parse_manifest_members(cargo_toml: &str) -> Vec<String> {
    let mut members = Vec::new();
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("member=") {
            members.push(rest.to_owned());
        }
    }
    members
}

/// Normalizes a relative Rust module path by collapsing dot segments.
///
/// Rejects parent traversal segments to keep module resolution inside
/// the workspace boundary.
pub fn normalize_module_path(raw: &str) -> Option<String> {
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts.join("/"))
}
"#;

const REVISION_RS_CLEAN: &str = r#"//! Snapshot revision fingerprints and staleness detection.

/// Describes a mismatch between a cached snapshot and current sources.
pub struct RevisionDrift {
    pub expected: String,
    pub observed: String,
}

/// Detects stale snapshot fingerprint drift against live workspace bytes.
pub fn verify_revision_freshness(
    snapshot_fingerprint: &str,
    current_fingerprint: &str,
) -> Result<(), RevisionDrift> {
    if snapshot_fingerprint == current_fingerprint {
        Ok(())
    } else {
        Err(RevisionDrift {
            expected: snapshot_fingerprint.to_owned(),
            observed: current_fingerprint.to_owned(),
        })
    }
}

/// Computes a deterministic content hash for a snapshot file list.
pub fn compute_snapshot_digest(entries: &[String]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for entry in entries {
        for byte in entry.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}
"#;

/// Single-factor mutation: removes `compute_snapshot_digest` from `src/revision.rs`.
const REVISION_RS_REMOVED_DIGEST: &str = r#"//! Snapshot revision fingerprints and staleness detection.

/// Describes a mismatch between a cached snapshot and current sources.
pub struct RevisionDrift {
    pub expected: String,
    pub observed: String,
}

/// Detects stale snapshot fingerprint drift against live workspace bytes.
pub fn verify_revision_freshness(
    snapshot_fingerprint: &str,
    current_fingerprint: &str,
) -> Result<(), RevisionDrift> {
    if snapshot_fingerprint == current_fingerprint {
        Ok(())
    } else {
        Err(RevisionDrift {
            expected: snapshot_fingerprint.to_owned(),
            observed: current_fingerprint.to_owned(),
        })
    }
}
"#;

/// Single-factor mutation: inserts 3 doc lines before `verify_revision_freshness`
/// so `verify_revision_freshness` shifts from line 10 to 13 and
/// `compute_snapshot_digest` shifts from line 25 to 28.
const REVISION_RS_EDITED_FRESHNESS: &str = r#"//! Snapshot revision fingerprints and staleness detection.

/// Describes a mismatch between a cached snapshot and current sources.
pub struct RevisionDrift {
    pub expected: String,
    pub observed: String,
}

/// Detects stale snapshot fingerprint drift against live workspace bytes.
///
/// Edited in single-factor regression scenario to shift the declaration line
/// and confirm index update cost and zero stale line numbers.
pub fn verify_revision_freshness(
    snapshot_fingerprint: &str,
    current_fingerprint: &str,
) -> Result<(), RevisionDrift> {
    if snapshot_fingerprint == current_fingerprint {
        Ok(())
    } else {
        Err(RevisionDrift {
            expected: snapshot_fingerprint.to_owned(),
            observed: current_fingerprint.to_owned(),
        })
    }
}

/// Computes a deterministic content hash for a snapshot file list.
pub fn compute_snapshot_digest(entries: &[String]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for entry in entries {
        for byte in entry.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}
"#;

const EXTERNAL_RS: &str = r#"//! Validation of supplementary external provider records.

/// Reason why an external provider record was rejected.
pub enum ExternalRejection {
    AmbiguousLocation,
    MissingInSource,
}

/// Rejects an ambiguous provider record when multiple locations conflict
/// without a disambiguating location hint.
pub fn reject_ambiguous_location(match_count: usize, has_hint: bool) -> Result<(), ExternalRejection> {
    if match_count == 0 {
        Err(ExternalRejection::MissingInSource)
    } else if match_count > 1 && !has_hint {
        Err(ExternalRejection::AmbiguousLocation)
    } else {
        Ok(())
    }
}
"#;

const SEARCH_OPS_RS: &str = r#"//! Filtering and ranking helpers over discovered declarations.

/// Minimal symbol descriptor for synthetic search scenarios.
pub struct NavEntry {
    pub name: String,
    pub active: bool,
}

/// Excludes inactive conditional compilation items from search results.
pub fn filter_active_symbols(entries: &[NavEntry], include_inactive: bool) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| include_inactive || entry.active)
        .map(|entry| entry.name.clone())
        .collect()
}

/// Formats a compact path-and-line citation for a navigation hit.
pub fn format_hit_location(path: &str, line: usize) -> String {
    format!("{path}:{line}")
}
"#;

/// RAII temporary directory guard for disposable synthetic workspaces and index dirs.
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub fn new(prefix: &str) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = fs::canonicalize(std::env::temp_dir())?;
        let pid = std::process::id();
        for attempt in 0..64u64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("ruvek-search-{prefix}-{pid}-{seq}-r{attempt}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique temporary directory",
        ))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Disposable synthetic Rust workspace (`synth_nav`) with single-factor mutations.
pub struct SyntheticWorkspace {
    _root_guard: TempDirGuard,
    root: PathBuf,
    _index_guard: TempDirGuard,
    index_dir: PathBuf,
}

impl SyntheticWorkspace {
    /// Creates a fresh clean `synth_nav` workspace and a separate disposable index directory.
    pub fn create_clean(label: &str) -> io::Result<Self> {
        let root_guard = TempDirGuard::new(label)?;
        let root = root_guard.path().to_path_buf();
        let index_guard = TempDirGuard::new(&format!("{label}-idx"))?;
        let index_dir = index_guard.path().to_path_buf();
        let ws = Self {
            _root_guard: root_guard,
            root,
            _index_guard: index_guard,
            index_dir,
        };
        ws.restore_clean()?;
        Ok(ws)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn index_file(&self) -> PathBuf {
        self.index_dir.join("local-ranked-index.tsv")
    }

    /// Writes the exact clean baseline snapshot to disk.
    pub fn restore_clean(&self) -> io::Result<()> {
        let src = self.root.join("src");
        fs::create_dir_all(&src)?;
        fs::write(self.root.join("Cargo.toml"), CARGO_TOML)?;
        fs::write(src.join("lib.rs"), LIB_RS)?;
        fs::write(src.join("manifest.rs"), MANIFEST_RS)?;
        fs::write(src.join("revision.rs"), REVISION_RS_CLEAN)?;
        fs::write(src.join("external.rs"), EXTERNAL_RS)?;
        fs::write(src.join("search_ops.rs"), SEARCH_OPS_RS)?;
        Ok(())
    }

    /// Single-factor negative mutation from clean baseline: removes `compute_snapshot_digest`
    /// from `src/revision.rs` and updates `src/lib.rs` so the crate still parses cleanly.
    pub fn remove_compute_snapshot_digest(&self) -> io::Result<()> {
        self.restore_clean()?;
        let src = self.root.join("src");
        fs::write(src.join("revision.rs"), REVISION_RS_REMOVED_DIGEST)?;
        let lib_without_digest = r#"//! Synthetic workspace fixture for local search evaluation.

pub mod external;
pub mod manifest;
pub mod revision;
pub mod search_ops;

/// Top-level facade combining manifest discovery and revision checks.
pub fn summarize_workspace(root: &str) -> String {
    let members = manifest::parse_manifest_members(root);
    format!("members={}", members.len())
}
"#;
        fs::write(src.join("lib.rs"), lib_without_digest)?;
        Ok(())
    }

    /// Single-factor edit mutation from clean baseline: adds 3 doc lines above
    /// `verify_revision_freshness` in `src/revision.rs`, shifting its declaration line
    /// from 10 to 13 and `compute_snapshot_digest` from 25 to 28.
    pub fn edit_verify_revision_freshness(&self) -> io::Result<()> {
        self.restore_clean()?;
        let src = self.root.join("src");
        fs::write(src.join("revision.rs"), REVISION_RS_EDITED_FRESHNESS)?;
        Ok(())
    }
}

/// Returns the expected declaration line for `query` after
/// [`SyntheticWorkspace::edit_verify_revision_freshness`].
#[must_use]
pub fn expected_line_after_edit(query: &FrozenQuery) -> usize {
    match query.expected_qualified_name {
        "synth_nav::revision::verify_revision_freshness" => 13,
        "synth_nav::revision::compute_snapshot_digest" => 28,
        _ => query.expected_line,
    }
}
