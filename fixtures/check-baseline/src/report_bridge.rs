// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compatibility bridge between Ruvek's versioned check report (schema v1)
//! and occurrence-level baseline comparison against a trusted Git base.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::baseline::{BaseSnapshot, Baseline, BaselineStore};
use crate::new_since::{BaseLayout, Comparison, FindingStatus, ScannedTree};
use crate::{Finding, FindingScope, Host, Location, RuleAliases};

/// Schema version aligned with the versioned check report contract.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Overall decision outcome aligned with `CheckOutcome` in report schema v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportOutcome {
    Passed,
    Violation,
    Incomplete,
}

impl ReportOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Violation => "violation",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Error category aligned with `CheckErrorKind` in report schema v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReportErrorKind {
    Discovery,
    Read,
    Parse,
    Empty,
}

impl ReportErrorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Read => "read",
            Self::Parse => "parse",
            Self::Empty => "empty",
        }
    }
}

/// Source position aligned with schema v1 (`line`, `column`, `byte_start`, `byte_end`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReportPosition {
    pub line: usize,
    pub column: usize,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Diagnostic location aligned with schema v1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReportLocation {
    pub path: PathBuf,
    pub position: Option<ReportPosition>,
}

/// Source excerpt aligned with schema v1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReportExcerpt {
    pub text: String,
    pub column: usize,
    pub truncated: bool,
}

/// One diagnostic record aligned with `CheckDiagnostic` in schema v1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReportDiagnostic {
    pub id: String,
    pub rule: String,
    pub message: String,
    pub action: String,
    pub error_category: Option<ReportErrorKind>,
    pub location: ReportLocation,
    pub excerpt: Option<ReportExcerpt>,
}

impl ReportDiagnostic {
    #[must_use]
    pub const fn is_violation(&self) -> bool {
        self.error_category.is_none()
    }

    #[must_use]
    pub fn to_finding(&self) -> Finding {
        let (line, column) = self
            .location
            .position
            .as_ref()
            .map_or((1, 1), |pos| (pos.line as u32, pos.column as u32));
        Finding::from_parts(
            self.rule.clone(),
            Location::new(self.location.path.clone(), line, column),
            self.message.clone(),
            FindingScope::Located,
        )
    }
}

/// File-level scan coverage aligned with schema v1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportCoverage {
    pub selected: usize,
    pub examined: usize,
    pub read_errors: usize,
    pub parse_errors: usize,
    pub discovery_errors: usize,
}

/// Immutable report snapshot aligned with `CheckReport` schema v1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportSnapshot {
    pub schema_version: u32,
    pub scope: String,
    pub revision: Option<String>,
    pub coverage: ReportCoverage,
    pub diagnostics: Vec<ReportDiagnostic>,
}

impl ReportSnapshot {
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.diagnostics.iter().all(ReportDiagnostic::is_violation)
            && self.coverage.read_errors == 0
            && self.coverage.parse_errors == 0
            && self.coverage.discovery_errors == 0
    }

    #[must_use]
    pub fn violations(&self) -> Vec<Finding> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.is_violation())
            .map(ReportDiagnostic::to_finding)
            .collect()
    }
}

/// Policy loaded exclusively from the immutable protected base revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedBasePolicy {
    pub base_revision: String,
    pub required_rules: BTreeSet<String>,
    pub allow_head_weakening: bool,
}

impl ProtectedBasePolicy {
    #[must_use]
    pub fn strict(base_revision: impl Into<String>, required_rules: &[&str]) -> Self {
        Self {
            base_revision: base_revision.into(),
            required_rules: required_rules
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect(),
            allow_head_weakening: false,
        }
    }

    /// Detects whether a head-proposed policy drops any rule required by the protected base.
    #[must_use]
    pub fn weakened_rules(&self, head_rules: &BTreeSet<String>) -> Vec<String> {
        if self.allow_head_weakening {
            return Vec::new();
        }
        self.required_rules
            .difference(head_rules)
            .cloned()
            .collect()
    }
}

/// Reason why occurrence comparison could not achieve complete coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageGap {
    MissingBaseRevision,
    IncompleteBaseScan,
    IncompleteHeadScan,
    AmbiguousPathMapping {
        base_paths: Vec<PathBuf>,
        head_path: PathBuf,
    },
    AmbiguousCandidateOrigins {
        base_paths: Vec<PathBuf>,
        head_path: PathBuf,
    },
    UnresolvedBasePolicy(String),
}

/// Detects ambiguous rename mappings where multiple distinct base paths map to
/// the same head path.
#[must_use]
pub fn detect_ambiguous_renames(renames: &BTreeMap<PathBuf, PathBuf>) -> Vec<CoverageGap> {
    let mut by_target: BTreeMap<&Path, Vec<PathBuf>> = BTreeMap::new();
    for (base_path, head_path) in renames {
        by_target
            .entry(head_path.as_path())
            .or_default()
            .push(base_path.clone());
    }
    by_target
        .into_iter()
        .filter_map(|(head_path, mut base_paths)| {
            if base_paths.len() > 1 {
                base_paths.sort();
                Some(CoverageGap::AmbiguousPathMapping {
                    base_paths,
                    head_path: head_path.to_path_buf(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// Uses both immutable tree snapshots (`base_files` and `head_files`, mapping
/// relative paths to raw bytes) to detect when a Git rename target has multiple
/// disappeared base-file candidates with identical content.
///
/// An arbitrary Git rename tie-break (`R100` + `D`) is rejected as proof of
/// correspondence and reported as `CoverageGap::AmbiguousCandidateOrigins`.
#[must_use]
pub fn detect_ambiguous_candidate_origins(
    base_files: &BTreeMap<PathBuf, Vec<u8>>,
    head_files: &BTreeMap<PathBuf, Vec<u8>>,
    renames: &BTreeMap<PathBuf, PathBuf>,
) -> Vec<CoverageGap> {
    let mut gaps = Vec::new();
    for (reported_base, head_path) in renames {
        let Some(origin_bytes) = base_files.get(reported_base) else {
            continue;
        };
        let head_bytes = head_files.get(head_path);
        let mut candidates: Vec<PathBuf> = base_files
            .iter()
            .filter(|(base_path, bytes)| {
                !head_files.contains_key(*base_path)
                    && (*bytes == origin_bytes || head_bytes.is_some_and(|hb| *bytes == hb))
            })
            .map(|(base_path, _)| base_path.clone())
            .collect();
        if candidates.len() > 1 {
            candidates.sort();
            gaps.push(CoverageGap::AmbiguousCandidateOrigins {
                base_paths: candidates,
                head_path: head_path.clone(),
            });
        }
    }
    gaps
}

/// Reads regular files under `root` (excluding `.git` and `target`) into an
/// immutable path-to-bytes snapshot map for two-snapshot origin verification.
pub fn snapshot_files(root: &Path, host: &Host) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        let Ok(entries) = host.read_dir(root.join(&rel_dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name == ".git" || name == "target" {
                continue;
            }
            let rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                stack.push(rel);
            } else if kind.is_file()
                && let Ok(bytes) = std::fs::read(root.join(&rel))
            {
                files.insert(rel, bytes);
            }
        }
    }
    files
}

/// Result of comparing head against a protected Git base while preserving existing debt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineDecisionReport {
    pub schema_version: u32,
    pub base_revision: Option<String>,
    pub head_revision: Option<String>,
    pub outcome: ReportOutcome,
    pub complete: bool,
    pub existing_debt: Vec<Finding>,
    pub introduced: Vec<Finding>,
    pub fixed_count: usize,
    pub integrity_violations: Vec<Finding>,
    pub weakened_policy_rules: Vec<String>,
    pub coverage_gaps: Vec<CoverageGap>,
}

/// Evaluates head findings against an immutable base report and protected base policy.
///
/// - Existing debt is preserved in `existing_debt` without blocking.
/// - Newly introduced occurrences go into `introduced` and block (`Violation`).
/// - Head-only baseline tampering (`BaseSnapshot::integrity`) or policy weakening
///   blocks (`Violation`) without erasing existing debt.
/// - Missing base, incomplete scans, ambiguous path mappings, or ambiguous
///   duplicate-content candidate origins across the two snapshots force `Incomplete`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn evaluate_against_base<S: BaselineStore>(
    policy: &ProtectedBasePolicy,
    head_policy_rules: &BTreeSet<String>,
    layout: &BaseLayout,
    base_root: &Path,
    base_report: Option<&ReportSnapshot>,
    head_root: &Path,
    head_report: &ReportSnapshot,
    base_baseline: Option<&BaseSnapshot>,
    head_baseline: Option<&Baseline<S>>,
    aliases: &RuleAliases,
    host: Host,
) -> BaselineDecisionReport {
    let mut coverage_gaps = detect_ambiguous_renames(layout.renames());
    if base_report.is_some() && !layout.renames().is_empty() {
        let base_files = snapshot_files(base_root, &host);
        let head_files = snapshot_files(head_root, &host);
        coverage_gaps.extend(detect_ambiguous_candidate_origins(
            &base_files,
            &head_files,
            layout.renames(),
        ));
    }
    let weakened_policy_rules = policy.weakened_rules(head_policy_rules);

    if !head_report.is_complete() {
        coverage_gaps.push(CoverageGap::IncompleteHeadScan);
    }

    let mut integrity_violations = Vec::new();
    if let (Some(base_snap), Some(current_baseline)) = (base_baseline, head_baseline) {
        match base_snap.integrity(current_baseline) {
            Ok(violations) => integrity_violations.extend(violations),
            Err(error) => coverage_gaps.push(CoverageGap::UnresolvedBasePolicy(error.to_string())),
        }
    }

    let Some(base_report) = base_report else {
        coverage_gaps.push(CoverageGap::MissingBaseRevision);
        return BaselineDecisionReport {
            schema_version: REPORT_SCHEMA_VERSION,
            base_revision: None,
            head_revision: head_report.revision.clone(),
            outcome: ReportOutcome::Incomplete,
            complete: false,
            existing_debt: Vec::new(),
            introduced: head_report.violations(),
            fixed_count: 0,
            integrity_violations,
            weakened_policy_rules,
            coverage_gaps,
        };
    };

    if !base_report.is_complete() {
        coverage_gaps.push(CoverageGap::IncompleteBaseScan);
    }

    // Filter both sides through the protected base policy (never weakened by head).
    let base_findings: Vec<Finding> = base_report
        .violations()
        .into_iter()
        .filter(|finding| policy.required_rules.contains(finding.rule_id()))
        .collect();
    let head_findings: Vec<Finding> = head_report
        .violations()
        .into_iter()
        .filter(|finding| policy.required_rules.contains(finding.rule_id()))
        .collect();

    let comparison = Comparison::between(
        layout,
        ScannedTree::new(base_root, base_findings),
        ScannedTree::new(head_root, head_findings),
        aliases,
        host,
    );

    let mut existing_debt = Vec::new();
    let mut introduced = Vec::new();
    for (finding, status) in comparison.findings() {
        match status {
            FindingStatus::Existing => existing_debt.push(finding.clone()),
            FindingStatus::New => introduced.push(finding.clone()),
        }
    }

    let complete = coverage_gaps.is_empty();
    let outcome = if !complete {
        ReportOutcome::Incomplete
    } else if !introduced.is_empty()
        || !integrity_violations.is_empty()
        || !weakened_policy_rules.is_empty()
    {
        ReportOutcome::Violation
    } else {
        ReportOutcome::Passed
    };

    BaselineDecisionReport {
        schema_version: REPORT_SCHEMA_VERSION,
        base_revision: base_report
            .revision
            .clone()
            .or_else(|| Some(layout.commit().to_owned())),
        head_revision: head_report.revision.clone(),
        outcome,
        complete,
        existing_debt,
        introduced,
        fixed_count: comparison.fixed_count(),
        integrity_violations,
        weakened_policy_rules,
        coverage_gaps,
    }
}
