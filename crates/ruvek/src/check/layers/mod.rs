// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Check declared Rust module layer direction, aliases, re-exports, cycles, and exact exceptions.
//!
//! # Snapshot Purity and Cache Verification
//!
//! When invoked through [`evaluate_effective_snapshot`], [`evaluate_snapshot`], or
//! [`check_captured_files`], this rule analyzes **only** the immutable in-memory bytes captured
//! inside [`CapturedFiles`] and performs no external filesystem reads (no disk re-reads or symlink
//! probes).
//!
//! Complete outcomes (`Passed` or `Violation`) return a verified [`RuleEvaluation`] eligible for
//! [`super::profiles::PlanCache`] reuse **only** when the full effective [`LayerPolicy`] (layers,
//! prefixes, allowed edges, exceptions, and required modules) is bound into the resolved
//! [`EffectiveRule`] settings tracked by `PlanCache`. If an out-of-band [`LayerPolicy`] is passed
//! to [`evaluate_snapshot`] without matching the resolved [`EffectiveRule`], or if a caller falls
//! back to external filesystem reads (such as [`check`] for symlink verification), the evaluation
//! is marked [`RuleEvaluation::unverified`] so `PlanCache` refuses to reuse stale results.

use std::path::{Path, PathBuf};
use std::{fs, io};

mod escape;
mod graph;
mod policy;
#[cfg(test)]
mod tests;
mod uses;

pub use policy::{
    EXCEPTIONS_SETTING_KEY, LAYERS_SETTING_KEY, LayerException, LayerPolicy, LayerRule,
    REQUIRED_MODULES_SETTING_KEY,
};

use super::profiles::{
    CapturedFiles, DuplicateRuleError, EffectivePlan, EffectiveRule, InvocationOverrides,
    ProjectProfile, ResolutionError, RuleDescriptor, RuleEvaluation, RuleExamples, RuleModule,
    RuleRegistry, RuleSnapshot, RuleState, TEST_CONDITIONAL_ASSERTION_ID, resolve,
};
use super::report::Snapshot;
use super::sources::{self, DiscoveredFile};
use super::{
    CheckErrorKind, CheckReport, check_assertion_file, failed_parse_prefix, original_bytes,
};
use graph::ParsedFile;

/// Stable rule identifier registered with [`RuleRegistry`].
pub const RULE_ID: &str = "arch-layer-direction";

const LAYER_OPTIONAL_SETTINGS: &[&str] = &[
    LAYERS_SETTING_KEY,
    EXCEPTIONS_SETTING_KEY,
    REQUIRED_MODULES_SETTING_KEY,
];

/// Admission metadata for [`RULE_ID`].
///
/// The rule defaults to [`RuleState::Off`] until a consumer supplies a [`LayerPolicy`] (via
/// `[rules.arch-layer-direction]` settings or the SDK) and enables it via profile or invocation
/// overrides.
pub const RULE_DESCRIPTOR: RuleDescriptor = RuleDescriptor::new(
    RULE_ID,
    "Keep Rust module dependencies within declared layer boundaries.",
    "Every production dependency edge between layered modules must follow the declared layer direction or match an exact scoped exception.",
    "Local Rust modules, aliases, and re-exports under the scan root; excludes #[cfg(test)] items, external crates, macro-generated module semantics, .git, target, fixtures, testdata, test-data, and symbolic links outside the scan root.",
    RuleExamples {
        violating: "mod domain { use crate::facade::Db; } mod facade { pub use crate::infra::Db; } mod infra { pub struct Db; }",
        preserving: "mod domain { pub struct Order; } mod infra { use crate::domain::Order; }",
    },
    RuleState::Off,
    RuleState::Off,
)
.with_optional_settings(LAYER_OPTIONAL_SETTINGS);

/// [`RuleModule`] adapter registering [`RULE_DESCRIPTOR`] into a [`RuleRegistry`].
#[derive(Clone, Copy, Debug, Default)]
pub struct LayersRuleModule;

impl RuleModule for LayersRuleModule {
    fn register(&self, registry: &mut RuleRegistry) -> Result<(), DuplicateRuleError> {
        register(registry)
    }
}

/// Register [`RULE_DESCRIPTOR`] into a [`RuleRegistry`].
///
/// # Errors
/// Returns [`DuplicateRuleError`] if [`RULE_ID`] is already registered.
pub fn register(registry: &mut RuleRegistry) -> Result<(), DuplicateRuleError> {
    registry.register(RULE_DESCRIPTOR)
}

/// Evaluate [`RULE_ID`] directly over the immutable bytes captured in `snapshot`, deriving the
/// effective [`LayerPolicy`] from `rule` settings.
///
/// Analysis reads only the captured bytes inside [`CapturedFiles`] via [`check_captured_files`]
/// and never touches the filesystem. Because [`super::profiles::PlanCache`] checks cached per-rule
/// outcomes before invoking a caller's closure (and therefore cannot prove that a subsequent
/// closure will not substitute a different policy on the same snapshot), the returned
/// [`RuleEvaluation`] is marked [`RuleEvaluation::unverified`] so `PlanCache` preserves plan
/// caching while refusing unverified outcome reuse.
#[must_use]
pub fn evaluate_effective_snapshot(
    rule: &EffectiveRule,
    snapshot: &RuleSnapshot<'_>,
) -> Option<(CheckReport, RuleEvaluation)> {
    let policy = match LayerPolicy::from_effective_rule(rule) {
        Ok(policy) => policy,
        Err(error) => {
            let mut report = CheckReport::for_rule(RULE_ID);
            report.record_for_rule(
                RULE_ID,
                Path::new("."),
                None,
                Some(CheckErrorKind::Discovery),
                error,
            );
            let outcome = report.outcome();
            return Some((report, RuleEvaluation::unverified(outcome)));
        }
    };
    evaluate_snapshot(rule, snapshot, &policy)
}

/// Evaluate [`RULE_ID`] directly over the immutable bytes captured in `snapshot` using `policy`.
///
/// Analysis reads only the captured bytes inside [`CapturedFiles`] via [`check_captured_files`]
/// and never touches the filesystem. Returns `None` if `snapshot` is not bound to [`RULE_ID`] or
/// does not contain a captured file set.
///
/// Because [`super::profiles::PlanCache`] checks cached per-rule outcomes before invoking a
/// caller's closure, outcome reuse is disabled by returning [`RuleEvaluation::unverified`] so a
/// different `policy` (for example after removing an exception) on the same cache, profile, and
/// snapshot can never reuse a stale `Passed` result.
#[must_use]
pub fn evaluate_snapshot(
    _rule: &EffectiveRule,
    snapshot: &RuleSnapshot<'_>,
    policy: &LayerPolicy,
) -> Option<(CheckReport, RuleEvaluation)> {
    let mut captured_report = None;
    let evaluation = snapshot.evaluate_files(|files| {
        let report = check_captured_files(files, policy);
        let outcome = report.outcome();
        captured_report = Some(report);
        outcome
    })?;
    let report = captured_report?;
    Some((report, RuleEvaluation::unverified(evaluation.outcome())))
}

/// Analyze immutable in-memory [`CapturedFiles`] against a consumer-supplied [`LayerPolicy`].
///
/// This function reads only the captured bytes in `files` and performs no filesystem access.
/// Non-UTF-8 `.rs` files are reported as [`CheckErrorKind::Read`] (`Incomplete`).
#[must_use]
pub fn check_captured_files(files: &CapturedFiles, policy: &LayerPolicy) -> CheckReport {
    let mut report = CheckReport::for_rule(RULE_ID);
    if let Err(error) = policy.validate() {
        report.record_for_rule(
            RULE_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Discovery),
            error,
        );
        return report;
    }

    let rust_entries: Vec<(&Path, &[u8])> = files
        .iter()
        .filter(|(path, _)| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    if rust_entries.is_empty() {
        report.record_for_rule(
            RULE_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Empty),
            "no Rust source files were selected",
        );
        return report;
    }

    let mut parsed = Vec::with_capacity(rust_entries.len());
    for (path, bytes) in rust_entries {
        let Ok(text) = std::str::from_utf8(bytes) else {
            report.record_for_rule(
                RULE_ID,
                path,
                None,
                Some(CheckErrorKind::Read),
                "captured source file is not valid UTF-8",
            );
            continue;
        };
        let snapshot = Snapshot::new(text);
        let without_bom = text.strip_prefix('\u{feff}').unwrap_or(text);
        let bom_len = text.len() - without_bom.len();
        match syn::parse_file(text) {
            Ok(ast) => {
                report.examined_file();
                let prefix = bom_len + ast.shebang.as_ref().map_or(0, String::len);
                parsed.push(ParsedFile {
                    path: path.to_path_buf(),
                    root: None,
                    root_relative: path.to_path_buf(),
                    text: text.to_owned(),
                    prefix,
                    ast,
                });
            }
            Err(error) => {
                let source = failed_parse_prefix(without_bom).map(|shebang_len| {
                    (
                        &snapshot,
                        original_bytes(error.span(), bom_len + shebang_len),
                    )
                });
                report.record_for_rule(
                    RULE_ID,
                    path,
                    source,
                    Some(CheckErrorKind::Parse),
                    error.to_string(),
                );
            }
        }
    }

    graph::analyze(&[], &parsed, policy, &mut report);
    report.sort_diagnostics();
    report
}

/// Resolve the profile against `registry` before source discovery and execute only blocking rules
/// in a single source discovery and parse pass via the shared discovery engine.
///
/// When `policy` is `None` and [`RULE_ID`] is blocking, the effective [`LayerPolicy`] is derived
/// from the resolved rule settings on `plan`. If the layer policy is missing or invalid, returns
/// an `Incomplete` report immediately without discovering or reading any source files.
///
/// When no supported rule is blocking, returns `Ok((plan, None))` without discovering or reading
/// any files.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) before any directory discovery or file read.
pub fn check_with_profile(
    root: &Path,
    registry: &RuleRegistry,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
    policy: Option<&LayerPolicy>,
) -> Result<(EffectivePlan, Option<CheckReport>), ResolutionError> {
    let plan = resolve(registry, project, invocation)?;
    let run_assertions = plan
        .rule(TEST_CONDITIONAL_ASSERTION_ID)
        .is_some_and(EffectiveRule::is_blocking);
    let layer_rule = plan.rule(RULE_ID).filter(|rule| rule.is_blocking());
    if !run_assertions && layer_rule.is_none() {
        return Ok((plan, None));
    }

    let resolved_policy = if let Some(rule) = layer_rule {
        match policy {
            Some(explicit) => match explicit.validate() {
                Ok(()) => Some(explicit.clone()),
                Err(error) => {
                    let mut report = CheckReport::for_rule(RULE_ID);
                    report.record_for_rule(
                        RULE_ID,
                        Path::new("."),
                        None,
                        Some(CheckErrorKind::Discovery),
                        error,
                    );
                    let report = report.with_policy(plan.policy_summary());
                    return Ok((plan, Some(report)));
                }
            },
            None => match LayerPolicy::from_effective_rule(rule) {
                Ok(parsed) => Some(parsed),
                Err(error) => {
                    let mut report = CheckReport::for_rule(RULE_ID);
                    report.record_for_rule(
                        RULE_ID,
                        Path::new("."),
                        None,
                        Some(CheckErrorKind::Discovery),
                        error,
                    );
                    let report = report.with_policy(plan.policy_summary());
                    return Ok((plan, Some(report)));
                }
            },
        }
    } else {
        None
    };

    let report = run_single_pass(root, run_assertions, resolved_policy.as_ref())
        .with_policy(plan.policy_summary());
    Ok((plan, Some(report)))
}

pub(in crate::check) fn run_single_pass(
    root: &Path,
    run_assertions: bool,
    layer_policy: Option<&LayerPolicy>,
) -> CheckReport {
    let root: PathBuf = root.components().collect();
    let default_rule = if run_assertions {
        TEST_CONDITIONAL_ASSERTION_ID
    } else {
        RULE_ID
    };
    let mut report = CheckReport::for_rule(default_rule);
    let discovery = sources::discover_single_root(&root, &mut report);
    let root_slice = [root];
    let parsed = parse_discovered_files(
        discovery.files,
        &discovery.canonical_roots,
        &root_slice,
        &mut report,
        default_rule,
        run_assertions,
        layer_policy.is_some(),
        |path| fs::read_to_string(path),
        syn::parse_file,
    );
    if let Some(policy) = layer_policy {
        let roots = if discovery.canonical_roots.is_empty() {
            root_slice.as_slice()
        } else {
            discovery.canonical_roots.as_slice()
        };
        graph::analyze(roots, &parsed, policy, &mut report);
    }
    report.sort_diagnostics();
    report
}

pub(in crate::check) fn run_roots_single_pass(
    roots: &[PathBuf],
    run_assertions: bool,
    layer_policy: Option<&LayerPolicy>,
) -> CheckReport {
    let roots: Vec<PathBuf> = roots
        .iter()
        .map(|root| root.components().collect())
        .collect();
    let default_rule = if run_assertions {
        TEST_CONDITIONAL_ASSERTION_ID
    } else {
        RULE_ID
    };
    let mut report = CheckReport::for_rule(default_rule);
    let discovery = sources::discover_roots(&roots, &mut report);
    let parsed = parse_discovered_files(
        discovery.files,
        &discovery.canonical_roots,
        &roots,
        &mut report,
        default_rule,
        run_assertions,
        layer_policy.is_some(),
        |path| fs::read_to_string(path),
        syn::parse_file,
    );
    if let Some(policy) = layer_policy {
        let active_roots = if discovery.canonical_roots.is_empty() {
            roots.as_slice()
        } else {
            discovery.canonical_roots.as_slice()
        };
        graph::analyze(active_roots, &parsed, policy, &mut report);
    }
    report.sort_diagnostics();
    report
}

/// Scan a directory against a consumer-supplied layer policy using the shared discovery engine.
#[must_use]
pub fn check(root: &Path, policy: &LayerPolicy) -> CheckReport {
    let mut report = CheckReport::for_rule(RULE_ID);
    if let Err(error) = policy.validate() {
        report.record_for_rule(
            RULE_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Discovery),
            error,
        );
        return report;
    }

    run_single_pass(root, false, Some(policy))
}

/// Analyze pre-loaded relative Rust sources against a consumer-supplied layer policy.
#[must_use]
pub fn check_sources(sources: &[(PathBuf, String)], policy: &LayerPolicy) -> CheckReport {
    let mut report = CheckReport::for_rule(RULE_ID);
    if let Err(error) = policy.validate() {
        report.record_for_rule(
            RULE_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Discovery),
            error,
        );
        return report;
    }
    if sources.is_empty() {
        report.record_for_rule(
            RULE_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Empty),
            "no Rust source files were selected",
        );
        return report;
    }

    let mut ordered: Vec<(PathBuf, &str)> = sources
        .iter()
        .map(|(path, text)| (path.clone(), text.as_str()))
        .collect();
    ordered.sort_by(|left, right| left.0.cmp(&right.0));

    let mut parsed = Vec::with_capacity(ordered.len());
    for (path, text) in ordered {
        let snapshot = Snapshot::new(text);
        let without_bom = text.strip_prefix('\u{feff}').unwrap_or(text);
        let bom_len = text.len() - without_bom.len();
        match syn::parse_file(text) {
            Ok(ast) => {
                report.examined_file();
                let prefix = bom_len + ast.shebang.as_ref().map_or(0, String::len);
                parsed.push(ParsedFile {
                    path: path.clone(),
                    root: None,
                    root_relative: path,
                    text: text.to_owned(),
                    prefix,
                    ast,
                });
            }
            Err(error) => {
                let source = failed_parse_prefix(without_bom).map(|shebang_len| {
                    (
                        &snapshot,
                        original_bytes(error.span(), bom_len + shebang_len),
                    )
                });
                report.record_for_rule(
                    RULE_ID,
                    &path,
                    source,
                    Some(CheckErrorKind::Parse),
                    error.to_string(),
                );
            }
        }
    }

    graph::analyze(&[], &parsed, policy, &mut report);
    report.sort_diagnostics();
    report
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading discovery roots and parsing callbacks"
)]
fn parse_discovered_files(
    files: Vec<DiscoveredFile>,
    canonical_roots: &[PathBuf],
    requested_roots: &[PathBuf],
    report: &mut CheckReport,
    error_rule: &'static str,
    run_assertions: bool,
    collect_for_layers: bool,
    mut read: impl FnMut(&Path) -> io::Result<String>,
    mut parse: impl FnMut(&str) -> syn::Result<syn::File>,
) -> Vec<ParsedFile> {
    let mut parsed = if collect_for_layers {
        Vec::with_capacity(files.len())
    } else {
        Vec::new()
    };
    for file in files {
        let text = match read(&file.disk_path) {
            Ok(text) => text,
            Err(error) => {
                report.record_for_rule(
                    error_rule,
                    &file.display_path,
                    None,
                    Some(CheckErrorKind::Read),
                    error.to_string(),
                );
                continue;
            }
        };
        let snapshot = Snapshot::new(&text);
        let without_bom = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let bom_len = text.len() - without_bom.len();
        match parse(&text) {
            Ok(ast) => {
                report.examined_file();
                let prefix = bom_len + ast.shebang.as_ref().map_or(0, String::len);
                if run_assertions {
                    check_assertion_file(&file.display_path, &snapshot, prefix, &ast, report);
                }
                if collect_for_layers {
                    let (file_root, root_relative) = resolve_file_root(
                        &file.disk_path,
                        &file.display_path,
                        canonical_roots,
                        requested_roots,
                    );
                    parsed.push(ParsedFile {
                        path: file.display_path,
                        root: file_root,
                        root_relative,
                        text,
                        prefix,
                        ast,
                    });
                }
            }
            Err(error) => {
                let source = failed_parse_prefix(without_bom).map(|shebang_len| {
                    (
                        &snapshot,
                        original_bytes(error.span(), bom_len + shebang_len),
                    )
                });
                report.record_for_rule(
                    error_rule,
                    &file.display_path,
                    source,
                    Some(CheckErrorKind::Parse),
                    error.to_string(),
                );
            }
        }
    }
    parsed
}

fn resolve_file_root(
    disk_path: &Path,
    display_path: &Path,
    canonical_roots: &[PathBuf],
    requested_roots: &[PathBuf],
) -> (Option<PathBuf>, PathBuf) {
    let best_canonical = canonical_roots
        .iter()
        .filter_map(|root| {
            disk_path
                .strip_prefix(root)
                .ok()
                .map(|rel| (root.components().count(), root, rel))
        })
        .max_by_key(|(depth, _, _)| *depth);
    if let Some((_, root, rel)) = best_canonical {
        return (Some(root.clone()), rel.to_path_buf());
    }

    let best_requested = requested_roots
        .iter()
        .filter_map(|root| {
            disk_path
                .strip_prefix(root)
                .ok()
                .map(|rel| (root.components().count(), root, rel))
        })
        .max_by_key(|(depth, _, _)| *depth);
    if let Some((_, root, rel)) = best_requested {
        return (Some(root.clone()), rel.to_path_buf());
    }

    (
        canonical_roots
            .first()
            .or_else(|| requested_roots.first())
            .cloned(),
        display_path.to_path_buf(),
    )
}
