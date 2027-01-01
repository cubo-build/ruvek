// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Check declared Rust module layer direction, aliases, re-exports, cycles, and exact exceptions.

use std::path::{Path, PathBuf};
use std::{fs, io};

mod escape;
mod graph;
mod policy;
#[cfg(test)]
mod tests;
mod uses;

pub use policy::{LayerException, LayerPolicy, LayerRule};

use super::profiles::{
    DuplicateRuleError, EffectivePlan, EffectiveRule, InvocationOverrides, ProjectProfile,
    ResolutionError, RuleDescriptor, RuleExamples, RuleRegistry, RuleState,
    TEST_CONDITIONAL_ASSERTION_ID, resolve,
};
use super::report::Snapshot;
use super::{
    CheckErrorKind, CheckReport, check_assertion_file, failed_parse_prefix, original_bytes, sources,
};
use graph::ParsedFile;

/// Stable rule identifier registered with [`RuleRegistry`].
pub const RULE_ID: &str = "arch-layer-direction";

/// Admission metadata for [`RULE_ID`].
///
/// The rule defaults to [`RuleState::Off`] until a consumer supplies a [`LayerPolicy`] and
/// enables it via profile or invocation overrides.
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
);

/// Register [`RULE_DESCRIPTOR`] into a [`RuleRegistry`].
///
/// # Errors
/// Returns [`DuplicateRuleError`] if [`RULE_ID`] is already registered.
pub fn register(registry: &mut RuleRegistry) -> Result<(), DuplicateRuleError> {
    registry.register(RULE_DESCRIPTOR)
}

/// Resolve the profile against `registry` before source discovery and execute only blocking rules
/// in a single source discovery and parse pass.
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
    let run_layers = plan.rule(RULE_ID).is_some_and(EffectiveRule::is_blocking);
    if !run_assertions && !run_layers {
        return Ok((plan, None));
    }

    let root: PathBuf = root.components().collect();
    let mut report = CheckReport::new();
    let valid_policy = if run_layers {
        match policy {
            Some(policy) => match policy.validate() {
                Ok(()) => Some(policy),
                Err(error) => {
                    report.record_for_rule(
                        RULE_ID,
                        Path::new("."),
                        None,
                        Some(CheckErrorKind::Discovery),
                        error,
                    );
                    None
                }
            },
            None => {
                report.record_for_rule(
                    RULE_ID,
                    Path::new("."),
                    None,
                    Some(CheckErrorKind::Discovery),
                    format!("layer policy is required when `{RULE_ID}` is blocking"),
                );
                None
            }
        }
    } else {
        None
    };

    let files = sources::discover(&root, &mut report);
    if files.is_empty() && report.diagnostics().is_empty() {
        let empty_rule = if run_assertions {
            TEST_CONDITIONAL_ASSERTION_ID
        } else {
            RULE_ID
        };
        report.record_for_rule(
            empty_rule,
            Path::new("."),
            None,
            Some(CheckErrorKind::Empty),
            "no Rust source files were selected",
        );
        report.sort_diagnostics();
        return Ok((plan, Some(report)));
    }

    let error_rule = if run_assertions {
        TEST_CONDITIONAL_ASSERTION_ID
    } else {
        RULE_ID
    };
    let parsed = parse_files(
        files,
        &mut report,
        error_rule,
        run_assertions,
        valid_policy.is_some(),
        |path| fs::read_to_string(root.join(path)),
        syn::parse_file,
    );
    if let Some(policy) = valid_policy {
        graph::analyze(Some(&root), &parsed, policy, &mut report);
    }
    report.sort_diagnostics();
    Ok((plan, Some(report)))
}

/// Scan a directory against a consumer-supplied layer policy.
pub fn check(root: &Path, policy: &LayerPolicy) -> CheckReport {
    let root: PathBuf = root.components().collect();
    let mut report = CheckReport::new();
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

    let files = sources::discover(&root, &mut report);
    if files.is_empty() && report.diagnostics().is_empty() {
        report.record_for_rule(
            RULE_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Empty),
            "no Rust source files were selected",
        );
        return report;
    }

    let parsed = parse_files(
        files,
        &mut report,
        RULE_ID,
        false,
        true,
        |path| fs::read_to_string(root.join(path)),
        syn::parse_file,
    );
    graph::analyze(Some(&root), &parsed, policy, &mut report);
    report.sort_diagnostics();
    report
}

/// Analyze pre-loaded relative Rust sources against a consumer-supplied layer policy.
pub fn check_sources(sources: &[(PathBuf, String)], policy: &LayerPolicy) -> CheckReport {
    let mut report = CheckReport::new();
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
                    path,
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

    graph::analyze(None, &parsed, policy, &mut report);
    report.sort_diagnostics();
    report
}

fn parse_files(
    files: Vec<PathBuf>,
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
    for path in files {
        let text = match read(&path) {
            Ok(text) => text,
            Err(error) => {
                report.record_for_rule(
                    error_rule,
                    &path,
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
                    check_assertion_file(&path, &snapshot, prefix, &ast, report);
                }
                if collect_for_layers {
                    parsed.push(ParsedFile {
                        path,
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
                    &path,
                    source,
                    Some(CheckErrorKind::Parse),
                    error.to_string(),
                );
            }
        }
    }
    parsed
}
