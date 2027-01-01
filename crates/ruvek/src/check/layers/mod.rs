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

use super::report::Snapshot;
use super::{CheckErrorKind, CheckReport, failed_parse_prefix, original_bytes, sources};
use graph::ParsedFile;

/// Stable rule identifier reserved for profile/registry integration.
pub const RULE_ID: &str = "arch-layer-direction";

/// Scan a directory against a consumer-supplied layer policy.
pub fn check(root: &Path, policy: &LayerPolicy) -> CheckReport {
    let root: PathBuf = root.components().collect();
    let mut report = CheckReport::for_rule(RULE_ID);
    if let Err(error) = policy.validate() {
        report.record(Path::new("."), None, Some(CheckErrorKind::Discovery), error);
        return report;
    }

    let files = sources::discover(&root, &mut report);
    if files.is_empty() && report.diagnostics().is_empty() {
        report.record(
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
        |path| fs::read_to_string(root.join(path)),
        syn::parse_file,
    );
    graph::analyze(Some(&root), &parsed, policy, &mut report);
    report.sort_diagnostics();
    report
}

/// Analyze pre-loaded relative Rust sources against a consumer-supplied layer policy.
pub fn check_sources(sources: &[(PathBuf, String)], policy: &LayerPolicy) -> CheckReport {
    let mut report = CheckReport::for_rule(RULE_ID);
    if let Err(error) = policy.validate() {
        report.record(Path::new("."), None, Some(CheckErrorKind::Discovery), error);
        return report;
    }
    if sources.is_empty() {
        report.record(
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
                report.record(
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
    mut read: impl FnMut(&Path) -> io::Result<String>,
    mut parse: impl FnMut(&str) -> syn::Result<syn::File>,
) -> Vec<ParsedFile> {
    let mut parsed = Vec::with_capacity(files.len());
    for path in files {
        let text = match read(&path) {
            Ok(text) => text,
            Err(error) => {
                report.record(&path, None, Some(CheckErrorKind::Read), error.to_string());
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
                parsed.push(ParsedFile {
                    path,
                    text,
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
                report.record(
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
