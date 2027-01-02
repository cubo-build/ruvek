// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Scan source directories and inspect or render the resulting evidence.

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::{fs, io};

mod conditional_assertion;
pub mod profiles;
mod report;
mod sources;

use report::Snapshot;
pub use report::{
    CheckDiagnostic, CheckErrorKind, CheckOutcome, CheckReport, Coverage, Excerpt, Location,
    PolicySummary, SCHEMA_VERSION,
};

/// Scan a directory for supported test assertion bypasses.
pub fn check(root: &Path) -> CheckReport {
    let root: PathBuf = root.components().collect();
    let mut report = CheckReport::new();
    let files = sources::discover(&root, &mut report);
    if files.is_empty() && report.diagnostics().is_empty() {
        report.record(
            Path::new("."),
            None,
            Some(CheckErrorKind::Empty),
            "no Rust source files were selected",
        );
    }
    scan_files(
        files,
        &mut report,
        |path| fs::read_to_string(root.join(path)),
        syn::parse_file,
    );
    report
}

fn scan_files(
    files: Vec<PathBuf>,
    report: &mut CheckReport,
    mut read: impl FnMut(&Path) -> io::Result<String>,
    mut parse: impl FnMut(&str) -> syn::Result<syn::File>,
) {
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
            Ok(file) => {
                report.examined_file();
                let prefix = bom_len + file.shebang.as_ref().map_or(0, String::len);
                conditional_assertion::check(&file, |span| {
                    report.record(
                        &path,
                        Some((&snapshot, original_bytes(span, prefix))),
                        None,
                        "test can pass without running an assertion",
                    );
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
    report.sort_diagnostics();
}

fn original_bytes(span: proc_macro2::Span, prefix: usize) -> Range<usize> {
    let bytes = span.byte_range();
    prefix + bytes.start..prefix + bytes.end
}

fn failed_parse_prefix(source: &str) -> Option<usize> {
    let Some(tail) = source.strip_prefix("#!") else {
        return Some(0);
    };
    // Comments can hide an inner attribute. On failure the parser does not
    // return its shebang decision, so avoid guessing the offset in that case.
    let tail = tail
        .trim_start_matches(|ch: char| ch.is_whitespace() || matches!(ch, '\u{200e}' | '\u{200f}'));
    if tail.starts_with('[') {
        Some(0)
    } else if tail.starts_with("//") || tail.starts_with("/*") {
        None
    } else {
        Some(source.find('\n').unwrap_or(source.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_one_read_and_one_parse_per_readable_source() {
        let files = ["a.rs", "b.rs", "c.rs", "d.rs"].map(PathBuf::from);
        let mut reads = Vec::new();
        let mut parses = Vec::new();
        let mut report = CheckReport::new();
        scan_files(
            files.to_vec(),
            &mut report,
            |path| {
                reads.push(path.to_owned());
                let text = match path.to_str().unwrap() {
                    "a.rs" => "#[test] fn subject() { if ready() { assert!(ready()); } }",
                    "b.rs" => "fn malformed(",
                    "d.rs" => "fn clean() {}",
                    _ => return Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                };
                Ok(text.to_owned())
            },
            |text| {
                parses.push(text.to_owned());
                syn::parse_file(text)
            },
        );
        assert_eq!(reads, files);
        assert_eq!(
            parses,
            [
                "#[test] fn subject() { if ready() { assert!(ready()); } }",
                "fn malformed(",
                "fn clean() {}",
            ]
        );
        assert_eq!(report.coverage().examined(), 2);
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 3);
        assert!(diagnostics[0].is_violation());
        assert_eq!(diagnostics[0].location().position(), Some((1, 12)));
        assert_eq!(diagnostics[1].location().path(), Path::new("b.rs"));
        assert_eq!(diagnostics[2].location().path(), Path::new("c.rs"));
    }

    #[test]
    fn captures_late_unicode_from_the_read_that_was_parsed() {
        use std::cell::RefCell;

        let line = format!(
            "#[test] /* {} */ fn éclair() {{ if ready() {{ assert!(ready()); }} }}",
            "雪".repeat(140)
        );
        let original = format!(
            "\u{feff}#!/usr/bin/env rust-script\r\n{}{line}\r\n",
            "\r\n".repeat(250)
        );
        let input = RefCell::new(original.clone());
        let mut report = CheckReport::new();
        scan_files(
            vec![PathBuf::from("source.rs")],
            &mut report,
            |_| Ok(input.borrow().clone()),
            |text| {
                let result = syn::parse_file(text);
                input.replace("fn edited() {}".to_owned());
                result
            },
        );
        let [finding] = report.diagnostics() else {
            panic!("expected the original assertion bypass");
        };
        let start = original.find("éclair").unwrap();
        let column = line[..line.find("éclair").unwrap()].chars().count() + 1;
        assert_eq!(finding.location().position(), Some((252, column)));
        assert_eq!(
            finding.location().byte_range(),
            Some(start..start + "éclair".len())
        );
        let excerpt = finding.excerpt().unwrap();
        assert!(excerpt.is_truncated());
        assert_eq!(excerpt.text().chars().count(), 120);
        assert!(excerpt.text().contains("fn éclair()"));
        assert_eq!(
            excerpt.text(),
            line.chars()
                .skip(excerpt.column() - 1)
                .take(120)
                .collect::<String>()
        );
        let mut json = Vec::new();
        report.write_json(&mut json).unwrap();
        let json = String::from_utf8(json).unwrap();
        assert!(json.contains(excerpt.text()));
        assert!(!json.contains("edited"));
    }
}
