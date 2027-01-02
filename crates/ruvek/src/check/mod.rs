// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Scan source directories and inspect or render the resulting evidence.

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::{fs, io};

pub mod comments;
mod conditional_assertion;
pub mod layers;
pub mod profiles;
mod report;
pub(crate) mod sources;
pub mod suggestions;
pub mod tools;

use report::Snapshot;
pub(crate) use report::wire_path;
pub use report::{
    CheckDiagnostic, CheckErrorKind, CheckOutcome, CheckReport, Coverage, Excerpt, Location,
    PolicySummary, SCHEMA_VERSION,
};

/// Scan a directory for supported test assertion bypasses.
pub fn check(root: &Path) -> CheckReport {
    let root: PathBuf = root.components().collect();
    let mut report = CheckReport::new();
    let discovery = sources::discover_single_root(&root, &mut report);
    scan_files(discovery.files, &mut report, read_source, syn::parse_file);
    report
}

/// Scan one or more source directories for supported test assertion bypasses.
pub fn check_roots<I, P>(roots: I) -> CheckReport
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let roots: Vec<PathBuf> = roots
        .into_iter()
        .map(|root| root.as_ref().components().collect())
        .collect();
    let mut report = CheckReport::new();
    let discovery = sources::discover_roots(&roots, &mut report);
    scan_files(discovery.files, &mut report, read_source, syn::parse_file);
    report
}

pub(crate) fn check_captured_sources(files: &[profiles::CapturedRustFile]) -> CheckReport {
    let discovered = files
        .iter()
        .map(|file| sources::DiscoveredFile {
            disk_path: file.disk_path.clone(),
            display_path: file.display_path.clone(),
        })
        .collect();
    let lookup: std::collections::BTreeMap<&Path, &str> = files
        .iter()
        .map(|file| (file.disk_path.as_path(), file.source()))
        .collect();
    let mut report = CheckReport::new();
    scan_files(
        discovered,
        &mut report,
        |path| {
            lookup
                .get(path)
                .map(|text| (*text).to_owned())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing snapshot entry"))
        },
        syn::parse_file,
    );
    report
}

fn read_source(path: &Path) -> io::Result<String> {
    fs::read_to_string(path)
}

fn scan_files(
    files: Vec<sources::DiscoveredFile>,
    report: &mut CheckReport,
    mut read: impl FnMut(&Path) -> io::Result<String>,
    mut parse: impl FnMut(&str) -> syn::Result<syn::File>,
) {
    for file in files {
        let text = match read(&file.disk_path) {
            Ok(text) => text,
            Err(error) => {
                report.record(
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
            Ok(parsed) => {
                report.examined_file();
                let prefix = bom_len + parsed.shebang.as_ref().map_or(0, String::len);
                check_assertion_file(&file.display_path, &snapshot, prefix, &parsed, report);
            }
            Err(error) => {
                let source = failed_parse_prefix(without_bom).map(|shebang_len| {
                    (
                        &snapshot,
                        original_bytes(error.span(), bom_len + shebang_len),
                    )
                });
                report.record(
                    &file.display_path,
                    source,
                    Some(CheckErrorKind::Parse),
                    error.to_string(),
                );
            }
        }
    }
    report.sort_diagnostics();
}

pub(in crate::check) fn check_assertion_file(
    path: &Path,
    snapshot: &Snapshot<'_>,
    prefix: usize,
    file: &syn::File,
    report: &mut CheckReport,
) {
    conditional_assertion::check(file, |span| {
        report.record(
            path,
            Some((snapshot, original_bytes(span, prefix))),
            None,
            "test can pass without running an assertion",
        );
    });
}

pub(in crate::check) fn original_bytes(span: proc_macro2::Span, prefix: usize) -> Range<usize> {
    let bytes = span.byte_range();
    prefix + bytes.start..prefix + bytes.end
}

pub(in crate::check) fn failed_parse_prefix(source: &str) -> Option<usize> {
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

    fn discovered(paths: &[&str]) -> Vec<sources::DiscoveredFile> {
        paths
            .iter()
            .map(|path| sources::DiscoveredFile {
                disk_path: PathBuf::from(path),
                display_path: PathBuf::from(path),
            })
            .collect()
    }

    #[test]
    fn attempts_one_read_and_one_parse_per_readable_source() {
        let names = ["a.rs", "b.rs", "c.rs", "d.rs"];
        let files = names.map(PathBuf::from);
        let mut reads = Vec::new();
        let mut parses = Vec::new();
        let mut report = CheckReport::new();
        scan_files(
            discovered(&names),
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
            discovered(&["source.rs"]),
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

    #[test]
    fn overlapping_and_alias_roots_read_and_parse_each_file_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let candidate = temp.join(format!(
                "ruvek-single-pass-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create temp dir: {error}"),
            }
        };
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            root.join("top.rs"),
            "#[test] fn top() { if ready() { assert!(ready()); } }\n",
        )
        .unwrap();
        fs::write(
            sub.join("nested.rs"),
            "#[test] fn nested() { if ready() { assert!(ready()); } }\n",
        )
        .unwrap();

        let normal_root = {
            #[cfg(windows)]
            {
                root.to_str()
                    .and_then(|text| text.strip_prefix(r"\\?\"))
                    .map_or(root.as_path(), Path::new)
            }
            #[cfg(not(windows))]
            {
                root.as_path()
            }
        };
        let requested = [
            root.clone(),
            sub,
            normal_root.join("sub").join("."),
            normal_root.join("sub").join("..").join("sub"),
        ];
        let mut report = CheckReport::new();
        let discovery = sources::discover_roots(&requested, &mut report);
        let mut reads = Vec::new();
        let mut parses = Vec::new();
        scan_files(
            discovery.files,
            &mut report,
            |path| {
                reads.push(path.to_owned());
                fs::read_to_string(path)
            },
            |text| {
                parses.push(text.to_owned());
                syn::parse_file(text)
            },
        );
        fs::remove_dir_all(&root).unwrap();

        assert_eq!(reads.len(), 2);
        assert_eq!(parses.len(), 2);
        assert_eq!(report.coverage().examined(), 2);
        assert_eq!(report.outcome(), CheckOutcome::Violation);
        let paths: Vec<PathBuf> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.location().path().to_owned())
            .collect();
        assert_eq!(
            paths,
            [Path::new("sub").join("nested.rs"), PathBuf::from("top.rs")]
        );
    }

    #[test]
    fn nested_git_roots_read_and_parse_each_file_once_in_both_orders() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let candidate = temp.join(format!(
                "ruvek-nested-git-pass-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create temp dir: {error}"),
            }
        };
        let sub = root.join("sub");
        fs::create_dir_all(sub.join(".git")).unwrap();
        fs::create_dir_all(root.join("other")).unwrap();
        fs::write(root.join("top.rs"), "fn clean() {}\n").unwrap();
        fs::write(root.join(".gitignore"), "*.gen.rs\n").unwrap();
        fs::write(root.join("other").join("legit.gen.rs"), "fn broken(\n").unwrap();
        fs::write(
            sub.join("bad.gen.rs"),
            "#[test] fn nested() { if ready() { assert!(ready()); } }\n",
        )
        .unwrap();

        for requested in [[root.clone(), sub.clone()], [sub, root.clone()]] {
            let mut report = CheckReport::new();
            let discovery = sources::discover_roots(&requested, &mut report);
            let mut reads = Vec::new();
            let mut parses = Vec::new();
            scan_files(
                discovery.files,
                &mut report,
                |path| {
                    reads.push(path.to_owned());
                    fs::read_to_string(path)
                },
                |text| {
                    parses.push(text.to_owned());
                    syn::parse_file(text)
                },
            );
            assert_eq!(reads.len(), 2);
            assert_eq!(parses.len(), 2);
            assert_eq!(report.scope(), ".");
            assert_eq!(report.coverage().selected(), 2);
            assert_eq!(report.coverage().examined(), 2);
            assert_eq!(report.coverage().discovery_errors(), 0);
            assert_eq!(report.outcome(), CheckOutcome::Violation);
            assert_eq!(report.diagnostics().len(), 1);
            assert_eq!(
                report.diagnostics()[0].location().path(),
                Path::new("sub").join("bad.gen.rs")
            );
        }

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn pruned_nested_git_child_preserves_empty_parent_and_single_pass_across_orders() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let workspace = loop {
            let candidate = temp.join(format!(
                "ruvek-pruned-nested-git-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create temp dir: {error}"),
            }
        };
        let parent = workspace.join("parent");
        let sub = parent.join("sub");
        let sibling = workspace.join("sibling");
        fs::create_dir_all(sub.join(".git")).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::write(parent.join(".gitignore"), "/sub/\n").unwrap();
        fs::write(sub.join("lib.rs"), "fn clean_sub() {}\n").unwrap();
        fs::write(sibling.join("sib.rs"), "fn clean_sib() {}\n").unwrap();

        let normal_parent = {
            #[cfg(windows)]
            {
                parent
                    .to_str()
                    .and_then(|text| text.strip_prefix(r"\\?\"))
                    .map_or(parent.as_path(), Path::new)
            }
            #[cfg(not(windows))]
            {
                parent.as_path()
            }
        };
        let parent_alias = normal_parent.join("..").join("parent");
        let sub_alias = normal_parent.join("sub").join("..").join("sub");

        let forward_roots = [
            parent.clone(),
            parent_alias.clone(),
            sub.clone(),
            sub_alias.clone(),
            sibling.clone(),
        ];
        let reverse_roots = [
            sibling.clone(),
            sub_alias,
            sub.clone(),
            parent_alias,
            parent.clone(),
        ];

        for requested in [&forward_roots, &reverse_roots] {
            let mut report = CheckReport::new();
            let discovery = sources::discover_roots(requested, &mut report);
            let mut reads = Vec::new();
            let mut parses = Vec::new();
            scan_files(
                discovery.files,
                &mut report,
                |path| {
                    reads.push(path.to_owned());
                    fs::read_to_string(path)
                },
                |text| {
                    parses.push(text.to_owned());
                    syn::parse_file(text)
                },
            );
            assert_eq!(reads.len(), 2);
            assert_eq!(parses.len(), 2);
            assert_eq!(report.coverage().selected(), 2);
            assert_eq!(report.coverage().examined(), 2);
            assert_eq!(report.outcome(), CheckOutcome::Incomplete);
            assert_eq!(report.diagnostics().len(), 1);
            assert_eq!(
                report.diagnostics()[0].error_kind(),
                Some(CheckErrorKind::Empty)
            );
            assert_eq!(report.diagnostics()[0].location().path(), parent.as_path());
        }

        // Control: adding parent/top.rs makes parent non-empty while preserving single-pass reads.
        fs::write(parent.join("top.rs"), "fn clean_top() {}\n").unwrap();
        for requested in [&forward_roots, &reverse_roots] {
            let mut report = CheckReport::new();
            let discovery = sources::discover_roots(requested, &mut report);
            let mut reads = Vec::new();
            let mut parses = Vec::new();
            scan_files(
                discovery.files,
                &mut report,
                |path| {
                    reads.push(path.to_owned());
                    fs::read_to_string(path)
                },
                |text| {
                    parses.push(text.to_owned());
                    syn::parse_file(text)
                },
            );
            assert_eq!(reads.len(), 3);
            assert_eq!(parses.len(), 3);
            assert_eq!(report.coverage().selected(), 3);
            assert_eq!(report.coverage().examined(), 3);
            assert_eq!(report.outcome(), CheckOutcome::Passed);
            assert!(report.diagnostics().is_empty());
        }

        fs::remove_dir_all(&workspace).unwrap();
    }
}
