// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::{fs, io};

mod conditional_assertion;
mod sources;

/// Overall result of a check.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Passed,
    Violation,
    Incomplete,
}

/// One diagnostic produced by a check.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct CheckDiagnostic {
    path: PathBuf,
    position: Option<(usize, usize)>,
    kind: Kind,
    message: String,
}

impl CheckDiagnostic {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// One-based line and column, when the diagnostic points into a source file.
    pub fn position(&self) -> Option<(usize, usize)> {
        self.position
    }

    pub fn is_violation(&self) -> bool {
        self.kind == Kind::Violation
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn action(&self) -> &'static str {
        self.kind.action()
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Violation,
    Discovery,
    Read,
    Parse,
    Empty,
}

impl Kind {
    fn action(&self) -> &'static str {
        match self {
            Self::Violation => "Verify an outcome on every successful path.",
            Self::Discovery => "Provide a readable directory and retry.",
            Self::Read => "Restore the readable UTF-8 Rust source and retry.",
            Self::Parse => "Fix the Rust syntax and retry.",
            Self::Empty => "Choose a directory containing Rust source and retry.",
        }
    }
}

#[derive(Default)]
/// Evidence and overall result of scanning a source directory.
pub struct CheckReport {
    examined: usize,
    diagnostics: Vec<CheckDiagnostic>,
}

impl CheckReport {
    fn record(
        &mut self,
        path: &Path,
        position: Option<(usize, usize)>,
        kind: Kind,
        message: impl Into<String>,
    ) {
        self.diagnostics.push(CheckDiagnostic {
            path: path.to_owned(),
            position,
            kind,
            message: message.into(),
        });
    }

    pub fn rule(&self) -> &'static str {
        "test-conditional-assertion"
    }

    pub fn examined(&self) -> usize {
        self.examined
    }

    pub fn diagnostics(&self) -> &[CheckDiagnostic] {
        &self.diagnostics
    }

    pub fn outcome(&self) -> CheckOutcome {
        if self.diagnostics.iter().any(|item| !item.is_violation()) {
            CheckOutcome::Incomplete
        } else if self.diagnostics.is_empty() {
            CheckOutcome::Passed
        } else {
            CheckOutcome::Violation
        }
    }
}

/// Scan a directory for supported test assertion bypasses.
pub fn check(root: &Path) -> CheckReport {
    check_roots([root])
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
    let mut report = CheckReport::default();
    let discovery = sources::discover_roots(&roots, &mut report);
    scan_files(discovery.files, &mut report, read_source, syn::parse_file);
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
                report.record(&file.display_path, None, Kind::Read, error.to_string());
                continue;
            }
        };
        match parse(&text) {
            Ok(parsed) => {
                report.examined += 1;
                conditional_assertion::check(&parsed, |position| {
                    report.record(
                        &file.display_path,
                        Some(position),
                        Kind::Violation,
                        "test can pass without running an assertion",
                    );
                });
            }
            Err(error) => report.record(
                &file.display_path,
                Some(position(error.span())),
                Kind::Parse,
                error.to_string(),
            ),
        }
    }
    report.diagnostics.sort();
}

fn position(span: proc_macro2::Span) -> (usize, usize) {
    let start = span.start();
    (start.line, start.column + 1)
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
        let mut report = CheckReport::default();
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
        assert_eq!(report.examined(), 2);
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 3);
        assert!(diagnostics[0].is_violation());
        assert_eq!(diagnostics[0].position(), Some((1, 12)));
        assert_eq!(diagnostics[1].path(), Path::new("b.rs"));
        assert_eq!(diagnostics[2].path(), Path::new("c.rs"));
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
                    .map_or_else(|| root.clone(), PathBuf::from)
            }
            #[cfg(not(windows))]
            {
                root.clone()
            }
        };
        let requested = vec![
            root.clone(),
            sub.clone(),
            normal_root.join("sub").join("."),
            normal_root.join("sub").join("..").join("sub"),
        ];
        let mut report = CheckReport::default();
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
        assert_eq!(report.examined(), 2);
        assert_eq!(report.outcome(), CheckOutcome::Violation);
        let paths: Vec<PathBuf> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.path().to_owned())
            .collect();
        assert_eq!(
            paths,
            [Path::new("sub").join("nested.rs"), PathBuf::from("top.rs")]
        );
    }
}
