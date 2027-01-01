// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::{fs, io};

mod conditional_assertion;
mod migrations;
mod sources;
mod sql;

pub use migrations::check_postgres_migrations;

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
        matches!(self.kind, Kind::Violation | Kind::PostgresViolation)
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
    PostgresViolation,
    PostgresInput,
    PostgresAnalysis,
    Discovery,
    Read,
    Parse,
    Empty,
}

impl Kind {
    fn action(&self) -> &'static str {
        match self {
            Self::Violation => "Verify an outcome on every successful path.",
            Self::PostgresViolation => {
                "Move concurrent index creation outside the explicit transaction."
            }
            Self::PostgresInput => "Provide a readable UTF-8 PostgreSQL migration file and retry.",
            Self::PostgresAnalysis => "Resolve the migration analysis error and retry.",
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
    postgres: bool,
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
        if self.postgres {
            "postgres-concurrent-index-in-transaction"
        } else {
            "test-conditional-assertion"
        }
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
    let root: PathBuf = root.components().collect();
    let root = root.as_path();
    let mut report = CheckReport::default();
    let files = sources::discover(root, &mut report);
    if files.is_empty() && report.diagnostics.is_empty() {
        report.record(
            root,
            None,
            Kind::Empty,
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
                report.record(&path, None, Kind::Read, error.to_string());
                continue;
            }
        };
        match parse(&text) {
            Ok(file) => {
                report.examined += 1;
                conditional_assertion::check(&file, |position| {
                    report.record(
                        &path,
                        Some(position),
                        Kind::Violation,
                        "test can pass without running an assertion",
                    );
                });
            }
            Err(error) => report.record(
                &path,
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

    #[test]
    fn attempts_one_read_and_one_parse_per_readable_source() {
        let files = ["a.rs", "b.rs", "c.rs", "d.rs"].map(PathBuf::from);
        let mut reads = Vec::new();
        let mut parses = Vec::new();
        let mut report = CheckReport::default();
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
        assert_eq!(report.examined(), 2);
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 3);
        assert!(diagnostics[0].is_violation());
        assert_eq!(diagnostics[0].position(), Some((1, 12)));
        assert_eq!(diagnostics[1].path(), Path::new("b.rs"));
        assert_eq!(diagnostics[2].path(), Path::new("c.rs"));
    }
}
