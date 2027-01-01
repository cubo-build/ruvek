// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod conditional_assertion;
mod sources;

const RULE: &str = "test-conditional-assertion";

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Diagnostic {
    path: PathBuf,
    line: Option<usize>,
    kind: Kind,
    message: String,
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
struct Report {
    examined: usize,
    diagnostics: Vec<Diagnostic>,
}

impl Report {
    fn record(&mut self, path: &Path, line: Option<usize>, kind: Kind, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            path: path.to_owned(),
            line,
            kind,
            message: message.into(),
        });
    }

    fn render(&self) -> ExitCode {
        let mut incomplete = false;
        for diagnostic in &self.diagnostics {
            let status = if diagnostic.kind == Kind::Violation {
                "violation"
            } else {
                incomplete = true;
                "incomplete"
            };
            let path = diagnostic.path.display();
            let location = diagnostic
                .line
                .map_or_else(|| path.to_string(), |line| format!("{path}:{line}"));
            eprintln!("{status} [{RULE}] {location} — {}", diagnostic.message);
            eprintln!("  action: {}", diagnostic.kind.action());
        }
        if incomplete {
            ExitCode::from(2)
        } else if self.diagnostics.is_empty() {
            println!(
                "passed [{RULE}] — examined {} Rust source file(s)",
                self.examined
            );
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }
    }
}

pub(crate) fn run(root: &Path) -> ExitCode {
    scan(root).render()
}

fn scan(root: &Path) -> Report {
    let root: PathBuf = root.components().collect();
    let root = root.as_path();
    let mut report = Report::default();
    let files = sources::discover(root, &mut report);
    if files.is_empty() && report.diagnostics.is_empty() {
        report.record(
            root,
            None,
            Kind::Empty,
            "no Rust source files were selected",
        );
    }
    for path in files {
        let text = match fs::read_to_string(root.join(&path)) {
            Ok(text) => text,
            Err(error) => {
                report.record(&path, None, Kind::Read, error.to_string());
                continue;
            }
        };
        match syn::parse_file(&text) {
            Ok(file) => {
                report.examined += 1;
                conditional_assertion::check(&file, |line| {
                    report.record(
                        &path,
                        Some(line),
                        Kind::Violation,
                        "test can pass without running an assertion",
                    );
                });
            }
            Err(error) => report.record(
                &path,
                Some(error.span().start().line),
                Kind::Parse,
                error.to_string(),
            ),
        }
    }
    report.diagnostics.sort();
    report
}
