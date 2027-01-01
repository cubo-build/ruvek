mod cargo_cli;

use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;

use ruvek::{CheckOutcome, CheckReport, check};

const USAGE: &str =
    "Usage: ruvek check [DIRECTORY]\n       ruvek cargo [--] <check|test|build> [CARGO_ARGS...]";
const CHECK_HELP: &str = "\
Scan Rust source files in DIRECTORY (default: current directory).
Check for assertion bypasses in supported if and if let shapes in native #[test] functions.
The rule considers one unresolved branch choice and models explicit unit and Result returns.
It skips expected panics, unsupported patterns, match, loops, callbacks, and macro expansion.
The scan excludes .git, target, fixtures, testdata, test-data, and symbolic links.

Exit codes:
  0  Scan completed without a violation in scope.
  1  Scan completed with a violation.
  2  Scan incomplete (input missing, unreadable, invalid, or empty), or invalid usage.";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(command) if command == OsStr::new("cargo") => cargo_cli::run(args),
        Some(command) if command == OsStr::new("check") => {
            let directory = args.next();
            match (directory.as_deref(), args.next()) {
                (Some(help), None) if help == OsStr::new("--help") => {
                    println!("{USAGE}\n\n{CHECK_HELP}");
                    ExitCode::SUCCESS
                }
                (directory, None) => render(&check(directory.map_or(Path::new("."), Path::new))),
                _ => usage_error(),
            }
        }
        Some(help) if help == OsStr::new("--help") && args.next().is_none() => {
            println!("{USAGE}\n\n{CHECK_HELP}");
            ExitCode::SUCCESS
        }
        _ => usage_error(),
    }
}

fn render(report: &CheckReport) -> ExitCode {
    let rule = report.rule();
    for diagnostic in report.diagnostics() {
        let status = if diagnostic.is_violation() {
            "violation"
        } else {
            "incomplete"
        };
        let path = diagnostic.path().display();
        let location = diagnostic.position().map_or_else(
            || path.to_string(),
            |(line, column)| format!("{path}:{line}:{column}"),
        );
        eprintln!("{status} [{rule}] {location} — {}", diagnostic.message());
        eprintln!("  action: {}", diagnostic.action());
    }
    match report.outcome() {
        CheckOutcome::Passed => {
            println!(
                "passed [{rule}] — examined {} Rust source file(s)",
                report.examined()
            );
            ExitCode::SUCCESS
        }
        CheckOutcome::Violation => ExitCode::from(1),
        CheckOutcome::Incomplete => ExitCode::from(2),
    }
}

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
