use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ruvek::{CheckOutcome, CheckReport, check, check_postgres_migrations};

const USAGE: &str =
    "Usage: ruvek check [DIRECTORY]\n       ruvek check --postgres-migration FILE...";
const CHECK_HELP: &str = "\
Scan Rust source files in DIRECTORY (default: current directory).
Check for assertion bypasses in supported if and if let shapes in native #[test] functions.
The rule considers one unresolved branch choice and models explicit unit and Result returns.
It skips expected panics, unsupported patterns, match, loops, callbacks, and macro expansion.
The scan excludes .git, target, fixtures, testdata, test-data, and symbolic links.

Use --postgres-migration FILE... to check only the listed PostgreSQL migrations.
Pass one or more file paths. Rust sources and other SQL files are outside this selection.

Exit codes:
  0  Scan completed without a violation in scope.
  1  Scan completed with a violation.
  2  Scan incomplete (input missing, unreadable, invalid, or empty), or invalid usage.";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(command) if command == OsStr::new("check") => {
            let directory = args.next();
            if directory.as_deref() == Some(OsStr::new("--postgres-migration")) {
                let paths: Vec<_> = args.map(PathBuf::from).collect();
                return render(&check_postgres_migrations(&paths), "PostgreSQL migration");
            }
            match (directory.as_deref(), args.next()) {
                (Some(help), None) if help == OsStr::new("--help") => {
                    println!("{USAGE}\n\n{CHECK_HELP}");
                    ExitCode::SUCCESS
                }
                (directory, None) => render(
                    &check(directory.map_or(Path::new("."), Path::new)),
                    "Rust source",
                ),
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

fn render(report: &CheckReport, input: &str) -> ExitCode {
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
                "passed [{rule}] — examined {} {input} file(s)",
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
