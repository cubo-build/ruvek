#[cfg(feature = "build")]
mod cargo_cli;

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::process::ExitCode;

use ruvek::check::{CheckOutcome, check};

#[cfg(not(feature = "build"))]
const USAGE: &str = "Usage: ruvek check [DIRECTORY] [--format text|json | --json]";
#[cfg(feature = "build")]
const USAGE: &str = "Usage: ruvek check [DIRECTORY] [--format text|json | --json]\n       ruvek cargo [--] <check|test|build> [CARGO_ARGS...]";
const CHECK_HELP: &str = "\
Scan Rust source files in DIRECTORY (default: current directory).
Check for assertion bypasses in supported if and if let shapes in native #[test] functions.
The rule considers one unresolved branch choice and models explicit unit and Result returns.
It skips expected panics, unsupported patterns, match, loops, callbacks, and macro expansion.
The scan excludes .git, target, fixtures, testdata, test-data, and symbolic links.

Use --format text for the detailed text report, or --json for the versioned JSON report.

Exit codes:
  0  Scan completed without a violation in scope.
  1  Scan completed with a violation.
  2  Scan incomplete (input missing, unreadable, invalid, or empty), or invalid usage.";

enum Format {
    Summary,
    Text,
    Json,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    match args.next().as_deref() {
        #[cfg(feature = "build")]
        Some(command) if command == OsStr::new("cargo") => cargo_cli::run(args),
        Some(command) if command == OsStr::new("check") => {
            if args.peek().is_some_and(|arg| arg == "--help") {
                args.next();
                return if args.next().is_none() {
                    help()
                } else {
                    usage_error()
                };
            }
            match check_args(args) {
                Some((directory, format)) => run(&directory, format),
                None => usage_error(),
            }
        }
        Some(command) if command == OsStr::new("init") => {
            let code = ruvek::sdk::init::cli::run_args(
                args,
                &mut io::stdout().lock(),
                &mut io::stderr().lock(),
            );
            ExitCode::from(code)
        }
        Some(flag) if flag == OsStr::new("--help") && args.next().is_none() => help(),
        _ => usage_error(),
    }
}

fn check_args(mut args: impl Iterator<Item = OsString>) -> Option<(OsString, Format)> {
    let mut directory = None;
    let mut format = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--json") if format.is_none() => format = Some(Format::Json),
            Some("--format") if format.is_none() => {
                format = Some(match args.next()?.to_str()? {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    _ => return None,
                });
            }
            Some("--") if directory.is_none() => {
                directory = Some(args.next()?);
                if args.next().is_some() {
                    return None;
                }
                break;
            }
            Some("--json" | "--format" | "--help" | "--") => return None,
            _ if directory.is_none() => directory = Some(arg),
            _ => return None,
        }
    }
    Some((
        directory.unwrap_or_else(|| ".".into()),
        format.unwrap_or(Format::Summary),
    ))
}

fn run(directory: &OsStr, format: Format) -> ExitCode {
    let root = Path::new(directory);
    let report = check(root);
    let result = match format {
        Format::Summary => {
            report.write_summary(root, &mut io::stdout().lock(), &mut io::stderr().lock())
        }
        Format::Text => report.write_text(&mut io::stdout().lock()),
        Format::Json => report.write_json(&mut io::stdout().lock()),
    };
    if let Err(error) = result {
        eprintln!("could not write check report: {error}");
        return ExitCode::from(2);
    }
    match report.outcome() {
        CheckOutcome::Passed => ExitCode::SUCCESS,
        CheckOutcome::Violation => ExitCode::from(1),
        _ => ExitCode::from(2),
    }
}

fn help() -> ExitCode {
    println!("{USAGE}\n{}\n\n{CHECK_HELP}", ruvek::sdk::init::cli::USAGE);
    ExitCode::SUCCESS
}

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
