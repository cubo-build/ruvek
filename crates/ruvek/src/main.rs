#[cfg(feature = "build")]
mod cargo_cli;

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use ruvek::check::profiles::{ProjectProfile, check_project};
use ruvek::sdk::contract::{
    CheckFormat, CheckParseError, ParsedCheckArgs, ParsedCheckCommand, parse_check_args,
};

#[cfg(not(feature = "build"))]
const USAGE: &str = "Usage: ruvek check [DIRECTORY] [--format text|json | --json] [--preset recommended|strict|pedantic] [--rule <id>=blocking|off]";
#[cfg(feature = "build")]
const USAGE: &str = "Usage: ruvek check [DIRECTORY] [--format text|json | --json] [--preset recommended|strict|pedantic] [--rule <id>=blocking|off]\n       ruvek cargo [--] <check|test|build> [CARGO_ARGS...]";
const CHECK_HELP: &str = "\
Scan Rust source files in DIRECTORY (default: current directory).
Loads ruvek.toml from DIRECTORY when present and resolves built-in rules before discovery.
Check for assertion bypasses in supported if and if let shapes in native #[test] functions.
The rule considers one unresolved branch choice and models explicit unit and Result returns.
It skips expected panics, unsupported patterns, match, loops, callbacks, and macro expansion.
The scan excludes .git, target, fixtures, testdata, test-data, and symbolic links.

Use --format text for the detailed text report, or --json for the versioned JSON report.
Use --preset to override the framework preset and --rule <id>=blocking|off for rule overrides.

Exit codes:
  0  Scan completed without a violation in scope.
  1  Scan completed with a violation.
  2  Scan incomplete (input missing, unreadable, invalid, or empty), or invalid usage.";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        #[cfg(feature = "build")]
        Some(command) if command == OsStr::new("cargo") => cargo_cli::run(args),
        Some(command) if command == OsStr::new("check") => match parse_check_args(args) {
            Ok(ParsedCheckCommand::Help) => help(),
            Ok(ParsedCheckCommand::Run(parsed)) => run(&parsed),
            Err(CheckParseError::Message(message)) => {
                eprintln!("{message}");
                ExitCode::from(2)
            }
            Ok(_) | Err(_) => usage_error(),
        },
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

fn run(args: &ParsedCheckArgs) -> ExitCode {
    let root = Path::new(args.directory());
    let outcome = match check_project(
        root,
        args.config_overrides(),
        &ProjectProfile::new(),
        args.rule_overrides(),
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(error.exit_code());
        }
    };

    for alias in outcome.plan().used_aliases() {
        eprintln!(
            "note: rule id `{}` is deprecated; use `{}`",
            alias.former, alias.canonical
        );
    }

    let report = outcome.report();
    let result = match args.format() {
        CheckFormat::Summary => {
            report.write_summary(root, &mut io::stdout().lock(), &mut io::stderr().lock())
        }
        CheckFormat::Text => report.write_text(&mut io::stdout().lock()),
        CheckFormat::Json => report.write_json(&mut io::stdout().lock()),
        _ => return usage_error(),
    };

    if let Err(error) = result {
        eprintln!("could not write check report: {error}");
        return ExitCode::from(2);
    }

    ExitCode::from(outcome.exit_code())
}

fn help() -> ExitCode {
    println!("{USAGE}\n{}\n\n{CHECK_HELP}", ruvek::sdk::init::cli::USAGE);
    ExitCode::SUCCESS
}

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
