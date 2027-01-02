#[cfg(feature = "build")]
mod cargo_cli;
#[cfg(feature = "sandbox")]
mod sandbox_cli;

use std::io;
use std::path::Path;
use std::process::ExitCode;

use ruvek::check::profiles::{ProjectProfile, check_project};
use ruvek::sdk::contract::{
    CHECK_USAGE, CheckFormat, CheckParseError, CliParseError, ParsedCheckArgs, ParsedCheckCommand,
    ParsedCliCommand, parse_cli_args,
};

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

fn top_usage() -> String {
    let clauses = [
        CHECK_USAGE,
        #[cfg(feature = "build")]
        ruvek::sdk::contract::CARGO_USAGE
            .strip_prefix("Usage: ")
            .unwrap_or(ruvek::sdk::contract::CARGO_USAGE),
        #[cfg(feature = "sandbox")]
        ruvek::sdk::contract::SANDBOX_USAGE
            .strip_prefix("Usage: ")
            .unwrap_or(ruvek::sdk::contract::SANDBOX_USAGE),
    ];
    clauses.join("\n       ")
}

fn main() -> ExitCode {
    match parse_cli_args(std::env::args_os().skip(1)) {
        Ok(ParsedCliCommand::Help) => help(),
        #[cfg(feature = "build")]
        Ok(ParsedCliCommand::Cargo(command)) => cargo_cli::run(command),
        #[cfg(feature = "sandbox")]
        Ok(ParsedCliCommand::Sandbox(command)) => sandbox_cli::run(command),
        Ok(ParsedCliCommand::Check(ParsedCheckCommand::Help)) => help(),
        Ok(ParsedCliCommand::Check(ParsedCheckCommand::Run(parsed))) => run(&parsed),
        Ok(ParsedCliCommand::Init(command)) => {
            let code = ruvek::sdk::init::cli::run_parsed(
                command,
                &mut io::stdout().lock(),
                &mut io::stderr().lock(),
            );
            ExitCode::from(code)
        }
        Err(CliParseError::Check(CheckParseError::Message(message)))
        | Err(CliParseError::Init(message)) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        #[cfg(feature = "build")]
        Err(CliParseError::Cargo(_)) => cargo_cli::usage_error(),
        #[cfg(feature = "sandbox")]
        Err(CliParseError::Sandbox(error)) => sandbox_cli::parse_error(&error),
        Ok(_) | Err(_) => usage_error(),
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
    println!(
        "{}\n{}\n\n{CHECK_HELP}",
        top_usage(),
        ruvek::sdk::init::cli::USAGE
    );
    ExitCode::SUCCESS
}

fn usage_error() -> ExitCode {
    eprintln!("{}", top_usage());
    ExitCode::from(2)
}
