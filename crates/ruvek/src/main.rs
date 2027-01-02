#[cfg(feature = "bench")]
mod bench_cli;
#[cfg(feature = "build")]
mod cargo_cli;
#[cfg(feature = "sandbox")]
mod sandbox_cli;

use std::io;
#[cfg(feature = "check")]
use std::path::Path;
use std::process::ExitCode;

#[cfg(feature = "check")]
use ruvek::check::profiles::{ProjectProfile, check_project};
#[cfg(feature = "check")]
use ruvek::sdk::contract::{
    CHECK_USAGE, CheckFormat, CheckParseError, ParsedCheckArgs, ParsedCheckCommand,
};
use ruvek::sdk::contract::{CliParseError, ParsedCliCommand, parse_cli_args};

#[cfg(feature = "check")]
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
    let lines: &[&str] = &[
        #[cfg(feature = "check")]
        CHECK_USAGE,
        ruvek::sdk::init::cli::USAGE,
        #[cfg(feature = "build")]
        ruvek::sdk::contract::CARGO_USAGE,
        #[cfg(feature = "bench")]
        ruvek::sdk::contract::BENCH_USAGE,
        #[cfg(feature = "sandbox")]
        ruvek::sdk::contract::SANDBOX_USAGE,
    ];

    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx == 0 {
            out.push_str(line);
        } else {
            let clause = line.strip_prefix("Usage: ").unwrap_or(line);
            out.push_str("\n       ");
            out.push_str(clause);
        }
    }
    out
}

fn main() -> ExitCode {
    match parse_cli_args(std::env::args_os().skip(1)) {
        Ok(ParsedCliCommand::Help) => help(),
        #[cfg(feature = "build")]
        Ok(ParsedCliCommand::Cargo(command)) => cargo_cli::run(command),
        #[cfg(feature = "bench")]
        Ok(ParsedCliCommand::Bench(command)) => bench_cli::run(command),
        #[cfg(feature = "sandbox")]
        Ok(ParsedCliCommand::Sandbox(command)) => sandbox_cli::run(command),
        #[cfg(feature = "check")]
        Ok(ParsedCliCommand::Check(ParsedCheckCommand::Help)) => help(),
        #[cfg(feature = "check")]
        Ok(ParsedCliCommand::Check(ParsedCheckCommand::Run(parsed))) => run(&parsed),
        Ok(ParsedCliCommand::Init(command)) => {
            let code = ruvek::sdk::init::cli::run_parsed(
                command,
                &mut io::stdout().lock(),
                &mut io::stderr().lock(),
            );
            ExitCode::from(code)
        }
        #[cfg(feature = "check")]
        Err(CliParseError::Check(CheckParseError::Message(message))) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        Err(CliParseError::Init(message)) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        #[cfg(feature = "build")]
        Err(CliParseError::Cargo(_)) => cargo_cli::usage_error(),
        #[cfg(feature = "bench")]
        Err(CliParseError::Bench(error)) => bench_cli::usage_error(&error),
        #[cfg(feature = "sandbox")]
        Err(CliParseError::Sandbox(error)) => sandbox_cli::parse_error(&error),
        Ok(_) | Err(_) => usage_error(),
    }
}

#[cfg(feature = "check")]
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
    #[cfg(feature = "check")]
    println!("{}\n\n{CHECK_HELP}", top_usage());
    #[cfg(not(feature = "check"))]
    println!("{}", top_usage());
    ExitCode::SUCCESS
}

fn usage_error() -> ExitCode {
    eprintln!("{}", top_usage());
    ExitCode::from(2)
}
