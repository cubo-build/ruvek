use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use ruvek::check::SCHEMA_VERSION;
use ruvek::check::profiles::{
    InvocationOverrides as RuleInvocationOverrides, ProjectProfile, RuleState, check_project,
};
use ruvek::sdk::init::{InvocationOverrides as ConfigInvocationOverrides, Preset};

const USAGE: &str = "Usage: ruvek check [DIRECTORY] [--format text|json | --json] [--preset recommended|strict|pedantic] [--rule <id>=blocking|off]";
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

enum Format {
    Summary,
    Text,
    Json,
}

struct CheckArgs {
    directory: OsString,
    format: Format,
    config_overrides: ConfigInvocationOverrides,
    rule_overrides: RuleInvocationOverrides,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    match args.next().as_deref() {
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
                Ok(parsed) => run(&parsed),
                Err(message) => {
                    if let Some(message) = message {
                        eprintln!("{message}");
                    } else {
                        eprintln!("{USAGE}");
                    }
                    ExitCode::from(2)
                }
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

fn check_args(mut args: impl Iterator<Item = OsString>) -> Result<CheckArgs, Option<String>> {
    let mut directory = None;
    let mut format = None;
    let mut config_overrides = ConfigInvocationOverrides::new();
    let mut rule_overrides = RuleInvocationOverrides::new();

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--json") if format.is_none() => format = Some(Format::Json),
            Some("--format") if format.is_none() => {
                let raw = args.next().ok_or(None)?;
                format = Some(match raw.to_str().ok_or(None)? {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    _ => return Err(None),
                });
            }
            Some("--preset") => {
                let raw = args.next().ok_or(None)?;
                let text = raw.to_str().ok_or(None)?;
                let preset = text
                    .parse::<Preset>()
                    .map_err(|error| Some(error.to_string()))?;
                config_overrides
                    .set_preset(preset)
                    .map_err(|error| Some(error.to_string()))?;
            }
            Some("--rule") => {
                let raw = args.next().ok_or(None)?;
                let text = raw.to_str().ok_or(None)?;
                let (id, raw_state) = text.split_once('=').ok_or_else(|| {
                    Some(format!("expected `--rule <id>=blocking|off`, got `{text}`"))
                })?;
                if id.is_empty() {
                    return Err(Some(format!(
                        "expected non-empty rule id in `--rule {text}`"
                    )));
                }
                let state = raw_state
                    .parse::<RuleState>()
                    .map_err(|error| Some(error.to_string()))?;
                rule_overrides = rule_overrides.with_rule(id, state);
            }
            Some("--") if directory.is_none() => {
                directory = Some(args.next().ok_or(None)?);
                if args.next().is_some() {
                    return Err(None);
                }
                break;
            }
            Some("--json" | "--format" | "--help" | "--") => return Err(None),
            _ if directory.is_none() => directory = Some(arg),
            _ => return Err(None),
        }
    }

    Ok(CheckArgs {
        directory: directory.unwrap_or_else(|| ".".into()),
        format: format.unwrap_or(Format::Summary),
        config_overrides,
        rule_overrides,
    })
}

fn run(args: &CheckArgs) -> ExitCode {
    let root = Path::new(&args.directory);
    let outcome = match check_project(
        root,
        &args.config_overrides,
        &ProjectProfile::new(),
        &args.rule_overrides,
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

    let result = if let Some(report) = outcome.report() {
        match args.format {
            Format::Summary => {
                report.write_summary(root, &mut io::stdout().lock(), &mut io::stderr().lock())
            }
            Format::Text => report.write_text(&mut io::stdout().lock()),
            Format::Json => report.write_json(&mut io::stdout().lock()),
        }
    } else {
        let mut stdout = io::stdout().lock();
        match args.format {
            Format::Summary => writeln!(stdout, "passed [check] — all rules disabled"),
            Format::Text => write!(stdout, "{}", outcome.plan().snapshot()),
            Format::Json => writeln!(
                stdout,
                "{{\"schema_version\":{SCHEMA_VERSION},\"outcome\":\"passed\",\"complete\":true,\"coverage\":{{\"selected\":0,\"examined\":0,\"read_errors\":0,\"parse_errors\":0,\"discovery_errors\":0}},\"diagnostics\":[]}}"
            ),
        }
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
