// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use ruvek::build::process::CancellationToken;
use ruvek::sandbox::resources::{RunConfig, execute_run};
use ruvek::sdk::contract::{ParsedSandboxCommand, SANDBOX_USAGE, SandboxParseError};

pub(super) fn parse_error(error: &SandboxParseError) -> ExitCode {
    match error {
        SandboxParseError::InvalidPorts(value) => {
            eprintln!("invalid value `{value}` for `--ports` (expected non-negative integer)");
        }
        SandboxParseError::MissingFlagValue(flag) => {
            eprintln!("missing value for `{flag}`");
        }
        SandboxParseError::UnknownFlag(flag) => {
            eprintln!("unknown flag `{flag}` for `ruvek sandbox`");
        }
        SandboxParseError::UnknownOperation(op) => {
            eprintln!("unknown operation `{op}` for `ruvek sandbox`");
        }
        _ => {}
    }
    eprintln!("{SANDBOX_USAGE}");
    ExitCode::from(2)
}

pub(super) fn run(command: ParsedSandboxCommand) -> ExitCode {
    let args = match command {
        ParsedSandboxCommand::Help => {
            println!("{SANDBOX_USAGE}");
            return ExitCode::SUCCESS;
        }
        ParsedSandboxCommand::Run(args) => args,
        _ => {
            eprintln!("{SANDBOX_USAGE}");
            return ExitCode::from(2);
        }
    };

    let root = match args.root() {
        Some(path) => path.to_path_buf(),
        None => match env::current_dir() {
            Ok(dir) => dir,
            Err(error) => {
                eprintln!("failed to resolve current directory for sandbox root: {error}");
                return ExitCode::from(2);
            }
        },
    };

    let config = RunConfig::new(root, args.owner().to_owned(), args.program().to_os_string())
        .with_ports(args.ports())
        .with_args(args.command_args().iter().cloned());
    let report = execute_run(&config, &CancellationToken::new());

    if args.json() {
        if let Err(error) = writeln!(io::stdout().lock(), "{}", report.to_json()) {
            eprintln!("could not write sandbox report: {error}");
            return ExitCode::from(2);
        }
        return ExitCode::from(report.exit_code());
    }

    let _ = io::stdout().lock().write_all(report.stdout());
    let _ = io::stderr().lock().write_all(report.stderr());
    if let Some(message) = report.error_message() {
        eprintln!("sandbox run failed: {message}");
    }
    ExitCode::from(report.exit_code())
}
