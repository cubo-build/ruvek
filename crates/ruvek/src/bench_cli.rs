// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::process::ExitCode;

use ruvek::sdk::contract::{BENCH_USAGE, BenchParseError, ParsedBenchCommand};

pub(super) fn run(command: ParsedBenchCommand) -> ExitCode {
    let code = ruvek::bench::bench::cli::run_parsed_with_signals(
        command,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code)
}

pub(super) fn usage_error(error: &BenchParseError) -> ExitCode {
    match error {
        BenchParseError::Usage(message) => eprintln!("{message}"),
        BenchParseError::UnknownFlag(flag) => eprintln!("unknown option `{flag}`"),
        BenchParseError::MissingFlagValue(flag) => eprintln!("missing value for `{flag}`"),
        BenchParseError::InvalidFormat(value) => {
            eprintln!("unsupported format `{value}` (expected `text` or `json`)");
        }
        _ => {}
    }
    eprintln!("{BENCH_USAGE}");
    ExitCode::from(2)
}
