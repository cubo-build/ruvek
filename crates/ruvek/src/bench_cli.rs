// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::process::ExitCode;

use ruvek::bench::bench::InterruptHandle;
use ruvek::sdk::contract::{BENCH_USAGE, BenchParseError, ParsedBenchCommand};

pub(super) fn run(command: ParsedBenchCommand) -> ExitCode {
    if matches!(command, ParsedBenchCommand::Help) {
        let interrupt = InterruptHandle::new();
        let code = ruvek::bench::bench::cli::run_parsed(
            command,
            &interrupt,
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        );
        return ExitCode::from(code);
    }

    let interrupt = install_sigint_handle();
    let code = ruvek::bench::bench::cli::run_parsed(
        command,
        &interrupt,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code)
}

#[cfg(unix)]
fn install_sigint_handle() -> InterruptHandle {
    use std::ffi::c_int;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SIGINT_COUNT: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn handle_sigint(_sig: c_int) {
        SIGINT_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    const SIGINT: c_int = 2;

    unsafe extern "C" {
        fn signal(sig: c_int, handler: usize) -> usize;
    }

    SIGINT_COUNT.store(0, Ordering::SeqCst);
    // SAFETY: Isolated to the `ruvek` CLI binary's own single-command lifecycle;
    // `handle_sigint` performs only a single async-signal-safe `AtomicUsize::fetch_add`.
    unsafe {
        let _ = signal(SIGINT, handle_sigint as *const () as usize);
    }

    InterruptHandle::from_static_counter(&SIGINT_COUNT)
}

#[cfg(not(unix))]
fn install_sigint_handle() -> InterruptHandle {
    InterruptHandle::new()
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
