// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared CLI execution entry point for `ruvek bench`, backed directly by [`super::run`].

use std::io::Write;

use super::command::{CommandSpec, CommandWorkload};
use super::model::{BenchConfig, InterruptHandle};
use super::runner::run;
use crate::sdk::contract::{BENCH_USAGE, BenchFormat, ParsedBenchCommand};

const HELP: &str = "\
Compare control and candidate workloads with output equivalence validation before timing.
Separates setup, warmup, balanced alternating measured rounds, and guaranteed teardown.

Options:
  --control <cmd>            Control executable path (required)
  --candidate <cmd>          Candidate executable path (required)
  --setup <cmd>              Optional setup executable (receives RUVEK_BENCH_VARIANT)
  --teardown <cmd>           Optional teardown executable (always runs for initialized variants)
  --warmup <n>               Number of unmeasured warmup rounds (default: 1)
  --rounds <n>               Number of measured alternating rounds (default: 2)
  --name <label>             Optional workload label recorded in metadata
  --format text|json         Select output format (default: text)
  --json                     Shorthand for --format json

Exit codes:
  0  Comparison completed with equivalent outputs and clean teardown.
  1  Comparison invalidated by missing or mismatched candidate outputs.
  2  Run incomplete (interrupted or lifecycle error), or invalid usage.";

/// Executes a parsed `ruvek bench` command using the library runner and writes the report.
///
/// Returns `0` for valid equivalence, `1` for invalid comparison, and `2` for incomplete runs
/// or I/O/configuration errors.
pub fn run_parsed(
    command: ParsedBenchCommand,
    interrupt: &InterruptHandle,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let args = match command {
        ParsedBenchCommand::Help => {
            if writeln!(stdout, "{BENCH_USAGE}\n\n{HELP}").is_err() {
                return 2;
            }
            return 0;
        }
        ParsedBenchCommand::Run(args) => args,
    };

    let mut config = match BenchConfig::new(args.rounds())
        .and_then(|cfg| cfg.try_with_warmup_rounds(args.warmup()))
    {
        Ok(config) => config,
        Err(error) => {
            let _ = writeln!(stderr, "{error}");
            return 2;
        }
    };
    if let Some(name) = args.name() {
        config = config.with_workload_name(name);
    }

    let mut workload = CommandWorkload::new(
        CommandSpec::new(args.control()),
        CommandSpec::new(args.candidate()),
    )
    .with_interrupt(interrupt.clone());
    if let Some(setup) = args.setup() {
        workload = workload.with_setup(CommandSpec::new(setup));
    }
    if let Some(teardown) = args.teardown() {
        workload = workload.with_teardown(CommandSpec::new(teardown));
    }

    let report = run(&config, &mut workload, interrupt);
    let write_result = match args.format() {
        BenchFormat::Text => report.write_text(stdout),
        BenchFormat::Json => report.write_json(stdout),
    };
    if let Err(error) = write_result {
        let _ = writeln!(stderr, "could not write benchmark report: {error}");
        return 2;
    }

    report.exit_code()
}

/// Executes a parsed `ruvek bench` command with OS interrupt handling enabled (on Unix, `SIGINT`
/// triggers graceful interruption and teardown).
///
/// The caller's previous `SIGINT` disposition is preserved and restored before returning, and
/// `Help` invocations do not touch process signal state.
pub fn run_parsed_with_signals(
    command: ParsedBenchCommand,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    if matches!(command, ParsedBenchCommand::Help) {
        let interrupt = InterruptHandle::new();
        return run_parsed(command, &interrupt, stdout, stderr);
    }

    #[cfg(unix)]
    {
        use std::ffi::c_int;
        use std::sync::atomic::{AtomicBool, Ordering};

        static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

        extern "C" fn handle_sigint(_sig: c_int) {
            SIGINT_RECEIVED.store(true, Ordering::SeqCst);
        }

        const SIGINT: c_int = 2;
        const SIG_ERR: usize = usize::MAX;

        unsafe extern "C" {
            fn signal(sig: c_int, handler: usize) -> usize;
        }

        struct SigintGuard {
            previous_handler: usize,
            previous_flag: bool,
        }

        impl SigintGuard {
            fn install() -> Self {
                let previous_flag = SIGINT_RECEIVED.swap(false, Ordering::SeqCst);
                // SAFETY: `handle_sigint` performs only a single lock-free `AtomicBool::store`,
                // which is async-signal-safe, and registers for standard POSIX `SIGINT`.
                let previous_handler =
                    unsafe { signal(SIGINT, handle_sigint as *const () as usize) };
                Self {
                    previous_handler,
                    previous_flag,
                }
            }
        }

        impl Drop for SigintGuard {
            fn drop(&mut self) {
                if self.previous_handler != SIG_ERR {
                    // SAFETY: Restores the exact disposition previously returned by `signal`.
                    unsafe {
                        let _ = signal(SIGINT, self.previous_handler);
                    }
                }
                SIGINT_RECEIVED.store(self.previous_flag, Ordering::SeqCst);
            }
        }

        let _guard = SigintGuard::install();
        let interrupt = InterruptHandle::with_static_flag(&SIGINT_RECEIVED);
        run_parsed(command, &interrupt, stdout, stderr)
    }
    #[cfg(not(unix))]
    {
        let interrupt = InterruptHandle::new();
        run_parsed(command, &interrupt, stdout, stderr)
    }
}
