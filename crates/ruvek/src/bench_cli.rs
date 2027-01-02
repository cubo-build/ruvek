// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::process::ExitCode;

use ruvek::bench::bench::InterruptHandle;
use ruvek::sdk::contract::{BENCH_USAGE, BenchParseError, ParsedBenchCommand};

pub(super) fn run(command: ParsedBenchCommand) -> ExitCode {
    let interrupt = InterruptHandle::new();
    if matches!(command, ParsedBenchCommand::Help) {
        let code = ruvek::bench::bench::cli::run_parsed(
            command,
            &interrupt,
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        );
        return ExitCode::from(code);
    }

    #[cfg(unix)]
    let _watcher = install_sigint_watcher(interrupt.clone());

    let code = ruvek::bench::bench::cli::run_parsed(
        command,
        &interrupt,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code)
}

#[cfg(unix)]
struct SigintWatcher {
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl Drop for SigintWatcher {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
fn install_sigint_watcher(interrupt: InterruptHandle) -> SigintWatcher {
    use std::ffi::c_int;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_sigint(_sig: c_int) {
        SIGINT_RECEIVED.store(true, Ordering::SeqCst);
    }

    const SIGINT: c_int = 2;

    unsafe extern "C" {
        fn signal(sig: c_int, handler: usize) -> usize;
    }

    SIGINT_RECEIVED.store(false, Ordering::SeqCst);
    // SAFETY: Isolated to the `ruvek` CLI binary's own single-command lifecycle;
    // `handle_sigint` performs only a single async-signal-safe `AtomicBool::store`.
    unsafe {
        let _ = signal(SIGINT, handle_sigint as *const () as usize);
    }

    let done = Arc::new(AtomicBool::new(false));
    let done_for_thread = Arc::clone(&done);
    let handle = thread::spawn(move || {
        while !done_for_thread.load(Ordering::SeqCst) {
            if SIGINT_RECEIVED.load(Ordering::SeqCst) {
                interrupt.interrupt();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    SigintWatcher {
        done,
        handle: Some(handle),
    }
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
