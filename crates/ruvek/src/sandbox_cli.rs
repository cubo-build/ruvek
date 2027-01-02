// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use ruvek::build::process::CancellationToken;
use ruvek::sandbox::resources::{RunConfig, execute_run};
use ruvek::sdk::contract::{ParsedSandboxCommand, SANDBOX_USAGE, SandboxParseError};

static INTERRUPT_REQUESTED: AtomicBool = AtomicBool::new(false);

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

    let cancel = CancellationToken::new();
    let _signal_guard = match SignalCancelGuard::install(cancel.clone()) {
        Ok(guard) => guard,
        Err(error) => {
            eprintln!("failed to install sandbox cancellation signal handler: {error}");
            return ExitCode::from(2);
        }
    };
    let report = execute_run(&config, &cancel);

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

struct SignalCancelGuard {
    done: Arc<AtomicBool>,
    watcher: Option<thread::JoinHandle<()>>,
}

impl SignalCancelGuard {
    fn install(cancel: CancellationToken) -> io::Result<Self> {
        INTERRUPT_REQUESTED.store(false, Ordering::SeqCst);
        install_os_handler()?;
        let done = Arc::new(AtomicBool::new(false));
        let done_worker = Arc::clone(&done);
        let watcher = thread::Builder::new()
            .name("ruvek-sandbox-signal".to_owned())
            .spawn(move || {
                while !done_worker.load(Ordering::Acquire) {
                    if INTERRUPT_REQUESTED.load(Ordering::SeqCst) {
                        cancel.cancel();
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            })?;
        Ok(Self {
            done,
            watcher: Some(watcher),
        })
    }
}

impl Drop for SignalCancelGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(handle) = self.watcher.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
fn install_os_handler() -> io::Result<()> {
    use std::ffi::c_int;

    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    const SIG_ERR: usize = usize::MAX;

    extern "C" fn handle_signal(_sig: c_int) {
        INTERRUPT_REQUESTED.store(true, Ordering::SeqCst);
    }

    unsafe extern "C" {
        fn signal(sig: c_int, handler: usize) -> usize;
    }

    let handler_addr = handle_signal as *const () as usize;
    // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
    let int_res = unsafe { signal(SIGINT, handler_addr) };
    if int_res == SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
    let term_res = unsafe { signal(SIGTERM, handler_addr) };
    if term_res == SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn install_os_handler() -> io::Result<()> {
    unsafe extern "system" fn handle_ctrl(_ctrl_type: u32) -> i32 {
        INTERRUPT_REQUESTED.store(true, Ordering::SeqCst);
        1
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: unsafe extern "system" fn(u32) -> i32, add: i32) -> i32;
    }

    // SAFETY: `handle_ctrl` only sets an atomic flag and returns `TRUE` (1) so the
    // supervisor can reap the child Job Object and clean up sandbox directories.
    if unsafe { SetConsoleCtrlHandler(handle_ctrl, 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn install_os_handler() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "signal handler installation is unsupported on this target",
    ))
}
