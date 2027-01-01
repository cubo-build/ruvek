use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use ruvek::build::cargo::{Mode, Request};

const USAGE: &str = "Usage: ruvek cargo [--] <check|test|build> [CARGO_ARGS...]";

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut operation = args.next();
    if operation.as_ref().is_some_and(|arg| arg == "--") {
        operation = args.next();
    }
    let mode = match operation.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("check" | "c") => Mode::Check,
        Some("test" | "t") => Mode::Test,
        Some("build" | "b") => Mode::Build,
        Some("--help") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = (|| {
        let result = Request::new(env::current_dir()?, mode)
            .args(args)
            .plan()?
            .execute()?;
        io::stdout().lock().write_all(&result.stdout)?;
        io::stderr().lock().write_all(&result.stderr)?;
        Ok::<_, ruvek::build::cargo::Error>(result.status)
    })();
    match result {
        Ok(status) => status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from),
        Err(ruvek::build::cargo::Error::Supervision(outcome)) => {
            let _ = io::stdout().lock().write_all(outcome.stdout().bytes());
            let _ = io::stderr().lock().write_all(outcome.stderr().bytes());
            let error = ruvek::build::cargo::Error::Supervision(outcome);
            eprintln!("Cargo build incomplete: {error}");
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("Cargo build incomplete: {error}");
            ExitCode::from(2)
        }
    }
}
