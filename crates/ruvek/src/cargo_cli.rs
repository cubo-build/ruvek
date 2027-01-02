use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use ruvek::build::cargo::Request;
use ruvek::sdk::contract::{CARGO_USAGE, ParsedCargoCommand};

pub(super) fn usage_error() -> ExitCode {
    eprintln!("{CARGO_USAGE}");
    ExitCode::from(2)
}

pub(super) fn run(command: ParsedCargoCommand) -> ExitCode {
    let (mode, passthrough_args) = match command {
        ParsedCargoCommand::Help => {
            println!("{CARGO_USAGE}");
            return ExitCode::SUCCESS;
        }
        ParsedCargoCommand::Run {
            mode,
            passthrough_args,
        } => (mode, passthrough_args),
        _ => return usage_error(),
    };
    let result = (|| {
        let result = Request::new(env::current_dir()?, mode)
            .args(passthrough_args)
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
