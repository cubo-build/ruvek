use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use ruvek::build::cargo::Request;
use ruvek::sdk::contract::{ParsedCargoCommand, parse_cargo_args};

const USAGE: &str = "Usage: ruvek cargo [--] <check|test|build> [CARGO_ARGS...]";

pub(super) fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let (mode, passthrough_args) = match parse_cargo_args(args) {
        Ok(ParsedCargoCommand::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(ParsedCargoCommand::Run {
            mode,
            passthrough_args,
        }) => (mode, passthrough_args),
        Ok(_) | Err(_) => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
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
        Err(error) => {
            eprintln!("Cargo build incomplete: {error}");
            ExitCode::from(2)
        }
    }
}
