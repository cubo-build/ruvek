use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;

mod check;

const USAGE: &str = "Usage: ruvek check [DIRECTORY]";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(command) if command == OsStr::new("check") => {
            let directory = args.next();
            match (directory.as_deref(), args.next()) {
                (Some(help), None) if help == OsStr::new("--help") => {
                    println!("{USAGE}");
                    ExitCode::SUCCESS
                }
                (directory, None) => check::run(directory.map_or(Path::new("."), Path::new)),
                _ => usage_error(),
            }
        }
        Some(help) if help == OsStr::new("--help") && args.next().is_none() => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => usage_error(),
    }
}

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
