// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared CLI entry point for `ruvek init`, backed directly by [`super::plan_init`].

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use super::{ApplyOutcome, Confirmation, InitError, InitRequest, Module, Preset, plan_init};
use crate::sdk::contract::FlagSpec;

const FLAG_HELP: &str = "--help";
const FLAG_CONFIRM: &str = "--confirm";
const FLAG_PRESET: &str = "--preset";
const FLAG_MODULE: &str = "--module";
const FLAG_DISABLE_MODULE: &str = "--disable-module";
const FLAG_OVERRIDE_PRESET: &str = "--override-preset";
const FLAG_OVERRIDE_ENABLE: &str = "--override-enable";
const FLAG_OVERRIDE_DISABLE: &str = "--override-disable";

/// Canonical flag specifications owned directly by the `ruvek init` parser.
pub(crate) const FLAGS: &[FlagSpec] = &[
    FlagSpec::value(FLAG_PRESET),
    FlagSpec::value(FLAG_MODULE),
    FlagSpec::value(FLAG_DISABLE_MODULE),
    FlagSpec::value(FLAG_OVERRIDE_PRESET),
    FlagSpec::value(FLAG_OVERRIDE_ENABLE),
    FlagSpec::value(FLAG_OVERRIDE_DISABLE),
    FlagSpec::opt_in_switch(FLAG_CONFIRM),
    FlagSpec::switch(FLAG_HELP),
];

/// Usage line for `ruvek init`.
pub const USAGE: &str = "Usage: ruvek init [DIRECTORY] [--preset recommended|strict|pedantic] [--module <name>] [--disable-module <name>] [--override-preset <preset>] [--override-enable <name>] [--override-disable <name>] [--confirm]";

const HELP: &str = "\
Initialize or update ruvek.toml from one versioned project entry point.
Without --confirm, prints the minimal diff preview and effective configuration
without modifying files.

Options:
  --preset <name>            Persist framework preset (recommended, strict, pedantic)
  --module <name>            Persist enabling a module (check, bench, sandbox)
  --disable-module <name>    Persist disabling a module (check, bench, sandbox)
  --override-preset <name>   Override preset for this invocation only (not persisted)
  --override-enable <name>   Enable a module for this invocation only (not persisted)
  --override-disable <name>  Disable a module for this invocation only (not persisted)
  --confirm                  Persist the previewed change to ruvek.toml

Exit codes:
  0  Preview or confirmed update completed.
  2  Invalid usage, unknown setting, invalid version, conflict, or I/O error.";

#[derive(Debug)]
enum Parsed {
    Help,
    Run {
        directory: PathBuf,
        request: InitRequest,
        confirm: bool,
    },
}

/// Effect-free parsed command for `ruvek init`, shared by the CLI binary and `sdk::contract`.
#[derive(Debug)]
pub struct ParsedInitCommand(Parsed);

impl ParsedInitCommand {
    /// Whether this invocation requests `ruvek init --help`.
    #[must_use]
    pub const fn is_help(&self) -> bool {
        matches!(self.0, Parsed::Help)
    }

    /// Whether this invocation supplies `--confirm` to persist changes to `ruvek.toml`.
    #[must_use]
    pub const fn is_confirm(&self) -> bool {
        matches!(self.0, Parsed::Run { confirm: true, .. })
    }
}

/// Parses `ruvek init` arguments without performing any filesystem I/O.
///
/// # Errors
/// Returns the formatted CLI error message when options or values are invalid.
pub fn parse_command_args<I>(args: I) -> Result<ParsedInitCommand, String>
where
    I: IntoIterator<Item = OsString>,
{
    parse_args(args.into_iter()).map(ParsedInitCommand)
}

/// Runs `ruvek init` with the arguments following the `init` subcommand.
///
/// Returns `0` on success and `2` on usage, validation, conflict, or I/O errors.
pub fn run_args<I>(args: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    match parse_command_args(args) {
        Ok(parsed) => run_parsed(parsed, stdout, stderr),
        Err(message) => {
            let _ = writeln!(stderr, "{message}");
            2
        }
    }
}

/// Executes an already-parsed [`ParsedInitCommand`].
///
/// Returns `0` on success and `2` on validation, conflict, or I/O errors.
pub fn run_parsed(
    command: ParsedInitCommand,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let (directory, request, confirm) = match command.0 {
        Parsed::Help => {
            if let Err(error) = writeln!(stdout, "{USAGE}\n\n{HELP}") {
                let _ = writeln!(stderr, "could not write help: {error}");
                return 2;
            }
            return 0;
        }
        Parsed::Run {
            directory,
            request,
            confirm,
        } => (directory, request, confirm),
    };

    let plan = match plan_init(&directory, &request) {
        Ok(plan) => plan,
        Err(error) => {
            let _ = writeln!(stderr, "init failed: {error}");
            return 2;
        }
    };

    if !confirm {
        if let Err(error) = plan.write_preview(stdout) {
            let _ = writeln!(stderr, "could not write preview: {error}");
            return 2;
        }
        return 0;
    }

    match plan.apply(Confirmation::Confirmed) {
        Ok(ApplyOutcome::Unchanged) => {
            let result = writeln!(
                stdout,
                "No changes to {} (already up to date).\n\nEffective configuration:",
                plan.path().display()
            )
            .and_then(|()| plan.effective().write_text(stdout));
            if let Err(error) = result {
                let _ = writeln!(stderr, "could not write output: {error}");
                return 2;
            }
            0
        }
        Ok(ApplyOutcome::Written { path }) => {
            let result = writeln!(stdout, "Updated {}:\n", path.display())
                .and_then(|()| plan.diff().write_text(stdout))
                .and_then(|()| writeln!(stdout, "\nEffective configuration:"))
                .and_then(|()| plan.effective().write_text(stdout));
            if let Err(error) = result {
                let _ = writeln!(stderr, "could not write output: {error}");
                return 2;
            }
            0
        }
        Err(error) => {
            let _ = writeln!(stderr, "init failed: {error}");
            2
        }
    }
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Parsed, String> {
    let mut directory: Option<PathBuf> = None;
    let mut request = InitRequest::new();
    let mut confirm = false;
    let mut any_flag = false;

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some(FLAG_HELP) => {
                if any_flag || directory.is_some() || args.next().is_some() {
                    return Err(USAGE.to_owned());
                }
                return Ok(Parsed::Help);
            }
            Some(FLAG_CONFIRM) => {
                any_flag = true;
                confirm = true;
            }
            Some(FLAG_PRESET) => {
                any_flag = true;
                let value = next_str(&mut args, FLAG_PRESET)?;
                let preset = value
                    .parse::<Preset>()
                    .map_err(|error| InitError::UnknownPreset(error).to_string())?;
                request
                    .set_preset(preset)
                    .map_err(|error| error.to_string())?;
            }
            Some(FLAG_MODULE) => {
                any_flag = true;
                let module = parse_module_arg(&mut args, FLAG_MODULE)?;
                request
                    .set_module(module, true)
                    .map_err(|error| error.to_string())?;
            }
            Some(FLAG_DISABLE_MODULE) => {
                any_flag = true;
                let module = parse_module_arg(&mut args, FLAG_DISABLE_MODULE)?;
                request
                    .set_module(module, false)
                    .map_err(|error| error.to_string())?;
            }
            Some(FLAG_OVERRIDE_PRESET) => {
                any_flag = true;
                let value = next_str(&mut args, FLAG_OVERRIDE_PRESET)?;
                let preset = value
                    .parse::<Preset>()
                    .map_err(|error| InitError::UnknownPreset(error).to_string())?;
                request
                    .overrides_mut()
                    .set_preset(preset)
                    .map_err(|error| error.to_string())?;
            }
            Some(FLAG_OVERRIDE_ENABLE) => {
                any_flag = true;
                let module = parse_module_arg(&mut args, FLAG_OVERRIDE_ENABLE)?;
                request
                    .overrides_mut()
                    .set_module(module, true)
                    .map_err(|error| error.to_string())?;
            }
            Some(FLAG_OVERRIDE_DISABLE) => {
                any_flag = true;
                let module = parse_module_arg(&mut args, FLAG_OVERRIDE_DISABLE)?;
                request
                    .overrides_mut()
                    .set_module(module, false)
                    .map_err(|error| error.to_string())?;
            }
            Some("--") => {
                if directory.is_some() {
                    return Err(USAGE.to_owned());
                }
                let Some(path) = args.next() else {
                    return Err(USAGE.to_owned());
                };
                if args.next().is_some() {
                    return Err(USAGE.to_owned());
                }
                directory = Some(PathBuf::from(path));
                break;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}`\n{USAGE}"));
            }
            _ => {
                if directory.is_some() {
                    return Err(USAGE.to_owned());
                }
                directory = Some(PathBuf::from(arg));
            }
        }
    }

    Ok(Parsed::Run {
        directory: directory.unwrap_or_else(|| PathBuf::from(".")),
        request,
        confirm,
    })
}

fn next_str(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String, String> {
    let Some(value) = args.next() else {
        return Err(format!("missing value for `{flag}`\n{USAGE}"));
    };
    value
        .into_string()
        .map_err(|_| format!("non-UTF-8 value for `{flag}`"))
}

fn parse_module_arg(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<Module, String> {
    let value = next_str(args, flag)?;
    value
        .parse::<Module>()
        .map_err(|error| InitError::UnknownModule(error).to_string())
}
