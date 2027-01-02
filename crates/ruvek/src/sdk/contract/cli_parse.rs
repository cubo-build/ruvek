// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Effect-free CLI argument parsers shared by the `ruvek` binary and `sdk::contract`.

#[cfg(feature = "check")]
use std::ffi::OsStr;
#[cfg(any(feature = "check", feature = "build"))]
use std::ffi::OsString;

#[cfg(feature = "build")]
use crate::build::cargo::Mode as CargoMode;
#[cfg(feature = "check")]
use crate::check::profiles::{InvocationOverrides as RuleInvocationOverrides, RuleState};
#[cfg(feature = "check")]
use crate::sdk::init::{InvocationOverrides as ConfigInvocationOverrides, Preset};

/// Output format selected for `ruvek check`.
#[cfg(feature = "check")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckFormat {
    /// Default terminal summary.
    Summary,
    /// Full human-readable text report (`--format text`).
    Text,
    /// Versioned JSON report (`--format json` or `--json`).
    Json,
}

/// Parsed arguments for `ruvek check` without performing any filesystem I/O.
#[cfg(feature = "check")]
#[derive(Debug)]
pub struct ParsedCheckArgs {
    directory: OsString,
    format: CheckFormat,
    config_overrides: ConfigInvocationOverrides,
    rule_overrides: RuleInvocationOverrides,
}

#[cfg(feature = "check")]
impl ParsedCheckArgs {
    /// Target directory to scan (defaults to `.`).
    #[must_use]
    pub fn directory(&self) -> &OsStr {
        &self.directory
    }

    /// Selected output format.
    #[must_use]
    pub const fn format(&self) -> CheckFormat {
        self.format
    }

    /// Configuration invocation overrides parsed from `--preset`.
    #[must_use]
    pub const fn config_overrides(&self) -> &ConfigInvocationOverrides {
        &self.config_overrides
    }

    /// Rule invocation overrides parsed from `--rule`.
    #[must_use]
    pub const fn rule_overrides(&self) -> &RuleInvocationOverrides {
        &self.rule_overrides
    }
}

/// Effect-free parse result for `ruvek check`.
#[cfg(feature = "check")]
#[derive(Debug)]
#[non_exhaustive]
pub enum ParsedCheckCommand {
    /// Help output requested (`ruvek check --help`).
    Help,
    /// Concrete check invocation.
    Run(ParsedCheckArgs),
}

/// Typed parse error for `ruvek check`.
#[cfg(feature = "check")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckParseError {
    /// Generic usage error (conflicting flags, duplicate options, or extra positional arguments).
    Usage,
    /// Unrecognized flag starting with `-`.
    UnknownFlag(String),
    /// Flag expected a following value that was missing.
    MissingFlagValue(String),
    /// Unsupported value passed to `--format`.
    InvalidFormat(String),
    /// Specific validation error from `--preset` or `--rule`.
    Message(String),
}

/// Parses `ruvek check` arguments without executing any scan or filesystem I/O.
///
/// # Errors
/// Returns a typed [`CheckParseError`] when flags, values, or positional arguments are invalid.
#[cfg(feature = "check")]
pub fn parse_check_args<I>(args: I) -> Result<ParsedCheckCommand, CheckParseError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "--help") {
        args.next();
        return if args.next().is_none() {
            Ok(ParsedCheckCommand::Help)
        } else {
            Err(CheckParseError::Usage)
        };
    }

    let mut directory = None;
    let mut format = None;
    let mut config_overrides = ConfigInvocationOverrides::new();
    let mut rule_overrides = RuleInvocationOverrides::new();

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--json") if format.is_none() => format = Some(CheckFormat::Json),
            Some("--format") if format.is_none() => {
                let raw = args
                    .next()
                    .ok_or_else(|| CheckParseError::MissingFlagValue("--format".to_owned()))?;
                let value = raw.to_str().ok_or(CheckParseError::Usage)?;
                format = Some(match value {
                    "text" => CheckFormat::Text,
                    "json" => CheckFormat::Json,
                    other => return Err(CheckParseError::InvalidFormat(other.to_owned())),
                });
            }
            Some("--preset") => {
                let raw = args
                    .next()
                    .ok_or_else(|| CheckParseError::MissingFlagValue("--preset".to_owned()))?;
                let text = raw.to_str().ok_or(CheckParseError::Usage)?;
                let preset = text
                    .parse::<Preset>()
                    .map_err(|error| CheckParseError::Message(error.to_string()))?;
                config_overrides
                    .set_preset(preset)
                    .map_err(|error| CheckParseError::Message(error.to_string()))?;
            }
            Some("--rule") => {
                let raw = args
                    .next()
                    .ok_or_else(|| CheckParseError::MissingFlagValue("--rule".to_owned()))?;
                let text = raw.to_str().ok_or(CheckParseError::Usage)?;
                let (id, raw_state) = text.split_once('=').ok_or_else(|| {
                    CheckParseError::Message(format!(
                        "expected `--rule <id>=blocking|off`, got `{text}`"
                    ))
                })?;
                if id.is_empty() {
                    return Err(CheckParseError::Message(format!(
                        "expected non-empty rule id in `--rule {text}`"
                    )));
                }
                let state = raw_state
                    .parse::<RuleState>()
                    .map_err(|error| CheckParseError::Message(error.to_string()))?;
                rule_overrides = rule_overrides.with_rule(id, state);
            }
            Some("--") if directory.is_none() => {
                directory = Some(args.next().ok_or(CheckParseError::Usage)?);
                if args.next().is_some() {
                    return Err(CheckParseError::Usage);
                }
                break;
            }
            Some("--json" | "--format" | "--help" | "--") => return Err(CheckParseError::Usage),
            Some(flag) if flag.starts_with('-') && flag != "-" => {
                return Err(CheckParseError::UnknownFlag(flag.to_owned()));
            }
            _ if directory.is_none() => directory = Some(arg),
            _ => return Err(CheckParseError::Usage),
        }
    }

    Ok(ParsedCheckCommand::Run(ParsedCheckArgs {
        directory: directory.unwrap_or_else(|| ".".into()),
        format: format.unwrap_or(CheckFormat::Summary),
        config_overrides,
        rule_overrides,
    }))
}

/// Effect-free parse result for `ruvek cargo`.
#[cfg(feature = "build")]
#[derive(Debug)]
#[non_exhaustive]
pub enum ParsedCargoCommand {
    /// Help output requested (`ruvek cargo --help`).
    Help,
    /// Concrete Cargo subcommand invocation with verbatim passthrough arguments.
    Run {
        /// Selected Cargo operation mode.
        mode: CargoMode,
        /// Trailing arguments forwarded verbatim to Cargo.
        passthrough_args: Vec<OsString>,
    },
}

/// Typed parse error for `ruvek cargo`.
#[cfg(feature = "build")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CargoParseError {
    /// No operation token followed `ruvek cargo`.
    MissingOperation,
    /// Operation token was not one of `check|c|test|t|build|b|--help`.
    UnknownOperation(String),
}

/// Parses `ruvek cargo` arguments without executing Cargo.
///
/// # Errors
/// Returns [`CargoParseError`] when the Cargo operation is missing or unsupported.
#[cfg(feature = "build")]
pub fn parse_cargo_args<I>(args: I) -> Result<ParsedCargoCommand, CargoParseError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let mut operation = args.next();
    if operation.as_ref().is_some_and(|arg| arg == "--") {
        operation = args.next();
    }
    let Some(operation) = operation else {
        return Err(CargoParseError::MissingOperation);
    };
    match operation.to_str() {
        Some("check" | "c") => Ok(ParsedCargoCommand::Run {
            mode: CargoMode::Check,
            passthrough_args: args.collect(),
        }),
        Some("test" | "t") => Ok(ParsedCargoCommand::Run {
            mode: CargoMode::Test,
            passthrough_args: args.collect(),
        }),
        Some("build" | "b") => Ok(ParsedCargoCommand::Run {
            mode: CargoMode::Build,
            passthrough_args: args.collect(),
        }),
        Some("--help") => {
            if args.next().is_none() {
                Ok(ParsedCargoCommand::Help)
            } else {
                Err(CargoParseError::UnknownOperation("--help".to_owned()))
            }
        }
        Some(other) => Err(CargoParseError::UnknownOperation(other.to_owned())),
        None => Err(CargoParseError::UnknownOperation(
            operation.to_string_lossy().into_owned(),
        )),
    }
}
