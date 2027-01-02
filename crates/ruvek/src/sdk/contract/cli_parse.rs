// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Effect-free CLI argument parsers and canonical subcommand table shared by the
//! `ruvek` binary (`main.rs`) and `sdk::contract`.

use std::ffi::{OsStr, OsString};

#[cfg(any(feature = "check", feature = "build", feature = "sandbox"))]
use super::inventory::FlagSpec;
use super::inventory::{CommandSpec, OperationSafety, RetiredCommand, RetiredStatus};
#[cfg(feature = "build")]
use crate::build::cargo::Mode as CargoMode;
#[cfg(feature = "check")]
use crate::check::profiles::{InvocationOverrides as RuleInvocationOverrides, RuleState};
use crate::sdk::init::cli::{
    FLAGS as INIT_FLAGS, ParsedInitCommand, parse_command_args as parse_init_command_args,
};
#[cfg(feature = "check")]
use crate::sdk::init::{InvocationOverrides as ConfigInvocationOverrides, Preset};

/// Top-level help flag accepted directly by `ruvek --help`.
pub(super) const TOP_LEVEL_HELP_FLAG: &str = "--help";

/// Canonical usage line for `ruvek check`.
#[cfg(feature = "check")]
pub const CHECK_USAGE: &str = "Usage: ruvek check [DIRECTORY] [--format text|json | --json] [--preset recommended|strict|pedantic] [--rule <id>=blocking|off]";

/// Canonical usage line for `ruvek cargo`.
#[cfg(feature = "build")]
pub const CARGO_USAGE: &str = "Usage: ruvek cargo [--] <check|test|build> [CARGO_ARGS...]";

/// Canonical usage line for `ruvek sandbox`.
#[cfg(feature = "sandbox")]
pub const SANDBOX_USAGE: &str = "Usage: ruvek sandbox <run> [--root DIR] [--owner NAME] [--ports COUNT] [--json] [--] [COMMAND...]";

/// Installed top-level subcommands compiled into this build of Ruvek.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CliSubcommand {
    #[cfg(feature = "check")]
    Check,
    Init,
    #[cfg(feature = "build")]
    Cargo,
    #[cfg(feature = "sandbox")]
    Sandbox,
}

impl CliSubcommand {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            #[cfg(feature = "check")]
            Self::Check => "check",
            Self::Init => "init",
            #[cfg(feature = "build")]
            Self::Cargo => "cargo",
            #[cfg(feature = "sandbox")]
            Self::Sandbox => "sandbox",
        }
    }
}

#[cfg(feature = "check")]
const CHECK_FLAG_JSON: &str = "--json";
#[cfg(feature = "check")]
const CHECK_FLAG_FORMAT: &str = "--format";
#[cfg(feature = "check")]
const CHECK_FLAG_PRESET: &str = "--preset";
#[cfg(feature = "check")]
const CHECK_FLAG_RULE: &str = "--rule";
#[cfg(feature = "check")]
const CHECK_FLAG_HELP: &str = "--help";

/// Canonical flag specifications owned directly by the `ruvek check` parser.
#[cfg(feature = "check")]
pub(super) const CHECK_FLAGS: &[FlagSpec] = &[
    FlagSpec::switch(CHECK_FLAG_JSON),
    FlagSpec::value(CHECK_FLAG_FORMAT),
    FlagSpec::value(CHECK_FLAG_PRESET),
    FlagSpec::value(CHECK_FLAG_RULE),
    FlagSpec::switch(CHECK_FLAG_HELP),
];

#[cfg(feature = "build")]
const CARGO_FLAG_HELP: &str = "--help";
#[cfg(feature = "build")]
const CARGO_OP_CHECK: &str = "check";
#[cfg(feature = "build")]
const CARGO_OP_CHECK_SHORT: &str = "c";
#[cfg(feature = "build")]
const CARGO_OP_TEST: &str = "test";
#[cfg(feature = "build")]
const CARGO_OP_TEST_SHORT: &str = "t";
#[cfg(feature = "build")]
const CARGO_OP_BUILD: &str = "build";
#[cfg(feature = "build")]
const CARGO_OP_BUILD_SHORT: &str = "b";

/// Canonical flag specifications owned directly by the `ruvek cargo` parser.
#[cfg(feature = "build")]
pub(super) const CARGO_FLAGS: &[FlagSpec] = &[FlagSpec::switch(CARGO_FLAG_HELP)];

/// Canonical sub-operations owned directly by the `ruvek cargo` parser.
#[cfg(feature = "build")]
pub(super) const CARGO_SUBOPERATIONS: &[&str] = &[
    CARGO_OP_CHECK,
    CARGO_OP_CHECK_SHORT,
    CARGO_OP_TEST,
    CARGO_OP_TEST_SHORT,
    CARGO_OP_BUILD,
    CARGO_OP_BUILD_SHORT,
];

#[cfg(feature = "sandbox")]
const SANDBOX_OP_RUN: &str = "run";
#[cfg(feature = "sandbox")]
const SANDBOX_FLAG_ROOT: &str = "--root";
#[cfg(feature = "sandbox")]
const SANDBOX_FLAG_OWNER: &str = "--owner";
#[cfg(feature = "sandbox")]
const SANDBOX_FLAG_PORTS: &str = "--ports";
#[cfg(feature = "sandbox")]
const SANDBOX_FLAG_JSON: &str = "--json";
#[cfg(feature = "sandbox")]
const SANDBOX_FLAG_HELP: &str = "--help";

/// Canonical flag specifications owned directly by the `ruvek sandbox` parser.
#[cfg(feature = "sandbox")]
pub(super) const SANDBOX_FLAGS: &[FlagSpec] = &[
    FlagSpec::value(SANDBOX_FLAG_ROOT),
    FlagSpec::value(SANDBOX_FLAG_OWNER),
    FlagSpec::value(SANDBOX_FLAG_PORTS),
    FlagSpec::switch(SANDBOX_FLAG_JSON),
    FlagSpec::switch(SANDBOX_FLAG_HELP),
];

/// Canonical sub-operations owned directly by the `ruvek sandbox` parser.
#[cfg(feature = "sandbox")]
pub(super) const SANDBOX_SUBOPERATIONS: &[&str] = &[SANDBOX_OP_RUN];

/// Single canonical table of installed subcommands shared by `main.rs` and `CommandInventory`.
pub(super) const INSTALLED_COMMANDS: &[CommandSpec] = &[
    #[cfg(feature = "check")]
    CommandSpec::new(
        CliSubcommand::Check,
        OperationSafety::SafeReadOnly,
        CHECK_FLAGS,
        &[],
        false,
    ),
    CommandSpec::new(
        CliSubcommand::Init,
        OperationSafety::SafeReadOnly,
        INIT_FLAGS,
        &[],
        false,
    ),
    #[cfg(feature = "build")]
    CommandSpec::new(
        CliSubcommand::Cargo,
        OperationSafety::RequiresOptIn,
        CARGO_FLAGS,
        CARGO_SUBOPERATIONS,
        true,
    ),
    #[cfg(feature = "sandbox")]
    CommandSpec::new(
        CliSubcommand::Sandbox,
        OperationSafety::RequiresOptIn,
        SANDBOX_FLAGS,
        SANDBOX_SUBOPERATIONS,
        true,
    ),
];

/// Canonical table of retired subcommands recognized by the CLI contract.
pub(super) const RETIRED_COMMANDS: &[RetiredCommand] = &[
    RetiredCommand::new(
        "scan",
        #[cfg(feature = "check")]
        RetiredStatus::ReplacedBy("check"),
        #[cfg(not(feature = "check"))]
        RetiredStatus::Unsupported("the `check` subcommand is not enabled in this build"),
    ),
    RetiredCommand::new(
        "lint",
        #[cfg(feature = "check")]
        RetiredStatus::ReplacedBy("check"),
        #[cfg(not(feature = "check"))]
        RetiredStatus::Unsupported("the `check` subcommand is not enabled in this build"),
    ),
    RetiredCommand::new("configure", RetiredStatus::ReplacedBy("init")),
    RetiredCommand::new(
        "upgrade",
        RetiredStatus::Unsupported(
            "configuration upgrade migration is tracked separately and is not installed on this CLI interface",
        ),
    ),
    RetiredCommand::new(
        "format",
        RetiredStatus::Unsupported(
            "formatting is delegated to `cargo fmt` and is not a ruvek subcommand",
        ),
    ),
];

/// Effect-free top-level parse result for `ruvek <subcommand|flag> ...`.
#[derive(Debug)]
#[non_exhaustive]
pub enum ParsedCliCommand {
    /// Top-level help requested (`ruvek --help`).
    Help,
    /// `ruvek check ...` invocation.
    #[cfg(feature = "check")]
    Check(ParsedCheckCommand),
    /// `ruvek init ...` invocation.
    Init(ParsedInitCommand),
    /// `ruvek cargo ...` invocation.
    #[cfg(feature = "build")]
    Cargo(ParsedCargoCommand),
    /// `ruvek sandbox ...` invocation.
    #[cfg(feature = "sandbox")]
    Sandbox(ParsedSandboxCommand),
}

/// Typed top-level parse error shared by `main.rs` and `CommandInventory`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CliParseError {
    /// No subcommand or `--help` token was supplied after `ruvek`.
    MissingSubcommand,
    /// Extra tokens followed top-level `ruvek --help`.
    UnexpectedArgsAfterHelp,
    /// Subcommand is retired on the installed CLI.
    RetiredSubcommand {
        /// Retired subcommand token.
        command: String,
        /// Replacement or explicit unsupported reason.
        status: RetiredStatus,
    },
    /// Subcommand is not installed in this build.
    UnknownSubcommand(String),
    /// `ruvek check` argument validation error.
    #[cfg(feature = "check")]
    Check(CheckParseError),
    /// `ruvek init` argument validation error.
    Init(String),
    /// `ruvek cargo` argument validation error.
    #[cfg(feature = "build")]
    Cargo(CargoParseError),
    /// `ruvek sandbox` argument validation error.
    #[cfg(feature = "sandbox")]
    Sandbox(SandboxParseError),
}

/// Parses top-level `ruvek` arguments (excluding `argv[0]`) against the shared installed
/// command table ([`super::CommandInventory::installed`]) without performing any filesystem I/O
/// or spawning external tools.
///
/// # Errors
/// Returns a typed [`CliParseError`] when the subcommand or its arguments are invalid.
pub fn parse_cli_args<I>(args: I) -> Result<ParsedCliCommand, CliParseError>
where
    I: IntoIterator<Item = OsString>,
{
    parse_cli_args_with_specs(INSTALLED_COMMANDS, RETIRED_COMMANDS, args)
}

pub(super) fn parse_cli_args_with_specs<I>(
    commands: &[CommandSpec],
    retired: &[RetiredCommand],
    args: I,
) -> Result<ParsedCliCommand, CliParseError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Err(CliParseError::MissingSubcommand);
    };
    if first == TOP_LEVEL_HELP_FLAG {
        return if args.next().is_none() {
            Ok(ParsedCliCommand::Help)
        } else {
            Err(CliParseError::UnexpectedArgsAfterHelp)
        };
    }
    if let Some(entry) = first
        .to_str()
        .and_then(|token| retired.iter().find(|item| item.name() == token))
    {
        return Err(CliParseError::RetiredSubcommand {
            command: entry.name().to_owned(),
            status: entry.status(),
        });
    }
    let Some(spec) = commands
        .iter()
        .find(|spec| OsStr::new(spec.name()) == first.as_os_str())
    else {
        return Err(CliParseError::UnknownSubcommand(
            first.to_string_lossy().into_owned(),
        ));
    };

    match spec.subcommand() {
        #[cfg(feature = "check")]
        CliSubcommand::Check => parse_check_args(args)
            .map(ParsedCliCommand::Check)
            .map_err(CliParseError::Check),
        CliSubcommand::Init => parse_init_command_args(args)
            .map(ParsedCliCommand::Init)
            .map_err(CliParseError::Init),
        #[cfg(feature = "build")]
        CliSubcommand::Cargo => parse_cargo_args(args)
            .map(ParsedCliCommand::Cargo)
            .map_err(CliParseError::Cargo),
        #[cfg(feature = "sandbox")]
        CliSubcommand::Sandbox => parse_sandbox_args(args)
            .map(ParsedCliCommand::Sandbox)
            .map_err(CliParseError::Sandbox),
    }
}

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
    if args.peek().is_some_and(|arg| arg == CHECK_FLAG_HELP) {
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
            Some(CHECK_FLAG_JSON) if format.is_none() => format = Some(CheckFormat::Json),
            Some(CHECK_FLAG_FORMAT) if format.is_none() => {
                let raw = args.next().ok_or_else(|| {
                    CheckParseError::MissingFlagValue(CHECK_FLAG_FORMAT.to_owned())
                })?;
                let value = raw.to_str().ok_or(CheckParseError::Usage)?;
                format = Some(match value {
                    "text" => CheckFormat::Text,
                    "json" => CheckFormat::Json,
                    other => return Err(CheckParseError::InvalidFormat(other.to_owned())),
                });
            }
            Some(CHECK_FLAG_PRESET) => {
                let raw = args.next().ok_or_else(|| {
                    CheckParseError::MissingFlagValue(CHECK_FLAG_PRESET.to_owned())
                })?;
                let text = raw.to_str().ok_or(CheckParseError::Usage)?;
                let preset = text
                    .parse::<Preset>()
                    .map_err(|error| CheckParseError::Message(error.to_string()))?;
                config_overrides
                    .set_preset(preset)
                    .map_err(|error| CheckParseError::Message(error.to_string()))?;
            }
            Some(CHECK_FLAG_RULE) => {
                let raw = args
                    .next()
                    .ok_or_else(|| CheckParseError::MissingFlagValue(CHECK_FLAG_RULE.to_owned()))?;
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
            Some(CHECK_FLAG_JSON | CHECK_FLAG_FORMAT | CHECK_FLAG_HELP | "--") => {
                return Err(CheckParseError::Usage);
            }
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
        Some(CARGO_OP_CHECK | CARGO_OP_CHECK_SHORT) => Ok(ParsedCargoCommand::Run {
            mode: CargoMode::Check,
            passthrough_args: args.collect(),
        }),
        Some(CARGO_OP_TEST | CARGO_OP_TEST_SHORT) => Ok(ParsedCargoCommand::Run {
            mode: CargoMode::Test,
            passthrough_args: args.collect(),
        }),
        Some(CARGO_OP_BUILD | CARGO_OP_BUILD_SHORT) => Ok(ParsedCargoCommand::Run {
            mode: CargoMode::Build,
            passthrough_args: args.collect(),
        }),
        Some(CARGO_FLAG_HELP) => {
            if args.next().is_none() {
                Ok(ParsedCargoCommand::Help)
            } else {
                Err(CargoParseError::UnknownOperation(
                    CARGO_FLAG_HELP.to_owned(),
                ))
            }
        }
        Some(other) => Err(CargoParseError::UnknownOperation(other.to_owned())),
        None => Err(CargoParseError::UnknownOperation(
            operation.to_string_lossy().into_owned(),
        )),
    }
}

/// Parsed arguments for `ruvek sandbox run` without executing any process or I/O.
#[cfg(feature = "sandbox")]
#[derive(Debug)]
pub struct ParsedSandboxArgs {
    root: Option<std::path::PathBuf>,
    owner: String,
    ports: usize,
    json: bool,
    program: OsString,
    command_args: Vec<OsString>,
}

#[cfg(feature = "sandbox")]
impl ParsedSandboxArgs {
    /// Optional synthetic root directory override (`--root`).
    #[must_use]
    pub fn root(&self) -> Option<&std::path::Path> {
        self.root.as_deref()
    }

    /// Owner identifier requested via `--owner` (defaults to `"cli"`).
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Number of bound loopback ports requested via `--ports` (defaults to `0`).
    #[must_use]
    pub const fn ports(&self) -> usize {
        self.ports
    }

    /// Whether structured JSON output (`--json`) was requested.
    #[must_use]
    pub const fn json(&self) -> bool {
        self.json
    }

    /// Program to execute inside the allocated resource lease.
    #[must_use]
    pub fn program(&self) -> &OsStr {
        &self.program
    }

    /// Arguments forwarded to the supervised program.
    #[must_use]
    pub fn command_args(&self) -> &[OsString] {
        &self.command_args
    }
}

/// Effect-free parse result for `ruvek sandbox`.
#[cfg(feature = "sandbox")]
#[derive(Debug)]
#[non_exhaustive]
pub enum ParsedSandboxCommand {
    /// Help output requested (`ruvek sandbox --help`).
    Help,
    /// Concrete `ruvek sandbox run` invocation.
    Run(ParsedSandboxArgs),
}

/// Typed parse error for `ruvek sandbox`.
#[cfg(feature = "sandbox")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SandboxParseError {
    /// No sub-operation followed `ruvek sandbox`.
    MissingOperation,
    /// Sub-operation was not `run` or `--help`.
    UnknownOperation(String),
    /// Unrecognized flag starting with `-`.
    UnknownFlag(String),
    /// Flag expected a following value that was omitted.
    MissingFlagValue(String),
    /// Invalid non-integer `--ports` value.
    InvalidPorts(String),
    /// Missing command to execute after flags.
    MissingCommand,
    /// Generic usage error.
    Usage,
}

/// Parses `ruvek sandbox` arguments without allocating resources or spawning processes.
///
/// # Errors
/// Returns [`SandboxParseError`] when the sub-operation, flags, or command are invalid.
#[cfg(feature = "sandbox")]
pub fn parse_sandbox_args<I>(args: I) -> Result<ParsedSandboxCommand, SandboxParseError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(operation) = args.next() else {
        return Err(SandboxParseError::MissingOperation);
    };
    match operation.to_str() {
        Some(SANDBOX_FLAG_HELP) => {
            return if args.next().is_none() {
                Ok(ParsedSandboxCommand::Help)
            } else {
                Err(SandboxParseError::Usage)
            };
        }
        Some(SANDBOX_OP_RUN) => {}
        Some(other) => return Err(SandboxParseError::UnknownOperation(other.to_owned())),
        None => {
            return Err(SandboxParseError::UnknownOperation(
                operation.to_string_lossy().into_owned(),
            ));
        }
    }

    let mut root = None;
    let mut owner = None;
    let mut ports = None;
    let mut json = false;
    let mut program = None;
    let mut command_args = Vec::new();

    while let Some(arg) = args.next() {
        if program.is_some() {
            command_args.push(arg);
            continue;
        }
        match arg.to_str() {
            Some("--") => {
                program = Some(args.next().ok_or(SandboxParseError::MissingCommand)?);
                command_args.extend(args);
                break;
            }
            Some(SANDBOX_FLAG_ROOT) if root.is_none() => {
                let raw = args.next().ok_or_else(|| {
                    SandboxParseError::MissingFlagValue(SANDBOX_FLAG_ROOT.to_owned())
                })?;
                root = Some(std::path::PathBuf::from(raw));
            }
            Some(SANDBOX_FLAG_OWNER) if owner.is_none() => {
                let raw = args.next().ok_or_else(|| {
                    SandboxParseError::MissingFlagValue(SANDBOX_FLAG_OWNER.to_owned())
                })?;
                let value = raw.to_str().ok_or(SandboxParseError::Usage)?;
                owner = Some(value.to_owned());
            }
            Some(SANDBOX_FLAG_PORTS) if ports.is_none() => {
                let raw = args.next().ok_or_else(|| {
                    SandboxParseError::MissingFlagValue(SANDBOX_FLAG_PORTS.to_owned())
                })?;
                let value = raw.to_str().ok_or(SandboxParseError::Usage)?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| SandboxParseError::InvalidPorts(value.to_owned()))?;
                ports = Some(parsed);
            }
            Some(SANDBOX_FLAG_JSON) if !json => {
                json = true;
            }
            Some(
                SANDBOX_FLAG_ROOT | SANDBOX_FLAG_OWNER | SANDBOX_FLAG_PORTS | SANDBOX_FLAG_JSON
                | SANDBOX_FLAG_HELP,
            ) => return Err(SandboxParseError::Usage),
            Some(flag) if flag.starts_with('-') && flag != "-" => {
                return Err(SandboxParseError::UnknownFlag(flag.to_owned()));
            }
            _ => {
                program = Some(arg);
            }
        }
    }

    let Some(program) = program else {
        return Err(SandboxParseError::MissingCommand);
    };

    Ok(ParsedSandboxCommand::Run(ParsedSandboxArgs {
        root,
        owner: owner.unwrap_or_else(|| "cli".to_owned()),
        ports: ports.unwrap_or(0),
        json,
        program,
        command_args,
    }))
}
