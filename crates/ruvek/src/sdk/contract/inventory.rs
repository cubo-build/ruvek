// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Command inventory, flag validation, retired-command diagnostics, and safety gating.

use std::ffi::OsString;
use std::fmt;

#[cfg(feature = "build")]
use super::cli_parse::{
    CARGO_FLAGS, CARGO_SUBOPERATIONS, CargoParseError, ParsedCargoCommand, parse_cargo_args,
};
#[cfg(feature = "check")]
use super::cli_parse::{CHECK_FLAGS, CheckParseError, ParsedCheckCommand, parse_check_args};
use super::corpus;
use crate::sdk::init::cli::{
    FLAGS as INIT_FLAGS, ParsedInitAction, parse_invocation_args as parse_init_args,
};

/// Whether a command invocation is safe to replay automatically or requires explicit opt-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationSafety {
    /// Read-only inspection or non-mutating preview.
    SafeReadOnly,
    /// May write files, mutate workspace state, or execute external build tools.
    RequiresOptIn,
}

/// Disposition of a retired or obsolete command name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetiredStatus {
    /// Superseded by an active command in the installed interface.
    ReplacedBy(&'static str),
    /// Explicitly unsupported in the installed interface.
    Unsupported(&'static str),
}

impl fmt::Display for RetiredStatus {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplacedBy(replacement) => write!(out, "replaced by `ruvek {replacement}`"),
            Self::Unsupported(reason) => write!(out, "unsupported ({reason})"),
        }
    }
}

/// Metadata for a retired command recognized by the contract inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredCommand {
    name: &'static str,
    status: RetiredStatus,
}

impl RetiredCommand {
    /// The retired subcommand name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Replacement command or explicit unsupported explanation.
    #[must_use]
    pub const fn status(&self) -> RetiredStatus {
        self.status
    }
}

/// Metadata for a single CLI flag accepted by a subcommand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlagSpec {
    name: &'static str,
    takes_value: bool,
    requires_opt_in: bool,
}

impl FlagSpec {
    pub(crate) const fn switch(name: &'static str) -> Self {
        Self {
            name,
            takes_value: false,
            requires_opt_in: false,
        }
    }

    pub(crate) const fn opt_in_switch(name: &'static str) -> Self {
        Self {
            name,
            takes_value: false,
            requires_opt_in: true,
        }
    }

    pub(crate) const fn value(name: &'static str) -> Self {
        Self {
            name,
            takes_value: true,
            requires_opt_in: false,
        }
    }

    /// Canonical flag spelling, including its leading `--`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Whether the flag consumes a following argument value.
    #[must_use]
    pub const fn takes_value(&self) -> bool {
        self.takes_value
    }

    /// Whether supplying this flag elevates the invocation to [`OperationSafety::RequiresOptIn`].
    #[must_use]
    pub const fn requires_opt_in(&self) -> bool {
        self.requires_opt_in
    }
}

/// Specification of one installed subcommand derived from the CLI parser contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    name: &'static str,
    default_safety: OperationSafety,
    flags: &'static [FlagSpec],
    suboperations: &'static [&'static str],
    passthrough: bool,
}

impl CommandSpec {
    /// Subcommand name as parsed from argv.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Baseline safety class before checking opt-in flags.
    #[must_use]
    pub const fn default_safety(&self) -> OperationSafety {
        self.default_safety
    }

    /// Flags accepted directly by this subcommand.
    #[must_use]
    pub const fn flags(&self) -> &'static [FlagSpec] {
        self.flags
    }

    /// Sub-operations accepted as the first positional token, when applicable.
    #[must_use]
    pub const fn suboperations(&self) -> &'static [&'static str] {
        self.suboperations
    }

    /// Whether trailing arguments after the sub-operation are forwarded verbatim.
    #[must_use]
    pub const fn forwards_trailing_args(&self) -> bool {
        self.passthrough
    }
}

/// A validated CLI invocation parsed against [`CommandInventory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedInvocation {
    command: String,
    args: Vec<String>,
    safety: OperationSafety,
    is_help: bool,
}

impl ParsedInvocation {
    /// Normalized subcommand name (or `"--help"` for top-level help).
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Arguments following the subcommand name.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Effective safety classification for this invocation.
    #[must_use]
    pub const fn safety(&self) -> OperationSafety {
        self.safety
    }

    /// Whether this invocation only requests help output.
    #[must_use]
    pub const fn is_help(&self) -> bool {
        self.is_help
    }
}

/// A `ruvek ...` command extracted from Markdown documentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentedCommand {
    line: usize,
    raw: String,
    tokens: Vec<String>,
}

impl DocumentedCommand {
    /// One-based source line in the Markdown document.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Raw command text as extracted from the Markdown span or shell block.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Whitespace-split command tokens beginning with `"ruvek"`.
    #[must_use]
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }
}

/// Typed failures raised when validating CLI examples, flags, reports, or surface parity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContractError {
    /// Invocation was empty or did not name the `ruvek` binary.
    InvalidUsage { message: String, example: String },
    /// Subcommand is retired and reports its replacement or unsupported state.
    RetiredCommand {
        command: String,
        status: RetiredStatus,
        example: String,
    },
    /// Subcommand is unknown to the installed interface.
    UnknownCommand { command: String, example: String },
    /// Flag is unknown or stale for the given subcommand.
    StaleFlag {
        command: String,
        flag: String,
        example: String,
    },
    /// Flag expected a following value that was omitted.
    MissingFlagValue {
        command: String,
        flag: String,
        example: String,
    },
    /// Operation modifies state or runs external tools and is excluded from safe replay.
    DestructiveOptInRequired {
        command: String,
        reason: String,
        example: String,
    },
    /// Report JSON was malformed or missed required fields.
    InvalidReportJson { reason: String, example: String },
    /// Report schema version does not match the current contract version.
    UnsupportedReportVersion {
        found: u64,
        expected: u32,
        example: String,
    },
    /// Migrated report failed to preserve scope, findings, or completion.
    MigrationDrift { reason: String, example: String },
    /// CLI and SDK outputs or exit codes disagreed on the same fixture.
    SurfaceMismatch { reason: String, example: String },
    /// Help text omitted a command or flag declared by the installed inventory.
    HelpDrift { missing: String },
}

impl fmt::Display for ContractError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUsage { message, example } => {
                write!(out, "invalid command `{example}`: {message}")
            }
            Self::RetiredCommand {
                command,
                status,
                example,
            } => write!(out, "retired command `{command}` in `{example}`: {status}"),
            Self::UnknownCommand { command, example } => {
                write!(out, "unknown command `{command}` in `{example}`")
            }
            Self::StaleFlag {
                command,
                flag,
                example,
            } => write!(
                out,
                "stale or unknown flag `{flag}` for `ruvek {command}` in `{example}`"
            ),
            Self::MissingFlagValue {
                command,
                flag,
                example,
            } => write!(
                out,
                "missing value for flag `{flag}` on `ruvek {command}` in `{example}`"
            ),
            Self::DestructiveOptInRequired {
                command,
                reason,
                example,
            } => write!(
                out,
                "operation `ruvek {command}` in `{example}` requires explicit opt-in: {reason}"
            ),
            Self::InvalidReportJson { reason, example } => {
                write!(out, "invalid report JSON for `{example}`: {reason}")
            }
            Self::UnsupportedReportVersion {
                found,
                expected,
                example,
            } => write!(
                out,
                "incompatible report schema_version {found} (expected {expected}) in `{example}`"
            ),
            Self::MigrationDrift { reason, example } => {
                write!(out, "migrated report drift in `{example}`: {reason}")
            }
            Self::SurfaceMismatch { reason, example } => {
                write!(out, "CLI/SDK surface mismatch in `{example}`: {reason}")
            }
            Self::HelpDrift { missing } => {
                write!(out, "installed CLI help output is missing `{missing}`")
            }
        }
    }
}

impl std::error::Error for ContractError {}

const RETIRED_COMMANDS: &[RetiredCommand] = &[
    RetiredCommand {
        name: "scan",
        #[cfg(feature = "check")]
        status: RetiredStatus::ReplacedBy("check"),
        #[cfg(not(feature = "check"))]
        status: RetiredStatus::Unsupported("the `check` subcommand is not enabled in this build"),
    },
    RetiredCommand {
        name: "lint",
        #[cfg(feature = "check")]
        status: RetiredStatus::ReplacedBy("check"),
        #[cfg(not(feature = "check"))]
        status: RetiredStatus::Unsupported("the `check` subcommand is not enabled in this build"),
    },
    RetiredCommand {
        name: "configure",
        status: RetiredStatus::ReplacedBy("init"),
    },
    RetiredCommand {
        name: "upgrade",
        status: RetiredStatus::Unsupported(
            "configuration upgrade migration is tracked separately and is not installed on this CLI interface",
        ),
    },
    RetiredCommand {
        name: "format",
        status: RetiredStatus::Unsupported(
            "formatting is delegated to `cargo fmt` and is not a ruvek subcommand",
        ),
    },
];

/// Command inventory derived from the installed Ruvek CLI parser and feature set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandInventory {
    commands: Vec<CommandSpec>,
    retired: &'static [RetiredCommand],
}

impl CommandInventory {
    /// Builds the command inventory matching the features compiled into this crate.
    #[must_use]
    pub fn installed() -> Self {
        let commands = vec![
            #[cfg(feature = "check")]
            CommandSpec {
                name: "check",
                default_safety: OperationSafety::SafeReadOnly,
                flags: CHECK_FLAGS,
                suboperations: &[],
                passthrough: false,
            },
            CommandSpec {
                name: "init",
                default_safety: OperationSafety::SafeReadOnly,
                flags: INIT_FLAGS,
                suboperations: &[],
                passthrough: false,
            },
            #[cfg(feature = "build")]
            CommandSpec {
                name: "cargo",
                default_safety: OperationSafety::RequiresOptIn,
                flags: CARGO_FLAGS,
                suboperations: CARGO_SUBOPERATIONS,
                passthrough: true,
            },
        ];
        Self {
            commands,
            retired: RETIRED_COMMANDS,
        }
    }

    /// Active commands available on the installed interface.
    #[must_use]
    pub fn commands(&self) -> &[CommandSpec] {
        &self.commands
    }

    /// Retired commands with replacement or explicit unsupported status.
    #[must_use]
    pub const fn retired_commands(&self) -> &'static [RetiredCommand] {
        self.retired
    }

    /// Looks up an active command specification by name.
    #[must_use]
    pub fn command(&self, name: &str) -> Option<&CommandSpec> {
        self.commands.iter().find(|spec| spec.name == name)
    }

    /// Looks up a retired command by name.
    #[must_use]
    pub fn retired(&self, name: &str) -> Option<&RetiredCommand> {
        self.retired.iter().find(|entry| entry.name == name)
    }

    /// Extracts documented `ruvek ...` invocations from Markdown text using the W12 corpus parser.
    #[must_use]
    pub fn extract_documented_commands(markdown: &str) -> Vec<DocumentedCommand> {
        let doc = corpus::parse(markdown);
        let mut extracted = Vec::new();
        for (line, raw) in doc.commands() {
            let trimmed = raw.trim().trim_start_matches("$ ").trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let tokens: Vec<String> = trimmed.split_whitespace().map(ToOwned::to_owned).collect();
            if tokens.len() >= 2 && tokens.first().map(String::as_str) == Some("ruvek") {
                extracted.push(DocumentedCommand {
                    line,
                    raw: trimmed.to_owned(),
                    tokens,
                });
            }
        }
        extracted
    }

    /// Parses and validates an invocation against the installed command inventory.
    ///
    /// # Errors
    /// Returns a typed [`ContractError`] for invalid usage, retired commands, unknown commands,
    /// stale flags, or missing flag values.
    pub fn parse_invocation<S: AsRef<str>>(
        &self,
        argv: &[S],
    ) -> Result<ParsedInvocation, ContractError> {
        let tokens: Vec<&str> = argv.iter().map(AsRef::as_ref).collect();
        let example = tokens.join(" ");
        let Some((program, rest)) = tokens.split_first() else {
            return Err(ContractError::InvalidUsage {
                message: "empty command line".to_owned(),
                example,
            });
        };
        if *program != "ruvek" {
            return Err(ContractError::InvalidUsage {
                message: format!("expected binary `ruvek`, found `{program}`"),
                example,
            });
        }
        let Some((subcommand, tail)) = rest.split_first() else {
            return Err(ContractError::InvalidUsage {
                message: "missing subcommand".to_owned(),
                example,
            });
        };
        if *subcommand == "--help" {
            if tail.is_empty() {
                return Ok(ParsedInvocation {
                    command: "--help".to_owned(),
                    args: Vec::new(),
                    safety: OperationSafety::SafeReadOnly,
                    is_help: true,
                });
            }
            return Err(ContractError::InvalidUsage {
                message: "unexpected arguments after `--help`".to_owned(),
                example,
            });
        }
        if let Some(retired) = self.retired(subcommand) {
            return Err(ContractError::RetiredCommand {
                command: (*subcommand).to_owned(),
                status: retired.status,
                example,
            });
        }
        let Some(spec) = self.command(subcommand) else {
            return Err(ContractError::UnknownCommand {
                command: (*subcommand).to_owned(),
                example,
            });
        };

        validate_subcommand_args(spec, tail, &example)
    }

    /// Validates an invocation and rejects operations that require explicit opt-in.
    ///
    /// # Errors
    /// Returns [`ContractError::DestructiveOptInRequired`] for mutating or external-build
    /// operations in addition to all errors from [`Self::parse_invocation`].
    pub fn validate_safe_replay<S: AsRef<str>>(
        &self,
        argv: &[S],
    ) -> Result<ParsedInvocation, ContractError> {
        let parsed = self.parse_invocation(argv)?;
        if parsed.safety() == OperationSafety::RequiresOptIn {
            let example: Vec<&str> = argv.iter().map(AsRef::as_ref).collect();
            return Err(ContractError::DestructiveOptInRequired {
                command: parsed.command().to_owned(),
                reason: "mutating or external execution operations are excluded from automatic replay without explicit opt-in".to_owned(),
                example: example.join(" "),
            });
        }
        Ok(parsed)
    }

    /// Verifies that CLI `--help` usage lines declare every installed command, its parser-defined
    /// flags, and its primary sub-operations using structured usage-line parsing.
    ///
    /// # Errors
    /// Returns [`ContractError::HelpDrift`] when an installed command, flag, or sub-operation is
    /// absent from the parsed `Usage:` declarations.
    pub fn verify_help_text(&self, help_output: &str) -> Result<(), ContractError> {
        let usage_lines = parse_usage_lines(help_output);
        for spec in &self.commands {
            let Some((_, tokens)) = usage_lines.iter().find(|(cmd, _)| cmd == spec.name()) else {
                return Err(ContractError::HelpDrift {
                    missing: format!("ruvek {}", spec.name()),
                });
            };
            for flag in spec.flags() {
                if flag.name() == "--help" {
                    continue;
                }
                let documented = tokens.iter().any(|tok| {
                    let clean = tok
                        .trim_start_matches(['[', '('])
                        .trim_end_matches([']', ')', '|']);
                    clean == flag.name()
                });
                if !documented {
                    return Err(ContractError::HelpDrift {
                        missing: format!("ruvek {} {}", spec.name(), flag.name()),
                    });
                }
            }
            for subop in spec.suboperations() {
                if subop.len() == 1 {
                    continue;
                }
                let documented = tokens.iter().any(|tok| {
                    let clean = tok.trim_matches(|ch| matches!(ch, '<' | '>' | '[' | ']'));
                    clean.split('|').any(|part| part == *subop)
                });
                if !documented {
                    return Err(ContractError::HelpDrift {
                        missing: format!("ruvek {} {subop}", spec.name()),
                    });
                }
            }
        }
        Ok(())
    }
}

fn validate_subcommand_args(
    spec: &CommandSpec,
    tail: &[&str],
    example: &str,
) -> Result<ParsedInvocation, ContractError> {
    let args: Vec<String> = tail.iter().map(|s| (*s).to_owned()).collect();
    let os_args = tail.iter().map(OsString::from);

    match spec.name {
        "init" => match parse_init_args(os_args) {
            Ok(ParsedInitAction::Help) => Ok(ParsedInvocation {
                command: "init".to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            Ok(ParsedInitAction::Preview) => Ok(ParsedInvocation {
                command: "init".to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: false,
            }),
            Ok(ParsedInitAction::Confirm) => Ok(ParsedInvocation {
                command: "init".to_owned(),
                args,
                safety: OperationSafety::RequiresOptIn,
                is_help: false,
            }),
            Err(message) => Err(classify_init_parse_error(&message, example)),
        },
        #[cfg(feature = "check")]
        "check" => match parse_check_args(os_args) {
            Ok(ParsedCheckCommand::Help) => Ok(ParsedInvocation {
                command: "check".to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            Ok(ParsedCheckCommand::Run(_)) => Ok(ParsedInvocation {
                command: "check".to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: false,
            }),
            Err(CheckParseError::UnknownFlag(flag)) => Err(ContractError::StaleFlag {
                command: "check".to_owned(),
                flag,
                example: example.to_owned(),
            }),
            Err(CheckParseError::MissingFlagValue(flag)) => Err(ContractError::MissingFlagValue {
                command: "check".to_owned(),
                flag,
                example: example.to_owned(),
            }),
            Err(CheckParseError::InvalidFormat(value)) => Err(ContractError::InvalidUsage {
                message: format!(
                    "unsupported value `{value}` for `--format` (expected `text` or `json`)"
                ),
                example: example.to_owned(),
            }),
            Err(CheckParseError::Message(message)) => Err(ContractError::InvalidUsage {
                message,
                example: example.to_owned(),
            }),
            Err(CheckParseError::Usage) => Err(ContractError::InvalidUsage {
                message: "invalid arguments for `ruvek check`".to_owned(),
                example: example.to_owned(),
            }),
        },
        #[cfg(feature = "build")]
        "cargo" => match parse_cargo_args(os_args) {
            Ok(ParsedCargoCommand::Help) => Ok(ParsedInvocation {
                command: "cargo".to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            Ok(ParsedCargoCommand::Run { .. }) => Ok(ParsedInvocation {
                command: "cargo".to_owned(),
                args,
                safety: OperationSafety::RequiresOptIn,
                is_help: false,
            }),
            Err(CargoParseError::MissingOperation) => Err(ContractError::InvalidUsage {
                message: "missing operation for `ruvek cargo`".to_owned(),
                example: example.to_owned(),
            }),
            Err(CargoParseError::UnknownOperation(flag)) => Err(ContractError::StaleFlag {
                command: "cargo".to_owned(),
                flag,
                example: example.to_owned(),
            }),
        },
        other => Err(ContractError::UnknownCommand {
            command: other.to_owned(),
            example: example.to_owned(),
        }),
    }
}

fn classify_init_parse_error(message: &str, example: &str) -> ContractError {
    if let Some(rest) = message.strip_prefix("unknown option `")
        && let Some((flag, _)) = rest.split_once('`')
    {
        return ContractError::StaleFlag {
            command: "init".to_owned(),
            flag: flag.to_owned(),
            example: example.to_owned(),
        };
    }
    if let Some(rest) = message.strip_prefix("missing value for `")
        && let Some((flag, _)) = rest.split_once('`')
    {
        return ContractError::MissingFlagValue {
            command: "init".to_owned(),
            flag: flag.to_owned(),
            example: example.to_owned(),
        };
    }
    ContractError::InvalidUsage {
        message: message.to_owned(),
        example: example.to_owned(),
    }
}

fn parse_usage_lines(help_output: &str) -> Vec<(String, Vec<String>)> {
    let mut entries = Vec::new();
    let mut in_usage_block = false;
    for raw_line in help_output.lines() {
        let candidate = if let Some(rest) = raw_line.strip_prefix("Usage:") {
            in_usage_block = true;
            rest.trim()
        } else if in_usage_block && raw_line.starts_with(char::is_whitespace) {
            raw_line.trim()
        } else {
            in_usage_block = false;
            continue;
        };
        let mut words = candidate.split_whitespace();
        if words.next() == Some("ruvek")
            && let Some(command) = words.next()
        {
            let rest: Vec<String> = words.map(ToOwned::to_owned).collect();
            entries.push((command.to_owned(), rest));
        }
    }
    entries
}
