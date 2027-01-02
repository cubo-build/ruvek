// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Command inventory, flag validation, retired-command diagnostics, and safety gating.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt;

#[cfg(feature = "bench")]
use super::cli_parse::{BenchParseError, ParsedBenchCommand};
#[cfg(feature = "build")]
use super::cli_parse::{CargoParseError, ParsedCargoCommand};
#[cfg(feature = "check")]
use super::cli_parse::{CheckParseError, ParsedCheckCommand};
use super::cli_parse::{
    CliParseError, CliSubcommand, INSTALLED_COMMANDS, ParsedCliCommand, RETIRED_COMMANDS,
    TOP_LEVEL_HELP_FLAG, parse_cli_args_with_specs,
};
#[cfg(feature = "sandbox")]
use super::cli_parse::{ParsedSandboxCommand, SandboxParseError};
use super::corpus;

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
    pub(super) const fn new(name: &'static str, status: RetiredStatus) -> Self {
        Self { name, status }
    }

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

/// Specification of one installed subcommand derived from the shared CLI parser contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    subcommand: CliSubcommand,
    default_safety: OperationSafety,
    flags: &'static [FlagSpec],
    suboperations: &'static [&'static str],
    passthrough: bool,
}

impl CommandSpec {
    pub(super) const fn new(
        subcommand: CliSubcommand,
        default_safety: OperationSafety,
        flags: &'static [FlagSpec],
        suboperations: &'static [&'static str],
        passthrough: bool,
    ) -> Self {
        Self {
            subcommand,
            default_safety,
            flags,
            suboperations,
            passthrough,
        }
    }

    pub(super) const fn subcommand(&self) -> CliSubcommand {
        self.subcommand
    }

    /// Subcommand name as parsed from argv.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.subcommand.as_str()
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
    /// Migrated report failed to preserve scope, findings, completion, policy, or tools.
    MigrationDrift { reason: String, example: String },
    /// CLI and SDK outputs or exit codes disagreed on the same fixture.
    SurfaceMismatch { reason: String, example: String },
    /// Help text and installed command inventory drifted in either direction.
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
                write!(out, "CLI help and inventory drift: missing `{missing}`")
            }
        }
    }
}

impl std::error::Error for ContractError {}

/// Command inventory derived directly from the shared Ruvek CLI parser and feature set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandInventory {
    commands: Vec<CommandSpec>,
    retired: &'static [RetiredCommand],
}

impl CommandInventory {
    /// Builds the command inventory from the shared CLI command table dispatched by the `ruvek`
    /// binary (`main.rs`) and [`super::parse_cli_args`].
    #[must_use]
    pub fn installed() -> Self {
        Self {
            commands: INSTALLED_COMMANDS.to_vec(),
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
        self.commands.iter().find(|spec| spec.name() == name)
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

    /// Parses and validates an invocation against the installed command inventory using the
    /// shared top-level CLI parser.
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

        let args: Vec<String> = rest
            .get(1..)
            .unwrap_or(&[])
            .iter()
            .map(|tok| (*tok).to_owned())
            .collect();
        let os_args = rest.iter().map(OsString::from);

        match parse_cli_args_with_specs(&self.commands, self.retired, os_args) {
            Ok(ParsedCliCommand::Help) => Ok(ParsedInvocation {
                command: TOP_LEVEL_HELP_FLAG.to_owned(),
                args: Vec::new(),
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            #[cfg(feature = "check")]
            Ok(ParsedCliCommand::Check(ParsedCheckCommand::Help)) => Ok(ParsedInvocation {
                command: CliSubcommand::Check.as_str().to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            #[cfg(feature = "check")]
            Ok(ParsedCliCommand::Check(ParsedCheckCommand::Run(_))) => Ok(ParsedInvocation {
                command: CliSubcommand::Check.as_str().to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: false,
            }),
            Ok(ParsedCliCommand::Init(parsed)) => Ok(ParsedInvocation {
                command: CliSubcommand::Init.as_str().to_owned(),
                args,
                safety: if parsed.is_confirm() {
                    OperationSafety::RequiresOptIn
                } else {
                    OperationSafety::SafeReadOnly
                },
                is_help: parsed.is_help(),
            }),
            #[cfg(feature = "build")]
            Ok(ParsedCliCommand::Cargo(ParsedCargoCommand::Help)) => Ok(ParsedInvocation {
                command: CliSubcommand::Cargo.as_str().to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            #[cfg(feature = "build")]
            Ok(ParsedCliCommand::Cargo(ParsedCargoCommand::Run { .. })) => Ok(ParsedInvocation {
                command: CliSubcommand::Cargo.as_str().to_owned(),
                args,
                safety: OperationSafety::RequiresOptIn,
                is_help: false,
            }),
            #[cfg(feature = "bench")]
            Ok(ParsedCliCommand::Bench(ParsedBenchCommand::Help)) => Ok(ParsedInvocation {
                command: CliSubcommand::Bench.as_str().to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            #[cfg(feature = "bench")]
            Ok(ParsedCliCommand::Bench(ParsedBenchCommand::Run(_))) => Ok(ParsedInvocation {
                command: CliSubcommand::Bench.as_str().to_owned(),
                args,
                safety: OperationSafety::RequiresOptIn,
                is_help: false,
            }),
            #[cfg(feature = "sandbox")]
            Ok(ParsedCliCommand::Sandbox(ParsedSandboxCommand::Help)) => Ok(ParsedInvocation {
                command: CliSubcommand::Sandbox.as_str().to_owned(),
                args,
                safety: OperationSafety::SafeReadOnly,
                is_help: true,
            }),
            #[cfg(feature = "sandbox")]
            Ok(ParsedCliCommand::Sandbox(ParsedSandboxCommand::Run(_))) => Ok(ParsedInvocation {
                command: CliSubcommand::Sandbox.as_str().to_owned(),
                args,
                safety: OperationSafety::RequiresOptIn,
                is_help: false,
            }),
            Err(error) => Err(map_cli_parse_error(error, &example)),
        }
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

    /// Cross-checks CLI `--help` usage lines against the installed inventory in both directions:
    /// every installed command, parser-defined non-help flag, and primary sub-operation must
    /// appear in `Usage:`, and every command, flag, or sub-operation declared in `Usage:` must
    /// exist in the installed inventory.
    ///
    /// # Errors
    /// Returns [`ContractError::HelpDrift`] when any command, flag, or sub-operation is missing
    /// from `--help` or declared in `--help` without a matching inventory specification.
    pub fn verify_help_text(&self, help_output: &str) -> Result<(), ContractError> {
        let usage_lines = parse_usage_lines(help_output)?;

        // Reverse check (help -> inventory): reject duplicate, unknown, or undeclared commands,
        // flags, and sub-operations in `Usage:`.
        let mut seen_commands = BTreeSet::new();
        for (cmd, tokens) in &usage_lines {
            if !seen_commands.insert(cmd.as_str()) {
                return Err(ContractError::HelpDrift {
                    missing: format!("unique usage declaration for `ruvek {cmd}`"),
                });
            }
            let Some(spec) = self.command(cmd) else {
                return Err(ContractError::HelpDrift {
                    missing: format!("inventory command `ruvek {cmd}`"),
                });
            };
            for declared_flag in extract_usage_flags(tokens) {
                if !spec.flags().iter().any(|flag| flag.name() == declared_flag) {
                    return Err(ContractError::HelpDrift {
                        missing: format!("inventory flag `ruvek {cmd} {declared_flag}`"),
                    });
                }
            }
            for declared_subop in extract_usage_suboperations(tokens, spec) {
                if !spec.suboperations().contains(&declared_subop.as_str()) {
                    return Err(ContractError::HelpDrift {
                        missing: format!("inventory sub-operation `ruvek {cmd} {declared_subop}`"),
                    });
                }
            }
        }

        // Forward check (inventory -> help): every installed command, non-help flag, and primary
        // sub-operation must be declared in `Usage:`.
        for spec in &self.commands {
            let Some((_, tokens)) = usage_lines.iter().find(|(cmd, _)| cmd == spec.name()) else {
                return Err(ContractError::HelpDrift {
                    missing: format!("ruvek {}", spec.name()),
                });
            };
            let declared_flags = extract_usage_flags(tokens);
            for flag in spec.flags() {
                if flag.name() == TOP_LEVEL_HELP_FLAG {
                    continue;
                }
                if !declared_flags.iter().any(|item| item == flag.name()) {
                    return Err(ContractError::HelpDrift {
                        missing: format!("ruvek {} {}", spec.name(), flag.name()),
                    });
                }
            }
            let declared_subops = extract_usage_suboperations(tokens, spec);
            for subop in spec.suboperations() {
                if subop.len() == 1 {
                    continue;
                }
                if !declared_subops.iter().any(|item| item == subop) {
                    return Err(ContractError::HelpDrift {
                        missing: format!("ruvek {} {subop}", spec.name()),
                    });
                }
            }
        }
        Ok(())
    }
}

fn map_cli_parse_error(error: CliParseError, example: &str) -> ContractError {
    match error {
        CliParseError::MissingSubcommand => ContractError::InvalidUsage {
            message: "missing subcommand".to_owned(),
            example: example.to_owned(),
        },
        CliParseError::UnexpectedArgsAfterHelp => ContractError::InvalidUsage {
            message: "unexpected arguments after `--help`".to_owned(),
            example: example.to_owned(),
        },
        CliParseError::RetiredSubcommand { command, status } => ContractError::RetiredCommand {
            command,
            status,
            example: example.to_owned(),
        },
        CliParseError::UnknownSubcommand(command) => ContractError::UnknownCommand {
            command,
            example: example.to_owned(),
        },
        CliParseError::Init(message) => classify_init_parse_error(&message, example),
        #[cfg(feature = "check")]
        CliParseError::Check(check_err) => match check_err {
            CheckParseError::UnknownFlag(flag) => ContractError::StaleFlag {
                command: CliSubcommand::Check.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
            CheckParseError::MissingFlagValue(flag) => ContractError::MissingFlagValue {
                command: CliSubcommand::Check.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
            CheckParseError::InvalidFormat(value) => ContractError::InvalidUsage {
                message: format!(
                    "unsupported value `{value}` for `--format` (expected `text` or `json`)"
                ),
                example: example.to_owned(),
            },
            CheckParseError::Message(message) => ContractError::InvalidUsage {
                message,
                example: example.to_owned(),
            },
            CheckParseError::Usage => ContractError::InvalidUsage {
                message: "invalid arguments for `ruvek check`".to_owned(),
                example: example.to_owned(),
            },
        },
        #[cfg(feature = "build")]
        CliParseError::Cargo(cargo_err) => match cargo_err {
            CargoParseError::MissingOperation => ContractError::InvalidUsage {
                message: "missing operation for `ruvek cargo`".to_owned(),
                example: example.to_owned(),
            },
            CargoParseError::UnknownOperation(flag) => ContractError::StaleFlag {
                command: CliSubcommand::Cargo.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
        },
        #[cfg(feature = "bench")]
        CliParseError::Bench(bench_err) => match bench_err {
            BenchParseError::UnknownFlag(flag) => ContractError::StaleFlag {
                command: CliSubcommand::Bench.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
            BenchParseError::MissingFlagValue(flag) => ContractError::MissingFlagValue {
                command: CliSubcommand::Bench.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
            BenchParseError::InvalidFormat(value) => ContractError::InvalidUsage {
                message: format!(
                    "unsupported value `{value}` for `--format` (expected `text` or `json`)"
                ),
                example: example.to_owned(),
            },
            BenchParseError::Usage(message) => ContractError::InvalidUsage {
                message,
                example: example.to_owned(),
            },
        },
        #[cfg(feature = "sandbox")]
        CliParseError::Sandbox(sandbox_err) => match sandbox_err {
            SandboxParseError::MissingOperation => ContractError::InvalidUsage {
                message: "missing operation for `ruvek sandbox`".to_owned(),
                example: example.to_owned(),
            },
            SandboxParseError::UnknownOperation(op) => ContractError::InvalidUsage {
                message: format!("unknown operation `{op}` for `ruvek sandbox`"),
                example: example.to_owned(),
            },
            SandboxParseError::UnknownFlag(flag) => ContractError::StaleFlag {
                command: CliSubcommand::Sandbox.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
            SandboxParseError::MissingFlagValue(flag) => ContractError::MissingFlagValue {
                command: CliSubcommand::Sandbox.as_str().to_owned(),
                flag,
                example: example.to_owned(),
            },
            SandboxParseError::InvalidPorts(value) => ContractError::InvalidUsage {
                message: format!("invalid value `{value}` for `--ports`"),
                example: example.to_owned(),
            },
            SandboxParseError::MissingCommand => ContractError::InvalidUsage {
                message: "missing command for `ruvek sandbox run`".to_owned(),
                example: example.to_owned(),
            },
            SandboxParseError::Usage => ContractError::InvalidUsage {
                message: "invalid arguments for `ruvek sandbox`".to_owned(),
                example: example.to_owned(),
            },
        },
    }
}

fn classify_init_parse_error(message: &str, example: &str) -> ContractError {
    if let Some(rest) = message.strip_prefix("unknown option `")
        && let Some((flag, _)) = rest.split_once('`')
    {
        return ContractError::StaleFlag {
            command: CliSubcommand::Init.as_str().to_owned(),
            flag: flag.to_owned(),
            example: example.to_owned(),
        };
    }
    if let Some(rest) = message.strip_prefix("missing value for `")
        && let Some((flag, _)) = rest.split_once('`')
    {
        return ContractError::MissingFlagValue {
            command: CliSubcommand::Init.as_str().to_owned(),
            flag: flag.to_owned(),
            example: example.to_owned(),
        };
    }
    ContractError::InvalidUsage {
        message: message.to_owned(),
        example: example.to_owned(),
    }
}

fn parse_usage_lines(help_output: &str) -> Result<Vec<(String, Vec<String>)>, ContractError> {
    let mut entries = Vec::new();
    let mut in_usage_block = false;
    for raw_line in help_output.lines() {
        let candidate = if let Some(rest) = raw_line.strip_prefix("Usage:") {
            in_usage_block = true;
            rest.trim()
        } else if in_usage_block && raw_line.starts_with(char::is_whitespace) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                in_usage_block = false;
                continue;
            }
            trimmed
        } else {
            in_usage_block = false;
            continue;
        };
        let mut words = candidate.split_whitespace();
        let Some("ruvek") = words.next() else {
            return Err(ContractError::HelpDrift {
                missing: format!(
                    "valid `ruvek <subcommand>` usage declaration (found `{candidate}`)"
                ),
            });
        };
        let Some(command) = words.next() else {
            return Err(ContractError::HelpDrift {
                missing: "subcommand name in `Usage: ruvek ...`".to_owned(),
            });
        };
        let rest: Vec<String> = words.map(ToOwned::to_owned).collect();
        entries.push((command.to_owned(), rest));
    }
    Ok(entries)
}

fn extract_usage_flags(tokens: &[String]) -> Vec<String> {
    let mut flags = Vec::new();
    for tok in tokens {
        for part in tok.split('|') {
            let clean = part.trim_matches(|ch| matches!(ch, '[' | ']' | '(' | ')'));
            let candidate = clean.split('=').next().unwrap_or(clean);
            if candidate.starts_with('-') && candidate != "--" {
                flags.push(candidate.to_owned());
            }
        }
    }
    flags
}

fn extract_usage_suboperations(tokens: &[String], spec: &CommandSpec) -> Vec<String> {
    let mut subops = Vec::new();
    let mut expecting_flag_value = false;
    for tok in tokens {
        if expecting_flag_value {
            expecting_flag_value = false;
            continue;
        }
        let mut saw_flag = false;
        let mut last_flag_takes_value = false;
        for part in tok.split('|') {
            let clean = part.trim_matches(|ch| matches!(ch, '[' | ']' | '(' | ')'));
            if clean == "--" {
                saw_flag = true;
                last_flag_takes_value = false;
                continue;
            }
            let (candidate, inline_val) = match clean.split_once('=') {
                Some((left, right)) => (left, Some(right)),
                None => (clean, None),
            };
            if candidate.starts_with('-') {
                saw_flag = true;
                last_flag_takes_value = inline_val.is_none()
                    && spec
                        .flags()
                        .iter()
                        .any(|flag| flag.name() == candidate && flag.takes_value());
            }
        }
        if saw_flag {
            expecting_flag_value = last_flag_takes_value;
            continue;
        }

        let clean = tok.trim_matches(|ch| matches!(ch, '[' | ']' | '(' | ')'));
        if clean.is_empty() || clean == "|" || clean.contains('=') {
            continue;
        }
        if let Some(inner) = clean.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            if inner.contains('|') || !spec.suboperations().is_empty() {
                for part in inner.split('|') {
                    if !part.is_empty() {
                        subops.push(part.to_owned());
                    }
                }
            }
        } else if clean.contains('|') {
            for part in clean.split('|') {
                if !part.is_empty() {
                    subops.push(part.to_owned());
                }
            }
        } else if !tok.starts_with(['[', '(', '<']) && !tok.ends_with([']', ')', '>']) {
            subops.push(clean.to_owned());
        }
    }
    subops
}
