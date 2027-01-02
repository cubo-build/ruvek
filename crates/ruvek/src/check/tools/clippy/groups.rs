// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Effective Clippy lint and group discovery from `clippy-driver -W help` and
//! left-to-right `rustc` CLI lint flag precedence resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use super::{CliLintLevel, RuleLevel};
use crate::check::tools::runner::{CommandRunner, ToolOutput, first_non_empty_line};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EffectiveRuleState {
    UnknownRule,
    UnrecognizedCliTarget,
    Unset,
    Known {
        level: CliLintLevel,
        weakened_by_cli: bool,
    },
}

/// Authoritative lint and lint-group catalog parsed from the active toolchain's
/// `clippy-driver -W help` output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LintCatalog {
    lints: BTreeMap<String, CliLintLevel>,
    groups: BTreeMap<String, BTreeSet<String>>,
}

impl LintCatalog {
    pub(crate) fn parse_clippy_help(stdout: &str) -> Result<Self, String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Section {
            Other,
            Checks,
            Groups,
        }

        let mut section = Section::Other;
        let mut lints: BTreeMap<String, CliLintLevel> = BTreeMap::new();
        let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for raw_line in stdout.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
                section = if trimmed.starts_with("Lint checks") {
                    Section::Checks
                } else if trimmed.starts_with("Lint groups") {
                    Section::Groups
                } else {
                    Section::Other
                };
                continue;
            }

            match section {
                Section::Other => {}
                Section::Checks => {
                    if trimmed.starts_with("name ") || trimmed.starts_with("----") {
                        continue;
                    }
                    let mut parts = trimmed.split_whitespace();
                    let (Some(raw_name), Some(raw_default)) = (parts.next(), parts.next()) else {
                        continue;
                    };
                    if let Some(default_level) = parse_default_level(raw_default) {
                        lints.insert(normalize_lint_name(raw_name), default_level);
                    }
                }
                Section::Groups => {
                    if trimmed.starts_with("name ") || trimmed.starts_with("----") {
                        continue;
                    }
                    let Some((raw_group, rest)) = split_first_whitespace(trimmed) else {
                        continue;
                    };
                    let group = normalize_lint_name(raw_group);
                    if group == "warnings" {
                        continue;
                    }
                    let mut members = BTreeSet::new();
                    for raw_member in rest.split(',') {
                        let member = normalize_lint_name(raw_member);
                        if !member.is_empty() {
                            lints.entry(member.clone()).or_insert(CliLintLevel::Allow);
                            members.insert(member);
                        }
                    }
                    if !members.is_empty() {
                        groups.entry(group).or_default().extend(members);
                    }
                }
            }
        }

        // `clippy::all` is Clippy's CLI group alias for `clippy::default` (the union of
        // correctness, suspicious, style, complexity, and perf).
        if !groups.contains_key("clippy::all") {
            if let Some(default_members) = groups.get("clippy::default").cloned() {
                groups.insert("clippy::all".to_owned(), default_members);
            } else {
                let default_categories = [
                    "clippy::correctness",
                    "clippy::suspicious",
                    "clippy::style",
                    "clippy::complexity",
                    "clippy::perf",
                ];
                if default_categories
                    .iter()
                    .all(|cat| groups.contains_key(*cat))
                {
                    let union: BTreeSet<String> = default_categories
                        .iter()
                        .flat_map(|cat| groups[*cat].iter().cloned())
                        .collect();
                    groups.insert("clippy::all".to_owned(), union.clone());
                    groups.entry("clippy::default".to_owned()).or_insert(union);
                }
            }
        } else if !groups.contains_key("clippy::default")
            && let Some(all_members) = groups.get("clippy::all").cloned()
        {
            groups.insert("clippy::default".to_owned(), all_members);
        }

        // `bad_style` is `rustc`'s built-in alias for `nonstandard_style`.
        if !groups.contains_key("bad_style")
            && let Some(style_members) = groups.get("nonstandard_style").cloned()
        {
            groups.insert("bad_style".to_owned(), style_members);
        }

        let has_clippy_lints = lints.keys().any(|name| name.starts_with("clippy::"));
        let has_clippy_groups = groups.keys().any(|name| name.starts_with("clippy::"));
        if !has_clippy_lints || !has_clippy_groups {
            return Err(
                "`clippy-driver -W help` output did not contain Clippy lint and group tables"
                    .to_owned(),
            );
        }

        Ok(Self { lints, groups })
    }

    pub(crate) fn contains_lint(&self, normalized_rule: &str) -> bool {
        self.lints.contains_key(normalized_rule)
    }

    pub(crate) fn group_contains(
        &self,
        normalized_group: &str,
        normalized_rule: &str,
    ) -> Option<bool> {
        self.groups
            .get(normalized_group)
            .map(|members| members.contains(normalized_rule))
    }

    #[cfg(test)]
    pub(crate) fn lints(&self) -> &BTreeMap<String, CliLintLevel> {
        &self.lints
    }

    #[cfg(test)]
    pub(crate) fn groups(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.groups
    }
}

pub(crate) fn load_lint_catalog(
    root: &Path,
    runner: &dyn CommandRunner,
) -> Result<LintCatalog, String> {
    match runner.run(root, "clippy-driver", &["-W", "help"]) {
        Ok(output) if output.succeeded() => LintCatalog::parse_clippy_help(&output.stdout),
        Ok(output) => Err(format_driver_failure("clippy-driver -W help", &output)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            load_lint_catalog_from_sysroot(root, runner, &error)
        }
        Err(error) => Err(format!("`clippy-driver -W help` could not run: {error}")),
    }
}

fn load_lint_catalog_from_sysroot(
    root: &Path,
    runner: &dyn CommandRunner,
    initial_error: &io::Error,
) -> Result<LintCatalog, String> {
    let Ok(sysroot_out) = runner.run(root, "rustc", &["--print", "sysroot"]) else {
        return Err(format!(
            "`clippy-driver -W help` could not run: {initial_error}"
        ));
    };
    if !sysroot_out.succeeded() {
        return Err(format!(
            "`clippy-driver -W help` could not run: {initial_error}"
        ));
    }
    let sysroot = sysroot_out.stdout.trim();
    if sysroot.is_empty() {
        return Err(format!(
            "`clippy-driver -W help` could not run: {initial_error}"
        ));
    }
    let binary = if cfg!(windows) {
        "clippy-driver.exe"
    } else {
        "clippy-driver"
    };
    let driver_path = Path::new(sysroot).join("bin").join(binary);
    let driver_str = driver_path.to_string_lossy();
    match runner.run(root, &driver_str, &["-W", "help"]) {
        Ok(output) if output.succeeded() => LintCatalog::parse_clippy_help(&output.stdout),
        Ok(output) => Err(format_driver_failure("clippy-driver -W help", &output)),
        Err(error) => Err(format!("`clippy-driver -W help` could not run: {error}")),
    }
}

fn format_driver_failure(label: &str, output: &ToolOutput) -> String {
    let detail = first_non_empty_line(&output.stderr)
        .or_else(|| first_non_empty_line(&output.stdout))
        .unwrap_or("exited without diagnostic output");
    format!(
        "`{label}` failed with status {}: {detail}",
        output.status.unwrap_or(-1)
    )
}

fn parse_default_level(token: &str) -> Option<CliLintLevel> {
    match token {
        "allow" => Some(CliLintLevel::Allow),
        "warn" => Some(CliLintLevel::Warn),
        "deny" => Some(CliLintLevel::Deny),
        "forbid" => Some(CliLintLevel::Forbid),
        _ => None,
    }
}

fn split_first_whitespace(line: &str) -> Option<(&str, &str)> {
    let split_at = line.find(char::is_whitespace)?;
    let first = &line[..split_at];
    let rest = line[split_at..].trim_start();
    (!first.is_empty() && !rest.is_empty()).then_some((first, rest))
}

pub(crate) fn normalize_lint_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('-', "_")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedCliFlag {
    Level(CliLintLevel),
    ForceWarn,
}

/// Evaluates `configured` (`active_rules`) followed by `extra_args` in left-to-right `rustc`
/// CLI precedence order against the active toolchain's [`LintCatalog`], resolving the special
/// `warnings` pseudo-group separately on final `Warn`-level rules.
pub(crate) fn resolve_effective_rule_state(
    rule_id: &str,
    configured: Option<RuleLevel>,
    extra_args: &[String],
    catalog: &LintCatalog,
) -> EffectiveRuleState {
    let normalized_rule = normalize_lint_name(rule_id);
    if !catalog.contains_lint(&normalized_rule) {
        return EffectiveRuleState::UnknownRule;
    }

    let mut state = match configured {
        Some(RuleLevel::Warn) => EffectiveRuleState::Known {
            level: CliLintLevel::Warn,
            weakened_by_cli: false,
        },
        Some(RuleLevel::Deny) => EffectiveRuleState::Known {
            level: CliLintLevel::Deny,
            weakened_by_cli: false,
        },
        None => EffectiveRuleState::Unset,
    };
    let mut forbid_locked = false;
    let mut force_warn_locked = false;
    let mut warnings_level: Option<CliLintLevel> = None;
    let mut warnings_forbid_locked = false;

    for (flag, raw_target) in cli_lint_flags(extra_args) {
        let target = normalize_lint_name(raw_target);

        // In `rustc`, `warnings` ignores CLI order relative to individual lints/groups and
        // applies after normal level resolution to all lints whose final level would be `Warn`.
        if target == "warnings" {
            match flag {
                ParsedCliFlag::Level(CliLintLevel::Forbid) => {
                    warnings_forbid_locked = true;
                    warnings_level = Some(CliLintLevel::Forbid);
                }
                ParsedCliFlag::Level(level) if !warnings_forbid_locked => {
                    warnings_level = Some(level);
                }
                ParsedCliFlag::ForceWarn => {
                    warnings_level = Some(CliLintLevel::Warn);
                }
                ParsedCliFlag::Level(_) => {}
            }
            continue;
        }

        if target == normalized_rule {
            apply_direct_or_member_flag(
                flag,
                &mut state,
                &mut forbid_locked,
                &mut force_warn_locked,
            );
            continue;
        }

        if let Some(is_member) = catalog.group_contains(&target, &normalized_rule) {
            if is_member {
                apply_direct_or_member_flag(
                    flag,
                    &mut state,
                    &mut forbid_locked,
                    &mut force_warn_locked,
                );
            }
            continue;
        }

        if catalog.contains_lint(&target) {
            // Known distinct individual lint; does not affect `normalized_rule`.
            continue;
        }

        return EffectiveRuleState::UnrecognizedCliTarget;
    }

    if !force_warn_locked && let Some(w_level) = warnings_level {
        match state {
            EffectiveRuleState::Known {
                level: CliLintLevel::Warn,
                ..
            } => match w_level {
                CliLintLevel::Allow => {
                    state = EffectiveRuleState::Known {
                        level: CliLintLevel::Allow,
                        weakened_by_cli: true,
                    };
                }
                CliLintLevel::Deny => {
                    state = EffectiveRuleState::Known {
                        level: CliLintLevel::Deny,
                        weakened_by_cli: false,
                    };
                }
                CliLintLevel::Forbid => {
                    state = EffectiveRuleState::Known {
                        level: CliLintLevel::Forbid,
                        weakened_by_cli: false,
                    };
                }
                CliLintLevel::Warn => {}
            },
            EffectiveRuleState::Unset if w_level == CliLintLevel::Allow => {
                state = EffectiveRuleState::Known {
                    level: CliLintLevel::Allow,
                    weakened_by_cli: true,
                };
            }
            _ => {}
        }
    }

    state
}

fn apply_direct_or_member_flag(
    flag: ParsedCliFlag,
    state: &mut EffectiveRuleState,
    forbid_locked: &mut bool,
    force_warn_locked: &mut bool,
) {
    match flag {
        ParsedCliFlag::ForceWarn => {
            *force_warn_locked = true;
            *state = EffectiveRuleState::Known {
                level: CliLintLevel::Warn,
                weakened_by_cli: true,
            };
        }
        ParsedCliFlag::Level(CliLintLevel::Forbid) if !*force_warn_locked => {
            *forbid_locked = true;
            *state = EffectiveRuleState::Known {
                level: CliLintLevel::Forbid,
                weakened_by_cli: false,
            };
        }
        ParsedCliFlag::Level(level) if !*force_warn_locked && !*forbid_locked => {
            *state = EffectiveRuleState::Known {
                level,
                weakened_by_cli: matches!(level, CliLintLevel::Allow | CliLintLevel::Warn),
            };
        }
        ParsedCliFlag::Level(_) => {}
    }
}

pub(crate) fn referenced_cli_lints(extra_args: &[String]) -> BTreeSet<String> {
    cli_lint_flags(extra_args)
        .into_iter()
        .map(|(_, target)| normalize_lint_name(target))
        .collect()
}

pub(crate) fn has_cli_lint_flags(extra_args: &[String]) -> bool {
    !cli_lint_flags(extra_args).is_empty()
}

fn cli_lint_flags(extra_args: &[String]) -> Vec<(ParsedCliFlag, &str)> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < extra_args.len() {
        let arg = extra_args[index].as_str();
        let parsed = match arg {
            "-A" | "--allow" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Allow), val.as_str()))
            }
            "-W" | "--warn" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Warn), val.as_str()))
            }
            "-D" | "--deny" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Deny), val.as_str()))
            }
            "-F" | "--forbid" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Forbid), val.as_str()))
            }
            "--force-warn" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::ForceWarn, val.as_str()))
            }
            _ => strip_attached_lint_flag(arg),
        };
        if let Some((flag, target)) = parsed
            && !target.is_empty()
        {
            out.push((flag, target));
        }
        index += 1;
    }
    out
}

fn strip_attached_lint_flag(arg: &str) -> Option<(ParsedCliFlag, &str)> {
    if let Some(val) = arg.strip_prefix("--force-warn=") {
        return Some((ParsedCliFlag::ForceWarn, val));
    }
    for (short, long, level) in [
        ("-A", "--allow=", CliLintLevel::Allow),
        ("-W", "--warn=", CliLintLevel::Warn),
        ("-D", "--deny=", CliLintLevel::Deny),
        ("-F", "--forbid=", CliLintLevel::Forbid),
    ] {
        if let Some(val) = arg.strip_prefix(long) {
            return Some((ParsedCliFlag::Level(level), val));
        }
        if let Some(val) = arg.strip_prefix(short) {
            return Some((
                ParsedCliFlag::Level(level),
                val.strip_prefix('=').unwrap_or(val),
            ));
        }
    }
    None
}
