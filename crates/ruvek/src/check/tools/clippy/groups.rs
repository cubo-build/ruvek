// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Effective Clippy lint and group discovery from `clippy-driver -W help` and
//! left-to-right `rustc` CLI lint flag precedence resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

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

/// Exact version and commit identity reported by `cargo clippy --version` / `clippy-driver --version`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DriverIdentity {
    version: String,
    commit: String,
}

impl DriverIdentity {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let line = first_non_empty_line(raw)
            .ok_or_else(|| "Clippy version output was empty".to_owned())?;
        let rest = line
            .strip_prefix("clippy ")
            .ok_or_else(|| format!("unexpected Clippy version header `{line}`"))?
            .trim();
        let (ver_part, paren_part) = rest
            .split_once('(')
            .ok_or_else(|| format!("Clippy version `{line}` is missing commit hash metadata"))?;
        let version = ver_part.trim();
        if version.is_empty() || version.chars().any(char::is_whitespace) {
            return Err(format!("invalid Clippy version token in `{line}`"));
        }
        let inner = paren_part
            .strip_suffix(')')
            .ok_or_else(|| format!("malformed Clippy commit metadata in `{line}`"))?
            .trim();
        let commit = inner.split_whitespace().next().unwrap_or("");
        if commit.len() < 7 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "Clippy version `{line}` is missing a valid hexadecimal commit hash"
            ));
        }
        Ok(Self {
            version: version.to_owned(),
            commit: commit.to_ascii_lowercase(),
        })
    }

    fn display_stamp(&self) -> String {
        format!("clippy {} ({})", self.version, self.commit)
    }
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
            RustcChecks,
            RustcGroups,
            ClippyChecks,
            ClippyGroups,
        }

        if !stdout.ends_with('\n') {
            return Err(
                "truncated `clippy-driver -W help` output: missing trailing newline".to_owned(),
            );
        }

        let mut section = Section::Other;
        let mut rustc_checks: BTreeMap<String, CliLintLevel> = BTreeMap::new();
        let mut clippy_checks: BTreeMap<String, CliLintLevel> = BTreeMap::new();
        let mut rustc_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut clippy_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut saw_warnings_group = false;

        for raw_line in stdout.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
                section = match trimmed {
                    "Lint checks provided by rustc:" => Section::RustcChecks,
                    "Lint groups provided by rustc:" => Section::RustcGroups,
                    "Lint checks loaded by this crate:" => Section::ClippyChecks,
                    "Lint groups loaded by this crate:" => Section::ClippyGroups,
                    _ => Section::Other,
                };
                continue;
            }

            match section {
                Section::Other => {}
                Section::RustcChecks | Section::ClippyChecks => {
                    if is_checks_table_header(trimmed) {
                        continue;
                    }
                    let mut parts = trimmed.split_whitespace();
                    let (Some(raw_name), Some(raw_default)) = (parts.next(), parts.next()) else {
                        return Err(
                            "truncated or malformed lint check row in `clippy-driver -W help`"
                                .to_owned(),
                        );
                    };
                    let Some(default_level) = parse_default_level(raw_default) else {
                        return Err(
                            "invalid default lint level in `clippy-driver -W help` check table"
                                .to_owned(),
                        );
                    };
                    let name = normalize_lint_name(raw_name);
                    if name.is_empty() {
                        return Err(
                            "empty lint name in `clippy-driver -W help` check table".to_owned()
                        );
                    }
                    if section == Section::ClippyChecks {
                        if !name.starts_with("clippy::") {
                            return Err(format!(
                                "unexpected non-Clippy lint `{name}` in Clippy check table"
                            ));
                        }
                        clippy_checks.insert(name, default_level);
                    } else {
                        rustc_checks.insert(name, default_level);
                    }
                }
                Section::RustcGroups | Section::ClippyGroups => {
                    if is_groups_table_header(trimmed) {
                        continue;
                    }
                    let Some((raw_group, rest)) = split_first_whitespace(trimmed) else {
                        return Err(
                            "truncated or malformed lint group row in `clippy-driver -W help`"
                                .to_owned(),
                        );
                    };
                    let group = normalize_lint_name(raw_group);
                    if group == "warnings" {
                        if section == Section::ClippyGroups {
                            return Err(
                                "unexpected `warnings` row in Clippy lint groups table".to_owned()
                            );
                        }
                        saw_warnings_group = true;
                        continue;
                    }
                    if section == Section::ClippyGroups && !group.starts_with("clippy::") {
                        return Err(format!(
                            "unexpected non-Clippy group `{group}` in Clippy group table"
                        ));
                    }
                    let mut members = BTreeSet::new();
                    for raw_member in rest.split(',') {
                        let member = normalize_lint_name(raw_member);
                        if member.is_empty() {
                            return Err(format!(
                                "truncated or malformed member list for lint group `{group}`"
                            ));
                        }
                        members.insert(member);
                    }
                    let target_groups = if section == Section::ClippyGroups {
                        &mut clippy_groups
                    } else {
                        &mut rustc_groups
                    };
                    target_groups.entry(group).or_default().extend(members);
                }
            }
        }

        if rustc_checks.is_empty()
            || rustc_groups.is_empty()
            || clippy_checks.is_empty()
            || clippy_groups.is_empty()
            || !saw_warnings_group
        {
            return Err(
                "`clippy-driver -W help` output did not contain complete rustc and Clippy lint and group tables"
                    .to_owned(),
            );
        }

        let mut lints = rustc_checks;
        for (name, level) in &clippy_checks {
            lints.insert(name.clone(), *level);
        }

        // Validate every group member against the independent `checks` tables without
        // inventing lints from group rows (catching mid-token truncations such as `map-iden`).
        for (group, members) in &rustc_groups {
            for member in members {
                if !lints.contains_key(member) {
                    return Err(format!(
                        "inconsistent or truncated `clippy-driver -W help` catalog: group `{group}` references unregistered lint `{member}`"
                    ));
                }
            }
        }
        for (group, members) in &clippy_groups {
            for member in members {
                if !clippy_checks.contains_key(member) {
                    return Err(format!(
                        "inconsistent or truncated `clippy-driver -W help` catalog: Clippy group `{group}` references unregistered Clippy lint `{member}`"
                    ));
                }
            }
        }

        // Every Clippy lint declared in `Lint checks loaded by this crate:` must belong to at
        // least one non-default Clippy category group in `Lint groups loaded by this crate:`.
        let covered_clippy_lints: BTreeSet<&str> = clippy_groups
            .iter()
            .filter(|(group, _)| *group != "clippy::default" && *group != "clippy::all")
            .flat_map(|(_, members)| members.iter().map(String::as_str))
            .collect();
        if let Some(uncovered) = clippy_checks
            .keys()
            .find(|lint| !covered_clippy_lints.contains(lint.as_str()))
        {
            return Err(format!(
                "truncated `clippy-driver -W help` catalog: Clippy lint `{uncovered}` is missing from Clippy category groups"
            ));
        }

        let default_categories = [
            "clippy::correctness",
            "clippy::suspicious",
            "clippy::style",
            "clippy::complexity",
            "clippy::perf",
        ];
        if let Some(default_members) = clippy_groups.get("clippy::default")
            && default_categories
                .iter()
                .all(|cat| clippy_groups.contains_key(*cat))
        {
            let expected_default: BTreeSet<String> = default_categories
                .iter()
                .flat_map(|cat| clippy_groups[*cat].iter().cloned())
                .collect();
            if *default_members != expected_default {
                return Err(
                    "inconsistent or truncated `clippy-driver -W help` catalog: `clippy::default` does not match default Clippy categories"
                        .to_owned(),
                );
            }
        }

        let mut groups = rustc_groups;
        groups.extend(clippy_groups);

        // `clippy::all` is Clippy's CLI group alias for `clippy::default`.
        if !groups.contains_key("clippy::all") {
            if let Some(default_members) = groups.get("clippy::default").cloned() {
                groups.insert("clippy::all".to_owned(), default_members);
            } else if default_categories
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
    expected_cargo_clippy_version: &str,
    runner: &dyn CommandRunner,
) -> Result<LintCatalog, String> {
    let exe = driver_executable_name();
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|val| {
            std::env::split_paths(&val)
                .filter(|dir| dir.join(exe).is_file())
                .collect()
        })
        .unwrap_or_default();
    load_lint_catalog_with_paths(root, expected_cargo_clippy_version, &path_dirs, runner)
}

pub(crate) fn load_lint_catalog_with_paths(
    root: &Path,
    expected_cargo_clippy_version: &str,
    search_dirs: &[PathBuf],
    runner: &dyn CommandRunner,
) -> Result<LintCatalog, String> {
    let expected = DriverIdentity::parse(expected_cargo_clippy_version)
        .map_err(|reason| format!("could not verify active `cargo clippy` version: {reason}"))?;
    let exe = driver_executable_name();
    let mut tested_programs: BTreeSet<String> = BTreeSet::new();
    let mut last_mismatch: Option<String> = None;
    let mut first_unavailable: Option<String> = None;

    // 1. Prefer the active toolchain sysroot (`rustc --print sysroot` -> `<sysroot>/bin/clippy-driver`)
    // rather than assuming the first `clippy-driver` on `PATH` belongs to `cargo clippy`.
    if let Ok(sysroot_out) = runner.run(root, "rustc", &["--print", "sysroot"])
        && sysroot_out.succeeded()
    {
        let sysroot = sysroot_out.stdout.trim();
        if !sysroot.is_empty() {
            let sysroot_driver = Path::new(sysroot).join("bin").join(exe);
            let prog = sysroot_driver.to_string_lossy().into_owned();
            if tested_programs.insert(prog.clone()) {
                match probe_and_load_candidate(root, &prog, &expected, runner) {
                    CandidateOutcome::Matched(res) => return res,
                    CandidateOutcome::Mismatch(err) => last_mismatch = Some(err),
                    CandidateOutcome::Unavailable(err) => {
                        first_unavailable.get_or_insert(err);
                    }
                }
            }
        }
    }

    // 2. Check `rustup which clippy-driver` (respecting directory overrides / `rust-toolchain.toml`).
    if let Ok(which_out) = runner.run(root, "rustup", &["which", "clippy-driver"])
        && which_out.succeeded()
    {
        let which_path = which_out.stdout.trim();
        if !which_path.is_empty() && tested_programs.insert(which_path.to_owned()) {
            match probe_and_load_candidate(root, which_path, &expected, runner) {
                CandidateOutcome::Matched(res) => return res,
                CandidateOutcome::Mismatch(err) => last_mismatch = Some(err),
                CandidateOutcome::Unavailable(err) => {
                    first_unavailable.get_or_insert(err);
                }
            }
        }
    }

    // 3. Check `clippy-driver` on `PATH`, only accepting it if its version and commit match `cargo clippy`.
    let mut bare_not_found = false;
    if tested_programs.insert("clippy-driver".to_owned()) {
        match probe_and_load_candidate_tracking_not_found(
            root,
            "clippy-driver",
            &expected,
            runner,
            &mut bare_not_found,
        ) {
            CandidateOutcome::Matched(res) => return res,
            CandidateOutcome::Mismatch(err) => last_mismatch = Some(err),
            CandidateOutcome::Unavailable(err) => {
                first_unavailable.get_or_insert(err);
            }
        }
    }

    // 4. If the first `clippy-driver` on `PATH` diverged or failed, check remaining `PATH` directories.
    if !bare_not_found {
        for dir in search_dirs {
            let candidate = dir.join(exe).to_string_lossy().into_owned();
            if !tested_programs.insert(candidate.clone()) {
                continue;
            }
            match probe_and_load_candidate(root, &candidate, &expected, runner) {
                CandidateOutcome::Matched(res) => return res,
                CandidateOutcome::Mismatch(err) => last_mismatch = Some(err),
                CandidateOutcome::Unavailable(err) => {
                    first_unavailable.get_or_insert(err);
                }
            }
        }
    }

    Err(last_mismatch
        .or(first_unavailable)
        .unwrap_or_else(|| "`clippy-driver` could not be located".to_owned()))
}

enum CandidateOutcome {
    Matched(Result<LintCatalog, String>),
    Mismatch(String),
    Unavailable(String),
}

fn probe_and_load_candidate(
    root: &Path,
    program: &str,
    expected: &DriverIdentity,
    runner: &dyn CommandRunner,
) -> CandidateOutcome {
    let mut ignored_not_found = false;
    probe_and_load_candidate_tracking_not_found(
        root,
        program,
        expected,
        runner,
        &mut ignored_not_found,
    )
}

fn probe_and_load_candidate_tracking_not_found(
    root: &Path,
    program: &str,
    expected: &DriverIdentity,
    runner: &dyn CommandRunner,
    was_not_found: &mut bool,
) -> CandidateOutcome {
    let version_out = match runner.run(root, program, &["--version"]) {
        Ok(output) if output.succeeded() => output,
        Ok(output) => {
            return CandidateOutcome::Unavailable(format_driver_failure(
                &format!("{program} --version"),
                &output,
            ));
        }
        Err(error) => {
            *was_not_found = error.kind() == io::ErrorKind::NotFound;
            return CandidateOutcome::Unavailable(format!(
                "`{program} --version` could not run: {error}"
            ));
        }
    };

    let actual = match DriverIdentity::parse(&version_out.stdout) {
        Ok(identity) => identity,
        Err(reason) => {
            return CandidateOutcome::Mismatch(format!(
                "`{program} --version` could not be verified against `{}`: {reason}",
                expected.display_stamp()
            ));
        }
    };

    if actual != *expected {
        return CandidateOutcome::Mismatch(format!(
            "`{program}` reported `{}` which does not match active `cargo clippy` `{}`",
            actual.display_stamp(),
            expected.display_stamp()
        ));
    }

    let help_res = match runner.run(root, program, &["-W", "help"]) {
        Ok(output) if output.succeeded() => LintCatalog::parse_clippy_help(&output.stdout),
        Ok(output) => Err(format_driver_failure(
            &format!("{program} -W help"),
            &output,
        )),
        Err(error) => Err(format!("`{program} -W help` could not run: {error}")),
    };
    CandidateOutcome::Matched(help_res)
}

const fn driver_executable_name() -> &'static str {
    if cfg!(windows) {
        "clippy-driver.exe"
    } else {
        "clippy-driver"
    }
}

fn is_checks_table_header(trimmed: &str) -> bool {
    (trimmed.starts_with("name ") && trimmed.contains("default") && trimmed.contains("meaning"))
        || is_dash_separator_row(trimmed)
}

fn is_groups_table_header(trimmed: &str) -> bool {
    (trimmed.starts_with("name ") && trimmed.contains("sub-lints"))
        || is_dash_separator_row(trimmed)
}

fn is_dash_separator_row(trimmed: &str) -> bool {
    trimmed.contains('-') && trimmed.bytes().all(|byte| byte == b'-' || byte == b' ')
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
