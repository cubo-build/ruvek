//! Read-only extraction of build settings from a resolved [`Plan`].
//!
//! This module inspects arguments, environment variables, and Cargo config
//! files without executing project wrappers or mutating any files. Unreadable
//! or unsupported configuration syntax is surfaced as unknown probe evidence
//! so the caller never asserts compatibility without proof.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::build::cargo::Plan;

use super::UnknownReason;
use super::redact::{normalize_flag_value, path_label, target_triple_label, wrapper_value_label};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum EffectiveRustflags {
    Uniform(Vec<String>),
    PerTarget(BTreeMap<String, Vec<String>>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PlanSettings {
    pub(super) target_triples: Vec<String>,
    pub(super) effective_rustflags: Option<EffectiveRustflags>,
    pub(super) cargo_flags: Vec<String>,
    pub(super) rustc_wrapper: Option<String>,
    pub(super) rustc_workspace_wrapper: Option<String>,
}

#[derive(Default)]
struct ConfigValues {
    targets: Option<Vec<String>>,
    rustflags: Option<Vec<String>>,
    exact_target_rustflags: BTreeMap<String, Vec<String>>,
    cfg_target_rustflags: Vec<(CfgExpr, Vec<String>)>,
    rustc_wrapper: Option<(String, PathBuf)>,
    rustc_workspace_wrapper: Option<(String, PathBuf)>,
}

impl ConfigValues {
    fn insert_target_rustflags(&mut self, spec: &str, flags: Vec<String>) -> Result<(), String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty target specification in Cargo config".to_owned());
        }
        if is_cfg_spec(trimmed) {
            let expr = parse_cfg_expr(trimmed)?;
            if let Some((_, existing)) = self
                .cfg_target_rustflags
                .iter_mut()
                .find(|(candidate, _)| *candidate == expr)
            {
                *existing = flags;
            } else {
                self.cfg_target_rustflags.push((expr, flags));
            }
        } else {
            self.exact_target_rustflags
                .insert(trimmed.to_owned(), flags);
        }
        Ok(())
    }
}

pub(super) fn extract(
    plan: &Plan,
    host: Option<&str>,
) -> (PlanSettings, Vec<(UnknownReason, String)>) {
    let environment = plan.environment();
    let cwd = plan.directory();
    let workspace = plan.workspace();
    let mut unknowns = Vec::new();

    let file_config = read_config_files(
        cwd,
        workspace,
        environment,
        plan.system_home(),
        &mut unknowns,
    );
    let cli_config = read_cli_config_overrides(cwd, workspace, plan.config_args(), &mut unknowns);
    let parsed_args = parse_plan_arguments(plan.arguments(), workspace);

    let raw_targets = if !parsed_args.targets.is_empty() {
        parsed_args.targets
    } else if let Some(targets) = &cli_config.targets {
        targets.clone()
    } else if let Some(target) = env_var(environment, "CARGO_BUILD_TARGET")
        .and_then(OsStr::to_str)
        .filter(|v| !v.is_empty())
    {
        vec![target.to_owned()]
    } else {
        file_config.targets.clone().unwrap_or_default()
    };

    let target_triples = raw_targets
        .iter()
        .map(|triple| target_triple_label(triple, workspace))
        .collect();

    let active_targets = if !raw_targets.is_empty() {
        Some(raw_targets)
    } else {
        host.map(|triple| vec![triple.to_owned()])
    };

    let effective_rustflags = resolve_effective_rustflags(
        environment,
        &cli_config,
        &file_config,
        active_targets.as_deref(),
        workspace,
        &mut unknowns,
    );

    let rustc_wrapper = extract_wrapper(
        environment,
        "RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        cli_config.rustc_wrapper.as_ref(),
        file_config.rustc_wrapper.as_ref(),
        cwd,
        workspace,
    );
    let rustc_workspace_wrapper = extract_wrapper(
        environment,
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        cli_config.rustc_workspace_wrapper.as_ref(),
        file_config.rustc_workspace_wrapper.as_ref(),
        cwd,
        workspace,
    );

    (
        PlanSettings {
            target_triples,
            effective_rustflags,
            cargo_flags: parsed_args.other_flags,
            rustc_wrapper,
            rustc_workspace_wrapper,
        },
        unknowns,
    )
}

pub(super) fn env_var<'a>(
    environment: &'a [(OsString, OsString)],
    name: &str,
) -> Option<&'a OsStr> {
    environment.iter().find_map(|(key, value)| {
        let matches = if cfg!(windows) {
            key.eq_ignore_ascii_case(OsStr::new(name))
        } else {
            key == name
        };
        matches.then_some(value.as_os_str())
    })
}

pub(super) fn find_program(
    program: &OsStr,
    base: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
) -> Option<PathBuf> {
    let path = Path::new(program);
    if path.is_absolute() || path.file_name() != Some(program) {
        let candidate = base.join(path);
        return is_executable_file(&candidate).then_some(candidate);
    }
    #[cfg(windows)]
    let name = if program.as_encoded_bytes().contains(&b'.') {
        path.to_path_buf()
    } else {
        path.with_extension("exe")
    };
    #[cfg(not(windows))]
    let name = path;
    let path_var = env_var(environment, "PATH")?;
    env::split_paths(path_var)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| cwd.join(dir).join(name.as_os_str()))
        .find(|candidate| is_executable_file(candidate))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Resolves effective `rustflags` for the active compilation target(s) using
/// Cargo's mutually exclusive precedence tiers:
/// 1. `CARGO_ENCODED_RUSTFLAGS`
/// 2. `RUSTFLAGS`
/// 3. Matching `target.<triple>.rustflags` (`--config` \> `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`
///    \> `.cargo/config.toml`) joined with matching `target.<cfg>.rustflags`
///    (`--config` \> `.cargo/config.toml`), when non-empty
/// 4. `build.rustflags` (`--config` \> `CARGO_BUILD_RUSTFLAGS` \> `.cargo/config.toml`)
fn resolve_effective_rustflags(
    environment: &[(OsString, OsString)],
    cli_config: &ConfigValues,
    file_config: &ConfigValues,
    active_targets: Option<&[String]>,
    workspace: &Path,
    unknowns: &mut Vec<(UnknownReason, String)>,
) -> Option<EffectiveRustflags> {
    if let Some(encoded) = env_var(environment, "CARGO_ENCODED_RUSTFLAGS") {
        let text = encoded.to_string_lossy();
        let flags = if text.is_empty() {
            Vec::new()
        } else {
            text.split('\x1f')
                .map(|flag| normalize_flag_value(flag, workspace))
                .collect()
        };
        return Some(EffectiveRustflags::Uniform(flags));
    }

    if let Some(raw) = env_var(environment, "RUSTFLAGS") {
        let flags = normalize_flags(&split_whitespace_flags(&raw.to_string_lossy()), workspace);
        return Some(EffectiveRustflags::Uniform(flags));
    }

    let build_rustflags = extract_build_rustflags(environment, cli_config, file_config, workspace);
    let exact_map = merge_exact_target_rustflags(environment, cli_config, file_config, workspace);
    let cfg_entries = merge_cfg_target_rustflags(cli_config, file_config, workspace);

    if exact_map.is_empty() && cfg_entries.is_empty() {
        return Some(EffectiveRustflags::Uniform(build_rustflags));
    }

    let targets = active_targets?;
    if targets.is_empty() {
        return Some(EffectiveRustflags::Uniform(build_rustflags));
    }

    let mut resolved = Vec::with_capacity(targets.len());
    for target in targets {
        let mut tier3 = Vec::new();
        if let Some(exact) = lookup_exact_target_flags(&exact_map, target, workspace) {
            tier3.extend(exact.iter().cloned());
        }
        for (expr, flags) in &cfg_entries {
            match eval_target_cfg(expr, target) {
                CfgEval::True => tier3.extend(flags.iter().cloned()),
                CfgEval::False => {}
                CfgEval::Unknown(reason) => {
                    unknowns.push((
                        UnknownReason::UnparseableOutput,
                        format!("cannot evaluate Cargo target cfg predicate: {reason}"),
                    ));
                    return None;
                }
            }
        }
        let effective = if tier3.is_empty() {
            build_rustflags.clone()
        } else {
            tier3
        };
        resolved.push((target_triple_label(target, workspace), effective));
    }

    if resolved.windows(2).all(|pair| pair[0].1 == pair[1].1) {
        return Some(EffectiveRustflags::Uniform(
            resolved.into_iter().next().expect("non-empty targets").1,
        ));
    }

    let mut per_target = BTreeMap::new();
    for (label, flags) in resolved {
        per_target.insert(label, flags);
    }
    Some(EffectiveRustflags::PerTarget(per_target))
}

fn extract_build_rustflags(
    environment: &[(OsString, OsString)],
    cli_config: &ConfigValues,
    file_config: &ConfigValues,
    workspace: &Path,
) -> Vec<String> {
    let raw = if let Some(flags) = &cli_config.rustflags {
        flags.clone()
    } else if let Some(raw) = env_var(environment, "CARGO_BUILD_RUSTFLAGS") {
        split_whitespace_flags(&raw.to_string_lossy())
    } else {
        file_config.rustflags.clone().unwrap_or_default()
    };
    normalize_flags(&raw, workspace)
}

fn merge_exact_target_rustflags(
    environment: &[(OsString, OsString)],
    cli_config: &ConfigValues,
    file_config: &ConfigValues,
    workspace: &Path,
) -> BTreeMap<String, Vec<String>> {
    let mut merged = BTreeMap::new();
    for (target, flags) in &file_config.exact_target_rustflags {
        merged.insert(
            exact_target_lookup_key(target, workspace),
            normalize_flags(flags, workspace),
        );
    }
    for (key, value) in environment {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if let Some(mid) = upper
            .strip_prefix("CARGO_TARGET_")
            .and_then(|rest| rest.strip_suffix("_RUSTFLAGS"))
            && !mid.is_empty()
        {
            let raw = split_whitespace_flags(&value.to_string_lossy());
            merged.insert(mid.to_owned(), normalize_flags(&raw, workspace));
        }
    }
    for (target, flags) in &cli_config.exact_target_rustflags {
        merged.insert(
            exact_target_lookup_key(target, workspace),
            normalize_flags(flags, workspace),
        );
    }
    merged
}

fn merge_cfg_target_rustflags(
    cli_config: &ConfigValues,
    file_config: &ConfigValues,
    workspace: &Path,
) -> Vec<(CfgExpr, Vec<String>)> {
    let mut merged: Vec<(CfgExpr, Vec<String>)> = file_config
        .cfg_target_rustflags
        .iter()
        .map(|(expr, flags)| (expr.clone(), normalize_flags(flags, workspace)))
        .collect();
    for (expr, flags) in &cli_config.cfg_target_rustflags {
        let normalized = normalize_flags(flags, workspace);
        if let Some((_, existing)) = merged.iter_mut().find(|(candidate, _)| candidate == expr) {
            *existing = normalized;
        } else {
            merged.push((expr.clone(), normalized));
        }
    }
    merged
}

fn normalize_flags(flags: &[String], workspace: &Path) -> Vec<String> {
    flags
        .iter()
        .map(|flag| normalize_flag_value(flag, workspace))
        .collect()
}

fn exact_target_lookup_key(spec: &str, workspace: &Path) -> String {
    let trimmed = spec.trim();
    if trimmed.contains(['/', '\\']) || trimmed.ends_with(".json") {
        return target_triple_label(trimmed, workspace);
    }
    canonical_triple_env_key(trimmed)
}

fn canonical_triple_env_key(spec: &str) -> String {
    spec.trim().to_ascii_uppercase().replace(['-', '.'], "_")
}

fn lookup_exact_target_flags<'a>(
    exact_map: &'a BTreeMap<String, Vec<String>>,
    target: &str,
    workspace: &Path,
) -> Option<&'a [String]> {
    let primary = exact_target_lookup_key(target, workspace);
    if let Some(flags) = exact_map.get(&primary) {
        return Some(flags);
    }
    if (target.contains(['/', '\\']) || target.ends_with(".json"))
        && let Some(stem) = Path::new(target).file_stem().and_then(OsStr::to_str)
    {
        let stem_key = canonical_triple_env_key(stem);
        if let Some(flags) = exact_map.get(&stem_key) {
            return Some(flags);
        }
    }
    None
}

fn extract_wrapper(
    environment: &[(OsString, OsString)],
    direct_var: &str,
    config_var: &str,
    cli: Option<&(String, PathBuf)>,
    file: Option<&(String, PathBuf)>,
    cwd: &Path,
    workspace: &Path,
) -> Option<String> {
    let (raw, base): (&OsStr, &Path) = if let Some(val) = env_var(environment, direct_var) {
        if val.is_empty() {
            return None;
        }
        (val, cwd)
    } else if let Some((val, base)) = cli {
        if val.is_empty() {
            return None;
        }
        (OsStr::new(val), base.as_path())
    } else if let Some(val) = env_var(environment, config_var) {
        if val.is_empty() {
            return None;
        }
        (val, cwd)
    } else if let Some((val, base)) = file {
        if val.is_empty() {
            return None;
        }
        (OsStr::new(val), base.as_path())
    } else {
        return None;
    };

    let resolved = find_program(raw, base, cwd, environment)
        .and_then(|path| fs::canonicalize(&path).ok().or(Some(path)));
    Some(wrapper_value_label(raw, resolved.as_deref(), workspace))
}

struct ParsedArgs {
    targets: Vec<String>,
    other_flags: Vec<String>,
}

fn parse_plan_arguments(arguments: &[OsString], workspace: &Path) -> ParsedArgs {
    let mut targets = Vec::new();
    let mut other_flags = Vec::new();
    // Skip index 0 (the Cargo subcommand, compared separately via Plan::mode()).
    let mut iter = arguments.iter().skip(1).peekable();
    let mut after_separator = false;

    while let Some(arg) = iter.next() {
        let text = arg.to_string_lossy();
        if after_separator {
            other_flags.push(normalize_flag_value(&text, workspace));
            continue;
        }
        if text == "--" {
            after_separator = true;
            other_flags.push("--".to_owned());
            continue;
        }

        if let Some((name, attached)) = split_eq(&text) {
            match name {
                "--manifest-path" | "--target-dir" | "--profile" | "--features" | "-F"
                | "--config" | "--color" | "--message-format" => {
                    if attached.is_none() {
                        let _ = iter.next();
                    }
                }
                "--target" => {
                    let val = attached
                        .map(str::to_owned)
                        .or_else(|| iter.next().map(|v| v.to_string_lossy().into_owned()));
                    if let Some(v) = val.filter(|v| !v.is_empty()) {
                        targets.push(v);
                    }
                }
                "--release"
                | "-r"
                | "--all-features"
                | "--no-default-features"
                | "--verbose"
                | "-v"
                | "-vv"
                | "--quiet"
                | "-q" => {}
                _ => {
                    other_flags.push(normalize_flag_value(&text, workspace));
                }
            }
        }
    }

    ParsedArgs {
        targets,
        other_flags,
    }
}

fn split_eq(arg: &str) -> Option<(&str, Option<&str>)> {
    if let Some((name, value)) = arg.split_once('=') {
        Some((name, Some(value)))
    } else {
        Some((arg, None))
    }
}

fn split_whitespace_flags(raw: &str) -> Vec<String> {
    raw.split_ascii_whitespace().map(str::to_owned).collect()
}

fn read_config_files(
    cwd: &Path,
    workspace: &Path,
    environment: &[(OsString, OsString)],
    system_home: Option<&Path>,
    unknowns: &mut Vec<(UnknownReason, String)>,
) -> ConfigValues {
    let mut values = ConfigValues::default();
    let home = cargo_home(cwd, environment, system_home);
    let dirs: Vec<_> = cwd.ancestors().map(|dir| dir.join(".cargo")).collect();
    for dir in home.iter().chain(dirs.iter().rev()) {
        for filename in ["config", "config.toml"] {
            let file = dir.join(filename);
            let label = path_label(&file, workspace);
            match fs::metadata(&file) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    unknowns.push((
                        UnknownReason::UnreadableDirectory,
                        format!("cannot inspect Cargo config {label} ({})", error.kind()),
                    ));
                    break;
                }
                Ok(meta) if !meta.is_file() => {
                    unknowns.push((
                        UnknownReason::UnparseableOutput,
                        format!("Cargo config {label} is not a regular file"),
                    ));
                    break;
                }
                Ok(_) => {}
            }
            match fs::read_to_string(&file) {
                Ok(text) => {
                    let base = dir.parent().unwrap_or(cwd);
                    if let Err(reason) = parse_build_config(&text, base, &mut values) {
                        unknowns.push((
                            UnknownReason::UnparseableOutput,
                            format!("cannot parse Cargo config {label}: {reason}"),
                        ));
                    }
                }
                Err(error) => {
                    unknowns.push((
                        UnknownReason::UnreadableDirectory,
                        format!("cannot read Cargo config {label} ({})", error.kind()),
                    ));
                }
            }
            break;
        }
    }
    values
}

fn read_cli_config_overrides(
    cwd: &Path,
    workspace: &Path,
    config_args: &[OsString],
    unknowns: &mut Vec<(UnknownReason, String)>,
) -> ConfigValues {
    let mut values = ConfigValues::default();
    for arg in config_args {
        let file = cwd.join(arg);
        match fs::metadata(&file) {
            Ok(meta) if meta.is_file() => {
                let label = path_label(&file, workspace);
                match fs::read_to_string(&file) {
                    Ok(text) => {
                        let base = file.parent().and_then(Path::parent).unwrap_or(cwd);
                        if let Err(reason) = parse_build_config(&text, base, &mut values) {
                            unknowns.push((
                                UnknownReason::UnparseableOutput,
                                format!("cannot parse --config file {label}: {reason}"),
                            ));
                        }
                    }
                    Err(error) => {
                        unknowns.push((
                            UnknownReason::UnreadableDirectory,
                            format!("cannot read --config file {label} ({})", error.kind()),
                        ));
                    }
                }
                continue;
            }
            Ok(_) => {
                let label = path_label(&file, workspace);
                unknowns.push((
                    UnknownReason::UnparseableOutput,
                    format!("--config path {label} is not a regular file"),
                ));
                continue;
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                let label = path_label(&file, workspace);
                unknowns.push((
                    UnknownReason::UnreadableDirectory,
                    format!("cannot inspect --config path {label} ({})", error.kind()),
                ));
                continue;
            }
            Err(_) => {}
        }

        if let Some(inline) = arg.to_str().filter(|s| s.contains('=')) {
            if let Err(reason) = parse_build_config(inline, cwd, &mut values) {
                unknowns.push((
                    UnknownReason::UnparseableOutput,
                    format!("cannot parse inline --config override: {reason}"),
                ));
            }
        } else {
            unknowns.push((
                UnknownReason::UnparseableOutput,
                "unrecognized --config override".to_owned(),
            ));
        }
    }
    values
}

fn cargo_home(
    cwd: &Path,
    environment: &[(OsString, OsString)],
    system_home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = env_var(environment, "CARGO_HOME").filter(|p| !p.is_empty()) {
        return Some(cwd.join(path));
    }
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let home = match env_var(environment, key).filter(|p| !p.is_empty()) {
        Some(path) => Path::new(path),
        None => system_home?,
    };
    Some(cwd.join(home).join(".cargo"))
}

// --- Read-only fail-closed TOML parser for Cargo configuration ---

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Newline,
    Open,
    Close,
    OpenBrace,
    CloseBrace,
    Equals,
    Comma,
    Dot,
    Str(String),
    Bare(String),
}

enum Section {
    Table(Vec<String>),
    OtherArrayTable,
}

/// Read-only parser for `[build]` and `[target.*]` Cargo configuration keys
/// relevant to cache compatibility, supporting bare and quoted TOML keys,
/// dotted keys, multiline arrays, and inline tables. Returns an error on
/// unsupported or malformed syntax so the caller fails closed.
fn parse_build_config(text: &str, base: &Path, out: &mut ConfigValues) -> Result<(), String> {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    let tokens = lex_toml(stripped)?;
    check_balanced_delimiters(&tokens)?;

    let mut section = Section::Table(Vec::new());
    let mut seen_keys = BTreeSet::new();

    for raw_stmt in split_top_level(&tokens, &Token::Newline) {
        let stmt = trim_newlines(raw_stmt);
        if stmt.is_empty() {
            continue;
        }

        if let [
            Token::Open,
            Token::Open,
            inner @ ..,
            Token::Close,
            Token::Close,
        ] = stmt
            && !inner
                .iter()
                .any(|tok| matches!(tok, Token::Open | Token::Close | Token::Equals))
        {
            let path = parse_key_tokens(inner)?;
            if path
                .first()
                .is_some_and(|root| matches!(root.as_str(), "build" | "target" | "include" | "env"))
            {
                return Err("unsupported array-of-tables header for Cargo build config".to_owned());
            }
            section = Section::OtherArrayTable;
            continue;
        }

        if let [Token::Open, inner @ .., Token::Close] = stmt
            && !inner
                .iter()
                .any(|tok| matches!(tok, Token::Open | Token::Close | Token::Equals))
        {
            let path = parse_key_tokens(inner)?;
            section = Section::Table(path);
            continue;
        }

        let Some((key_tokens, val_tokens)) = split_first_top_level_equals(stmt) else {
            return Err("malformed statement in Cargo config".to_owned());
        };
        let key_path = parse_key_tokens(key_tokens)?;
        let val_tokens = trim_newlines(val_tokens);
        validate_toml_value(val_tokens)?;

        if let Section::Table(sec_path) = &section {
            let mut full_path = Vec::with_capacity(sec_path.len() + key_path.len());
            full_path.extend(sec_path.iter().cloned());
            full_path.extend(key_path);
            apply_config_assignment(&full_path, val_tokens, base, &mut seen_keys, out)?;
        }
    }

    Ok(())
}

fn apply_config_assignment(
    path: &[String],
    value: &[Token],
    base: &Path,
    seen_keys: &mut BTreeSet<Vec<String>>,
    out: &mut ConfigValues,
) -> Result<(), String> {
    let Some(root) = path.first().map(String::as_str) else {
        return Err("empty key path in Cargo config".to_owned());
    };

    if root == "include" {
        return Err("unsupported Cargo config include directive".to_owned());
    }

    if is_outer_inline_table(value) && matches!(root, "build" | "target" | "env") {
        let inner = trim_newlines(&value[1..value.len() - 1]);
        if inner.is_empty() {
            if !seen_keys.insert(path.to_vec()) {
                return Err("duplicate key in Cargo config".to_owned());
            }
            return Ok(());
        }
        let entries: Vec<&[Token]> = split_top_level(inner, &Token::Comma).collect();
        let last_idx = entries.len().saturating_sub(1);
        for (idx, raw_entry) in entries.into_iter().enumerate() {
            let entry = trim_newlines(raw_entry);
            if entry.is_empty() {
                if idx == last_idx && idx > 0 {
                    continue;
                }
                return Err("empty inline table entry in Cargo config".to_owned());
            }
            let Some((sub_key_tokens, sub_val_tokens)) = split_first_top_level_equals(entry) else {
                return Err("malformed inline table entry in Cargo config".to_owned());
            };
            let sub_key = parse_key_tokens(sub_key_tokens)?;
            let sub_val = trim_newlines(sub_val_tokens);
            let mut child_path = Vec::with_capacity(path.len() + sub_key.len());
            child_path.extend(path.iter().cloned());
            child_path.extend(sub_key);
            apply_config_assignment(&child_path, sub_val, base, seen_keys, out)?;
        }
        return Ok(());
    }

    if !seen_keys.insert(path.to_vec()) {
        return Err("duplicate key in Cargo config".to_owned());
    }

    match path {
        [b] if b == "build" => Err("build configuration must be a table".to_owned()),
        [b, key] if b == "build" => apply_build_key(key, value, base, out),
        [b, _, _, ..] if b == "build" => {
            Err("unsupported nested table under Cargo [build] config".to_owned())
        }
        [t] | [t, _] if t == "target" => {
            Err("target configuration entry must be a table".to_owned())
        }
        [t, spec, key] if t == "target" => {
            if is_cfg_spec(spec.trim()) {
                let _ = parse_cfg_expr(spec.trim())?;
            }
            if key == "rustflags" {
                let flags = parse_token_rustflags(value)?;
                out.insert_target_rustflags(spec, flags)?;
            }
            Ok(())
        }
        [e, env_key, ..] if e == "env" => {
            if is_sensitive_build_env_key(env_key) {
                return Err(
                    "unsupported Cargo config [env] override for compiler flags or wrappers"
                        .to_owned(),
                );
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_sensitive_build_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "CARGO_BUILD_RUSTFLAGS"
            | "CARGO_BUILD_TARGET"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "CARGO_BUILD_RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
    ) || (upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUSTFLAGS"))
}

fn apply_build_key(
    key: &str,
    value: &[Token],
    base: &Path,
    out: &mut ConfigValues,
) -> Result<(), String> {
    match key {
        "target" => {
            if let Some(array) = parse_token_string_array(value) {
                let targets: Vec<String> = array.into_iter().filter(|s| !s.is_empty()).collect();
                out.targets = Some(targets);
            } else if let [Token::Str(single)] = value {
                if single.is_empty() {
                    out.targets = Some(Vec::new());
                } else {
                    out.targets = Some(vec![single.clone()]);
                }
            } else {
                return Err("build.target must be a string or string array".to_owned());
            }
        }
        "rustflags" => {
            out.rustflags = Some(parse_token_rustflags(value)?);
        }
        "rustc-wrapper" => {
            let [Token::Str(parsed)] = value else {
                return Err("build.rustc-wrapper must be a string".to_owned());
            };
            out.rustc_wrapper = Some((parsed.clone(), base.to_path_buf()));
        }
        "rustc-workspace-wrapper" => {
            let [Token::Str(parsed)] = value else {
                return Err("build.rustc-workspace-wrapper must be a string".to_owned());
            };
            out.rustc_workspace_wrapper = Some((parsed.clone(), base.to_path_buf()));
        }
        _ => {}
    }
    Ok(())
}

fn parse_token_rustflags(value: &[Token]) -> Result<Vec<String>, String> {
    if let Some(array) = parse_token_string_array(value) {
        return Ok(array);
    }
    if let [Token::Str(single)] = value {
        return Ok(split_whitespace_flags(single));
    }
    Err("rustflags must be a string or string array".to_owned())
}

fn parse_token_string_array(value: &[Token]) -> Option<Vec<String>> {
    if !is_outer_array(value) {
        return None;
    }
    let inner = trim_newlines(&value[1..value.len() - 1]);
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let chunks: Vec<&[Token]> = split_top_level(inner, &Token::Comma).collect();
    let last_idx = chunks.len().saturating_sub(1);
    let mut items = Vec::with_capacity(chunks.len());
    for (idx, raw_chunk) in chunks.into_iter().enumerate() {
        let chunk = trim_newlines(raw_chunk);
        if chunk.is_empty() {
            if idx == last_idx && idx > 0 {
                continue;
            }
            return None;
        }
        let [Token::Str(item)] = chunk else {
            return None;
        };
        items.push(item.clone());
    }
    Some(items)
}

fn parse_key_tokens(tokens: &[Token]) -> Result<Vec<String>, String> {
    let trimmed = trim_newlines(tokens);
    if trimmed.is_empty() {
        return Err("empty TOML key in Cargo config".to_owned());
    }
    let mut segments = Vec::new();
    for raw_part in trimmed.split(|tok| *tok == Token::Dot) {
        let part = trim_newlines(raw_part);
        match part {
            [Token::Str(name)] => segments.push(name.clone()),
            [Token::Bare(name)] if is_valid_bare_key(name) => segments.push(name.clone()),
            _ => return Err("invalid TOML key segment in Cargo config".to_owned()),
        }
    }
    Ok(segments)
}

fn is_valid_bare_key(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn validate_toml_value(tokens: &[Token]) -> Result<(), String> {
    let tokens = trim_newlines(tokens);
    if tokens.is_empty() {
        return Err("missing value in Cargo config assignment".to_owned());
    }
    if matches!(tokens, [Token::Str(_)] | [Token::Bare(_)]) {
        return Ok(());
    }
    if is_outer_array(tokens) {
        let inner = trim_newlines(&tokens[1..tokens.len() - 1]);
        if inner.is_empty() {
            return Ok(());
        }
        let items: Vec<&[Token]> = split_top_level(inner, &Token::Comma).collect();
        let last_idx = items.len().saturating_sub(1);
        for (idx, raw_item) in items.into_iter().enumerate() {
            let item = trim_newlines(raw_item);
            if item.is_empty() {
                if idx == last_idx && idx > 0 {
                    continue;
                }
                return Err("empty element in TOML array".to_owned());
            }
            validate_toml_value(item)?;
        }
        return Ok(());
    }
    if is_outer_inline_table(tokens) {
        let inner = trim_newlines(&tokens[1..tokens.len() - 1]);
        if inner.is_empty() {
            return Ok(());
        }
        let entries: Vec<&[Token]> = split_top_level(inner, &Token::Comma).collect();
        let last_idx = entries.len().saturating_sub(1);
        for (idx, raw_entry) in entries.into_iter().enumerate() {
            let entry = trim_newlines(raw_entry);
            if entry.is_empty() {
                if idx == last_idx && idx > 0 {
                    continue;
                }
                return Err("empty entry in TOML inline table".to_owned());
            }
            let Some((key, val)) = split_first_top_level_equals(entry) else {
                return Err("malformed entry in TOML inline table".to_owned());
            };
            let _ = parse_key_tokens(key)?;
            validate_toml_value(val)?;
        }
        return Ok(());
    }
    // Dotted numeric floats or local date-time literals (e.g. `3.14`, `1979-05-27 07:32:00.999`).
    if matches!(tokens.first(), Some(Token::Bare(_)))
        && matches!(tokens.last(), Some(Token::Bare(_)))
        && tokens
            .iter()
            .all(|tok| matches!(tok, Token::Bare(_) | Token::Dot))
        && !tokens.windows(2).any(|w| w == [Token::Dot, Token::Dot])
    {
        return Ok(());
    }
    Err("malformed TOML value in Cargo config".to_owned())
}

fn is_outer_array(tokens: &[Token]) -> bool {
    matches!(tokens.first(), Some(Token::Open))
        && matching_delimiter_end(tokens, &Token::Open, &Token::Close)
            == Some(tokens.len().saturating_sub(1))
}

fn is_outer_inline_table(tokens: &[Token]) -> bool {
    matches!(tokens.first(), Some(Token::OpenBrace))
        && matching_delimiter_end(tokens, &Token::OpenBrace, &Token::CloseBrace)
            == Some(tokens.len().saturating_sub(1))
}

fn matching_delimiter_end(tokens: &[Token], open: &Token, close: &Token) -> Option<usize> {
    let mut depth = 0_usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok == open {
            depth += 1;
        } else if tok == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn check_balanced_delimiters(tokens: &[Token]) -> Result<(), String> {
    let mut stack = Vec::new();
    for tok in tokens {
        match tok {
            Token::Open => stack.push(Token::Close),
            Token::OpenBrace => stack.push(Token::CloseBrace),
            Token::Close | Token::CloseBrace if stack.pop().as_ref() != Some(tok) => {
                return Err("mismatched delimiter in Cargo config".to_owned());
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err("unclosed delimiter in Cargo config".to_owned());
    }
    Ok(())
}

fn split_top_level<'a>(
    tokens: &'a [Token],
    separator: &'a Token,
) -> impl Iterator<Item = &'a [Token]> {
    let mut depth = 0_usize;
    tokens.split(move |tok| match tok {
        Token::Open | Token::OpenBrace => {
            depth += 1;
            false
        }
        Token::Close | Token::CloseBrace => {
            depth = depth.saturating_sub(1);
            false
        }
        other => depth == 0 && other == separator,
    })
}

fn split_first_top_level_equals(tokens: &[Token]) -> Option<(&[Token], &[Token])> {
    let mut depth = 0_usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            Token::Open | Token::OpenBrace => depth += 1,
            Token::Close | Token::CloseBrace => depth = depth.saturating_sub(1),
            Token::Equals if depth == 0 => return Some((&tokens[..idx], &tokens[idx + 1..])),
            _ => {}
        }
    }
    None
}

fn trim_newlines(mut tokens: &[Token]) -> &[Token] {
    while let Some((Token::Newline, rest)) = tokens.split_first() {
        tokens = rest;
    }
    while let Some((Token::Newline, rest)) = tokens.split_last() {
        tokens = rest;
    }
    tokens
}

fn lex_toml(text: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0_usize;
    let mut out = Vec::new();

    while let Some(&ch) = chars.get(at) {
        let punct = match ch {
            '\n' => Some(Token::Newline),
            '[' => Some(Token::Open),
            ']' => Some(Token::Close),
            '{' => Some(Token::OpenBrace),
            '}' => Some(Token::CloseBrace),
            '=' => Some(Token::Equals),
            ',' => Some(Token::Comma),
            '.' => Some(Token::Dot),
            _ => None,
        };
        if let Some(tok) = punct {
            out.push(tok);
            at += 1;
        } else if ch == '#' {
            while chars.get(at).is_some_and(|&c| c != '\n') {
                at += 1;
            }
        } else if ch == '"' || ch == '\'' {
            let decoded = lex_toml_string(&chars, &mut at, ch)?;
            out.push(Token::Str(decoded));
        } else if ch.is_whitespace() {
            at += 1;
        } else {
            let start = at;
            while let Some(&c) = chars.get(at) {
                if c.is_whitespace() || "[]{}=,.\"'#".contains(c) {
                    break;
                }
                at += 1;
            }
            out.push(Token::Bare(chars[start..at].iter().collect()));
        }
    }

    Ok(out)
}

fn lex_toml_string(chars: &[char], at: &mut usize, quote: char) -> Result<String, String> {
    let multi = chars.get(*at + 1) == Some(&quote) && chars.get(*at + 2) == Some(&quote);
    *at += if multi { 3 } else { 1 };
    if multi {
        if chars.get(*at) == Some(&'\r') && chars.get(*at + 1) == Some(&'\n') {
            *at += 2;
        } else if chars.get(*at) == Some(&'\n') {
            *at += 1;
        }
    }

    let mut out = String::new();
    loop {
        if multi {
            if chars.get(*at) == Some(&quote)
                && chars.get(*at + 1) == Some(&quote)
                && chars.get(*at + 2) == Some(&quote)
                && chars.get(*at + 3) != Some(&quote)
            {
                *at += 3;
                return Ok(out);
            }
        } else if chars.get(*at) == Some(&quote) {
            *at += 1;
            return Ok(out);
        }

        match chars.get(*at).copied() {
            None => return Err("unterminated string literal".to_owned()),
            Some('\n' | '\r') if !multi => {
                return Err("newline in single-line string literal".to_owned());
            }
            Some('\\') if quote == '"' => {
                let next = chars
                    .get(*at + 1)
                    .copied()
                    .ok_or_else(|| "unterminated string escape".to_owned())?;
                *at += 2;
                match next {
                    'b' => out.push('\u{0008}'),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'f' => out.push('\u{000c}'),
                    'r' => out.push('\r'),
                    'e' => out.push('\u{001b}'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'x' | 'u' | 'U' => {
                        let width = match next {
                            'x' => 2,
                            'u' => 4,
                            _ => 8,
                        };
                        let slice = chars
                            .get(*at..*at + width)
                            .ok_or_else(|| "incomplete unicode escape".to_owned())?;
                        let hex: String = slice.iter().collect();
                        let code = u32::from_str_radix(&hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or_else(|| "invalid unicode escape".to_owned())?;
                        out.push(code);
                        *at += width;
                    }
                    ws if multi && ws.is_whitespace() => {
                        while chars.get(*at).is_some_and(|c| c.is_whitespace()) {
                            *at += 1;
                        }
                    }
                    _ => return Err("unsupported escape sequence in string literal".to_owned()),
                }
            }
            Some(ch) => {
                out.push(ch);
                *at += 1;
            }
        }
    }
}

// --- Read-only `target.'cfg(...)'` parser and Kleene three-valued evaluator ---

#[derive(Clone, Debug, PartialEq, Eq)]
enum CfgExpr {
    All(Vec<CfgExpr>),
    Any(Vec<CfgExpr>),
    Not(Box<CfgExpr>),
    Name(String),
    KeyValue(String, String),
}

enum CfgEval {
    True,
    False,
    Unknown(&'static str),
}

fn is_cfg_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    trimmed == "cfg"
        || trimmed
            .strip_prefix("cfg")
            .is_some_and(|rest| rest.starts_with('(') || rest.starts_with(char::is_whitespace))
}

fn parse_cfg_expr(raw: &str) -> Result<CfgExpr, String> {
    let rest = raw
        .trim()
        .strip_prefix("cfg")
        .ok_or_else(|| "target cfg must start with cfg(...)".to_owned())?
        .trim_start();
    let mut cursor = rest
        .strip_prefix('(')
        .ok_or_else(|| "target cfg missing opening '('".to_owned())?;
    let expr = parse_cfg_inner(&mut cursor)?;
    cursor = cursor.trim_start();
    cursor = cursor
        .strip_prefix(')')
        .ok_or_else(|| "target cfg missing closing ')'".to_owned())?;
    if !cursor.trim().is_empty() {
        return Err("unexpected trailing tokens after cfg(...)".to_owned());
    }
    Ok(expr)
}

fn parse_cfg_inner(cursor: &mut &str) -> Result<CfgExpr, String> {
    *cursor = cursor.trim_start();
    let ident_len = cursor
        .bytes()
        .enumerate()
        .take_while(|&(idx, b)| {
            b == b'_' || b.is_ascii_alphabetic() || (idx > 0 && b.is_ascii_digit())
        })
        .count();
    if ident_len == 0 {
        return Err("expected identifier in target cfg expression".to_owned());
    }
    let ident = &cursor[..ident_len];
    *cursor = cursor[ident_len..].trim_start();

    if let Some(after_paren) = cursor.strip_prefix('(') {
        *cursor = after_paren;
        let items = parse_cfg_list(cursor)?;
        match ident {
            "all" => Ok(CfgExpr::All(items)),
            "any" => Ok(CfgExpr::Any(items)),
            "not" => {
                if items.len() != 1 {
                    return Err("cfg not(...) requires exactly one predicate".to_owned());
                }
                Ok(CfgExpr::Not(Box::new(
                    items.into_iter().next().expect("single item"),
                )))
            }
            _ => Err("unsupported combinator in target cfg expression".to_owned()),
        }
    } else if let Some(after_eq) = cursor.strip_prefix('=') {
        *cursor = after_eq.trim_start();
        let value = parse_cfg_quoted_string(cursor)?;
        Ok(CfgExpr::KeyValue(ident.to_owned(), value))
    } else {
        Ok(CfgExpr::Name(ident.to_owned()))
    }
}

fn parse_cfg_list(cursor: &mut &str) -> Result<Vec<CfgExpr>, String> {
    let mut items = Vec::new();
    loop {
        *cursor = cursor.trim_start();
        if let Some(after_close) = cursor.strip_prefix(')') {
            *cursor = after_close;
            return Ok(items);
        }
        items.push(parse_cfg_inner(cursor)?);
        *cursor = cursor.trim_start();
        if let Some(after_comma) = cursor.strip_prefix(',') {
            *cursor = after_comma;
        } else if let Some(after_close) = cursor.strip_prefix(')') {
            *cursor = after_close;
            return Ok(items);
        } else {
            return Err("expected ',' or ')' in target cfg list".to_owned());
        }
    }
}

fn parse_cfg_quoted_string(cursor: &mut &str) -> Result<String, String> {
    let rest = cursor
        .strip_prefix('"')
        .ok_or_else(|| "expected double-quoted string in target cfg predicate".to_owned())?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                *cursor = &rest[idx + 1..];
                return Ok(out);
            }
            '\\' => {
                let (_, esc) = chars
                    .next()
                    .ok_or_else(|| "unterminated escape in target cfg string".to_owned())?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    _ => return Err("unsupported escape in target cfg string".to_owned()),
                }
            }
            other => out.push(other),
        }
    }
    Err("unterminated string in target cfg predicate".to_owned())
}

struct TargetCfgProps<'a> {
    arch: &'a str,
    vendor: &'a str,
    os: &'a str,
    env: Option<&'a str>,
    family: &'a str,
    pointer_width: &'a str,
    endian: &'a str,
}

fn eval_target_cfg(expr: &CfgExpr, target: &str) -> CfgEval {
    let Some(props) = known_target_cfg_props(target) else {
        return CfgEval::Unknown("target triple cfg properties are unknown");
    };
    eval_cfg_with_props(expr, &props)
}

fn eval_cfg_with_props(expr: &CfgExpr, props: &TargetCfgProps<'_>) -> CfgEval {
    match expr {
        CfgExpr::Not(inner) => match eval_cfg_with_props(inner, props) {
            CfgEval::True => CfgEval::False,
            CfgEval::False => CfgEval::True,
            unknown @ CfgEval::Unknown(_) => unknown,
        },
        CfgExpr::All(items) => {
            let mut unknown_reason = None;
            for item in items {
                match eval_cfg_with_props(item, props) {
                    CfgEval::False => return CfgEval::False,
                    CfgEval::True => {}
                    CfgEval::Unknown(reason) => {
                        if unknown_reason.is_none() {
                            unknown_reason = Some(reason);
                        }
                    }
                }
            }
            match unknown_reason {
                Some(reason) => CfgEval::Unknown(reason),
                None => CfgEval::True,
            }
        }
        CfgExpr::Any(items) => {
            let mut unknown_reason = None;
            for item in items {
                match eval_cfg_with_props(item, props) {
                    CfgEval::True => return CfgEval::True,
                    CfgEval::False => {}
                    CfgEval::Unknown(reason) => {
                        if unknown_reason.is_none() {
                            unknown_reason = Some(reason);
                        }
                    }
                }
            }
            match unknown_reason {
                Some(reason) => CfgEval::Unknown(reason),
                None => CfgEval::False,
            }
        }
        CfgExpr::Name(name) => match name.as_str() {
            "unix" => bool_eval(props.family == "unix"),
            "windows" => bool_eval(props.family == "windows"),
            _ => CfgEval::Unknown("unrecognized bare cfg predicate"),
        },
        CfgExpr::KeyValue(key, val) => match key.as_str() {
            "target_arch" => bool_eval(props.arch == val),
            "target_vendor" => bool_eval(props.vendor == val),
            "target_os" => bool_eval(props.os == val),
            "target_env" => match props.env {
                Some(env) => bool_eval(env == val),
                None => CfgEval::Unknown("target_env is uncertain for target triple"),
            },
            "target_family" => bool_eval(!props.family.is_empty() && props.family == val),
            "target_pointer_width" => bool_eval(props.pointer_width == val),
            "target_endian" => bool_eval(props.endian == val),
            _ => CfgEval::Unknown("unrecognized key-value cfg predicate"),
        },
    }
}

fn bool_eval(matched: bool) -> CfgEval {
    if matched {
        CfgEval::True
    } else {
        CfgEval::False
    }
}

fn known_target_cfg_props(triple: &str) -> Option<TargetCfgProps<'_>> {
    if triple.contains(['/', '\\']) || triple.ends_with(".json") {
        return None;
    }
    let parts: Vec<&str> = triple.split('-').collect();
    if parts.len() < 2 {
        return None;
    }

    let (arch, pointer_width, endian) = match parts[0] {
        "x86_64" => ("x86_64", "64", "little"),
        "i686" | "i586" | "i386" => ("x86", "32", "little"),
        "aarch64" | "arm64e" => ("aarch64", "64", "little"),
        "arm" | "armv7" | "armv7a" | "thumbv7neon" => ("arm", "32", "little"),
        "riscv64gc" | "riscv64" => ("riscv64", "64", "little"),
        "riscv32imac" | "riscv32imc" | "riscv32i" => ("riscv32", "32", "little"),
        "wasm32" => ("wasm32", "32", "little"),
        "wasm64" => ("wasm64", "64", "little"),
        "powerpc64le" => ("powerpc64", "64", "little"),
        "powerpc64" => ("powerpc64", "64", "big"),
        "s390x" => ("s390x", "64", "big"),
        "loongarch64" => ("loongarch64", "64", "little"),
        _ => return None,
    };

    let (vendor, os, env, family) = match parts.as_slice() {
        [_, "apple", "darwin"] => ("apple", "macos", Some(""), "unix"),
        [_, "apple", "ios"] => ("apple", "ios", Some(""), "unix"),
        [_, "unknown", "linux", raw_env] => {
            if raw_env.ends_with("x32") {
                return None;
            }
            let env = match *raw_env {
                "gnu" | "gnueabi" | "gnueabihf" => Some("gnu"),
                "musl" | "musleabi" | "musleabihf" => Some("musl"),
                "ohos" => Some("ohos"),
                "uclibc" => Some("uclibc"),
                _ => None,
            };
            ("unknown", "linux", env, "unix")
        }
        [_, "linux", "android" | "androideabi"] => ("unknown", "android", Some(""), "unix"),
        [_, vendor @ ("pc" | "uwp"), "windows", raw_env] => {
            let env = match *raw_env {
                "msvc" => Some("msvc"),
                "gnu" | "gnullvm" => Some("gnu"),
                _ => None,
            };
            (*vendor, "windows", env, "windows")
        }
        [
            _,
            "unknown",
            os @ ("freebsd" | "netbsd" | "openbsd" | "dragonfly" | "illumos" | "solaris"
            | "fuchsia" | "redox"),
        ] => ("unknown", *os, Some(""), "unix"),
        ["wasm32" | "wasm64", "unknown", "unknown"] => ("unknown", "unknown", Some(""), "wasm"),
        ["wasm32", "wasip1"] => ("unknown", "wasi", Some("p1"), "wasm"),
        ["wasm32", "wasip2"] => ("unknown", "wasi", Some("p2"), "wasm"),
        ["wasm32", "wasi"] => ("unknown", "wasi", Some(""), "wasm"),
        _ => return None,
    };

    Some(TargetCfgProps {
        arch,
        vendor,
        os,
        env,
        family,
        pointer_width,
        endian,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        CfgEval, CfgExpr, ConfigValues, eval_target_cfg, parse_build_config, parse_cfg_expr,
    };

    #[test]
    fn parses_multiline_quoted_and_inline_rustflags_and_per_target_rustflags() {
        let config = r#"
["build"]
"target" = [
  "aarch64-apple-darwin",
  "x86_64-unknown-linux-gnu",
]
"rustflags" = [
  "-C",
  "debuginfo=1", # trailing comment
]

[target."x86_64-unknown-linux-gnu"]
"rustflags" = [
  "-C",
  "link-arg=-fuse-ld=lld",
]

[target.'cfg(unix)']
'rustflags' = ["-D", "warnings"]
"#;
        let mut out = ConfigValues::default();
        parse_build_config(config, Path::new("/tmp"), &mut out).unwrap();
        assert_eq!(
            out.targets.as_deref(),
            Some(
                &[
                    "aarch64-apple-darwin".to_owned(),
                    "x86_64-unknown-linux-gnu".to_owned()
                ][..]
            )
        );
        assert_eq!(
            out.rustflags.as_deref(),
            Some(&["-C".to_owned(), "debuginfo=1".to_owned()][..])
        );
        assert_eq!(
            out.exact_target_rustflags
                .get("x86_64-unknown-linux-gnu")
                .map(Vec::as_slice),
            Some(&["-C".to_owned(), "link-arg=-fuse-ld=lld".to_owned()][..])
        );
        assert_eq!(
            out.cfg_target_rustflags,
            vec![(
                CfgExpr::Name("unix".into()),
                vec!["-D".to_owned(), "warnings".to_owned()]
            )]
        );

        let mut inline_out = ConfigValues::default();
        parse_build_config(
            r#""build" = { "\u0072ustflags" = ["-C", "opt-level=2"] }"#,
            Path::new("/tmp"),
            &mut inline_out,
        )
        .unwrap();
        assert_eq!(
            inline_out.rustflags.as_deref(),
            Some(&["-C".to_owned(), "opt-level=2".to_owned()][..])
        );
    }

    #[test]
    fn fails_closed_on_unparseable_or_unsupported_config() {
        let mut out = ConfigValues::default();
        assert!(
            parse_build_config(
                "[build]\nrustflags = [\n  \"-C\"\n",
                Path::new("/tmp"),
                &mut out
            )
            .is_err()
        );
        assert!(
            parse_build_config("include = \"other.toml\"\n", Path::new("/tmp"), &mut out).is_err()
        );
        assert!(
            parse_build_config(
                "\"include\" = \"other.toml\"\n",
                Path::new("/tmp"),
                &mut out
            )
            .is_err()
        );
        assert!(
            parse_build_config("[build]\n\"rustflags\" = 42\n", Path::new("/tmp"), &mut out)
                .is_err()
        );
        assert!(
            parse_build_config(
                "[env]\n\"RUSTFLAGS\" = \"-C debuginfo=1\"\n",
                Path::new("/tmp"),
                &mut out
            )
            .is_err()
        );
        assert!(
            parse_build_config(
                "[build]\nrustflags = [\"-A\"]\n\"rustflags\" = [\"-B\"]\n",
                Path::new("/tmp"),
                &mut out
            )
            .is_err()
        );
        assert!(
            parse_build_config(
                "[target.'cfg(not())']\nrustflags = [\"-D\", \"warnings\"]\n",
                Path::new("/tmp"),
                &mut out
            )
            .is_err()
        );
    }

    #[test]
    fn evaluates_target_cfg_with_kleene_three_valued_logic() {
        let unix_x64 = parse_cfg_expr(r#"cfg(all(unix, target_arch = "x86_64"))"#).unwrap();
        assert!(matches!(
            eval_target_cfg(&unix_x64, "x86_64-unknown-linux-gnu"),
            CfgEval::True
        ));
        assert!(matches!(
            eval_target_cfg(&unix_x64, "aarch64-apple-darwin"),
            CfgEval::False
        ));
        assert!(matches!(
            eval_target_cfg(&unix_x64, "x86_64-pc-windows-msvc"),
            CfgEval::False
        ));

        // Short-circuits `all(windows, <unknown>)` to False on non-Windows targets,
        // while failing closed as Unknown on Windows targets.
        let win_crt =
            parse_cfg_expr(r#"cfg(all(windows, target_feature = "crt-static"))"#).unwrap();
        assert!(matches!(
            eval_target_cfg(&win_crt, "x86_64-unknown-linux-gnu"),
            CfgEval::False
        ));
        assert!(matches!(
            eval_target_cfg(&win_crt, "x86_64-pc-windows-msvc"),
            CfgEval::Unknown(_)
        ));
    }
}
