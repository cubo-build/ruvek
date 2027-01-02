//! Read-only extraction of build settings from a resolved [`Plan`].
//!
//! This module inspects arguments, environment variables, and Cargo config
//! files without executing project wrappers or mutating any files. Unreadable
//! or unsupported configuration syntax is surfaced as unknown probe evidence
//! so the caller never asserts compatibility without proof.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::build::cargo::Plan;

use super::UnknownReason;
use super::redact::{normalize_flag_value, path_label, target_triple_label, wrapper_value_label};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PlanSettings {
    pub(super) target_triples: Vec<String>,
    pub(super) rustflags: Vec<String>,
    pub(super) target_rustflags: BTreeMap<String, Vec<String>>,
    pub(super) cargo_flags: Vec<String>,
    pub(super) rustc_wrapper: Option<String>,
    pub(super) rustc_workspace_wrapper: Option<String>,
}

#[derive(Default)]
struct ConfigValues {
    targets: Option<Vec<String>>,
    rustflags: Option<Vec<String>>,
    target_rustflags: BTreeMap<String, Vec<String>>,
    rustc_wrapper: Option<(String, PathBuf)>,
    rustc_workspace_wrapper: Option<(String, PathBuf)>,
}

pub(super) fn extract(plan: &Plan) -> (PlanSettings, Vec<(UnknownReason, String)>) {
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
        .into_iter()
        .map(|triple| target_triple_label(&triple, workspace))
        .collect();

    let raw_rustflags = extract_rustflags(environment, &cli_config, &file_config);
    let rustflags = raw_rustflags
        .into_iter()
        .map(|flag| normalize_flag_value(&flag, workspace))
        .collect();

    let target_rustflags =
        extract_target_rustflags(environment, &cli_config, &file_config, workspace);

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
            rustflags,
            target_rustflags,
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

fn extract_rustflags(
    environment: &[(OsString, OsString)],
    cli_config: &ConfigValues,
    file_config: &ConfigValues,
) -> Vec<String> {
    if let Some(encoded) = env_var(environment, "CARGO_ENCODED_RUSTFLAGS") {
        let text = encoded.to_string_lossy();
        if text.is_empty() {
            return Vec::new();
        }
        return text.split('\x1f').map(str::to_owned).collect();
    }
    if let Some(raw) = env_var(environment, "RUSTFLAGS") {
        return split_whitespace_flags(&raw.to_string_lossy());
    }
    if let Some(flags) = &cli_config.rustflags {
        return flags.clone();
    }
    if let Some(raw) = env_var(environment, "CARGO_BUILD_RUSTFLAGS") {
        return split_whitespace_flags(&raw.to_string_lossy());
    }
    file_config.rustflags.clone().unwrap_or_default()
}

fn extract_target_rustflags(
    environment: &[(OsString, OsString)],
    cli_config: &ConfigValues,
    file_config: &ConfigValues,
    workspace: &Path,
) -> BTreeMap<String, Vec<String>> {
    let mut merged = BTreeMap::new();
    for (target, flags) in &file_config.target_rustflags {
        merged.insert(
            canonical_target_key(target),
            flags
                .iter()
                .map(|flag| normalize_flag_value(flag, workspace))
                .collect(),
        );
    }
    for (key, value) in environment {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if let Some(mid) = upper
            .strip_prefix("CARGO_TARGET_")
            .and_then(|rest| rest.strip_suffix("_RUSTFLAGS"))
            && !mid.is_empty()
        {
            let flags = split_whitespace_flags(&value.to_string_lossy())
                .into_iter()
                .map(|flag| normalize_flag_value(&flag, workspace))
                .collect();
            merged.insert(mid.to_owned(), flags);
        }
    }
    for (target, flags) in &cli_config.target_rustflags {
        merged.insert(
            canonical_target_key(target),
            flags
                .iter()
                .map(|flag| normalize_flag_value(flag, workspace))
                .collect(),
        );
    }
    merged
}

fn canonical_target_key(spec: &str) -> String {
    let trimmed = spec.trim();
    if trimmed.starts_with("cfg(") {
        return trimmed.to_owned();
    }
    trimmed.to_ascii_uppercase().replace(['-', '.'], "_")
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

/// Read-only parser for `[build]` and `[target.*]` Cargo configuration keys
/// relevant to cache compatibility, including multiline arrays. Returns an
/// error on unsupported or malformed syntax so the caller fails closed.
fn parse_build_config(text: &str, base: &Path, out: &mut ConfigValues) -> Result<(), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let statements = collect_statements(text)?;
    let mut section = String::new();

    for statement in statements {
        let trimmed = statement.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") {
            let inner = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or_else(|| "malformed table header".to_owned())?;
            section = inner.trim().to_owned();
            continue;
        }
        if trimmed.starts_with("[[") {
            section.clear();
            continue;
        }
        let Some((key_raw, val_raw)) = split_assignment(trimmed) else {
            return Err("malformed assignment statement".to_owned());
        };
        let key = key_raw.trim();
        let val = val_raw.trim();

        if section.is_empty() && key == "include" {
            return Err("unsupported Cargo config include directive".to_owned());
        }

        if section == "build" {
            apply_build_key(key, val, base, out)?;
        } else if section.is_empty()
            && let Some(build_key) = key.strip_prefix("build.")
        {
            apply_build_key(build_key.trim(), val, base, out)?;
        } else if section.is_empty() && key == "build" {
            return Err("unsupported inline build table".to_owned());
        } else if key == "rustflags"
            && let Some(target_spec) = parse_target_section(&section)
        {
            let flags = parse_rustflags_value(val)?;
            out.target_rustflags.insert(target_spec, flags);
        } else if section.is_empty()
            && let Some((target_spec, "rustflags")) = parse_dotted_target_key(key)
        {
            let flags = parse_rustflags_value(val)?;
            out.target_rustflags.insert(target_spec, flags);
        }
    }

    Ok(())
}

fn apply_build_key(
    key: &str,
    val: &str,
    base: &Path,
    out: &mut ConfigValues,
) -> Result<(), String> {
    match key {
        "target" => {
            if let Some(array) = parse_toml_string_array(val) {
                let targets: Vec<String> = array.into_iter().filter(|s| !s.is_empty()).collect();
                out.targets = Some(targets);
            } else if let Some(single) = parse_toml_string(val) {
                if !single.is_empty() {
                    out.targets = Some(vec![single]);
                }
            } else {
                return Err("build.target must be a string or string array".to_owned());
            }
        }
        "rustflags" => {
            out.rustflags = Some(parse_rustflags_value(val)?);
        }
        "rustc-wrapper" => {
            let parsed = parse_toml_string(val)
                .ok_or_else(|| "build.rustc-wrapper must be a string".to_owned())?;
            out.rustc_wrapper = Some((parsed, base.to_path_buf()));
        }
        "rustc-workspace-wrapper" => {
            let parsed = parse_toml_string(val)
                .ok_or_else(|| "build.rustc-workspace-wrapper must be a string".to_owned())?;
            out.rustc_workspace_wrapper = Some((parsed, base.to_path_buf()));
        }
        _ => {}
    }
    Ok(())
}

fn parse_rustflags_value(val: &str) -> Result<Vec<String>, String> {
    if let Some(array) = parse_toml_string_array(val) {
        return Ok(array);
    }
    if let Some(single) = parse_toml_string(val) {
        return Ok(split_whitespace_flags(&single));
    }
    Err("rustflags must be a string or string array".to_owned())
}

fn parse_target_section(section: &str) -> Option<String> {
    let rest = section.strip_prefix("target.")?.trim();
    if rest.is_empty() {
        return None;
    }
    if let Some(unquoted) = parse_toml_string(rest) {
        return Some(unquoted);
    }
    Some(rest.to_owned())
}

fn parse_dotted_target_key(key: &str) -> Option<(String, &str)> {
    let rest = key.strip_prefix("target.")?;
    let (spec_raw, leaf) = split_last_unquoted_dot(rest)?;
    let spec = parse_toml_string(spec_raw.trim()).unwrap_or_else(|| spec_raw.trim().to_owned());
    if spec.is_empty() {
        return None;
    }
    Some((spec, leaf.trim()))
}

fn split_last_unquoted_dot(input: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut last_dot = None;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '.' if !in_single && !in_double => last_dot = Some(idx),
            _ => {}
        }
    }
    let idx = last_dot?;
    Some((&input[..idx], &input[idx + 1..]))
}

/// Joins logical TOML statements across multiline brackets/braces while
/// stripping comments outside quoted strings. Fails closed on unclosed
/// delimiters or multiline triple-quoted strings.
fn collect_statements(text: &str) -> Result<Vec<String>, String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;

    for raw_line in text.lines() {
        if raw_line.contains("\"\"\"") || raw_line.contains("'''") {
            return Err("unsupported multiline string literal".to_owned());
        }
        let line = strip_toml_comment(raw_line)?.trim();
        if line.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(line);

        update_delimiters(line, &mut bracket_depth, &mut brace_depth)?;
        if bracket_depth == 0 && brace_depth == 0 {
            statements.push(std::mem::take(&mut current));
        }
    }

    if bracket_depth != 0 || brace_depth != 0 || !current.is_empty() {
        return Err("unclosed delimiter in Cargo config".to_owned());
    }
    Ok(statements)
}

fn update_delimiters(
    line: &str,
    bracket_depth: &mut usize,
    brace_depth: &mut usize,
) -> Result<(), String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_single && !in_double => *bracket_depth += 1,
            ']' if !in_single && !in_double => {
                *bracket_depth = bracket_depth
                    .checked_sub(1)
                    .ok_or_else(|| "unexpected closing bracket".to_owned())?;
            }
            '{' if !in_single && !in_double => *brace_depth += 1,
            '}' if !in_single && !in_double => {
                *brace_depth = brace_depth
                    .checked_sub(1)
                    .ok_or_else(|| "unexpected closing brace".to_owned())?;
            }
            _ => {}
        }
    }
    if in_single || in_double {
        return Err("unterminated string literal".to_owned());
    }
    Ok(())
}

fn split_assignment(statement: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in statement.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '=' if !in_single && !in_double => {
                return Some((&statement[..idx], &statement[idx + 1..]));
            }
            _ => {}
        }
    }
    None
}

fn strip_toml_comment(line: &str) -> Result<&str, String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return Ok(&line[..idx]),
            _ => {}
        }
    }
    if in_single || in_double {
        return Err("unterminated string literal".to_owned());
    }
    Ok(line)
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        if inner.contains('\'') {
            return None;
        }
        return Some(inner.to_owned());
    }
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                other => out.push(other),
            }
        } else if ch == '"' {
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn parse_toml_string_array(raw: &str) -> Option<Vec<String>> {
    let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => {
                current.push(ch);
                escaped = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(ch);
            }
            ',' if !in_single && !in_double => {
                let token = current.trim();
                if !token.is_empty() {
                    items.push(parse_toml_string(token)?);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let tail = current.trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail)?);
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ConfigValues, parse_build_config};

    #[test]
    fn parses_multiline_rustflags_and_per_target_rustflags() {
        let config = r#"
[build]
target = [
  "aarch64-apple-darwin",
  "x86_64-unknown-linux-gnu",
]
rustflags = [
  "-C",
  "debuginfo=1", # trailing comment
]

[target.x86_64-unknown-linux-gnu]
rustflags = [
  "-C",
  "link-arg=-fuse-ld=lld",
]

[target.'cfg(unix)']
rustflags = ["-D", "warnings"]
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
            out.target_rustflags
                .get("x86_64-unknown-linux-gnu")
                .map(Vec::as_slice),
            Some(&["-C".to_owned(), "link-arg=-fuse-ld=lld".to_owned()][..])
        );
        assert_eq!(
            out.target_rustflags.get("cfg(unix)").map(Vec::as_slice),
            Some(&["-D".to_owned(), "warnings".to_owned()][..])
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
            parse_build_config("[build]\nrustflags = 42\n", Path::new("/tmp"), &mut out).is_err()
        );
    }
}
