//! Read-only extraction of build settings from a resolved [`Plan`].
//!
//! This module inspects arguments, environment variables, and Cargo config
//! files without executing project wrappers or mutating any files.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use crate::build::cargo::Plan;

use super::redact::{normalize_flag_value, target_triple_label, wrapper_value_label};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PlanSettings {
    pub(super) target_triple: Option<String>,
    pub(super) rustflags: Vec<String>,
    pub(super) cargo_flags: Vec<String>,
    pub(super) rustc_wrapper: Option<String>,
    pub(super) rustc_workspace_wrapper: Option<String>,
}

#[derive(Default)]
struct ConfigValues {
    target: Option<String>,
    rustflags: Option<Vec<String>>,
    rustc_wrapper: Option<(String, PathBuf)>,
    rustc_workspace_wrapper: Option<(String, PathBuf)>,
}

pub(super) fn extract(plan: &Plan) -> PlanSettings {
    let environment = plan.environment();
    let cwd = plan.directory();
    let workspace = plan.workspace();

    let file_config = read_config_files(cwd, environment, plan.system_home());
    let cli_config = read_cli_config_overrides(cwd, plan.config_args());
    let parsed_args = parse_plan_arguments(plan.arguments(), workspace);

    let raw_target = parsed_args
        .target
        .or_else(|| cli_config.target.clone())
        .or_else(|| {
            env_var(environment, "CARGO_BUILD_TARGET")
                .and_then(OsStr::to_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| file_config.target.clone());
    let target_triple = raw_target.map(|triple| target_triple_label(&triple, workspace));

    let raw_rustflags = extract_rustflags(environment, &cli_config, &file_config);
    let rustflags = raw_rustflags
        .into_iter()
        .map(|flag| normalize_flag_value(&flag, workspace))
        .collect();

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

    PlanSettings {
        target_triple,
        rustflags,
        cargo_flags: parsed_args.other_flags,
        rustc_wrapper,
        rustc_workspace_wrapper,
    }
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
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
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
    target: Option<String>,
    other_flags: Vec<String>,
}

fn parse_plan_arguments(arguments: &[OsString], workspace: &Path) -> ParsedArgs {
    let mut target = None;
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
                        target = Some(v);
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
        target,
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
    environment: &[(OsString, OsString)],
    system_home: Option<&Path>,
) -> ConfigValues {
    let mut values = ConfigValues::default();
    let home = cargo_home(cwd, environment, system_home);
    let dirs: Vec<_> = cwd.ancestors().map(|dir| dir.join(".cargo")).collect();
    for dir in home.iter().chain(dirs.iter().rev()) {
        for filename in ["config", "config.toml"] {
            let file = dir.join(filename);
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            let base = dir.parent().unwrap_or(cwd);
            parse_build_config(&text, base, &mut values);
            break;
        }
    }
    values
}

fn read_cli_config_overrides(cwd: &Path, config_args: &[OsString]) -> ConfigValues {
    let mut values = ConfigValues::default();
    for arg in config_args {
        let file = cwd.join(arg);
        if file.is_file() {
            if let Ok(text) = fs::read_to_string(&file) {
                let base = file.parent().and_then(Path::parent).unwrap_or(cwd);
                parse_build_config(&text, base, &mut values);
            }
        } else if let Some(inline) = arg.to_str().filter(|s| s.contains('=')) {
            parse_build_config(inline, cwd, &mut values);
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

/// Minimal read-only parser for `[build]` keys relevant to cache compatibility:
/// `target`, `rustflags`, `rustc-wrapper`, and `rustc-workspace-wrapper`.
fn parse_build_config(text: &str, base: &Path, out: &mut ConfigValues) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut section = String::new();
    let mut entries: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            continue;
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        let build_key = if section == "build" {
            Some(key)
        } else if section.is_empty() {
            key.strip_prefix("build.")
        } else {
            None
        };
        if let Some(name) = build_key {
            entries.insert(name.trim().to_owned(), val.to_owned());
        }
    }

    if let Some(raw) = entries.get("target")
        && let Some(parsed) = parse_toml_string(raw)
        && !parsed.is_empty()
    {
        out.target = Some(parsed);
    }
    if let Some(raw) = entries.get("rustflags") {
        if let Some(array) = parse_toml_string_array(raw) {
            out.rustflags = Some(array);
        } else if let Some(single) = parse_toml_string(raw) {
            out.rustflags = Some(split_whitespace_flags(&single));
        }
    }
    if let Some(raw) = entries.get("rustc-wrapper")
        && let Some(parsed) = parse_toml_string(raw)
    {
        out.rustc_wrapper = Some((parsed, base.to_path_buf()));
    }
    if let Some(raw) = entries.get("rustc-workspace-wrapper")
        && let Some(parsed) = parse_toml_string(raw)
    {
        out.rustc_workspace_wrapper = Some((parsed, base.to_path_buf()));
    }
}

fn strip_toml_comment(line: &str) -> &str {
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
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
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
