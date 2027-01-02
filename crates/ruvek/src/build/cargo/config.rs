use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::toml::{Token, tokens};
use super::{ACTIVE, Error};

pub(super) const TARGET_DIR_VARS: [&str; 2] = ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"];
const BUILD_KEYS: [&str; 6] = [
    "target-dir",
    "build-dir",
    "profile",
    "rustc",
    "rustc-wrapper",
    "rustc-workspace-wrapper",
];

pub(super) type Environment = Vec<(OsString, OsString)>;

pub(super) fn var<'a>(environment: &'a Environment, name: &str) -> Option<&'a OsStr> {
    environment.iter().find_map(|(key, value)| {
        let matches = if cfg!(windows) {
            key.eq_ignore_ascii_case(OsStr::new(name))
        } else {
            key == name
        };
        matches.then_some(value.as_os_str())
    })
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct Settings {
    files: BTreeMap<String, Setting>,
    command: BTreeMap<String, Setting>,
    command_targets: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct Setting {
    value: String,
    base: PathBuf,
}

impl Settings {
    pub(super) fn read(
        cwd: &Path,
        environment: &Environment,
        system_home: Option<&Path>,
        overrides: &[&OsStr],
    ) -> Result<Self, Error> {
        let mut settings = Self::default();
        let home = cargo_home(cwd, environment, system_home);
        let dirs: Vec<_> = cwd.ancestors().map(|dir| dir.join(".cargo")).collect();
        for dir in home.iter().chain(dirs.iter().rev()) {
            for filename in ["config", "config.toml"] {
                let file = dir.join(filename);
                let Some(text) = read_file(&file)? else {
                    continue;
                };
                let base = dir.parent().unwrap_or(cwd);
                read_settings(&text, base, &mut settings.files).map_err(|error| {
                    Error::Configuration(format!("{}: {error}", file.display()))
                })?;
                break;
            }
        }
        for override_arg in overrides {
            let mut layer = BTreeMap::new();
            let file = cwd.join(override_arg);
            if file.exists() {
                let text = read_file(&file)?.ok_or_else(|| {
                    Error::Configuration(format!("--config file {} does not exist", file.display()))
                })?;
                let base = file.parent().and_then(Path::parent).unwrap_or(cwd);
                read_settings(&text, base, &mut layer).map_err(|error| {
                    Error::Configuration(format!("{}: {error}", file.display()))
                })?;
            } else if let Some(inline) = override_arg.to_str().filter(|arg| arg.contains('=')) {
                read_settings(inline, cwd, &mut layer).map_err(Error::Configuration)?;
            } else {
                return Err(Error::Configuration(format!(
                    "--config file {} does not exist",
                    file.display()
                )));
            }
            if let Some(setting) = layer.get("target-dir") {
                settings
                    .command_targets
                    .push(setting.base.join(&setting.value));
            }
            settings.command.extend(layer);
        }
        Ok(settings)
    }

    pub(super) fn profile<'a>(&'a self, environment: &'a Environment) -> Option<&'a OsStr> {
        self.value(environment, "profile", "CARGO_BUILD_PROFILE")
            .map(|(value, _)| value)
    }

    pub(super) fn check_wrappers(
        &self,
        cwd: &Path,
        environment: &Environment,
        cargo: &Path,
    ) -> Result<(), Error> {
        if var(environment, ACTIVE).is_some() {
            return Err(Error::WrapperRecursion(
                "a Cargo child invoked the Ruvek Cargo planner again".into(),
            ));
        }
        if var(environment, "RUSTC_BOOTSTRAP").is_some() {
            return Err(Error::Configuration(
                "unset RUSTC_BOOTSTRAP for stable builds".into(),
            ));
        }
        if var(environment, "RUSTC").is_some()
            || self
                .value(environment, "rustc", "CARGO_BUILD_RUSTC")
                .is_some()
        {
            return Err(Error::Configuration(
                "remove the rustc override to use the official stable compiler".into(),
            ));
        }
        let mut launchers = vec![
            fs::canonicalize(cargo)?,
            fs::canonicalize(env::current_exe()?)?,
        ];
        for (key, direct, configured) in [
            (
                "rustc-wrapper",
                "RUSTC_WRAPPER",
                "CARGO_BUILD_RUSTC_WRAPPER",
            ),
            (
                "rustc-workspace-wrapper",
                "RUSTC_WORKSPACE_WRAPPER",
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            ),
        ] {
            let Some((value, base)) = var(environment, direct)
                .filter(|value| value.to_str().is_some())
                .map(|value| (value, None))
                .or_else(|| self.value(environment, key, configured))
                .filter(|(value, _)| !value.is_empty())
            else {
                continue;
            };
            let path =
                executable(value, base.unwrap_or(cwd), cwd, environment).ok_or_else(|| {
                    Error::Configuration(format!("Cargo could not locate build.{key}"))
                })?;
            let path = fs::canonicalize(path)?;
            if launchers
                .iter()
                .any(|launcher| same_executable(launcher, &path))
            {
                return Err(Error::WrapperRecursion(format!(
                    "build.{key} points to an executable already in the Cargo launcher chain"
                )));
            }
            launchers.push(path);
        }
        Ok(())
    }

    pub(super) fn target_overrides(
        &self,
        cwd: &Path,
        environment: &Environment,
        flags: &[&OsStr],
    ) -> Result<Vec<(&'static str, PathBuf)>, Error> {
        let mut choices: Vec<_> = flags
            .iter()
            .map(|path| ("--target-dir", cwd.join(path)))
            .collect();
        for name in TARGET_DIR_VARS {
            if let Some(value) = var(environment, name) {
                if value.is_empty() {
                    return Err(Error::Configuration(format!(
                        "unset {name} or give it a target directory"
                    )));
                }
                choices.push((name, cwd.join(value)));
            }
        }
        choices.extend(
            self.command_targets
                .iter()
                .cloned()
                .map(|path| ("--config build.target-dir", path)),
        );
        if let Some(setting) = self.files.get("target-dir") {
            choices.push((
                "Cargo configuration build.target-dir",
                setting.base.join(&setting.value),
            ));
        }
        Ok(choices)
    }

    fn value<'a>(
        &'a self,
        environment: &'a Environment,
        key: &str,
        variable: &str,
    ) -> Option<(&'a OsStr, Option<&'a Path>)> {
        let entry = |map: &'a BTreeMap<String, Setting>| {
            map.get(key)
                .map(|setting| (OsStr::new(&setting.value), Some(setting.base.as_path())))
        };
        entry(&self.command)
            .or_else(|| var(environment, variable).map(|value| (value, None)))
            .or_else(|| entry(&self.files))
    }
}

fn cargo_home(
    cwd: &Path,
    environment: &Environment,
    system_home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = var(environment, "CARGO_HOME").filter(|path| !path.is_empty()) {
        return Some(cwd.join(path));
    }
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let home = match var(environment, key).filter(|path| !path.is_empty()) {
        Some(path) => Path::new(path),
        None => system_home?,
    };
    Some(cwd.join(home).join(".cargo"))
}

#[cfg(unix)]
fn same_executable(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    first == second
        || matches!(
            (first.metadata(), second.metadata()),
            (Ok(first), Ok(second)) if first.dev() == second.dev() && first.ino() == second.ino()
        )
}

#[cfg(windows)]
fn same_executable(first: &Path, second: &Path) -> bool {
    first == second || super::windows::same_file(first, second)
}

#[cfg(not(any(unix, windows)))]
fn same_executable(first: &Path, second: &Path) -> bool {
    first == second
}

pub(super) fn executable(
    program: &OsStr,
    base: &Path,
    cwd: &Path,
    environment: &Environment,
) -> Option<PathBuf> {
    let path = Path::new(program);
    if path.is_absolute() || path.file_name() != Some(program) {
        let path = base.join(path);
        #[cfg(windows)]
        {
            // Rust tries an appended .exe for explicit paths, even with a dotted basename.
            if !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(OsStr::new("exe")))
            {
                let mut candidate = path.clone().into_os_string();
                candidate.push(".exe");
                let candidate = PathBuf::from(candidate);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        return executable_file(path);
    }
    #[cfg(windows)]
    let name = if program.as_encoded_bytes().contains(&b'.') {
        path.to_path_buf()
    } else {
        path.with_extension("exe")
    };
    #[cfg(not(windows))]
    let name = path;
    env::split_paths(var(environment, "PATH")?)
        .filter(|dir| !cfg!(windows) || !dir.as_os_str().is_empty())
        .find_map(|dir| executable_file(cwd.join(dir).join(name.as_os_str())))
}

fn executable_file(path: PathBuf) -> Option<PathBuf> {
    if path.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path.metadata().ok()?.permissions().mode() & 0o111 == 0 {
                return None;
            }
        }
        return Some(path);
    }
    None
}

fn read_file(path: &Path) -> Result<Option<String>, Error> {
    match fs::metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Ok(metadata) if metadata.is_file() => fs::read_to_string(path)
            .map(Some)
            .map_err(|error| Error::Configuration(format!("read {}: {error}", path.display()))),
        Ok(_) => Err(Error::Configuration(format!(
            "{} must be a regular config file",
            path.display()
        ))),
        Err(error) => Err(Error::Configuration(format!(
            "inspect {}: {error}",
            path.display()
        ))),
    }
}

fn read_settings(
    text: &str,
    base: &Path,
    out: &mut BTreeMap<String, Setting>,
) -> Result<(), String> {
    let config = tokens(text.strip_prefix('\u{feff}').unwrap_or(text))?;
    let mut section: &[Token] = &[];
    for statement in split_top_level(&config, Token::Newline) {
        if let [Token::Open, table @ .., Token::Close] = statement {
            section = table;
            if let [env, Token::Dot, name, ..] = table
                && key_name(env) == Some("env")
            {
                check_env_key(name)?;
            }
        } else if let Some((key, value)) = assignment(statement) {
            let root = section.first().or_else(|| key.first()).and_then(key_name);
            match (root, section, key) {
                (Some("include"), [], _) => {
                    return Err(
                        "inline Cargo configuration includes before planning a build".into(),
                    );
                }
                (Some("env"), [_], [name, ..]) | (Some("env"), [], [_, Token::Dot, name, ..]) => {
                    check_env_key(name)?;
                }
                (Some("env"), [], [_]) => {
                    for (key, _) in inline_assignments(value) {
                        if let Some(name) = key.first() {
                            check_env_key(name)?;
                        }
                    }
                }
                (Some("build"), [_], [name]) | (Some("build"), [], [_, Token::Dot, name]) => {
                    store(key_name(name), value, base, out)?;
                }
                (Some("build"), [], [_]) => {
                    for (key, value) in inline_assignments(value) {
                        if let [name] = key {
                            store(key_name(name), value, base, out)?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn check_env_key(key: &Token) -> Result<(), String> {
    if key_name(key).is_some_and(|name| {
        name.eq_ignore_ascii_case(ACTIVE) || name.eq_ignore_ascii_case("RUSTC_BOOTSTRAP")
    }) {
        return Err("remove the reserved build environment override".into());
    }
    Ok(())
}

fn inline_assignments(value: &[Token]) -> impl Iterator<Item = (&[Token], &[Token])> {
    let fields = match value {
        [Token::OpenBrace, fields @ .., Token::CloseBrace] => fields,
        _ => &[],
    };
    split_top_level(fields, Token::Comma)
        .map(|field| {
            let start = field
                .iter()
                .position(|token| *token != Token::Newline)
                .unwrap_or(field.len());
            let end = field
                .iter()
                .rposition(|token| *token != Token::Newline)
                .map_or(start, |index| index + 1);
            &field[start..end]
        })
        .filter_map(assignment)
}

fn split_top_level(tokens: &[Token], separator: Token) -> impl Iterator<Item = &[Token]> {
    let mut depth = 0_usize;
    tokens.split(move |token| match token {
        Token::Open | Token::OpenBrace => {
            depth += 1;
            false
        }
        Token::Close | Token::CloseBrace => {
            depth = depth.saturating_sub(1);
            false
        }
        token => *token == separator && depth == 0,
    })
}

fn assignment(tokens: &[Token]) -> Option<(&[Token], &[Token])> {
    let equals = tokens.iter().position(|token| *token == Token::Equals)?;
    Some((&tokens[..equals], &tokens[equals + 1..]))
}

fn store(
    key: Option<&str>,
    value: &[Token],
    base: &Path,
    out: &mut BTreeMap<String, Setting>,
) -> Result<(), String> {
    let Some(key) = key.filter(|key| BUILD_KEYS.contains(key)) else {
        return Ok(());
    };
    let [Token::Str(value)] = value else {
        return Err(format!("build.{key} must be a string"));
    };
    out.insert(
        key.to_owned(),
        Setting {
            value: value.clone(),
            base: base.to_path_buf(),
        },
    );
    Ok(())
}

fn key_name(token: &Token) -> Option<&str> {
    match token {
        Token::Bare(name) | Token::Str(name) => Some(name),
        _ => None,
    }
}
