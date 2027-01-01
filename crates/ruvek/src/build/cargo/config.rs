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
        overrides: &[&OsStr],
    ) -> Result<Self, Error> {
        let mut settings = Self::default();
        let home = var(environment, "CARGO_HOME").filter(|path| !path.is_empty());
        let home = home.map(|path| cwd.join(path)).or_else(|| {
            let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
            var(environment, key).map(|path| Path::new(path).join(".cargo"))
        });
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
            if let Some(inline) = override_arg.to_str().filter(|arg| arg.contains('=')) {
                read_settings(inline, cwd, &mut settings.command).map_err(Error::Configuration)?;
            } else {
                let file = cwd.join(override_arg);
                let text = read_file(&file)?.ok_or_else(|| {
                    Error::Configuration(format!("--config file {} does not exist", file.display()))
                })?;
                let base = file.parent().and_then(Path::parent).unwrap_or(cwd);
                read_settings(&text, base, &mut settings.command).map_err(|error| {
                    Error::Configuration(format!("{}: {error}", file.display()))
                })?;
            }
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
    ) -> Vec<(&'static str, PathBuf)> {
        let mut choices: Vec<_> = flags
            .iter()
            .map(|path| ("--target-dir", cwd.join(path)))
            .collect();
        choices.extend(TARGET_DIR_VARS.into_iter().filter_map(|name| {
            let value = var(environment, name).filter(|value| !value.is_empty())?;
            Some((name, cwd.join(value)))
        }));
        if let Some(setting) = self.command.get("target-dir") {
            choices.push((
                "--config build.target-dir",
                setting.base.join(&setting.value),
            ));
        } else if !flags.is_empty()
            && choices.len() == flags.len()
            && let Some(setting) = self.files.get("target-dir")
        {
            choices.push((
                "Cargo configuration build.target-dir",
                setting.base.join(&setting.value),
            ));
        }
        choices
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

#[cfg(unix)]
fn same_executable(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    first == second
        || matches!(
            (first.metadata(), second.metadata()),
            (Ok(first), Ok(second)) if first.dev() == second.dev() && first.ino() == second.ino()
        )
}

#[cfg(not(unix))]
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
        return executable_file(base.join(path));
    }
    env::split_paths(var(environment, "PATH")?)
        .find_map(|dir| executable_file(cwd.join(dir).join(path)))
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
    #[cfg(windows)]
    if path.extension().is_none() {
        let path = path.with_extension("exe");
        if path.is_file() {
            return Some(path);
        }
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
    let config = tokens(text)?;
    let mut depth = 0_usize;
    let statements = config.split(|token| match token {
        Token::Open | Token::OpenBrace => {
            depth += 1;
            false
        }
        Token::Close | Token::CloseBrace => {
            depth = depth.saturating_sub(1);
            false
        }
        Token::Newline => depth == 0,
        _ => false,
    });
    let mut section: &[Token] = &[];
    for statement in statements {
        if let [Token::Open, table @ .., Token::Close] = statement {
            section = table;
        } else if let Some((key, value)) = assignment(statement) {
            let root = section.first().or_else(|| key.first()).and_then(key_name);
            match root {
                Some("include") if section.is_empty() => {
                    return Err(
                        "inline Cargo configuration includes before planning a build".into(),
                    );
                }
                Some("env") => {
                    if section
                        .iter()
                        .chain(key)
                        .chain(value.iter().take(3))
                        .filter_map(key_name)
                        .any(|name| {
                            name.eq_ignore_ascii_case(ACTIVE)
                                || name.eq_ignore_ascii_case("RUSTC_BOOTSTRAP")
                        })
                    {
                        return Err("remove the reserved build environment override".into());
                    }
                }
                Some("build") => {
                    if section.len() == 1 || section.is_empty() && key.len() == 3 {
                        store(key.last().and_then(key_name), value, base, out)?;
                    } else if section.is_empty()
                        && key.len() == 1
                        && let [Token::OpenBrace, fields @ .., Token::CloseBrace] = value
                    {
                        for field in fields.split(|token| *token == Token::Comma) {
                            if let Some(([key], value)) = assignment(field) {
                                store(key_name(key), value, base, out)?;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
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
