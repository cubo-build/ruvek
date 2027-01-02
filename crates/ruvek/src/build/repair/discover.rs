// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only capture of local Cargo config and inherited-setting checks.

use std::ffi::{OsStr, OsString};
use std::fs::{self, Permissions};
use std::io;
use std::path::{Path, PathBuf};

use super::error::Error;
use super::toml_edit::inspect_config;

const TARGET_DIR_ENV_VARS: [&str; 2] = ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"];

#[derive(Clone, Debug)]
pub(super) struct CapturedConfig {
    pub(super) workspace_root: PathBuf,
    pub(super) config_path: PathBuf,
    pub(super) original_bytes: Vec<u8>,
    pub(super) original_text: String,
    pub(super) permissions: Permissions,
    #[cfg(unix)]
    pub(super) file_identity: (u64, u64),
}

pub(super) fn capture_local_and_check_inherited(
    workspace_root: &Path,
    environment: &[(OsString, OsString)],
    explicit_cargo_home: Option<&Path>,
    system_home: Option<&Path>,
    ancestor_stop: Option<&Path>,
) -> Result<CapturedConfig, Error> {
    if workspace_root.as_os_str().is_empty() {
        return Err(Error::InvalidWorkspace {
            path: workspace_root.to_path_buf(),
            reason: "workspace path cannot be empty",
        });
    }
    match fs::metadata(workspace_root) {
        Err(source) => {
            return Err(Error::Read {
                path: workspace_root.to_path_buf(),
                source,
            });
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(Error::InvalidWorkspace {
                path: workspace_root.to_path_buf(),
                reason: "workspace root must be a directory",
            });
        }
        Ok(_) => {}
    }

    let abs_workspace = fs::canonicalize(workspace_root).map_err(|source| Error::Read {
        path: workspace_root.to_path_buf(),
        source,
    })?;
    let abs_stop = match ancestor_stop {
        Some(stop) => Some(fs::canonicalize(stop).map_err(|source| Error::Read {
            path: stop.to_path_buf(),
            source,
        })?),
        None => None,
    };

    check_env_overrides(environment)?;

    let dot_cargo = abs_workspace.join(".cargo");
    check_local_dot_cargo(&dot_cargo, &abs_workspace)?;
    let config_path = select_local_config_file(&dot_cargo, &abs_workspace)?;

    check_ancestor_configs(&abs_workspace, abs_stop.as_deref(), &config_path)?;

    let cargo_home = resolve_cargo_home(
        &abs_workspace,
        environment,
        explicit_cargo_home,
        system_home,
    );
    if let Some(home_dir) = cargo_home {
        if same_dir(&home_dir, &dot_cargo) {
            return Err(Error::AmbiguousInherited {
                source: "global CARGO_HOME".to_owned(),
                reason: "local `.cargo` directory overlaps with `CARGO_HOME`; refusing to edit global Cargo configuration".to_owned(),
            });
        }
        check_inherited_dir(&home_dir, "global CARGO_HOME", &config_path)?;
    }

    let meta = fs::symlink_metadata(&config_path).map_err(|source| Error::Read {
        path: config_path.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(Error::UnsafePath {
            path: config_path,
            reason: "local Cargo config must not be a symlink",
        });
    }
    if !meta.is_file() {
        return Err(Error::UnsafePath {
            path: config_path,
            reason: "local Cargo config must be a regular file",
        });
    }
    let original_bytes = fs::read(&config_path).map_err(|source| Error::Read {
        path: config_path.clone(),
        source,
    })?;
    let original_text =
        String::from_utf8(original_bytes.clone()).map_err(|err| Error::AmbiguousLocalConfig {
            path: config_path.clone(),
            reason: format!("config file is not valid UTF-8: {err}"),
        })?;

    #[cfg(unix)]
    let file_identity = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };

    Ok(CapturedConfig {
        workspace_root: abs_workspace,
        config_path,
        original_bytes,
        original_text,
        permissions: meta.permissions(),
        #[cfg(unix)]
        file_identity,
    })
}

/// Revalidates that environment overrides, local `.cargo` directory, sibling
/// config files, ancestor configs, and `CARGO_HOME` overlap/inheritance remain
/// unambiguous immediately before mutating or restoring `expected_config`.
pub(super) fn revalidate_sources(
    abs_workspace: &Path,
    expected_config: &Path,
    environment: &[(OsString, OsString)],
    explicit_cargo_home: Option<&Path>,
    system_home: Option<&Path>,
    ancestor_stop: Option<&Path>,
) -> Result<(), Error> {
    check_env_overrides(environment)?;

    let dot_cargo = abs_workspace.join(".cargo");
    check_local_dot_cargo(&dot_cargo, abs_workspace)?;
    let selected = select_local_config_file(&dot_cargo, abs_workspace)?;
    if selected != expected_config {
        return Err(Error::ConcurrentModification {
            path: expected_config.to_path_buf(),
        });
    }

    let abs_stop = match ancestor_stop {
        Some(stop) => Some(fs::canonicalize(stop).map_err(|source| Error::Read {
            path: stop.to_path_buf(),
            source,
        })?),
        None => None,
    };
    check_ancestor_configs(abs_workspace, abs_stop.as_deref(), expected_config)?;

    let cargo_home =
        resolve_cargo_home(abs_workspace, environment, explicit_cargo_home, system_home);
    if let Some(home_dir) = cargo_home {
        if same_dir(&home_dir, &dot_cargo) {
            return Err(Error::AmbiguousInherited {
                source: "global CARGO_HOME".to_owned(),
                reason: "local `.cargo` directory overlaps with `CARGO_HOME`; refusing to edit global Cargo configuration".to_owned(),
            });
        }
        check_inherited_dir(&home_dir, "global CARGO_HOME", expected_config)?;
    }

    Ok(())
}

fn check_env_overrides(environment: &[(OsString, OsString)]) -> Result<(), Error> {
    for name in TARGET_DIR_ENV_VARS {
        if env_var(environment, name).is_some() {
            return Err(Error::AmbiguousInherited {
                source: format!("environment variable `{name}`"),
                reason: "environment target-dir override takes precedence over local Cargo config"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn check_local_dot_cargo(dot_cargo: &Path, workspace: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(dot_cargo) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(Error::ConfigNotFound {
            workspace: workspace.to_path_buf(),
        }),
        Err(source) => Err(Error::Read {
            path: dot_cargo.to_path_buf(),
            source,
        }),
        Ok(meta) if meta.file_type().is_symlink() => Err(Error::UnsafePath {
            path: dot_cargo.to_path_buf(),
            reason: "local `.cargo` directory must not be a symlink",
        }),
        Ok(meta) if !meta.is_dir() => Err(Error::UnsafePath {
            path: dot_cargo.to_path_buf(),
            reason: "local `.cargo` entry must be a directory",
        }),
        Ok(_) => Ok(()),
    }
}

fn select_local_config_file(dot_cargo: &Path, workspace: &Path) -> Result<PathBuf, Error> {
    let legacy = dot_cargo.join("config");
    let toml = dot_cargo.join("config.toml");

    let legacy_exists = path_exists_no_follow(&legacy)?;
    let toml_exists = path_exists_no_follow(&toml)?;

    match (legacy_exists, toml_exists) {
        (true, true) => Err(Error::AmbiguousLocalConfig {
            path: dot_cargo.to_path_buf(),
            reason: "both `.cargo/config` and `.cargo/config.toml` exist".to_owned(),
        }),
        (true, false) => Ok(legacy),
        (false, true) => Ok(toml),
        (false, false) => Err(Error::ConfigNotFound {
            workspace: workspace.to_path_buf(),
        }),
    }
}

fn check_ancestor_configs(
    abs_workspace: &Path,
    abs_stop: Option<&Path>,
    local_config: &Path,
) -> Result<(), Error> {
    for ancestor in abs_workspace.ancestors().skip(1) {
        if let Some(stop) = abs_stop
            && !ancestor.starts_with(stop)
        {
            break;
        }
        let dot_cargo = ancestor.join(".cargo");
        if path_exists_no_follow(&dot_cargo)? {
            check_inherited_dir(&dot_cargo, "ancestor `.cargo`", local_config)?;
        }
    }
    Ok(())
}

fn check_inherited_dir(dir: &Path, label: &str, local_config: &Path) -> Result<(), Error> {
    let legacy = dir.join("config");
    let toml = dir.join("config.toml");

    let legacy_exists = path_exists_no_follow(&legacy)?;
    let toml_exists = path_exists_no_follow(&toml)?;

    if legacy_exists && toml_exists {
        return Err(Error::AmbiguousInherited {
            source: label.to_owned(),
            reason: "both `config` and `config.toml` exist in inherited directory".to_owned(),
        });
    }

    let file = if toml_exists {
        toml
    } else if legacy_exists {
        legacy
    } else {
        return Ok(());
    };

    if same_file(&file, local_config) {
        return Err(Error::AmbiguousInherited {
            source: label.to_owned(),
            reason: "inherited Cargo config aliases the local Cargo config file; refusing to edit shared or global configuration".to_owned(),
        });
    }

    let meta = fs::metadata(&file).map_err(|err| Error::AmbiguousInherited {
        source: label.to_owned(),
        reason: format!("cannot inspect inherited config: {err}"),
    })?;
    if !meta.is_file() {
        return Err(Error::AmbiguousInherited {
            source: label.to_owned(),
            reason: "inherited config entry is not a regular file".to_owned(),
        });
    }
    let text = fs::read_to_string(&file).map_err(|err| Error::AmbiguousInherited {
        source: label.to_owned(),
        reason: format!("cannot read inherited config: {err}"),
    })?;
    let info = inspect_config(&text).map_err(|reason| Error::AmbiguousInherited {
        source: label.to_owned(),
        reason,
    })?;
    if info.target_dir.is_some() {
        return Err(Error::AmbiguousInherited {
            source: label.to_owned(),
            reason: "inherited Cargo config sets `build.target-dir`; refusing to edit local config"
                .to_owned(),
        });
    }
    Ok(())
}

fn resolve_cargo_home(
    cwd: &Path,
    environment: &[(OsString, OsString)],
    explicit_cargo_home: Option<&Path>,
    system_home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = explicit_cargo_home {
        return Some(cwd.join(path));
    }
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

fn env_var<'a>(environment: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsStr> {
    environment.iter().find_map(|(key, value)| {
        let matches = if cfg!(windows) {
            key.eq_ignore_ascii_case(OsStr::new(name))
        } else {
            key == name
        };
        matches.then_some(value.as_os_str())
    })
}

fn path_exists_no_follow(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(Error::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}
