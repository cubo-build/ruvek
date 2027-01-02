use std::io;
use std::path::{Path, PathBuf};

use super::{BaselineError, BaselineStore, EntryFile};
use crate::Host;

/// Where a workspace keeps its baseline, relative to its root.
pub const BASELINE_DIR: &str = ".ruvek/baseline";

/// The default [`BaselineStore`]: `<rule>/<name>.toml` files in a directory on disk.
///
/// The directory may hold nothing but rule directories of `.toml` files; anything else
/// fails the load, so a stray file is never taken for an empty baseline.
#[derive(Clone, Debug)]
pub struct FsBaselineStore {
    dir: PathBuf,
    host: Host,
}

impl FsBaselineStore {
    /// Creates a store over `dir`, which need not exist yet.
    pub fn new(dir: impl Into<PathBuf>, host: Host) -> Self {
        Self {
            dir: dir.into(),
            host,
        }
    }

    /// Creates a store over [`BASELINE_DIR`] in the workspace at `root`.
    #[must_use]
    pub fn in_workspace(root: &Path, host: Host) -> Self {
        Self::new(root.join(BASELINE_DIR), host)
    }

    /// The directory that holds the rule directories.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn resolve(&self, path: &str) -> Result<PathBuf, BaselineError> {
        let plain = |part: &str| {
            let allowed = |ch: char| ch.is_ascii_alphanumeric() || "+-_.".contains(ch);
            !part.is_empty() && part != "." && part != ".." && part.chars().all(allowed)
        };
        match path.split_once('/') {
            Some((rule, file)) if plain(rule) && plain(file) && is_entry_name(file) => {
                Ok(self.dir.join(rule).join(file))
            }
            _ => Err(BaselineError::malformed(
                path,
                "not a `<rule>/<name>.toml` path",
            )),
        }
    }
}

impl PartialEq for FsBaselineStore {
    fn eq(&self, other: &Self) -> bool {
        self.dir == other.dir
    }
}

impl Eq for FsBaselineStore {}

impl BaselineStore for FsBaselineStore {
    fn load(&self) -> Result<Vec<EntryFile>, BaselineError> {
        self.load_with(&self.host)
    }

    fn write(&mut self, path: &str, text: &str) -> Result<(), BaselineError> {
        self.write_with(path, text, &self.host)
    }

    fn remove(&mut self, path: &str) -> Result<(), BaselineError> {
        self.remove_with(path, &self.host)
    }
}

impl FsBaselineStore {
    fn load_with(&self, host: &Host) -> Result<Vec<EntryFile>, BaselineError> {
        let mut files = Vec::new();
        for (rule, rule_dir) in children(&self.dir, host)? {
            if !host
                .metadata(&rule_dir)
                .is_ok_and(|metadata| metadata.is_dir())
            {
                return Err(BaselineError::malformed(rule, "expected a rule directory"));
            }
            for (name, file) in children(&rule_dir, host)? {
                let path = format!("{rule}/{name}");
                if !is_entry_name(&name)
                    || !host
                        .metadata(&file)
                        .is_ok_and(|metadata| metadata.is_file())
                {
                    return Err(BaselineError::malformed(path, "expected a `.toml` file"));
                }
                let text = host
                    .read_text(&file)
                    .map_err(|error| BaselineError::io(&file, error))?;
                files.push(EntryFile::new(path, text));
            }
        }
        Ok(files)
    }

    fn write_with(&self, path: &str, text: &str, host: &Host) -> Result<(), BaselineError> {
        let file = self.resolve(path)?;
        if let Some(rule_dir) = file.parent() {
            host.create_dir_all(rule_dir)
                .map_err(|error| BaselineError::io(rule_dir, error))?;
        }
        host.write(&file, text.as_bytes())
            .map_err(|error| BaselineError::io(&file, error))
    }

    fn remove_with(&self, path: &str, host: &Host) -> Result<(), BaselineError> {
        let file = self.resolve(path)?;
        host.remove_file(&file)
            .map_err(|error| BaselineError::io(&file, error))?;
        match file.parent() {
            Some(rule_dir) if children(rule_dir, host)?.is_empty() => host
                .remove_dir(rule_dir)
                .map_err(|error| BaselineError::io(rule_dir, error)),
            _ => Ok(()),
        }
    }
}

fn is_entry_name(name: &str) -> bool {
    name.strip_suffix(".toml")
        .is_some_and(|stem| !stem.is_empty())
}

fn children(dir: &Path, host: &Host) -> Result<Vec<(String, PathBuf)>, BaselineError> {
    let fail = |error: io::Error| BaselineError::io(dir, error);
    let listing = match host.read_dir(dir) {
        Ok(listing) => listing,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fail(error)),
    };
    let mut children = Vec::new();
    for child in listing {
        let path = child.map_err(fail)?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        let name = name.ok_or_else(|| BaselineError::malformed(&path, "name is not UTF-8"))?;
        children.push((name.to_owned(), path));
    }
    children.sort();
    Ok(children)
}
