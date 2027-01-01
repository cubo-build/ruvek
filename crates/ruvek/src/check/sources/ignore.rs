use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::{Host, ScanError};

use super::glob::Glob;

#[derive(Debug)]
pub(super) struct Ignore {
    directory: PathBuf,
    rules: Vec<Rule>,
}

#[derive(Debug)]
struct Rule {
    glob: Glob,
    exclude: bool,
}

impl Ignore {
    pub(super) fn excluded(layers: &[Self], path: &Path, is_dir: bool) -> bool {
        layers
            .iter()
            .rev()
            .find_map(|layer| layer.decision(path, is_dir))
            .unwrap_or(false)
    }

    pub(super) fn load(location: &Path, directory: &Path, host: &Host) -> io::Result<Option<Self>> {
        let path = location.join(".gitignore");
        Self::read(&path, directory, host.symlink_metadata(&path), host)
    }

    pub(super) fn external(path: &Path, host: &Host) -> io::Result<Option<Self>> {
        Self::read(path, Path::new(""), host.metadata(path), host)
    }

    fn read(
        path: &Path,
        directory: &Path,
        metadata: io::Result<fs::Metadata>,
        host: &Host,
    ) -> io::Result<Option<Self>> {
        let failed = |error: io::Error| io::Error::new(error.kind(), ScanError::new(path, error));
        match metadata {
            Ok(meta) if meta.is_file() => (),
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failed(error)),
        }
        let contents = host.read(path).map_err(failed)?;
        let rules = contents
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&contents)
            .split(|byte| *byte == b'\n')
            .filter_map(Rule::parse)
            .collect();
        Ok(Some(Self {
            directory: directory.to_owned(),
            rules,
        }))
    }

    pub(super) fn decision(&self, path: &Path, is_dir: bool) -> Option<bool> {
        let relative = path.strip_prefix(&self.directory).ok()?;
        self.rules
            .iter()
            .rev()
            .find(|rule| rule.glob.matches(relative, is_dir))
            .map(|rule| rule.exclude)
    }

    pub(super) fn contains(&self, path: &Path) -> bool {
        path.starts_with(&self.directory)
    }
}

impl Rule {
    fn parse(line: &[u8]) -> Option<Self> {
        let line = trim_spaces(line.strip_suffix(b"\r").unwrap_or(line));
        if line.starts_with(b"#") {
            return None;
        }
        let negated = line.strip_prefix(b"!");
        Some(Self {
            glob: Glob::new(negated.unwrap_or(line))?,
            exclude: negated.is_none(),
        })
    }
}

fn trim_spaces(mut line: &[u8]) -> &[u8] {
    while let Some(prefix) = line.strip_suffix(b" ") {
        let escapes = prefix
            .iter()
            .rev()
            .take_while(|byte| **byte == b'\\')
            .count();
        if !escapes.is_multiple_of(2) {
            break;
        }
        line = prefix;
    }
    line
}
