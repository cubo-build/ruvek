// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::path::{Path, PathBuf};

use super::glob::Glob;

#[derive(Debug)]
pub(crate) struct Ignore {
    directory: PathBuf,
    rules: Vec<Rule>,
}

#[derive(Debug)]
struct Rule {
    glob: Glob,
    exclude: bool,
}

impl Ignore {
    pub(crate) fn excluded(layers: &[Self], path: &Path, is_dir: bool) -> bool {
        layers
            .iter()
            .rev()
            .find_map(|layer| layer.decision(path, is_dir))
            .unwrap_or(false)
    }

    pub(crate) fn load(
        location: &Path,
        directory: &Path,
        read: impl FnOnce(&Path) -> io::Result<Option<Vec<u8>>>,
    ) -> io::Result<Option<Self>> {
        let path = location.join(".gitignore");
        let Some(contents) = read(&path)? else {
            return Ok(None);
        };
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

    pub(crate) fn decision(&self, path: &Path, is_dir: bool) -> Option<bool> {
        let relative = path.strip_prefix(&self.directory).ok()?;
        self.rules
            .iter()
            .rev()
            .find(|rule| rule.glob.matches(relative, is_dir))
            .map(|rule| rule.exclude)
    }

    pub(crate) fn contains(&self, path: &Path) -> bool {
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
