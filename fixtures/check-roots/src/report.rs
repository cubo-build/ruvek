// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

pub const RULE_ID: &str = "test-conditional-assertion";
pub const SCHEMA_VERSION: u32 = 1;
const MAX_EXCERPT_WIDTH: usize = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Violation,
    Incomplete,
}

impl Outcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Violation => "violation",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorKind {
    Discovery,
    Read,
    Parse,
    Empty,
}

impl ErrorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Read => "read",
            Self::Parse => "parse",
            Self::Empty => "empty",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourcePosition {
    pub line: usize,
    pub column: usize,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceExcerpt {
    pub text: String,
    pub column: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    pub path: PathBuf,
    pub position: Option<SourcePosition>,
    pub error_kind: Option<ErrorKind>,
    pub message: String,
    pub excerpt: Option<SourceExcerpt>,
}

impl Diagnostic {
    #[must_use]
    pub const fn is_violation(&self) -> bool {
        self.error_kind.is_none()
    }

    #[must_use]
    pub const fn id(&self) -> &'static str {
        match self.error_kind {
            None => RULE_ID,
            Some(ErrorKind::Discovery) => "check-discovery-error",
            Some(ErrorKind::Read) => "check-read-error",
            Some(ErrorKind::Parse) => "check-parse-error",
            Some(ErrorKind::Empty) => "check-empty-input",
        }
    }

    #[must_use]
    pub const fn action(&self) -> &'static str {
        match self.error_kind {
            None => "Verify an outcome on every successful path.",
            Some(ErrorKind::Discovery) => "Provide a readable directory and retry.",
            Some(ErrorKind::Read) => "Restore the readable UTF-8 Rust source and retry.",
            Some(ErrorKind::Parse) => "Fix the Rust syntax and retry.",
            Some(ErrorKind::Empty) => "Choose a directory containing Rust source and retry.",
        }
    }
}

/// Capture 1-based line/column, UTF-8 byte range, and clipped line excerpt matching `ruvek`.
#[must_use]
pub fn capture_source_span(
    text: &str,
    bytes: Range<usize>,
) -> Option<(SourcePosition, Option<SourceExcerpt>)> {
    text.get(bytes.clone())?;
    let mut starts: Vec<usize> = std::iter::once(0)
        .chain(text.match_indices('\n').map(|(at, _)| at + 1))
        .collect();
    if starts.is_empty() {
        starts.push(0);
    }
    let line = starts.partition_point(|start| *start <= bytes.start).max(1);
    let line_start = starts.get(line - 1).copied().unwrap_or(text.len());
    let line_end = starts.get(line).copied().unwrap_or(text.len());
    let clamped = bytes.start.clamp(line_start, line_end);
    let before = text.get(line_start..clamped).unwrap_or_default();
    let column = before.chars().count() + 1;
    let line_text = text
        .get(line_start..line_end)
        .unwrap_or_default()
        .trim_end_matches(['\n', '\r']);
    let excerpt = clip_excerpt(line_text, column);
    Some((
        SourcePosition {
            line,
            column,
            byte_start: bytes.start,
            byte_end: bytes.end,
        },
        excerpt,
    ))
}

fn clip_excerpt(line: &str, column: usize) -> Option<SourceExcerpt> {
    if line.is_empty() {
        return None;
    }
    let skip = if column > MAX_EXCERPT_WIDTH {
        (column - 1 - MAX_EXCERPT_WIDTH / 2)
            .min(line.chars().count().saturating_sub(MAX_EXCERPT_WIDTH))
    } else {
        0
    };
    let start = line
        .char_indices()
        .nth(skip)
        .map_or(line.len(), |(at, _)| at);
    let rest = &line[start..];
    let end = rest
        .char_indices()
        .nth(MAX_EXCERPT_WIDTH)
        .map_or(rest.len(), |(at, _)| at);
    Some(SourceExcerpt {
        text: rest[..end].to_owned(),
        column: skip + 1,
        truncated: start > 0 || end < rest.len(),
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub examined: usize,
    pub read_errors: usize,
    pub parse_errors: usize,
    pub discovery_errors: usize,
}

impl Coverage {
    #[must_use]
    pub const fn selected(&self) -> usize {
        self.examined + self.read_errors + self.parse_errors
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FixtureReport {
    pub coverage: Coverage,
    pub diagnostics: Vec<Diagnostic>,
}

impl FixtureReport {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        path: &Path,
        error_kind: Option<ErrorKind>,
        message: impl Into<String>,
    ) {
        self.record_with_source(path, None, error_kind, message);
    }

    pub fn record_with_source(
        &mut self,
        path: &Path,
        source: Option<(SourcePosition, Option<SourceExcerpt>)>,
        error_kind: Option<ErrorKind>,
        message: impl Into<String>,
    ) {
        match error_kind {
            Some(ErrorKind::Discovery) => self.coverage.discovery_errors += 1,
            Some(ErrorKind::Read) => self.coverage.read_errors += 1,
            Some(ErrorKind::Parse) => self.coverage.parse_errors += 1,
            Some(ErrorKind::Empty) | None => {}
        }
        let (position, excerpt) = match source {
            Some((position, excerpt)) => (Some(position), excerpt),
            None => (None, None),
        };
        self.diagnostics.push(Diagnostic {
            path: path.to_owned(),
            position,
            error_kind,
            message: message.into(),
            excerpt,
        });
    }

    pub fn examined_file(&mut self) {
        self.coverage.examined += 1;
    }

    pub fn sort_diagnostics(&mut self) {
        self.diagnostics.sort();
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.diagnostics.iter().all(Diagnostic::is_violation)
    }

    #[must_use]
    pub fn outcome(&self) -> Outcome {
        if !self.is_complete() {
            Outcome::Incomplete
        } else if self.diagnostics.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Violation
        }
    }

    /// Render the schema-v1 text report matching `ruvek::check::CheckReport::write_text`.
    ///
    /// # Errors
    /// Returns any underlying I/O error from `out`.
    pub fn write_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "Check report v{} — {}",
            SCHEMA_VERSION,
            self.outcome().as_str()
        )?;
        writeln!(out, "Scope: .")?;
        writeln!(out, "Revision: unavailable")?;
        writeln!(out, "Tool: ruvek {}", env!("CARGO_PKG_VERSION"))?;
        writeln!(out, "Complete: {}", self.is_complete())?;
        writeln!(
            out,
            "Coverage: {} selected, {} examined, {} read errors, {} parse errors, {} discovery errors",
            self.coverage.selected(),
            self.coverage.examined,
            self.coverage.read_errors,
            self.coverage.parse_errors,
            self.coverage.discovery_errors,
        )?;
        for item in &self.diagnostics {
            let status = if item.is_violation() {
                "violation"
            } else {
                "incomplete"
            };
            let path = wire_path(&item.path);
            write!(out, "{status} [{RULE_ID}] {}", Quoted(&path))?;
            if let Some(pos) = item.position {
                write!(out, ":{}:{}", pos.line, pos.column)?;
            }
            writeln!(out, " — {}", Quoted(&item.message))?;
            writeln!(out, "  id: {}", item.id())?;
            if let Some(error) = item.error_kind {
                writeln!(out, "  error: {}", error.as_str())?;
            }
            if let Some(pos) = item.position {
                writeln!(out, "  bytes: {}..{}", pos.byte_start, pos.byte_end)?;
            }
            if let Some(excerpt) = &item.excerpt {
                writeln!(
                    out,
                    "  source (column {}, truncated: {}): {}",
                    excerpt.column,
                    excerpt.truncated,
                    Quoted(&excerpt.text),
                )?;
            }
            writeln!(out, "  action: {}", item.action())?;
        }
        Ok(())
    }

    /// Render the schema-v1 JSON report matching `ruvek::check::CheckReport::write_json`.
    ///
    /// # Errors
    /// Returns any underlying I/O error from `out`.
    pub fn write_json(&self, out: &mut dyn Write) -> io::Result<()> {
        write!(
            out,
            concat!(
                "{{\"schema_version\":{},\"scope\":\".\",\"revision\":\"unavailable\",",
                "\"tool\":{{\"name\":\"ruvek\",\"version\":{}}},",
                "\"outcome\":{},\"complete\":{},",
                "\"coverage\":{{\"selected\":{},\"examined\":{},\"read_errors\":{},",
                "\"parse_errors\":{},\"discovery_errors\":{}}},\"diagnostics\":["
            ),
            SCHEMA_VERSION,
            Quoted(env!("CARGO_PKG_VERSION")),
            Quoted(self.outcome().as_str()),
            self.is_complete(),
            self.coverage.selected(),
            self.coverage.examined,
            self.coverage.read_errors,
            self.coverage.parse_errors,
            self.coverage.discovery_errors,
        )?;
        for (index, item) in self.diagnostics.iter().enumerate() {
            if index > 0 {
                out.write_all(b",")?;
            }
            let status = if item.is_violation() {
                "violation"
            } else {
                "incomplete"
            };
            let path = wire_path(&item.path);
            write!(
                out,
                "{{\"id\":{},\"rule\":{},\"status\":{},\"message\":{},\"action\":{},\"error_category\":",
                Quoted(item.id()),
                Quoted(RULE_ID),
                Quoted(status),
                Quoted(&item.message),
                Quoted(item.action()),
            )?;
            match item.error_kind {
                Some(error) => write!(out, "{}", Quoted(error.as_str()))?,
                None => out.write_all(b"null")?,
            }
            write!(
                out,
                ",\"location\":{{\"path\":{},\"position\":",
                Quoted(&path)
            )?;
            match item.position {
                Some(pos) => write!(
                    out,
                    "{{\"line\":{},\"column\":{},\"byte_start\":{},\"byte_end\":{}}}",
                    pos.line, pos.column, pos.byte_start, pos.byte_end,
                )?,
                None => out.write_all(b"null")?,
            }
            out.write_all(b"},\"excerpt\":")?;
            match &item.excerpt {
                Some(excerpt) => write!(
                    out,
                    "{{\"text\":{},\"column\":{},\"truncated\":{}}}",
                    Quoted(&excerpt.text),
                    excerpt.column,
                    excerpt.truncated,
                )?,
                None => out.write_all(b"null")?,
            }
            out.write_all(b"}")?;
        }
        writeln!(out, "]}}")
    }

    /// Convenience pair `(text, json)`.
    ///
    /// # Panics
    /// Panics only if UTF-8 encoding of the generated buffers fails (impossible).
    #[must_use]
    pub fn render_pair(&self) -> (String, String) {
        let mut text = Vec::new();
        let mut json = Vec::new();
        self.write_text(&mut text)
            .expect("writing to Vec cannot fail");
        self.write_json(&mut json)
            .expect("writing to Vec cannot fail");
        (
            String::from_utf8(text).expect("text report is UTF-8"),
            String::from_utf8(json).expect("json report is UTF-8"),
        )
    }
}

pub fn wire_path(path: &Path) -> String {
    let mut out = String::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push_str(&prefix.as_os_str().to_string_lossy()),
            Component::RootDir => out.push('/'),
            Component::CurDir => {
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push('.');
            }
            Component::ParentDir => {
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str("..");
            }
            Component::Normal(part) => {
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str(&part.to_string_lossy());
            }
        }
    }
    out
}

struct Quoted<'a>(&'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        for ch in self.0.chars() {
            match ch {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                '\n' => f.write_str("\\n")?,
                '\r' => f.write_str("\\r")?,
                '\t' => f.write_str("\\t")?,
                c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
                c => write!(f, "{c}")?,
            }
        }
        f.write_str("\"")
    }
}
