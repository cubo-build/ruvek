// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::json_support::{Quoted, array};
use super::{CheckDiagnostic, CheckOutcome, CheckReport};

impl CheckReport {
    /// Write the versioned machine report as one JSON document.
    ///
    /// # Errors
    /// Returns the writer's error if the document cannot be written.
    pub fn write_json(&self, out: &mut dyn Write) -> io::Result<()> {
        let coverage = self.coverage();
        write!(
            out,
            concat!(
                "{{\"schema_version\":{},\"scope\":{},\"revision\":{},",
                "\"tool\":{{\"name\":{},\"version\":{}}},",
                "\"outcome\":{},\"complete\":{},",
                "\"coverage\":{{\"selected\":{},\"examined\":{},\"read_errors\":{},",
                "\"parse_errors\":{},\"discovery_errors\":{}}},\"diagnostics\":"
            ),
            self.schema_version(),
            Quoted(self.scope()),
            Quoted(self.revision().unwrap_or("unavailable")),
            Quoted(self.tool()),
            Quoted(self.tool_version()),
            Quoted(self.outcome().as_str()),
            self.is_complete(),
            coverage.selected(),
            coverage.examined(),
            coverage.read_errors(),
            coverage.parse_errors(),
            coverage.discovery_errors(),
        )?;
        array(out, self.diagnostics(), write_json_diagnostic)?;
        if let Some(policy) = self.policy() {
            write!(
                out,
                ",\"policy\":{{\"preset\":{},\"check_module\":{},\"blocking\":",
                Quoted(policy.preset()),
                policy.check_module_enabled(),
            )?;
            array(out, policy.blocking_rules(), |out, &rule| {
                write!(out, "{}", Quoted(rule))
            })?;
            out.write_all(b",\"off\":")?;
            array(out, policy.off_rules(), |out, &rule| {
                write!(out, "{}", Quoted(rule))
            })?;
            out.write_all(b"}")?;
        }
        writeln!(out, "}}")
    }

    /// Write a text report with provenance, coverage and diagnostic evidence.
    ///
    /// # Errors
    /// Returns the writer's error if the report cannot be written.
    pub fn write_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "Check report v{} — {}",
            self.schema_version(),
            self.outcome().as_str()
        )?;
        writeln!(out, "Scope: {}", self.scope())?;
        writeln!(
            out,
            "Revision: {}",
            self.revision().unwrap_or("unavailable")
        )?;
        writeln!(out, "Tool: {} {}", self.tool(), self.tool_version())?;
        writeln!(out, "Complete: {}", self.is_complete())?;
        let coverage = self.coverage();
        writeln!(
            out,
            "Coverage: {} selected, {} examined, {} read errors, {} parse errors, {} discovery errors",
            coverage.selected(),
            coverage.examined(),
            coverage.read_errors(),
            coverage.parse_errors(),
            coverage.discovery_errors(),
        )?;
        if let Some(policy) = self.policy() {
            let module_state = if policy.check_module_enabled() {
                "enabled"
            } else {
                "disabled"
            };
            writeln!(
                out,
                "Policy: preset={}, check_module={}, blocking=[{}], off=[{}]",
                policy.preset(),
                module_state,
                policy.blocking_rules().join(", "),
                policy.off_rules().join(", "),
            )?;
        }
        for item in self.diagnostics() {
            let location = item.location();
            let path = wire_path(location.path());
            write!(out, "{} [{}] {}", status(item), item.rule(), Quoted(&path))?;
            if let Some((line, column)) = location.position() {
                write!(out, ":{line}:{column}")?;
            }
            writeln!(out, " — {}", Quoted(item.message()))?;
            writeln!(out, "  id: {}", item.id())?;
            if let Some(error) = item.error_kind() {
                writeln!(out, "  error: {}", error.as_str())?;
            }
            if let Some(bytes) = location.byte_range() {
                writeln!(out, "  bytes: {}..{}", bytes.start, bytes.end)?;
            }
            if let Some(excerpt) = item.excerpt() {
                writeln!(
                    out,
                    "  source (column {}, truncated: {}): {}",
                    excerpt.column(),
                    excerpt.is_truncated(),
                    Quoted(excerpt.text()),
                )?;
            }
            writeln!(out, "  action: {}", item.action())?;
        }
        Ok(())
    }

    /// Write the standard terminal summary. Use the original directory argument
    /// for the display label of diagnostics at the scan root.
    ///
    /// # Errors
    /// Returns the first writer error.
    pub fn write_summary(
        &self,
        root: &Path,
        out: &mut dyn Write,
        errors: &mut dyn Write,
    ) -> io::Result<()> {
        let root: PathBuf = root.components().collect();
        for item in self.diagnostics() {
            let location = item.location();
            let path = if location.path() == Path::new(".") {
                &root
            } else {
                location.path()
            };
            write!(
                errors,
                "{} [{}] {}",
                status(item),
                item.rule(),
                path.display()
            )?;
            if let Some((line, column)) = location.position() {
                write!(errors, ":{line}:{column}")?;
            }
            writeln!(errors, " — {}", item.message())?;
            writeln!(errors, "  action: {}", item.action())?;
        }
        if self.outcome() == CheckOutcome::Passed {
            if let Some(policy) = self.policy() {
                if policy.blocking_rules().is_empty() {
                    writeln!(
                        out,
                        "passed [check] — all rules disabled ({} Rust source file(s) examined)",
                        self.coverage().examined()
                    )?;
                } else {
                    writeln!(
                        out,
                        "passed [{}] — examined {} Rust source file(s)",
                        policy.blocking_rules().join(", "),
                        self.coverage().examined()
                    )?;
                }
            } else {
                writeln!(
                    out,
                    "passed [{}] — examined {} Rust source file(s)",
                    self.default_rule(),
                    self.coverage().examined()
                )?;
            }
        }
        Ok(())
    }
}

fn status(item: &CheckDiagnostic) -> &'static str {
    if item.is_violation() {
        "violation"
    } else {
        "incomplete"
    }
}

fn wire_path(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn write_json_diagnostic(out: &mut dyn Write, item: &CheckDiagnostic) -> io::Result<()> {
    let location = item.location();
    write!(
        out,
        "{{\"id\":{},\"rule\":{},\"status\":{},\"message\":{},\"action\":{},\"error_category\":",
        Quoted(item.id()),
        Quoted(item.rule()),
        Quoted(status(item)),
        Quoted(item.message()),
        Quoted(item.action()),
    )?;
    match item.error_kind() {
        Some(error) => write!(out, "{}", Quoted(error.as_str()))?,
        None => out.write_all(b"null")?,
    }
    write!(
        out,
        ",\"location\":{{\"path\":{},\"position\":",
        Quoted(&wire_path(location.path()))
    )?;
    if let (Some((line, column)), Some(bytes)) = (location.position(), location.byte_range()) {
        write!(
            out,
            "{{\"line\":{line},\"column\":{column},\"byte_start\":{},\"byte_end\":{}}}",
            bytes.start, bytes.end,
        )?;
    } else {
        out.write_all(b"null")?;
    }
    out.write_all(b"},\"excerpt\":")?;
    match item.excerpt() {
        Some(excerpt) => write!(
            out,
            "{{\"text\":{},\"column\":{},\"truncated\":{}}}",
            Quoted(excerpt.text()),
            excerpt.column(),
            excerpt.is_truncated(),
        )?,
        None => out.write_all(b"null")?,
    }
    out.write_all(b"}")
}
