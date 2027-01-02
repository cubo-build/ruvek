// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::json_support::{Quoted, array};
use super::{CheckDiagnostic, CheckOutcome, CheckReport, PolicySummary, ToolEvidenceEntry};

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
        if let Some(tools) = self.tool_evidence() {
            out.write_all(b",\"tools\":")?;
            array(out, tools, write_json_tool_evidence)?;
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
        if let Some(tools) = self.tool_evidence() {
            writeln!(out, "Tools:")?;
            for entry in tools {
                writeln!(
                    out,
                    "  {}: {} (invocations: {}, targets: {}/{} checked, {} missing)",
                    entry.name,
                    entry.status,
                    entry.invocations.len(),
                    entry.checked_targets.len(),
                    entry.required_targets.len(),
                    entry.missing_targets.len(),
                )?;
                if !entry.invocations.is_empty() {
                    writeln!(out, "    invocations: {}", entry.invocations.join(", "))?;
                }
                if !entry.required_targets.is_empty() {
                    writeln!(out, "    required: {}", entry.required_targets.join(", "))?;
                }
                if !entry.checked_targets.is_empty() {
                    writeln!(out, "    checked: {}", entry.checked_targets.join(", "))?;
                }
                if !entry.missing_targets.is_empty() {
                    writeln!(out, "    missing: {}", entry.missing_targets.join(", "))?;
                }
            }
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
            if let Some(tool) = item.tool() {
                writeln!(out, "  tool: {tool}")?;
            }
            if let Some(invocation) = item.invocation() {
                writeln!(out, "  invocation: {invocation}")?;
            }
            if let Some(target) = item.target() {
                writeln!(out, "  target: {target}")?;
            }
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
            if item.tool().is_some() || item.target().is_some() || item.invocation().is_some() {
                let mut provenance = Vec::new();
                if let Some(tool) = item.tool() {
                    provenance.push(format!("tool: {tool}"));
                }
                if let Some(target) = item.target() {
                    provenance.push(format!("target: {target}"));
                }
                if let Some(invocation) = item.invocation() {
                    provenance.push(format!("invocation: {invocation}"));
                }
                writeln!(errors, "  {}", provenance.join(", "))?;
            }
            writeln!(errors, "  action: {}", item.action())?;
        }
        if self.outcome() == CheckOutcome::Passed {
            if let Some(tools) = self.tool_evidence() {
                if tools.iter().all(|entry| entry.status == "disabled") {
                    writeln!(
                        out,
                        "passed [check-tools] — all Cargo quality tools disabled (0 targets checked)"
                    )?;
                } else {
                    let checked: BTreeSet<&str> = tools
                        .iter()
                        .flat_map(|entry| entry.checked_targets.iter().map(String::as_str))
                        .collect();
                    writeln!(
                        out,
                        "passed [check-tools] — checked {} required target(s)",
                        checked.len()
                    )?;
                }
                write_summary_tool_coverage(out, tools)?;
                if let Some(policy) = self.policy() {
                    write_summary_policy(out, policy)?;
                }
            } else if let Some(policy) = self.policy() {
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
        } else if let Some(tools) = self.tool_evidence() {
            write_summary_tool_coverage(errors, tools)?;
            if let Some(policy) = self.policy() {
                write_summary_policy(errors, policy)?;
            }
        }
        Ok(())
    }
}

fn write_summary_policy(out: &mut dyn Write, policy: &PolicySummary) -> io::Result<()> {
    let module_state = if policy.check_module_enabled() {
        "enabled"
    } else {
        "disabled"
    };
    writeln!(
        out,
        "  policy: preset={}, check_module={module_state}, blocking=[{}], off=[{}]",
        policy.preset(),
        policy.blocking_rules().join(", "),
        policy.off_rules().join(", "),
    )
}

fn write_summary_tool_coverage(out: &mut dyn Write, tools: &[ToolEvidenceEntry]) -> io::Result<()> {
    for entry in tools {
        write!(
            out,
            "  tool {}: {} (invocations: {}, targets: {}/{} checked, {} missing)",
            entry.name,
            entry.status,
            entry.invocations.len(),
            entry.checked_targets.len(),
            entry.required_targets.len(),
            entry.missing_targets.len(),
        )?;
        if !entry.checked_targets.is_empty() {
            write!(out, " — checked: {}", entry.checked_targets.join(", "))?;
        }
        if !entry.missing_targets.is_empty() {
            write!(out, " — missing: {}", entry.missing_targets.join(", "))?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn status(item: &CheckDiagnostic) -> &'static str {
    if item.is_violation() {
        "violation"
    } else {
        "incomplete"
    }
}

pub(crate) fn wire_path(path: &Path) -> String {
    use std::path::Component;

    let mut out = String::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                out.push_str(&prefix.as_os_str().to_string_lossy());
            }
            Component::RootDir => {
                out.push('/');
            }
            other => {
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str(&other.as_os_str().to_string_lossy());
            }
        }
    }
    out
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
    match (location.position(), location.byte_range()) {
        (Some((line, column)), Some(bytes)) => write!(
            out,
            "{{\"line\":{line},\"column\":{column},\"byte_start\":{},\"byte_end\":{}}}",
            bytes.start, bytes.end,
        )?,
        (Some((line, column)), None) => write!(
            out,
            "{{\"line\":{line},\"column\":{column},\"byte_start\":null,\"byte_end\":null}}",
        )?,
        (None, _) => out.write_all(b"null")?,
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
    if let Some(tool) = item.tool() {
        write!(out, ",\"tool\":{}", Quoted(tool))?;
    }
    if let Some(invocation) = item.invocation() {
        write!(out, ",\"invocation\":{}", Quoted(invocation))?;
    }
    if let Some(target) = item.target() {
        write!(out, ",\"target\":{}", Quoted(target))?;
    }
    out.write_all(b"}")
}

fn write_json_tool_evidence(out: &mut dyn Write, entry: &ToolEvidenceEntry) -> io::Result<()> {
    write!(
        out,
        "{{\"name\":{},\"status\":{},\"invocations\":",
        Quoted(entry.name),
        Quoted(entry.status),
    )?;
    array(
        out,
        entry.invocations.iter().map(String::as_str),
        write_json_string,
    )?;
    out.write_all(b",\"coverage\":{\"required\":")?;
    array(
        out,
        entry.required_targets.iter().map(String::as_str),
        write_json_string,
    )?;
    out.write_all(b",\"checked\":")?;
    array(
        out,
        entry.checked_targets.iter().map(String::as_str),
        write_json_string,
    )?;
    out.write_all(b",\"missing\":")?;
    array(
        out,
        entry.missing_targets.iter().map(String::as_str),
        write_json_string,
    )?;
    out.write_all(b"}}")
}

fn write_json_string(out: &mut dyn Write, value: &str) -> io::Result<()> {
    write!(out, "{}", Quoted(value))
}
