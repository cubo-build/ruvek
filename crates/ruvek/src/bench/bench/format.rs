// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-`std` text and versioned JSON formatters for [`BenchReport`].

use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::Duration;

use super::model::{
    BenchReport, BenchStatus, IncompleteReason, TimingSummary, ValidationMismatch,
    ValidationOutcome,
};

impl BenchReport {
    /// Renders this report as a single-line versioned JSON object.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        out.push('{');
        let _ = write!(out, "\"schema_version\":{},", self.schema_version());
        out.push_str("\"status\":");
        push_json_str(&mut out, self.status().as_str());
        let _ = write!(
            out,
            ",\"warmup_rounds_completed\":{},\"measured_rounds_requested\":{},\"raw_samples\":[",
            self.warmup_rounds_completed(),
            self.measured_rounds_requested()
        );
        for (idx, sample) in self.raw_samples().iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"round\":{},\"order\":", sample.round());
            push_json_str(&mut out, sample.order().as_str());
            let _ = write!(
                out,
                ",\"control_duration_ns\":{},\"candidate_duration_ns\":{},\"validation\":",
                duration_ns(sample.control_duration()),
                duration_ns(sample.candidate_duration())
            );
            match sample.validation() {
                ValidationOutcome::Equivalent => out.push_str("{\"status\":\"equivalent\"}"),
                ValidationOutcome::Invalid(mismatch) => {
                    out.push_str("{\"status\":\"invalid\",\"mismatch\":");
                    push_mismatch_json(&mut out, mismatch);
                    out.push('}');
                }
            }
            out.push('}');
        }
        out.push_str("],\"invalid_reason\":");
        match self.invalid_reason() {
            Some(mismatch) => push_mismatch_json(&mut out, mismatch),
            None => out.push_str("null"),
        }
        out.push_str(",\"incomplete_reason\":");
        match self.incomplete_reason() {
            Some(reason) => push_incomplete_json(&mut out, reason),
            None => out.push_str("null"),
        }
        let td = self.teardown();
        let _ = write!(
            out,
            ",\"teardown\":{{\"control_attempted\":{},\"control_succeeded\":{},\"candidate_attempted\":{},\"candidate_succeeded\":{},\"errors\":[",
            td.control_attempted(),
            td.control_succeeded(),
            td.candidate_attempted(),
            td.candidate_succeeded()
        );
        for (idx, err) in td.errors().iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, err);
        }
        let meta = self.metadata();
        out.push_str("]},\"metadata\":{\"os\":");
        push_json_str(&mut out, meta.os());
        out.push_str(",\"arch\":");
        push_json_str(&mut out, meta.arch());
        out.push_str(",\"family\":");
        push_json_str(&mut out, meta.family());
        out.push_str(",\"logical_cpus\":");
        match meta.logical_cpus() {
            Some(cpus) => {
                let _ = write!(out, "{cpus}");
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"profiling_available\":{},\"ruvek_version\":",
            meta.profiling_available()
        );
        push_json_str(&mut out, meta.ruvek_version());
        out.push_str(",\"workload_name\":");
        match meta.workload_name() {
            Some(name) => push_json_str(&mut out, name),
            None => out.push_str("null"),
        }
        out.push_str(",\"labels\":{");
        for (idx, (key, value)) in meta.labels().iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, key);
            out.push(':');
            push_json_str(&mut out, value);
        }
        out.push_str("}},\"timing_summary\":");
        match self.timing_summary() {
            Some(summary) => push_timing_summary_json(&mut out, summary),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }

    /// Writes the versioned JSON representation followed by a newline.
    ///
    /// # Errors
    /// Returns any I/O error from `out`.
    pub fn write_json(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "{}", self.to_json_string())
    }

    /// Writes a human-readable summary of the benchmark report.
    ///
    /// # Errors
    /// Returns any I/O error from `out`.
    pub fn write_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "status: {}", self.status().as_str())?;
        writeln!(
            out,
            "rounds: {} warmup, {}/{} measured",
            self.warmup_rounds_completed(),
            self.raw_samples().len(),
            self.measured_rounds_requested()
        )?;
        let meta = self.metadata();
        writeln!(
            out,
            "environment: {}/{} (profiling_available={})",
            meta.os(),
            meta.arch(),
            meta.profiling_available()
        )?;
        let td = self.teardown();
        writeln!(
            out,
            "teardown: control={}/{} candidate={}/{}",
            td.control_attempted(),
            td.control_succeeded(),
            td.candidate_attempted(),
            td.candidate_succeeded()
        )?;
        if let Some(mismatch) = self.invalid_reason() {
            writeln!(out, "invalid_comparison: {}", mismatch.reason())?;
            if !mismatch.missing_outputs().is_empty() {
                writeln!(
                    out,
                    "missing_outputs: {}",
                    mismatch.missing_outputs().join(", ")
                )?;
            }
        }
        if let Some(reason) = self.incomplete_reason() {
            writeln!(out, "incomplete: {reason:?}")?;
        }
        if self.status() == BenchStatus::Valid
            && let Some(summary) = self.timing_summary()
        {
            writeln!(
                out,
                "timing_ns: control_median={} candidate_median={}",
                duration_ns(summary.control_median()),
                duration_ns(summary.candidate_median())
            )?;
        }
        Ok(())
    }
}

fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn push_mismatch_json(out: &mut String, mismatch: &ValidationMismatch) {
    out.push_str("{\"reason\":");
    push_json_str(out, mismatch.reason());
    out.push_str(",\"missing_outputs\":[");
    for (idx, item) in mismatch.missing_outputs().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push_str("],\"unexpected_outputs\":[");
    for (idx, item) in mismatch.unexpected_outputs().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push_str("]}");
}

fn push_incomplete_json(out: &mut String, reason: &IncompleteReason) {
    match reason {
        IncompleteReason::Interrupted {
            phase,
            completed_rounds,
        } => {
            out.push_str("{\"kind\":\"interrupted\",\"phase\":");
            push_json_str(out, phase.as_str());
            let _ = write!(out, ",\"completed_rounds\":{completed_rounds}}}");
        }
        IncompleteReason::SetupFailed { variant, message } => {
            out.push_str("{\"kind\":\"setup_failed\",\"variant\":");
            push_json_str(out, variant.as_str());
            out.push_str(",\"message\":");
            push_json_str(out, message);
            out.push('}');
        }
        IncompleteReason::ExecutionFailed {
            phase,
            variant,
            round,
            message,
        } => {
            out.push_str("{\"kind\":\"execution_failed\",\"phase\":");
            push_json_str(out, phase.as_str());
            out.push_str(",\"variant\":");
            push_json_str(out, variant.as_str());
            let _ = write!(out, ",\"round\":{round},\"message\":");
            push_json_str(out, message);
            out.push('}');
        }
        IncompleteReason::TeardownFailed { message } => {
            out.push_str("{\"kind\":\"teardown_failed\",\"message\":");
            push_json_str(out, message);
            out.push('}');
        }
    }
}

fn push_timing_summary_json(out: &mut String, summary: &TimingSummary) {
    let _ = write!(
        out,
        "{{\"rounds\":{},\"control_total_ns\":{},\"candidate_total_ns\":{},\"control_min_ns\":{},\"control_median_ns\":{},\"control_max_ns\":{},\"candidate_min_ns\":{},\"candidate_median_ns\":{},\"candidate_max_ns\":{}}}",
        summary.rounds(),
        duration_ns(summary.control_total()),
        duration_ns(summary.candidate_total()),
        duration_ns(summary.control_min()),
        duration_ns(summary.control_median()),
        duration_ns(summary.control_max()),
        duration_ns(summary.candidate_min()),
        duration_ns(summary.candidate_median()),
        duration_ns(summary.candidate_max())
    );
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
