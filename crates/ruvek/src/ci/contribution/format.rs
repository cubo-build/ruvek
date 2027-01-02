// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Sanitized text and structured JSON rendering for `ci::contribution`.
//!
//! Exposes protected-base policy identity, rule states, counts, offending 1-based commit
//! positions, and closed violation/incomplete codes without ever copying message content.

use std::fmt::Write as _;

use crate::ci::changes::ProtectedPolicyIdentity;

use super::check::ContributionOutcome;
use super::model::{
    ContributionIncompleteReason, ContributionReport, IncompleteContributionReport,
};

/// Renders a sanitized plain-text report without any message content.
pub(super) fn render_text(outcome: &ContributionOutcome) -> String {
    let mut out = String::new();
    match outcome {
        ContributionOutcome::Evaluated(report) => write_evaluated_text(&mut out, report),
        ContributionOutcome::Incomplete(report) => write_incomplete_text(&mut out, report),
    }
    out
}

/// Renders a deterministic, sanitized JSON report without any message content.
pub(super) fn render_structured(outcome: &ContributionOutcome) -> String {
    let mut out = String::new();
    match outcome {
        ContributionOutcome::Evaluated(report) => write_evaluated_json(&mut out, report),
        ContributionOutcome::Incomplete(report) => write_incomplete_json(&mut out, report),
    }
    out
}

fn write_evaluated_text(out: &mut String, report: &ContributionReport) {
    let status = if report.passed() { "passed" } else { "failed" };
    let _ = writeln!(out, "status: {status}");
    let _ = writeln!(out, "content_judged: true");
    write_policy_text(out, report.policy_identity());
    let rules = report.enforced_rules();
    let _ = writeln!(
        out,
        "rules: conventional_commits={} issue_reference={} candidate_policy_relaxed={}",
        rules.require_conventional_commits(),
        rules.require_issue_reference(),
        report.candidate_policy_relaxed()
    );
    let counts = report.counts();
    let _ = writeln!(
        out,
        "counts: commits={} offending_positions={} conventional={} issue_reference={} rejected_relaxations={} findings={}",
        counts.commits_evaluated(),
        counts.offending_commit_positions(),
        counts.conventional_violations(),
        counts.issue_reference_violations(),
        counts.rejected_policy_relaxations(),
        counts.total_findings()
    );
    if !report.offending_positions().is_empty() {
        let positions: Vec<String> = report
            .offending_positions()
            .iter()
            .map(ToString::to_string)
            .collect();
        let _ = writeln!(out, "offending_positions: {}", positions.join(","));
    }
    for finding in report.findings() {
        match finding.commit_position() {
            Some(pos) => {
                let _ = writeln!(
                    out,
                    "finding: kind={} rule={} commit_position={pos}",
                    finding.kind(),
                    finding.rule()
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "finding: kind={} rule={}",
                    finding.kind(),
                    finding.rule()
                );
            }
        }
    }
}

fn write_incomplete_text(out: &mut String, report: &IncompleteContributionReport) {
    let _ = writeln!(out, "status: incomplete");
    let _ = writeln!(out, "content_judged: false");
    write_policy_text(out, report.policy_identity());
    if !report.incomplete_kinds().is_empty() {
        let kinds: Vec<String> = report
            .incomplete_kinds()
            .iter()
            .map(ToString::to_string)
            .collect();
        let _ = writeln!(out, "incomplete_inventories: {}", kinds.join(","));
    }
    for reason in report.reasons() {
        let _ = writeln!(out, "reason: {}", reason_code(reason));
    }
}

fn write_policy_text(out: &mut String, identity: &ProtectedPolicyIdentity) {
    let _ = write!(
        out,
        "policy: ref={} base={}",
        identity.policy_ref(),
        identity.base_revision()
    );
    if let Some(digest) = identity.policy_digest() {
        let _ = write!(out, " digest={digest}");
    }
    out.push('\n');
}

fn write_evaluated_json(out: &mut String, report: &ContributionReport) {
    let status = if report.passed() { "passed" } else { "failed" };
    let _ = write!(out, "{{\"status\":\"{status}\",\"content_judged\":true,");
    write_policy_json(out, report.policy_identity());
    let rules = report.enforced_rules();
    let _ = write!(
        out,
        ",\"enforced_rules\":{{\"conventional_commits\":{},\"issue_reference\":{}}},\"candidate_policy_relaxed\":{}",
        rules.require_conventional_commits(),
        rules.require_issue_reference(),
        report.candidate_policy_relaxed()
    );
    let counts = report.counts();
    let _ = write!(
        out,
        ",\"counts\":{{\"commits_evaluated\":{},\"offending_commit_positions\":{},\"conventional_violations\":{},\"issue_reference_violations\":{},\"rejected_policy_relaxations\":{},\"total_findings\":{}}}",
        counts.commits_evaluated(),
        counts.offending_commit_positions(),
        counts.conventional_violations(),
        counts.issue_reference_violations(),
        counts.rejected_policy_relaxations(),
        counts.total_findings()
    );
    out.push_str(",\"offending_positions\":[");
    for (idx, pos) in report.offending_positions().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{pos}");
    }
    out.push_str("],\"findings\":[");
    for (idx, finding) in report.findings().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"kind\":\"{}\",\"rule\":\"{}\",\"commit_position\":",
            finding.kind(),
            finding.rule()
        );
        match finding.commit_position() {
            Some(pos) => {
                let _ = write!(out, "{pos}");
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("]}");
}

fn write_incomplete_json(out: &mut String, report: &IncompleteContributionReport) {
    out.push_str("{\"status\":\"incomplete\",\"content_judged\":false,");
    write_policy_json(out, report.policy_identity());
    out.push_str(",\"incomplete_inventories\":[");
    for (idx, kind) in report.incomplete_kinds().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{kind}\"");
    }
    out.push_str("],\"reasons\":[");
    for (idx, reason) in report.reasons().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", reason_code(reason));
    }
    out.push_str("]}");
}

fn write_policy_json(out: &mut String, identity: &ProtectedPolicyIdentity) {
    out.push_str("\"policy\":{\"ref\":\"");
    push_json_escaped(out, identity.policy_ref());
    let _ = write!(
        out,
        "\",\"base_revision\":\"{}\",\"digest\":",
        identity.base_revision()
    );
    match identity.policy_digest() {
        Some(digest) => {
            out.push('"');
            push_json_escaped(out, digest);
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

fn reason_code(reason: &ContributionIncompleteReason) -> &'static str {
    match reason {
        ContributionIncompleteReason::InventoryIncomplete { .. } => "inventory_incomplete",
        ContributionIncompleteReason::BaseRevisionMismatch { .. } => "base_revision_mismatch",
        ContributionIncompleteReason::HeadRevisionMismatch { .. } => "head_revision_mismatch",
        ContributionIncompleteReason::CandidateHeadMismatch { .. } => "candidate_head_mismatch",
        ContributionIncompleteReason::PolicyIdentityMismatch { .. } => "policy_identity_mismatch",
        ContributionIncompleteReason::PolicyDigestMissing => "policy_digest_missing",
        ContributionIncompleteReason::PolicyContentMismatch => "policy_content_mismatch",
        ContributionIncompleteReason::UnknownCommitBody { .. } => "unknown_commit_body",
        ContributionIncompleteReason::MissingCommitSubjects { .. } => "missing_commit_subjects",
    }
}

fn push_json_escaped(out: &mut String, value: &str) {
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
}
