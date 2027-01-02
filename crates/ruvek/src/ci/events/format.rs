// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Sanitized text, structured JSON, and dual-stream (`stdout`/`stderr`) rendering for `ci::events`.
//!
//! All rendered formats are strictly limited to status, integer counts, closed error codes, and
//! SHA-256 redacted path identifiers — never raw paths, revisions, object IDs, or raw diagnostics.

use std::fmt::Write as _;
use std::io::{self, Write};

use super::model::{ClassifiedItem, EventValidationError, SanitizedFinding};
use super::validate::{EventCounts, EventIncompleteReason, EventOutcome};

/// Renders a sanitized plain-text report containing only status, counts, error codes, and
/// redacted paths.
pub(crate) fn render_text(outcome: &EventOutcome) -> String {
    let (status, counts, items, findings, reasons) = unpack(outcome);
    let mut out = String::new();
    let _ = writeln!(out, "status: {status}");
    write_counts_text(&mut out, counts);

    for item in items {
        let _ = write!(
            out,
            "item: kind={} path={} requires_blob_scan={}",
            item.kind().as_str(),
            item.path_hash(),
            item.requires_blob_scan()
        );
        if let Some(prev) = item.previous_path_hash() {
            let _ = write!(out, " previous_path={prev}");
        }
        out.push('\n');
    }

    for finding in findings {
        let _ = writeln!(out, "finding: path={}", finding.path_hash());
    }

    for reason in reasons {
        let _ = writeln!(out, "error: {}", format_reason_text(reason));
    }

    out
}

/// Renders a deterministic, sanitized JSON report containing only status, counts, error codes,
/// and redacted paths.
pub(crate) fn render_structured(outcome: &EventOutcome) -> String {
    let (status, counts, items, findings, reasons) = unpack(outcome);
    let mut out = String::new();
    let _ = write!(out, "{{\"status\":\"{status}\",\"counts\":");
    write_counts_json(&mut out, counts);

    out.push_str(",\"items\":[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_json(&mut out, item);
    }

    out.push_str("],\"findings\":[");
    for (idx, finding) in findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"path_sha256\":\"{}\"}}",
            finding.path_hash().sha256_hex()
        );
    }

    out.push_str("],\"errors\":[");
    for (idx, reason) in reasons.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_reason_json(&mut out, reason);
    }
    out.push_str("]}");
    out
}

/// Emits the sanitized structured report to `stdout` and sanitized log/error lines to `stderr`.
pub(crate) fn emit_streams(
    outcome: &EventOutcome,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    writeln!(stdout, "{}", render_structured(outcome))?;
    let (status, counts, _items, _findings, reasons) = unpack(outcome);
    writeln!(
        stderr,
        "ci-events: status={status} expected_blobs={} scanned_blobs={} missing_blobs={} deletions={} renames={} gitlinks={} suppressed_required={} rejected_head_suppressions={} findings={}",
        counts.regular_blobs_expected(),
        counts.regular_blobs_scanned(),
        counts.missing_blobs(),
        counts.deletions(),
        counts.renames(),
        counts.gitlinks(),
        counts.suppressed_required_counted(),
        counts.rejected_head_suppressions(),
        counts.findings()
    )?;
    for reason in reasons {
        writeln!(stderr, "ci-events: error {}", format_reason_text(reason))?;
    }
    Ok(())
}

type Unpacked<'a> = (
    &'static str,
    EventCounts,
    &'a [ClassifiedItem],
    &'a [SanitizedFinding],
    &'a [EventIncompleteReason],
);

fn unpack(outcome: &EventOutcome) -> Unpacked<'_> {
    match outcome {
        EventOutcome::Complete(report) => (
            "complete",
            report.counts(),
            report.items(),
            report.findings(),
            &[],
        ),
        EventOutcome::Incomplete(report) => (
            "incomplete",
            report.counts(),
            report.items(),
            report.findings(),
            report.reasons(),
        ),
    }
}

fn write_counts_text(out: &mut String, c: EventCounts) {
    let _ = writeln!(out, "inventory_files: {}", c.inventory_files());
    let _ = writeln!(out, "classified_items: {}", c.classified_items());
    let _ = writeln!(
        out,
        "regular_blobs_expected: {}",
        c.regular_blobs_expected()
    );
    let _ = writeln!(out, "regular_blobs_scanned: {}", c.regular_blobs_scanned());
    let _ = writeln!(out, "missing_blobs: {}", c.missing_blobs());
    let _ = writeln!(out, "unexpected_blobs: {}", c.unexpected_blobs());
    let _ = writeln!(out, "deletions: {}", c.deletions());
    let _ = writeln!(out, "renames: {}", c.renames());
    let _ = writeln!(out, "gitlinks: {}", c.gitlinks());
    let _ = writeln!(out, "symlinks: {}", c.symlinks());
    let _ = writeln!(
        out,
        "base_suppressions_applied: {}",
        c.base_suppressions_applied()
    );
    let _ = writeln!(
        out,
        "suppressed_required_counted: {}",
        c.suppressed_required_counted()
    );
    let _ = writeln!(
        out,
        "rejected_head_suppressions: {}",
        c.rejected_head_suppressions()
    );
    let _ = writeln!(out, "findings: {}", c.findings());
}

fn write_counts_json(out: &mut String, c: EventCounts) {
    let _ = write!(
        out,
        "{{\"inventory_files\":{},\"classified_items\":{},\"regular_blobs_expected\":{},\"regular_blobs_scanned\":{},\"missing_blobs\":{},\"unexpected_blobs\":{},\"deletions\":{},\"renames\":{},\"gitlinks\":{},\"symlinks\":{},\"base_suppressions_applied\":{},\"suppressed_required_counted\":{},\"rejected_head_suppressions\":{},\"findings\":{}}}",
        c.inventory_files(),
        c.classified_items(),
        c.regular_blobs_expected(),
        c.regular_blobs_scanned(),
        c.missing_blobs(),
        c.unexpected_blobs(),
        c.deletions(),
        c.renames(),
        c.gitlinks(),
        c.symlinks(),
        c.base_suppressions_applied(),
        c.suppressed_required_counted(),
        c.rejected_head_suppressions(),
        c.findings()
    );
}

fn write_item_json(out: &mut String, item: &ClassifiedItem) {
    let _ = write!(
        out,
        "{{\"path_sha256\":\"{}\",\"kind\":\"{}\",\"requires_blob_scan\":{},\"suppressed_at_base\":{},\"required_for_coverage\":{}",
        item.path_hash().sha256_hex(),
        item.kind().as_str(),
        item.requires_blob_scan(),
        item.suppressed_at_base(),
        item.required_for_coverage()
    );
    if let Some(prev) = item.previous_path_hash() {
        let _ = write!(out, ",\"previous_path_sha256\":\"{}\"", prev.sha256_hex());
    }
    out.push('}');
}

fn classifier_error_code(error: &EventValidationError) -> &'static str {
    match error {
        EventValidationError::InvalidObjectId => "invalid_object_id",
        EventValidationError::InvalidRuleId => "invalid_rule_id",
        EventValidationError::UnsupportedGitMode => "unsupported_git_mode",
        EventValidationError::UnsupportedGitStatus => "unsupported_git_status",
        EventValidationError::MissingRevision { .. } => "missing_revision",
        EventValidationError::GitCommandFailed { .. } => "git_command_failed",
        EventValidationError::GitParseFailed { kind } => kind.as_str(),
    }
}

fn format_reason_text(reason: &EventIncompleteReason) -> String {
    match reason {
        EventIncompleteReason::BaseRevisionMismatch { .. } => "base_revision_mismatch".to_owned(),
        EventIncompleteReason::HeadRevisionMismatch { .. } => "head_revision_mismatch".to_owned(),
        EventIncompleteReason::PolicyIdentityMismatch { .. } => {
            "policy_identity_mismatch".to_owned()
        }
        EventIncompleteReason::PolicyDigestMissing => "policy_digest_missing".to_owned(),
        EventIncompleteReason::PolicyContentMismatch => "policy_content_mismatch".to_owned(),
        EventIncompleteReason::FindingBindingMismatch { path_hash } => {
            format!("finding_binding_mismatch path={path_hash}")
        }
        EventIncompleteReason::InventoryDiffMismatch {
            missing_from_diff,
            extra_in_diff,
        } => format!(
            "inventory_diff_mismatch missing_from_diff={} extra_in_diff={}",
            missing_from_diff.len(),
            extra_in_diff.len()
        ),
        EventIncompleteReason::MissingScannedBlob { path_hash, .. } => {
            format!("missing_scanned_blob path={path_hash}")
        }
        EventIncompleteReason::BlobOidMismatch { path_hash, .. } => {
            format!("blob_oid_mismatch path={path_hash}")
        }
        EventIncompleteReason::UnexpectedScannedBlob { path_hash, .. } => {
            format!("unexpected_scanned_blob path={path_hash}")
        }
        EventIncompleteReason::DuplicateScannedBlob { path_hash } => {
            format!("duplicate_scanned_blob path={path_hash}")
        }
        EventIncompleteReason::HeadOnlySuppressionRejected { path_hash, .. } => {
            format!("head_only_suppression_rejected path={path_hash}")
        }
        EventIncompleteReason::ForbiddenIgnoreFileAtHead => {
            "forbidden_ignore_file_at_head".to_owned()
        }
        EventIncompleteReason::ClassifierFailure { error } => {
            format!("classifier_failure code={}", classifier_error_code(error))
        }
    }
}

fn write_reason_json(out: &mut String, reason: &EventIncompleteReason) {
    match reason {
        EventIncompleteReason::BaseRevisionMismatch { .. } => {
            out.push_str("{\"code\":\"base_revision_mismatch\"}");
        }
        EventIncompleteReason::HeadRevisionMismatch { .. } => {
            out.push_str("{\"code\":\"head_revision_mismatch\"}");
        }
        EventIncompleteReason::PolicyIdentityMismatch { .. } => {
            out.push_str("{\"code\":\"policy_identity_mismatch\"}");
        }
        EventIncompleteReason::PolicyDigestMissing => {
            out.push_str("{\"code\":\"policy_digest_missing\"}");
        }
        EventIncompleteReason::PolicyContentMismatch => {
            out.push_str("{\"code\":\"policy_content_mismatch\"}");
        }
        EventIncompleteReason::FindingBindingMismatch { path_hash } => {
            let _ = write!(
                out,
                "{{\"code\":\"finding_binding_mismatch\",\"path_sha256\":\"{}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::InventoryDiffMismatch {
            missing_from_diff,
            extra_in_diff,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"inventory_diff_mismatch\",\"missing_from_diff\":{},\"extra_in_diff\":{}}}",
                missing_from_diff.len(),
                extra_in_diff.len()
            );
        }
        EventIncompleteReason::MissingScannedBlob { path_hash, .. } => {
            let _ = write!(
                out,
                "{{\"code\":\"missing_scanned_blob\",\"path_sha256\":\"{}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::BlobOidMismatch { path_hash, .. } => {
            let _ = write!(
                out,
                "{{\"code\":\"blob_oid_mismatch\",\"path_sha256\":\"{}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::UnexpectedScannedBlob { path_hash, .. } => {
            let _ = write!(
                out,
                "{{\"code\":\"unexpected_scanned_blob\",\"path_sha256\":\"{}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::DuplicateScannedBlob { path_hash } => {
            let _ = write!(
                out,
                "{{\"code\":\"duplicate_scanned_blob\",\"path_sha256\":\"{}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::HeadOnlySuppressionRejected { path_hash, .. } => {
            let _ = write!(
                out,
                "{{\"code\":\"head_only_suppression_rejected\",\"path_sha256\":\"{}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::ForbiddenIgnoreFileAtHead => {
            out.push_str("{\"code\":\"forbidden_ignore_file_at_head\"}");
        }
        EventIncompleteReason::ClassifierFailure { error } => {
            let _ = write!(
                out,
                "{{\"code\":\"classifier_failure\",\"error_code\":\"{}\"}}",
                classifier_error_code(error)
            );
        }
    }
}
