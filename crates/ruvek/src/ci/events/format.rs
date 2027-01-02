// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Sanitized text, structured JSON, and dual-stream (`stdout`/`stderr`) rendering for `ci::events`.

use std::fmt::Write as _;
use std::io::{self, Write};

use super::model::{ClassifiedItem, SanitizedFinding};
use super::validate::{EventCounts, EventIncompleteReason, EventOutcome};

/// Renders a sanitized plain-text report containing only counts, revisions, and redacted paths.
pub(crate) fn render_text(outcome: &EventOutcome) -> String {
    let (status, base, head, policy_base, counts, items, findings, reasons) = unpack(outcome);
    let mut out = String::new();
    let _ = writeln!(out, "status: {status}");
    let _ = writeln!(out, "base: {base}");
    let _ = writeln!(out, "head: {head}");
    let _ = writeln!(out, "policy_base: {policy_base}");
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
        let _ = writeln!(
            out,
            "finding: path={} blob={} rule={} commit={} line={}",
            finding.path_hash(),
            finding.blob_oid(),
            finding.rule_id(),
            finding.commit(),
            finding.line()
        );
    }

    for reason in reasons {
        let _ = writeln!(out, "error: {}", format_reason_text(reason));
    }

    out
}

/// Renders a deterministic, sanitized JSON report containing only counts, revisions, and redacted
/// paths.
pub(crate) fn render_structured(outcome: &EventOutcome) -> String {
    let (status, base, head, policy_base, counts, items, findings, reasons) = unpack(outcome);
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"status\":\"{status}\",\"base\":\"{base}\",\"head\":\"{head}\",\"policy_base\":\"{policy_base}\",\"counts\":"
    );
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
            "{{\"path_sha256\":\"{}\",\"blob_oid\":\"{}\",\"rule_sha256\":\"{}\",\"commit\":\"{}\",\"line\":{}}}",
            finding.path_hash().sha256_hex(),
            finding.blob_oid(),
            finding.rule_id().sha256_hex(),
            finding.commit(),
            finding.line()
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
    let (status, _base, _head, _policy_base, counts, _items, _findings, reasons) = unpack(outcome);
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
    &'a str,
    &'a str,
    &'a str,
    EventCounts,
    &'a [ClassifiedItem],
    &'a [SanitizedFinding],
    &'a [EventIncompleteReason],
);

fn unpack(outcome: &EventOutcome) -> Unpacked<'_> {
    match outcome {
        EventOutcome::Complete(report) => (
            "complete",
            report.base().as_str(),
            report.head().as_str(),
            report.policy_base().as_str(),
            report.counts(),
            report.items(),
            report.findings(),
            &[],
        ),
        EventOutcome::Incomplete(report) => (
            "incomplete",
            report.base().as_str(),
            report.head().as_str(),
            report.policy_base().as_str(),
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
    if let Some(oid) = item.head_oid() {
        let _ = write!(out, ",\"head_oid\":\"{oid}\"");
    }
    out.push('}');
}

fn format_reason_text(reason: &EventIncompleteReason) -> String {
    match reason {
        EventIncompleteReason::BaseRevisionMismatch {
            inventory_base,
            observed_base,
        } => format!("base_revision_mismatch expected={inventory_base} observed={observed_base}"),
        EventIncompleteReason::HeadRevisionMismatch {
            inventory_head,
            observed_head,
        } => format!("head_revision_mismatch expected={inventory_head} observed={observed_head}"),
        EventIncompleteReason::PolicyIdentityMismatch {
            expected_base,
            observed_base,
        } => format!(
            "policy_identity_mismatch expected_base={expected_base} observed_base={observed_base}"
        ),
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
        EventIncompleteReason::MissingScannedBlob {
            path_hash,
            expected_oid,
        } => format!("missing_scanned_blob path={path_hash} expected_oid={expected_oid}"),
        EventIncompleteReason::BlobOidMismatch {
            path_hash,
            expected_oid,
            scanned_oid,
        } => format!(
            "blob_oid_mismatch path={path_hash} expected_oid={expected_oid} scanned_oid={scanned_oid}"
        ),
        EventIncompleteReason::UnexpectedScannedBlob {
            path_hash,
            scanned_oid,
        } => format!("unexpected_scanned_blob path={path_hash} scanned_oid={scanned_oid}"),
        EventIncompleteReason::DuplicateScannedBlob { path_hash } => {
            format!("duplicate_scanned_blob path={path_hash}")
        }
        EventIncompleteReason::HeadOnlySuppressionRejected { path_hash, rule_id } => {
            match rule_id {
                Some(rule) => {
                    format!("head_only_suppression_rejected path={path_hash} rule={rule}")
                }
                None => format!("head_only_suppression_rejected path={path_hash}"),
            }
        }
        EventIncompleteReason::ForbiddenIgnoreFileAtHead => {
            "forbidden_ignore_file_at_head".to_owned()
        }
        EventIncompleteReason::ClassifierFailure { error } => {
            format!("classifier_failure detail=\"{error}\"")
        }
    }
}

fn write_reason_json(out: &mut String, reason: &EventIncompleteReason) {
    match reason {
        EventIncompleteReason::BaseRevisionMismatch {
            inventory_base,
            observed_base,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"base_revision_mismatch\",\"expected_base\":\"{inventory_base}\",\"observed_base\":\"{observed_base}\"}}"
            );
        }
        EventIncompleteReason::HeadRevisionMismatch {
            inventory_head,
            observed_head,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"head_revision_mismatch\",\"expected_head\":\"{inventory_head}\",\"observed_head\":\"{observed_head}\"}}"
            );
        }
        EventIncompleteReason::PolicyIdentityMismatch {
            expected_base,
            observed_base,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"policy_identity_mismatch\",\"expected_base\":\"{expected_base}\",\"observed_base\":\"{observed_base}\"}}"
            );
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
        EventIncompleteReason::MissingScannedBlob {
            path_hash,
            expected_oid,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"missing_scanned_blob\",\"path_sha256\":\"{}\",\"expected_oid\":\"{expected_oid}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::BlobOidMismatch {
            path_hash,
            expected_oid,
            scanned_oid,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"blob_oid_mismatch\",\"path_sha256\":\"{}\",\"expected_oid\":\"{expected_oid}\",\"scanned_oid\":\"{scanned_oid}\"}}",
                path_hash.sha256_hex()
            );
        }
        EventIncompleteReason::UnexpectedScannedBlob {
            path_hash,
            scanned_oid,
        } => {
            let _ = write!(
                out,
                "{{\"code\":\"unexpected_scanned_blob\",\"path_sha256\":\"{}\",\"scanned_oid\":\"{scanned_oid}\"}}",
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
        EventIncompleteReason::HeadOnlySuppressionRejected { path_hash, rule_id } => {
            let _ = write!(
                out,
                "{{\"code\":\"head_only_suppression_rejected\",\"path_sha256\":\"{}\"",
                path_hash.sha256_hex()
            );
            if let Some(rule) = rule_id {
                let _ = write!(out, ",\"rule_sha256\":\"{}\"", rule.sha256_hex());
            }
            out.push('}');
        }
        EventIncompleteReason::ForbiddenIgnoreFileAtHead => {
            out.push_str("{\"code\":\"forbidden_ignore_file_at_head\"}");
        }
        EventIncompleteReason::ClassifierFailure { error } => {
            let _ = write!(
                out,
                "{{\"code\":\"classifier_failure\",\"detail\":\"{error}\"}}"
            );
        }
    }
}
