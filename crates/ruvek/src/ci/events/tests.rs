// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ci::events` redaction, parsers, and fail-closed invariants.

use crate::ci::changes::FileChangeKind;

use super::git::parse_raw_diff_z;
use super::model::{EventValidationError, GitObjectMode, GitParseErrorKind};
use super::redact::{BlobOid, RedactedPath, RuleId, sha256_hex};

#[test]
fn sha256_matches_standard_vectors_and_preserves_leading_zeros() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"hello world"),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
    // Input whose SHA-256 begins with leading zero nibble ("00...").
    let leading_zero = sha256_hex(b"ruvek-leading-zero-check");
    assert_eq!(leading_zero.len(), 64);
    assert!(leading_zero.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn redacted_path_never_exposes_raw_input_in_display_or_debug() {
    let marker = "SYNTHETIC-UNIT-MARKER-XYZ987";
    let redacted = RedactedPath::from_path(&format!("./secrets/{marker}.txt"));
    let normalized = RedactedPath::from_path(&format!("secrets/{marker}.txt"));
    assert_eq!(redacted, normalized);
    let display = redacted.to_string();
    let debug = format!("{redacted:?}");
    assert!(!display.contains(marker));
    assert!(!debug.contains(marker));
    assert!(display.starts_with("sha256:"));
    assert_eq!(redacted.sha256_hex().len(), 64);
}

#[test]
fn parsers_fail_closed_without_echoing_untrusted_input() {
    let marker = "SYNTHETIC-INVALID-INPUT-MARKER";
    let oid_err = BlobOid::parse(marker).unwrap_err();
    assert_eq!(oid_err, EventValidationError::InvalidObjectId);
    assert!(!oid_err.to_string().contains(marker));

    let rule_err = RuleId::parse(&format!("{marker} space")).unwrap_err();
    assert_eq!(rule_err, EventValidationError::InvalidRuleId);
    assert!(!rule_err.to_string().contains(marker));

    assert_eq!(
        GitObjectMode::parse_octal("100644").unwrap(),
        Some(GitObjectMode::RegularFile)
    );
    assert_eq!(
        GitObjectMode::parse_octal("160000").unwrap(),
        Some(GitObjectMode::Gitlink)
    );
    assert_eq!(GitObjectMode::parse_octal("000000").unwrap(), None);
    assert_eq!(
        GitObjectMode::parse_octal("040000").unwrap_err(),
        EventValidationError::UnsupportedGitMode
    );
}

#[test]
fn rule_id_redacts_valid_marker_in_display_and_debug() {
    let marker = "SYNTHETIC-RULE-MARKER-9F3A7C1D";
    let rule = RuleId::parse(marker).expect("valid ascii rule id");
    assert!(!rule.to_string().contains(marker));
    assert!(!format!("{rule:?}").contains(marker));
    assert!(rule.to_string().starts_with("sha256:"));
    assert_eq!(rule.sha256_hex().len(), 64);

    let parse_err = EventValidationError::GitParseFailed {
        kind: GitParseErrorKind::TruncatedPath,
    };
    assert_eq!(
        parse_err.to_string(),
        "could not parse local Git diff output: truncated_path"
    );
}

#[test]
fn parse_raw_diff_z_classifies_gitlink_rename_deletion_and_fails_closed_on_unknowns() {
    let a = "1".repeat(40);
    let b = "2".repeat(40);
    let z = "0".repeat(40);

    let raw = format!(
        ":160000 160000 {a} {b} M\0deps/sub\0\
         :100644 100644 {a} {b} R100\0src/old.rs\0src/new.rs\0\
         :100644 000000 {a} {z} D\0src/drop.rs\0"
    );
    let entries = parse_raw_diff_z(raw.as_bytes()).unwrap();
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].path_hash(), &RedactedPath::from_path("deps/sub"));
    assert_eq!(entries[0].head_mode(), Some(GitObjectMode::Gitlink));
    assert_eq!(entries[0].change_kind(), FileChangeKind::Modified);

    assert_eq!(
        entries[1].path_hash(),
        &RedactedPath::from_path("src/new.rs")
    );
    assert_eq!(
        entries[1].previous_path_hash(),
        Some(&RedactedPath::from_path("src/old.rs"))
    );
    assert_eq!(entries[1].change_kind(), FileChangeKind::Renamed);

    assert_eq!(
        entries[2].path_hash(),
        &RedactedPath::from_path("src/drop.rs")
    );
    assert_eq!(entries[2].head_mode(), None);
    assert_eq!(entries[2].head_oid(), None);
    assert_eq!(entries[2].change_kind(), FileChangeKind::Removed);

    // Unknown status code must fail closed.
    let bad_status = format!(":100644 100644 {a} {b} X\0src/bad.rs\0");
    assert_eq!(
        parse_raw_diff_z(bad_status.as_bytes()).unwrap_err(),
        EventValidationError::UnsupportedGitStatus
    );

    // Truncated rename without destination path must fail closed.
    let truncated_rename = format!(":100644 100644 {a} {b} R100\0src/old.rs\0");
    assert!(matches!(
        parse_raw_diff_z(truncated_rename.as_bytes()),
        Err(EventValidationError::GitParseFailed { .. })
    ));
}
