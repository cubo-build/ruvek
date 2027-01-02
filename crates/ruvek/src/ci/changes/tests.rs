// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ci::changes` value validation and Git output parsers.

use super::git::{parse_name_status_z, parse_rev_list_parents};
use super::model::{
    Cursor, FileChange, FileChangeKind, ProtectedPolicyIdentity, PullRequestScope, Revision,
    ScopeError,
};

fn rev(hex_digit: char) -> Revision {
    let text: String = std::iter::repeat_n(hex_digit, 40).collect();
    Revision::parse(&text).expect("valid synthetic revision")
}

#[test]
fn revision_accepts_40_lowercase_hex_and_rejects_malformed_inputs() {
    let valid = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(Revision::parse(valid).unwrap().as_str(), valid);

    for bad in [
        "",
        "main",
        "0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF01234567",
        "0123456789abcdef0123456789abcdef0123456g",
        "0123456789abcdef0123456789abcdef012345670",
    ] {
        assert!(
            Revision::parse(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }
}

#[test]
fn scope_rejects_mismatched_protected_policy_base_revision() {
    let base = rev('a');
    let other_base = rev('b');
    let head = rev('c');
    let policy = ProtectedPolicyIdentity::new("refs/heads/main", other_base.clone()).unwrap();

    let err = PullRequestScope::new(base.clone(), head, 2, 1, policy).unwrap_err();
    assert_eq!(
        err,
        ScopeError::PolicyBaseMismatch {
            scope_base: base,
            policy_base: other_base,
        }
    );
}

#[test]
fn policy_identity_and_cursor_reject_blank_inputs() {
    let base = rev('a');
    assert_eq!(
        ProtectedPolicyIdentity::new("   ", base.clone()).unwrap_err(),
        ScopeError::EmptyField {
            field: "policy_ref"
        }
    );
    let policy = ProtectedPolicyIdentity::new("refs/heads/main", base).unwrap();
    assert_eq!(
        policy.with_digest(" ").unwrap_err(),
        ScopeError::EmptyField {
            field: "policy_digest"
        }
    );
    assert_eq!(
        Cursor::new("").unwrap_err(),
        ScopeError::EmptyField { field: "cursor" }
    );
}

#[test]
fn file_change_validates_paths_and_rename_invariants() {
    assert_eq!(
        FileChange::new("", FileChangeKind::Added).unwrap_err(),
        ScopeError::EmptyField { field: "path" }
    );
    assert!(FileChange::new("src/lib.rs", FileChangeKind::Renamed).is_err());
    assert!(FileChange::renamed("same.rs", "same.rs").is_err());
    assert!(FileChange::renamed("", "new.rs").is_err());

    let renamed = FileChange::renamed("src/old.rs", "src/new.rs").unwrap();
    assert_eq!(renamed.previous_path(), Some("src/old.rs"));
    assert_eq!(renamed.path(), "src/new.rs");
    assert_eq!(renamed.kind(), FileChangeKind::Renamed);
}

#[test]
fn parse_name_status_z_parses_renames_deletions_and_fails_closed_on_unknown_status() {
    let payload = b"A\0src/added.rs\0M\0src/mod.rs\0D\0src/deleted.rs\0R100\0src/old.rs\0src/renamed.rs\0T\0script.sh\0";
    let parsed = parse_name_status_z(payload).unwrap();
    assert_eq!(
        parsed,
        vec![
            FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
            FileChange::new("src/mod.rs", FileChangeKind::Modified).unwrap(),
            FileChange::new("src/deleted.rs", FileChangeKind::Removed).unwrap(),
            FileChange::renamed("src/old.rs", "src/renamed.rs").unwrap(),
            FileChange::new("script.sh", FileChangeKind::ModeChanged).unwrap(),
        ]
    );

    // Catch-all arm: unknown status letter must return a typed error.
    let unknown = b"U\0src/conflict.rs\0";
    let err = parse_name_status_z(unknown).unwrap_err();
    assert!(
        err.to_string().contains("unsupported git diff status `U`"),
        "unexpected error: {err}"
    );

    // Truncated rename without destination path must fail closed.
    let truncated = b"R100\0src/old.rs\0";
    assert!(parse_name_status_z(truncated).is_err());
}

#[test]
fn parse_rev_list_parents_handles_commits_and_rejects_malformed_shas() {
    let c1 = rev('1');
    let c2 = rev('2');
    let p0 = rev('0');
    let payload = format!("{c1} {p0}\n{c2} {c1}\n");
    let commits = parse_rev_list_parents(payload.as_bytes()).unwrap();
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0].revision(), &c1);
    assert_eq!(commits[0].parent_revisions(), &[p0]);
    assert_eq!(commits[1].revision(), &c2);
    assert_eq!(commits[1].parent_revisions(), &[c1]);

    let malformed = b"not-a-sha\n";
    assert!(parse_rev_list_parents(malformed).is_err());
}
