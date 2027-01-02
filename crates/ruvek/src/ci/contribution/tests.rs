// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::ci::changes::{ProtectedPolicyIdentity, Revision};

use super::digest::sha256_hex;
use super::{ContributionEvidence, ContributionPolicy, ContributionRuleKind, ContributionRules};

fn rev(hex: char) -> Revision {
    let raw: String = std::iter::repeat_n(hex, 40).collect();
    Revision::parse(&raw).expect("valid 40-char hex revision")
}

#[test]
fn sha256_matches_standard_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn rules_default_disabled_and_relaxation_detection_is_independent() {
    let disabled = ContributionRules::new();
    assert!(!disabled.require_conventional_commits());
    assert!(!disabled.require_issue_reference());

    let both = disabled
        .with_conventional_commits(true)
        .with_issue_reference(true);
    let conv_only = disabled.with_conventional_commits(true);
    let ref_only = disabled.with_issue_reference(true);

    assert_eq!(
        conv_only.relaxed_relative_to(both),
        vec![ContributionRuleKind::IssueReference]
    );
    assert_eq!(
        ref_only.relaxed_relative_to(both),
        vec![ContributionRuleKind::ConventionalCommits]
    );
    assert_eq!(
        disabled.relaxed_relative_to(both),
        vec![
            ContributionRuleKind::ConventionalCommits,
            ContributionRuleKind::IssueReference,
        ]
    );
    // Tightening a rule at head is not a relaxation.
    assert!(both.relaxed_relative_to(disabled).is_empty());
    assert!(both.relaxed_relative_to(conv_only).is_empty());
}

#[test]
fn policy_digest_is_distinct_for_each_rule_combination() {
    let base = rev('1');
    let id = ProtectedPolicyIdentity::new("refs/heads/main", base).expect("policy id");

    let combos = [
        ContributionRules::new(),
        ContributionRules::new().with_conventional_commits(true),
        ContributionRules::new().with_issue_reference(true),
        ContributionRules::new()
            .with_conventional_commits(true)
            .with_issue_reference(true),
    ];

    let digests: std::collections::BTreeSet<String> = combos
        .into_iter()
        .map(|rules| ContributionPolicy::new(id.clone(), rules).content_digest())
        .collect();

    assert_eq!(digests.len(), 4);
}

#[test]
fn evidence_debug_redacts_message_content() {
    let evidence = ContributionEvidence::new(rev('a'), rev('b'))
        .with_pull_request_title("SYNTH_TITLE_SECRET_MARKER")
        .with_pull_request_body("SYNTH_BODY_SECRET_MARKER")
        .with_commit_body(rev('b'), "SYNTH_COMMIT_BODY_SECRET_MARKER");

    let rendered = format!("{evidence:?}");
    assert!(!rendered.contains("SYNTH_TITLE_SECRET_MARKER"));
    assert!(!rendered.contains("SYNTH_BODY_SECRET_MARKER"));
    assert!(!rendered.contains("SYNTH_COMMIT_BODY_SECRET_MARKER"));
}
