// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "ci")]

use ruvek::ci::changes::{
    AdapterError, CommitRecord, Cursor, FileChange, FileChangeKind, InventoryAdapter,
    InventoryDecision, InventoryKind, Page, ProtectedPolicyIdentity, PullRequestScope, Reconciler,
    Revision,
};
use ruvek::ci::contribution::{
    CandidatePolicyEdit, ContributionChecker, ContributionEvidence, ContributionIncompleteReason,
    ContributionOutcome, ContributionPolicy, ContributionRuleKind, ContributionRules,
    ContributionViolationKind,
};

struct SyntheticAdapter {
    files_pages: Vec<Page<FileChange>>,
    commits_pages: Vec<Page<CommitRecord>>,
}

impl InventoryAdapter for SyntheticAdapter {
    fn fetch_files_page(
        &self,
        _scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<FileChange>, AdapterError> {
        let index = cursor.map_or(0, |c| c.as_str().parse::<usize>().unwrap_or(usize::MAX));
        self.files_pages
            .get(index)
            .cloned()
            .ok_or_else(|| AdapterError::invalid_response("missing synthetic file page"))
    }

    fn fetch_commits_page(
        &self,
        _scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<CommitRecord>, AdapterError> {
        let index = cursor.map_or(0, |c| c.as_str().parse::<usize>().unwrap_or(usize::MAX));
        self.commits_pages
            .get(index)
            .cloned()
            .ok_or_else(|| AdapterError::invalid_response("missing synthetic commit page"))
    }
}

fn rev(hex: char) -> Revision {
    let raw: String = std::iter::repeat_n(hex, 40).collect();
    Revision::parse(&raw).expect("valid revision")
}

fn build_pinned_policy(base: Revision, rules: ContributionRules) -> ContributionPolicy {
    let placeholder =
        ProtectedPolicyIdentity::new("refs/heads/main", base.clone()).expect("policy ref");
    ContributionPolicy::new(placeholder, rules)
        .with_pinned_identity("refs/heads/main", base)
        .expect("pinned policy")
}

fn reconcile_synthetic(
    base: Revision,
    head: Revision,
    policy: &ContributionPolicy,
    commits: Vec<CommitRecord>,
    truncate_files: bool,
    truncate_commits: bool,
) -> InventoryDecision {
    let declared_files = if truncate_files { 2 } else { 1 };
    let declared_commits = if truncate_commits {
        commits.len() + 1
    } else {
        commits.len()
    };

    let scope = PullRequestScope::new(
        base.clone(),
        head.clone(),
        declared_files,
        declared_commits,
        policy.identity().clone(),
    )
    .expect("valid scope");

    let file_change = FileChange::new("src/lib.rs", FileChangeKind::Modified).expect("file");
    let files_page = Page::new(base.clone(), head.clone(), vec![file_change])
        .with_declared_total(declared_files)
        .with_truncated(truncate_files);

    let commits_page = Page::new(base, head, commits)
        .with_declared_total(declared_commits)
        .with_truncated(truncate_commits);

    let adapter = SyntheticAdapter {
        files_pages: vec![files_page],
        commits_pages: vec![commits_page],
    };

    Reconciler::new().reconcile(&scope, &adapter)
}

fn assert_no_content_leak(outcome: &ContributionOutcome, sentinels: &[&str]) {
    let text = outcome.render_text();
    let json = outcome.render_structured();
    let debug = format!("{outcome:?}");
    for sentinel in sentinels {
        assert!(
            !text.contains(sentinel),
            "text report leaked synthetic message content `{sentinel}`: {text}"
        );
        assert!(
            !json.contains(sentinel),
            "structured JSON leaked synthetic message content `{sentinel}`: {json}"
        );
        assert!(
            !debug.contains(sentinel),
            "Debug output leaked synthetic message content `{sentinel}`: {debug}"
        );
    }
}

#[test]
fn control_passes_with_configured_rules_and_disabled_checks_impose_no_convention() {
    let checker = ContributionChecker::new();
    let base = rev('1');
    let c1 = rev('2');
    let head = rev('3');

    // 1. Both checks enabled: valid Conventional Commits + issue reference passes.
    let strict_policy = build_pinned_policy(
        base.clone(),
        ContributionRules::new()
            .with_conventional_commits(true)
            .with_issue_reference(true),
    );
    let valid_commits = vec![
        CommitRecord::new(c1.clone()).with_subject("feat(ci): SYNTH_VALID_SUBJ_ONE"),
        CommitRecord::new(head.clone()).with_subject("test(ci): SYNTH_VALID_SUBJ_TWO"),
    ];
    let decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &strict_policy,
        valid_commits,
        false,
        false,
    );
    let evidence = ContributionEvidence::new(base.clone(), head.clone())
        .with_pull_request_title("feat(ci): SYNTH_VALID_PR_TITLE")
        .with_pull_request_body("Closes #88\nSYNTH_VALID_PR_BODY");

    let outcome = checker.check_decision(&decision, &strict_policy, &evidence);
    assert!(outcome.is_passed(), "expected control to pass: {outcome:?}");
    let report = outcome.evaluated().expect("evaluated report");
    assert_eq!(report.policy_identity(), strict_policy.identity());
    assert!(report.offending_positions().is_empty());
    assert_eq!(report.counts().commits_evaluated(), 2);
    assert!(!report.candidate_policy_relaxed());
    assert_no_content_leak(
        &outcome,
        &[
            "SYNTH_VALID_SUBJ_ONE",
            "SYNTH_VALID_SUBJ_TWO",
            "SYNTH_VALID_PR_TITLE",
            "SYNTH_VALID_PR_BODY",
        ],
    );

    // 2. Both checks disabled: free-form subjects without issue reference pass.
    let open_policy = build_pinned_policy(base.clone(), ContributionRules::new());
    let unstructured_commits = vec![
        CommitRecord::new(c1.clone()).with_subject("SYNTH_FREEFORM_ONE"),
        CommitRecord::new(head.clone()).with_subject("SYNTH_FREEFORM_TWO"),
    ];
    let open_decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &open_policy,
        unstructured_commits.clone(),
        false,
        false,
    );
    let open_evidence = ContributionEvidence::new(base.clone(), head.clone())
        .with_pull_request_title("SYNTH_FREEFORM_TITLE")
        .with_pull_request_body("SYNTH_FREEFORM_BODY");

    let open_outcome = checker.check_decision(&open_decision, &open_policy, &open_evidence);
    assert!(
        open_outcome.is_passed(),
        "disabled checks must impose no convention: {open_outcome:?}"
    );

    // 3. Conventional Commits ON, issue reference OFF: conventional without issue ref passes,
    //    malformed subject at position 2 fails with only ConventionalCommits violation.
    let conv_only_policy = build_pinned_policy(
        base.clone(),
        ContributionRules::new().with_conventional_commits(true),
    );
    let mixed_commits = vec![
        CommitRecord::new(c1.clone()).with_subject("fix(ci): SYNTH_CONV_OK"),
        CommitRecord::new(head.clone()).with_subject("SYNTH_CONV_BAD"),
    ];
    let conv_decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &conv_only_policy,
        mixed_commits,
        false,
        false,
    );
    let conv_evidence = ContributionEvidence::new(base.clone(), head.clone());
    let conv_outcome = checker.check_decision(&conv_decision, &conv_only_policy, &conv_evidence);
    let conv_report = conv_outcome.evaluated().expect("evaluated");
    assert!(!conv_report.passed());
    assert_eq!(conv_report.offending_positions(), &[2]);
    assert_eq!(conv_report.counts().conventional_violations(), 1);
    assert_eq!(conv_report.counts().issue_reference_violations(), 0);
    assert_no_content_leak(&conv_outcome, &["SYNTH_CONV_OK", "SYNTH_CONV_BAD"]);

    // 4. Conventional Commits OFF, issue reference ON: free-form with issue ref passes;
    //    HTML-commented issue ref fails with only MissingIssueReference.
    let ref_only_policy = build_pinned_policy(
        base.clone(),
        ContributionRules::new().with_issue_reference(true),
    );
    let ref_decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &ref_only_policy,
        unstructured_commits,
        false,
        false,
    );
    let ref_pass_evidence = ContributionEvidence::new(base.clone(), head.clone())
        .with_commit_body(head.clone(), "Part of #88\nSYNTH_REF_BODY");
    assert!(
        checker
            .check_decision(&ref_decision, &ref_only_policy, &ref_pass_evidence)
            .is_passed()
    );

    let ref_fail_evidence = ContributionEvidence::new(base, head)
        .with_pull_request_body("<!-- Fixes #88 -->\nSYNTH_HIDDEN_REF_BODY");
    let ref_fail = checker.check_decision(&ref_decision, &ref_only_policy, &ref_fail_evidence);
    let ref_fail_report = ref_fail.evaluated().expect("evaluated");
    assert!(!ref_fail_report.passed());
    assert_eq!(ref_fail_report.counts().conventional_violations(), 0);
    assert_eq!(ref_fail_report.counts().issue_reference_violations(), 1);
    assert!(ref_fail_report.offending_positions().is_empty());
    assert_no_content_leak(
        &ref_fail,
        &[
            "SYNTH_FREEFORM_ONE",
            "SYNTH_FREEFORM_TWO",
            "SYNTH_HIDDEN_REF_BODY",
        ],
    );
}

#[test]
fn head_only_policy_relaxation_cannot_excuse_missing_reference_or_malformed_subject() {
    let checker = ContributionChecker::new();
    let base = rev('a');
    let c1 = rev('b');
    let c2 = rev('c');
    let head = rev('d');

    let base_policy = build_pinned_policy(
        base.clone(),
        ContributionRules::new()
            .with_conventional_commits(true)
            .with_issue_reference(true),
    );
    let commits = vec![
        CommitRecord::new(c1).with_subject("feat(ci): SYNTH_GOOD_COMMIT_1"),
        CommitRecord::new(c2).with_subject("SYNTH_MALFORMED_COMMIT_2"),
        CommitRecord::new(head.clone()).with_subject("test(ci): SYNTH_GOOD_COMMIT_3"),
    ];
    let decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &base_policy,
        commits,
        false,
        false,
    );

    // Candidate head-only edit attempts to disable both rules.
    let candidate_relaxation = CandidatePolicyEdit::new(head.clone(), ContributionRules::new());
    let evidence = ContributionEvidence::new(base.clone(), head)
        .with_pull_request_title("feat(ci): SYNTH_PR_TITLE_OK")
        .with_pull_request_body("SYNTH_BODY_WITHOUT_ISSUE_REF")
        .with_candidate_policy(candidate_relaxation);

    let outcome = checker.check_decision(&decision, &base_policy, &evidence);
    let report = outcome.evaluated().expect("evaluated under base policy");
    assert!(!report.passed());
    assert!(report.candidate_policy_relaxed());
    assert_eq!(report.policy_identity(), base_policy.identity());
    assert_eq!(report.offending_positions(), &[2]);
    assert_eq!(report.counts().rejected_policy_relaxations(), 2);
    assert_eq!(report.counts().conventional_violations(), 1);
    assert_eq!(report.counts().issue_reference_violations(), 1);

    assert!(report.findings().iter().any(|f| {
        f.kind() == ContributionViolationKind::HeadPolicyRelaxationRejected
            && f.rule() == ContributionRuleKind::ConventionalCommits
    }));
    assert!(report.findings().iter().any(|f| {
        f.kind() == ContributionViolationKind::HeadPolicyRelaxationRejected
            && f.rule() == ContributionRuleKind::IssueReference
    }));
    assert!(report.findings().iter().any(|f| {
        f.kind() == ContributionViolationKind::InvalidConventionalSubject
            && f.commit_position() == Some(2)
    }));
    assert!(report.findings().iter().any(|f| {
        f.kind() == ContributionViolationKind::MissingIssueReference
            && f.commit_position().is_none()
    }));

    // Verify policy identity and offending position appear in rendered reports without content.
    let text = outcome.render_text();
    let json = outcome.render_structured();
    assert!(text.contains(base_policy.identity().policy_ref()));
    assert!(text.contains("offending_positions: 2"));
    assert!(json.contains("\"offending_positions\":[2]"));
    assert!(json.contains("\"candidate_policy_relaxed\":true"));

    assert_no_content_leak(
        &outcome,
        &[
            "SYNTH_GOOD_COMMIT_1",
            "SYNTH_MALFORMED_COMMIT_2",
            "SYNTH_GOOD_COMMIT_3",
            "SYNTH_PR_TITLE_OK",
            "SYNTH_BODY_WITHOUT_ISSUE_REF",
        ],
    );

    // Tampering with the base policy rules while keeping the old pinned identity digest fails closed.
    let tampered_policy =
        ContributionPolicy::new(base_policy.identity().clone(), ContributionRules::new());
    let tampered_outcome = checker.check_decision(&decision, &tampered_policy, &evidence);
    let incomplete = tampered_outcome
        .incomplete()
        .expect("tampered policy must fail closed as incomplete");
    assert!(!incomplete.content_judged());
    assert!(
        incomplete
            .reasons()
            .contains(&ContributionIncompleteReason::PolicyContentMismatch)
    );
    let _ = base;
}

#[test]
fn truncated_file_and_commit_inventories_stop_before_content_judgment() {
    let checker = ContributionChecker::new();
    let base = rev('4');
    let head = rev('5');
    let policy = build_pinned_policy(
        base.clone(),
        ContributionRules::new()
            .with_conventional_commits(true)
            .with_issue_reference(true),
    );
    let offending_commits = vec![CommitRecord::new(head.clone()).with_subject("SYNTH_TRUNC_BAD")];
    let evidence = ContributionEvidence::new(base.clone(), head.clone())
        .with_pull_request_body("SYNTH_TRUNC_NO_REF");

    // 1. Truncated file inventory only.
    let files_truncated = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &policy,
        offending_commits.clone(),
        true,
        false,
    );
    let files_outcome = checker.check_decision(&files_truncated, &policy, &evidence);
    assert!(files_outcome.is_incomplete());
    let files_inc = files_outcome.incomplete().expect("incomplete");
    assert!(!files_inc.content_judged());
    assert_eq!(files_inc.policy_identity(), policy.identity());
    assert_eq!(files_inc.incomplete_kinds(), &[InventoryKind::Files]);
    assert_eq!(
        files_inc.reasons(),
        &[ContributionIncompleteReason::InventoryIncomplete {
            incomplete_kinds: vec![InventoryKind::Files],
        }]
    );
    assert!(
        files_outcome
            .render_structured()
            .contains("\"content_judged\":false")
    );
    assert_no_content_leak(&files_outcome, &["SYNTH_TRUNC_BAD", "SYNTH_TRUNC_NO_REF"]);

    // 2. Truncated commit inventory only.
    let commits_truncated = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &policy,
        offending_commits.clone(),
        false,
        true,
    );
    let commits_outcome = checker.check_decision(&commits_truncated, &policy, &evidence);
    assert!(commits_outcome.is_incomplete());
    let commits_inc = commits_outcome.incomplete().expect("incomplete");
    assert!(!commits_inc.content_judged());
    assert_eq!(commits_inc.policy_identity(), policy.identity());
    assert_eq!(commits_inc.incomplete_kinds(), &[InventoryKind::Commits]);
    assert_eq!(
        commits_inc.reasons(),
        &[ContributionIncompleteReason::InventoryIncomplete {
            incomplete_kinds: vec![InventoryKind::Commits],
        }]
    );
    assert_no_content_leak(&commits_outcome, &["SYNTH_TRUNC_BAD", "SYNTH_TRUNC_NO_REF"]);

    // 3. Both inventories truncated.
    let both_truncated = reconcile_synthetic(base, head, &policy, offending_commits, true, true);
    let both_outcome = checker.check_decision(&both_truncated, &policy, &evidence);
    let both_inc = both_outcome.incomplete().expect("incomplete");
    assert!(!both_inc.content_judged());
    assert_eq!(
        both_inc.incomplete_kinds(),
        &[InventoryKind::Files, InventoryKind::Commits]
    );
    assert_no_content_leak(&both_outcome, &["SYNTH_TRUNC_BAD", "SYNTH_TRUNC_NO_REF"]);
}

#[test]
fn repeated_control_after_failures_and_truncations_has_no_leaked_state() {
    let checker = ContributionChecker::new();
    let base = rev('7');
    let head = rev('8');
    let policy = build_pinned_policy(
        base.clone(),
        ContributionRules::new()
            .with_conventional_commits(true)
            .with_issue_reference(true),
    );

    let control_decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &policy,
        vec![CommitRecord::new(head.clone()).with_subject("feat(ci): valid control")],
        false,
        false,
    );
    let control_evidence =
        ContributionEvidence::new(base.clone(), head.clone()).with_pull_request_body("Fixes #88");

    let before = checker.check_decision(&control_decision, &policy, &control_evidence);
    assert!(before.is_passed());

    // Interleave a head-only relaxation failure, file truncation, commit truncation, and unknown commit body.
    let failing_decision = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &policy,
        vec![CommitRecord::new(head.clone()).with_subject("bad subject")],
        false,
        false,
    );
    let failing_evidence =
        ContributionEvidence::new(base.clone(), head.clone()).with_candidate_policy(
            CandidatePolicyEdit::new(head.clone(), ContributionRules::new()),
        );
    assert!(
        !checker
            .check_decision(&failing_decision, &policy, &failing_evidence)
            .is_passed()
    );

    let truncated_files = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &policy,
        vec![CommitRecord::new(head.clone()).with_subject("bad subject")],
        true,
        false,
    );
    assert!(
        checker
            .check_decision(&truncated_files, &policy, &failing_evidence)
            .is_incomplete()
    );

    let truncated_commits = reconcile_synthetic(
        base.clone(),
        head.clone(),
        &policy,
        vec![CommitRecord::new(head.clone()).with_subject("bad subject")],
        false,
        true,
    );
    assert!(
        checker
            .check_decision(&truncated_commits, &policy, &failing_evidence)
            .is_incomplete()
    );

    let unknown_commit_evidence =
        ContributionEvidence::new(base, head).with_commit_body(rev('9'), "Fixes #88");
    let unknown_outcome =
        checker.check_decision(&control_decision, &policy, &unknown_commit_evidence);
    assert!(unknown_outcome.is_incomplete());
    assert!(
        unknown_outcome
            .incomplete()
            .expect("incomplete")
            .reasons()
            .contains(&ContributionIncompleteReason::UnknownCommitBody { revision: rev('9') })
    );

    // Repeat the exact control and assert bit-for-bit identical outcome and rendered reports.
    let after = checker.check_decision(&control_decision, &policy, &control_evidence);
    assert_eq!(after, before);
    assert_eq!(after.render_text(), before.render_text());
    assert_eq!(after.render_structured(), before.render_structured());
}
