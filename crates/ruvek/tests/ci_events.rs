// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Focused regressions for `ruvek::ci::events` (`cubo-build/ruvek#44`).

#![cfg(feature = "ci")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::ci::changes::{
    AdapterError, CommitRecord, Cursor, FileChange, GitCommandOracle, InventoryAdapter,
    LocalGitOracle, Page, ProtectedPolicyIdentity, PullRequestScope, Reconciler, Revision,
    VerifiedInventory,
};
use ruvek::ci::events::{
    BlobOid, ClassifiedItemKind, EventIncompleteReason, EventOutcome, EventPolicy, EventValidator,
    GitCommandClassifier, RedactedPath, RuleId, SanitizedFinding, ScanEvidence, ScannedBlob,
};

const SYNTHETIC_MARKER: &str = "SYNTHETIC-MARKER-44-DO-NOT-EMIT-9F3A7C1D";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir");
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "ruvek-ci-events-{prefix}-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("failed to create temp dir: {err}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct GitFixture {
    dir: TempDir,
}

impl GitFixture {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel: &str, contents: &str) {
        let path = self.dir.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, contents).expect("write fixture file");
    }

    fn rename(&self, from: &str, to: &str) {
        let src = self.dir.path().join(from);
        let dst = self.dir.path().join(to);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create rename target parent");
        }
        fs::rename(src, dst).expect("rename fixture file");
    }

    fn remove(&self, rel: &str) {
        fs::remove_file(self.dir.path().join(rel)).expect("remove fixture file");
    }

    fn commit(&self, message: &str) -> Revision {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
        let stdout = self.git_stdout(&["rev-parse", "HEAD"]);
        Revision::parse(stdout.trim()).expect("valid git commit revision")
    }

    fn blob_oid(&self, rev: &Revision, rel: &str) -> BlobOid {
        let spec = format!("{}:{rel}", rev.as_str());
        let stdout = self.git_stdout(&["rev-parse", &spec]);
        BlobOid::parse(stdout.trim()).expect("valid git blob oid")
    }

    fn add_submodule(&self, sub_repo: &Path, mount_path: &str) {
        let url = sub_repo.to_str().expect("utf-8 submodule path");
        self.git(&[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            url,
            mount_path,
        ]);
    }

    fn update_submodule_pointer(&self, mount_path: &str, target_rev: &Revision) {
        let sub_dir = self.dir.path().join(mount_path);
        let output = Command::new("git")
            .current_dir(&sub_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "protocol.file.allow=always", "fetch", "-q", "origin"])
            .output()
            .expect("fetch submodule");
        assert!(
            output.status.success(),
            "submodule fetch failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let checkout = Command::new("git")
            .current_dir(&sub_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["checkout", "-q", target_rev.as_str()])
            .output()
            .expect("checkout submodule target");
        assert!(
            checkout.status.success(),
            "submodule checkout failed: {}",
            String::from_utf8_lossy(&checkout.stderr)
        );
    }

    fn git_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(self.dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .args([
                "-c",
                "user.name=Ruvek Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.autocrlf=false",
            ])
            .args(args);
        cmd
    }

    fn git(&self, args: &[&str]) {
        let output = self.git_cmd(args).output().expect("spawn git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn git_stdout(&self, args: &[&str]) -> String {
        let output = self.git_cmd(args).output().expect("spawn git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8 git stdout")
    }
}

struct LocalMirrorAdapter {
    files: Vec<FileChange>,
    commits: Vec<CommitRecord>,
}

impl InventoryAdapter for LocalMirrorAdapter {
    fn fetch_files_page(
        &self,
        scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<FileChange>, AdapterError> {
        assert!(cursor.is_none(), "single-page mirror adapter");
        Ok(Page::new(
            scope.base().clone(),
            scope.head().clone(),
            self.files.clone(),
        )
        .with_declared_total(self.files.len()))
    }

    fn fetch_commits_page(
        &self,
        scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<CommitRecord>, AdapterError> {
        assert!(cursor.is_none(), "single-page mirror adapter");
        Ok(Page::new(
            scope.base().clone(),
            scope.head().clone(),
            self.commits.clone(),
        )
        .with_declared_total(self.commits.len()))
    }
}

fn verified_inventory_from_git(
    repo: &GitFixture,
    base: &Revision,
    head: &Revision,
) -> VerifiedInventory {
    let oracle = GitCommandOracle::new(repo.path());
    let local_files = oracle.local_files(base, head).expect("local files");
    let local_commits = oracle.local_commits(base, head).expect("local commits");
    let policy_id = ProtectedPolicyIdentity::new("refs/heads/main", base.clone())
        .unwrap()
        .with_digest("sha256:trusted-base-policy")
        .unwrap();
    let scope = PullRequestScope::new(
        base.clone(),
        head.clone(),
        local_files.files().len(),
        local_commits.commits().len(),
        policy_id,
    )
    .unwrap();
    let adapter = LocalMirrorAdapter {
        files: local_files.into_files(),
        commits: local_commits.into_commits(),
    };
    Reconciler::new()
        .reconcile_with_local_git(&scope, &adapter, &oracle)
        .verified()
        .expect("verified inventory from local git")
        .clone()
}

fn assert_marker_absent_everywhere(outcome: &EventOutcome, marker: &str) {
    let text = outcome.render_text();
    let structured = outcome.render_structured();
    let debug = format!("{outcome:?}");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    outcome
        .emit_streams(&mut stdout, &mut stderr)
        .expect("emit both streams");
    let stdout_str = String::from_utf8(stdout).expect("utf-8 stdout");
    let stderr_str = String::from_utf8(stderr).expect("utf-8 stderr");

    assert!(!text.contains(marker), "marker leaked into text output");
    assert!(
        !structured.contains(marker),
        "marker leaked into structured output"
    );
    assert!(
        !stdout_str.contains(marker),
        "marker leaked into stdout stream"
    );
    assert!(
        !stderr_str.contains(marker),
        "marker leaked into stderr stream"
    );
    assert!(!debug.contains(marker), "marker leaked into Debug output");
}

#[test]
fn control_pointer_only_submodule_delta_accounts_for_metadata_without_inventing_blob() {
    let sub = GitFixture::new("pointer-only-sub");
    sub.write("lib.rs", "pub const V: u32 = 1;\n");
    let _sub_v1 = sub.commit("chore: sub v1");

    let parent = GitFixture::new("pointer-only-parent");
    parent.write("src/lib.rs", "pub fn ok() -> bool { true }\n");
    parent.add_submodule(sub.path(), "deps/sub");
    let base = parent.commit("chore: base with submodule");

    sub.write("lib.rs", "pub const V: u32 = 2;\n");
    let sub_v2 = sub.commit("chore: sub v2");

    parent.update_submodule_pointer("deps/sub", &sub_v2);
    let head = parent.commit("chore: bump submodule pointer only");

    let inventory = verified_inventory_from_git(&parent, &base, &head);
    let policy = EventPolicy::new(inventory.policy().clone());
    let evidence = ScanEvidence::new(base.clone(), head.clone());
    let classifier = GitCommandClassifier::new(parent.path());
    let validator = EventValidator::new();

    let outcome = validator.validate(&inventory, &policy, &evidence, &classifier);
    let report = outcome
        .complete()
        .expect("pointer-only submodule bump must pass without inventing a blob");

    assert_eq!(report.counts().inventory_files(), 1);
    assert_eq!(report.counts().classified_items(), 1);
    assert_eq!(report.counts().gitlinks(), 1);
    assert_eq!(report.counts().regular_blobs_expected(), 0);
    assert_eq!(report.counts().regular_blobs_scanned(), 0);
    assert_eq!(report.counts().missing_blobs(), 0);
    assert_eq!(report.counts().unexpected_blobs(), 0);
    assert_eq!(report.items().len(), 1);
    assert_eq!(report.items()[0].kind(), ClassifiedItemKind::Gitlink);
    assert!(!report.items()[0].requires_blob_scan());

    // Negative check: inventing a scanned blob for the gitlink fails closed.
    let invented = ScanEvidence::new(base, head).with_scanned_blob(ScannedBlob::new(
        "deps/sub",
        BlobOid::parse(sub_v2.as_str()).unwrap(),
    ));
    let rejected = validator.validate(&inventory, &policy, &invented, &classifier);
    let incomplete = rejected
        .incomplete()
        .expect("invented blob for gitlink must fail closed");
    assert_eq!(incomplete.counts().unexpected_blobs(), 1);
    assert!(incomplete.reasons().iter().any(|reason| matches!(
        reason,
        EventIncompleteReason::UnexpectedScannedBlob { path_hash, .. }
            if path_hash == &RedactedPath::from_path("deps/sub")
    )));
}

#[test]
fn negative_omit_regular_blob_or_substitute_base_requires_incomplete_and_repeat_control() {
    let repo = GitFixture::new("negative-omit-and-base");
    repo.write("src/a.rs", "pub fn a() -> u32 { 1 }\n");
    repo.write("src/b.rs", "pub fn b() -> u32 { 1 }\n");
    let base = repo.commit("chore: base");

    repo.write("src/a.rs", "pub fn a() -> u32 { 2 }\n");
    repo.write("src/b.rs", "pub fn b() -> u32 { 2 }\n");
    let head = repo.commit("feat: update a and b");

    let oid_a = repo.blob_oid(&head, "src/a.rs");
    let oid_b = repo.blob_oid(&head, "src/b.rs");

    let inventory = verified_inventory_from_git(&repo, &base, &head);
    let policy = EventPolicy::new(inventory.policy().clone());
    let classifier = GitCommandClassifier::new(repo.path());
    let validator = EventValidator::new();

    let complete_evidence = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new("src/a.rs", oid_a.clone()))
        .with_scanned_blob(ScannedBlob::new("src/b.rs", oid_b.clone()));

    // Control before failures.
    let before = validator
        .validate(&inventory, &policy, &complete_evidence, &classifier)
        .complete()
        .expect("initial control must pass")
        .clone();
    assert_eq!(before.counts().regular_blobs_expected(), 2);
    assert_eq!(before.counts().regular_blobs_scanned(), 2);

    // Negative 1: omit regular changed blob `src/b.rs`.
    let omitted_evidence = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new("src/a.rs", oid_a.clone()));
    let omitted = validator.validate(&inventory, &policy, &omitted_evidence, &classifier);
    let omitted_report = omitted
        .incomplete()
        .expect("omitted regular blob must require incomplete status");
    assert_eq!(omitted_report.counts().regular_blobs_expected(), 2);
    assert_eq!(omitted_report.counts().regular_blobs_scanned(), 1);
    assert_eq!(omitted_report.counts().missing_blobs(), 1);
    assert!(
        omitted_report
            .reasons()
            .contains(&EventIncompleteReason::MissingScannedBlob {
                path_hash: RedactedPath::from_path("src/b.rs"),
                expected_oid: oid_b.clone(),
            })
    );

    // Negative 2: substitute a different base revision on scan evidence.
    let wrong_base = Revision::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let wrong_base_evidence = ScanEvidence::new(wrong_base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new("src/a.rs", oid_a.clone()))
        .with_scanned_blob(ScannedBlob::new("src/b.rs", oid_b.clone()));
    let wrong_base_outcome =
        validator.validate(&inventory, &policy, &wrong_base_evidence, &classifier);
    let wrong_base_report = wrong_base_outcome
        .incomplete()
        .expect("substituted base revision must require incomplete status");
    assert!(
        wrong_base_report
            .reasons()
            .contains(&EventIncompleteReason::BaseRevisionMismatch {
                inventory_base: base.clone(),
                observed_base: wrong_base.clone(),
            })
    );

    // Negative 3: substitute a different policy base identity.
    let wrong_policy = EventPolicy::new(
        ProtectedPolicyIdentity::new("refs/heads/main", wrong_base.clone()).unwrap(),
    );
    let wrong_policy_outcome =
        validator.validate(&inventory, &wrong_policy, &complete_evidence, &classifier);
    let wrong_policy_report = wrong_policy_outcome
        .incomplete()
        .expect("substituted policy base must require incomplete status");
    assert!(wrong_policy_report.reasons().contains(
        &EventIncompleteReason::PolicyIdentityMismatch {
            expected_base: base,
            observed_base: wrong_base,
        }
    ));

    // Repeat control after failures to detect any leaked state.
    let after_outcome = validator.validate(&inventory, &policy, &complete_evidence, &classifier);
    let after = after_outcome
        .complete()
        .expect("repeated control after failures must pass");
    assert_eq!(after, &before);
}

#[test]
fn regression_mix_rename_deletion_and_submodule_keeps_synthetic_marker_out_of_both_streams() {
    let sub = GitFixture::new("mixed-sub");
    sub.write("sub.txt", "sub v1\n");
    let _sub_v1 = sub.commit("chore: sub v1");

    let parent = GitFixture::new("mixed-parent");
    let renamed_old = format!("src/legacy_{SYNTHETIC_MARKER}.rs");
    let renamed_new = format!("src/renamed_{SYNTHETIC_MARKER}.rs");
    let deleted_path = format!("src/obsolete_{SYNTHETIC_MARKER}.rs");

    parent.write(
        &renamed_old,
        &format!("pub const TOKEN: &str = \"{SYNTHETIC_MARKER}\";\n"),
    );
    parent.write(
        &deleted_path,
        &format!("pub const OLD: &str = \"{SYNTHETIC_MARKER}\";\n"),
    );
    parent.write("src/app.rs", "pub fn app() -> u32 { 1 }\n");
    parent.add_submodule(sub.path(), "deps/sub");
    let base = parent.commit("chore: base");

    sub.write("sub.txt", &format!("sub v2 {SYNTHETIC_MARKER}\n"));
    let sub_v2 = sub.commit(&format!("chore: sub {SYNTHETIC_MARKER}"));

    parent.rename(&renamed_old, &renamed_new);
    parent.remove(&deleted_path);
    parent.write(
        "src/app.rs",
        &format!("pub const MARKER: &str = \"{SYNTHETIC_MARKER}\";\n"),
    );
    parent.update_submodule_pointer("deps/sub", &sub_v2);
    let head = parent.commit(&format!("feat: mixed change {SYNTHETIC_MARKER}"));

    let renamed_oid = parent.blob_oid(&head, &renamed_new);
    let app_oid = parent.blob_oid(&head, "src/app.rs");

    let inventory = verified_inventory_from_git(&parent, &base, &head);
    let policy = EventPolicy::new(inventory.policy().clone());
    let classifier = GitCommandClassifier::new(parent.path());
    let validator = EventValidator::new();

    // Complete mixed run (with a sanitized finding attached).
    let rule = RuleId::parse("synthetic-secret-rule").unwrap();
    let complete_evidence = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(
            ScannedBlob::new(&renamed_new, renamed_oid.clone()).with_finding(
                SanitizedFinding::new(&renamed_new, rule.clone(), head.clone(), 1),
            ),
        )
        .with_scanned_blob(ScannedBlob::new("src/app.rs", app_oid.clone()));

    let complete_outcome = validator.validate(&inventory, &policy, &complete_evidence, &classifier);
    let complete_report = complete_outcome
        .complete()
        .expect("mixed rename, deletion, regular edit, and gitlink must reconcile");
    assert_eq!(complete_report.counts().inventory_files(), 4);
    assert_eq!(complete_report.counts().classified_items(), 4);
    assert_eq!(complete_report.counts().renames(), 1);
    assert_eq!(complete_report.counts().deletions(), 1);
    assert_eq!(complete_report.counts().gitlinks(), 1);
    assert_eq!(complete_report.counts().regular_blobs_expected(), 2);
    assert_eq!(complete_report.counts().regular_blobs_scanned(), 2);
    assert_eq!(complete_report.counts().missing_blobs(), 0);
    assert_eq!(complete_report.counts().findings(), 1);
    assert_marker_absent_everywhere(&complete_outcome, SYNTHETIC_MARKER);

    // Incomplete mixed run: omit renamed blob AND attempt a head-only suppression on it.
    let incomplete_evidence = ScanEvidence::new(base, head)
        .with_scanned_blob(ScannedBlob::new("src/app.rs", app_oid))
        .with_head_suppression(&renamed_new, Some(rule))
        .with_ignore_file_at_head(true);
    let incomplete_outcome =
        validator.validate(&inventory, &policy, &incomplete_evidence, &classifier);
    let incomplete_report = incomplete_outcome
        .incomplete()
        .expect("missing blob and head-only suppression must fail closed");
    assert_eq!(incomplete_report.counts().missing_blobs(), 1);
    assert_eq!(incomplete_report.counts().rejected_head_suppressions(), 1);
    assert!(
        incomplete_report
            .reasons()
            .contains(&EventIncompleteReason::ForbiddenIgnoreFileAtHead)
    );
    assert_marker_absent_everywhere(&incomplete_outcome, SYNTHETIC_MARKER);

    // Repeat complete control after failure.
    let repeated_outcome = validator.validate(&inventory, &policy, &complete_evidence, &classifier);
    let repeated = repeated_outcome
        .complete()
        .expect("repeated control must stay clean");
    assert_eq!(repeated, complete_report);
}

#[test]
fn suppressed_required_file_still_counts_toward_coverage_and_head_only_suppressions_fail_closed() {
    let repo = GitFixture::new("suppressions");
    let required_path = format!("src/required_{SYNTHETIC_MARKER}.rs");
    let optional_path = format!("src/optional_{SYNTHETIC_MARKER}.rs");

    repo.write(&required_path, "pub fn req() -> u32 { 1 }\n");
    repo.write(&optional_path, "pub fn opt() -> u32 { 1 }\n");
    let base = repo.commit("chore: base");

    repo.write(
        &required_path,
        &format!("pub const REQ: &str = \"{SYNTHETIC_MARKER}\";\n"),
    );
    repo.write(
        &optional_path,
        &format!("pub const OPT: &str = \"{SYNTHETIC_MARKER}\";\n"),
    );
    let head = repo.commit("feat: edit required and optional");

    let req_oid = repo.blob_oid(&head, &required_path);
    let inventory = verified_inventory_from_git(&repo, &base, &head);
    let policy = EventPolicy::new(inventory.policy().clone())
        .with_required_path(&required_path)
        .with_base_suppression(&required_path, None)
        .with_base_suppression(&optional_path, None);
    let classifier = GitCommandClassifier::new(repo.path());
    let validator = EventValidator::new();

    // Omitting the suppressed required file MUST fail coverage.
    let empty_evidence = ScanEvidence::new(base.clone(), head.clone());
    let missing_required = validator.validate(&inventory, &policy, &empty_evidence, &classifier);
    let missing_report = missing_required
        .incomplete()
        .expect("suppressed required file omitted from scan must fail closed");
    assert_eq!(missing_report.counts().suppressed_required_counted(), 1);
    assert_eq!(missing_report.counts().base_suppressions_applied(), 2);
    assert_eq!(missing_report.counts().regular_blobs_expected(), 1);
    assert_eq!(missing_report.counts().regular_blobs_scanned(), 0);
    assert_eq!(missing_report.counts().missing_blobs(), 1);
    assert!(
        missing_report
            .reasons()
            .contains(&EventIncompleteReason::MissingScannedBlob {
                path_hash: RedactedPath::from_path(&required_path),
                expected_oid: req_oid.clone(),
            })
    );
    assert_marker_absent_everywhere(&missing_required, SYNTHETIC_MARKER);

    // Scanning the suppressed required file satisfies coverage (non-required base suppression is honored).
    let covered_evidence = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new(&required_path, req_oid.clone()));
    let covered = validator.validate(&inventory, &policy, &covered_evidence, &classifier);
    let covered_report = covered
        .complete()
        .expect("scanning suppressed required file must satisfy coverage");
    assert_eq!(covered_report.counts().suppressed_required_counted(), 1);
    assert_eq!(covered_report.counts().base_suppressions_applied(), 2);
    assert_eq!(covered_report.counts().regular_blobs_expected(), 1);
    assert_eq!(covered_report.counts().regular_blobs_scanned(), 1);
    assert_eq!(covered_report.counts().missing_blobs(), 0);
    assert_marker_absent_everywhere(&covered, SYNTHETIC_MARKER);

    // Adding a head-only suppression MUST be rejected even when blobs are scanned.
    let head_suppressed_evidence = ScanEvidence::new(base, head)
        .with_scanned_blob(ScannedBlob::new(&required_path, req_oid))
        .with_head_suppression(&required_path, Some(RuleId::parse("new-rule").unwrap()));
    let head_rejected =
        validator.validate(&inventory, &policy, &head_suppressed_evidence, &classifier);
    let head_report = head_rejected
        .incomplete()
        .expect("head-only suppression must be rejected");
    assert_eq!(head_report.counts().rejected_head_suppressions(), 1);
    assert!(
        head_report
            .reasons()
            .contains(&EventIncompleteReason::HeadOnlySuppressionRejected {
                path_hash: RedactedPath::from_path(&required_path),
                rule_id: Some(RuleId::parse("new-rule").unwrap()),
            })
    );
    assert_marker_absent_everywhere(&head_rejected, SYNTHETIC_MARKER);

    // Repeat control after failure.
    let after_outcome = validator.validate(&inventory, &policy, &covered_evidence, &classifier);
    let after = after_outcome
        .complete()
        .expect("repeated control must pass");
    assert_eq!(after, covered_report);
}
