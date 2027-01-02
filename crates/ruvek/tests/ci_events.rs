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
        let url = git_local_url(sub_repo);
        self.git(&[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            &url,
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
            "submodule fetch failed with status {}",
            output.status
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
            "submodule checkout failed with status {}",
            checkout.status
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
        let subcommand = args.first().copied().unwrap_or("unknown");
        assert!(
            output.status.success(),
            "git `{subcommand}` failed with status {}",
            output.status
        );
    }

    fn git_stdout(&self, args: &[&str]) -> String {
        let output = self.git_cmd(args).output().expect("spawn git");
        let subcommand = args.first().copied().unwrap_or("unknown");
        assert!(
            output.status.success(),
            "git `{subcommand}` failed with status {}",
            output.status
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

fn format_git_local_url(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let stripped = normalized
        .strip_prefix("//?/")
        .or_else(|| normalized.strip_prefix("//./"))
        .unwrap_or(&normalized);
    if stripped.starts_with('/') {
        format!("file://{stripped}")
    } else {
        format!("file:///{stripped}")
    }
}

fn git_local_url(path: &Path) -> String {
    format_git_local_url(path.to_str().expect("utf-8 local fixture path"))
}

fn verified_inventory_from_git(
    repo: &GitFixture,
    base: &Revision,
    head: &Revision,
    policy: &EventPolicy,
) -> VerifiedInventory {
    let oracle = GitCommandOracle::new(repo.path());
    let local_files = oracle.local_files(base, head).expect("local files");
    let local_commits = oracle.local_commits(base, head).expect("local commits");
    let policy_id = policy
        .pinned_identity("refs/heads/main", base.clone())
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

fn pinned_policy(
    base: &Revision,
    configure: impl FnOnce(EventPolicy) -> EventPolicy,
) -> EventPolicy {
    let placeholder = ProtectedPolicyIdentity::new("refs/heads/main", base.clone()).unwrap();
    configure(EventPolicy::new(placeholder))
        .with_pinned_identity("refs/heads/main", base.clone())
        .unwrap()
}

fn assert_marker_absent_everywhere(outcome: &EventOutcome, marker: &str) {
    assert_rendered_outputs_follow_allowlist(outcome);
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

fn is_sha256_ref(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn assert_allowed_error_tokens(rest: &str) {
    const ALLOWED_ERROR_CODES: &[&str] = &[
        "base_revision_mismatch",
        "head_revision_mismatch",
        "policy_identity_mismatch",
        "policy_digest_missing",
        "policy_content_mismatch",
        "finding_binding_mismatch",
        "inventory_diff_mismatch",
        "missing_scanned_blob",
        "blob_oid_mismatch",
        "unexpected_scanned_blob",
        "duplicate_scanned_blob",
        "head_only_suppression_rejected",
        "forbidden_ignore_file_at_head",
        "classifier_failure",
    ];
    let mut tokens = rest.split_whitespace();
    let code = tokens.next().expect("error code present");
    assert!(
        ALLOWED_ERROR_CODES.contains(&code),
        "unexpected error code `{code}`"
    );
    for token in tokens {
        let (k, v) = token.split_once('=').expect("key=value error field");
        match k {
            "path" => assert!(is_sha256_ref(v), "unredacted error path `{v}`"),
            "missing_from_diff" | "extra_in_diff" => {
                assert!(v.parse::<usize>().is_ok(), "non-numeric count `{v}`");
            }
            "code" => assert!(
                !v.is_empty() && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "invalid classifier error code `{v}`"
            ),
            other => panic!("disallowed error field `{other}`"),
        }
    }
}

fn assert_rendered_outputs_follow_allowlist(outcome: &EventOutcome) {
    const ALLOWED_TEXT_COUNT_KEYS: &[&str] = &[
        "inventory_files",
        "classified_items",
        "regular_blobs_expected",
        "regular_blobs_scanned",
        "missing_blobs",
        "unexpected_blobs",
        "deletions",
        "renames",
        "gitlinks",
        "symlinks",
        "base_suppressions_applied",
        "suppressed_required_counted",
        "rejected_head_suppressions",
        "findings",
    ];
    const ALLOWED_JSON_KEYS: &[&str] = &[
        "status",
        "counts",
        "inventory_files",
        "classified_items",
        "regular_blobs_expected",
        "regular_blobs_scanned",
        "missing_blobs",
        "unexpected_blobs",
        "deletions",
        "renames",
        "gitlinks",
        "symlinks",
        "base_suppressions_applied",
        "suppressed_required_counted",
        "rejected_head_suppressions",
        "findings",
        "items",
        "path_sha256",
        "previous_path_sha256",
        "errors",
        "code",
        "error_code",
        "missing_from_diff",
        "extra_in_diff",
    ];
    const ALLOWED_STDERR_SUMMARY_KEYS: &[&str] = &[
        "status",
        "expected_blobs",
        "scanned_blobs",
        "missing_blobs",
        "deletions",
        "renames",
        "gitlinks",
        "suppressed_required",
        "rejected_head_suppressions",
        "findings",
    ];
    const FORBIDDEN_ITEM_FIELDS: &[&str] = &[
        "kind",
        "requires_blob_scan",
        "suppressed_at_base",
        "required_for_coverage",
    ];

    let text = outcome.render_text();
    let structured = outcome.render_structured();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    outcome
        .emit_streams(&mut stdout, &mut stderr)
        .expect("emit both streams");
    let stdout_str = String::from_utf8(stdout).expect("utf-8 stdout");
    let stderr_str = String::from_utf8(stderr).expect("utf-8 stderr");

    assert_eq!(stdout_str.trim_end(), structured);

    for forbidden in FORBIDDEN_ITEM_FIELDS {
        assert!(
            !text.contains(forbidden),
            "forbidden field `{forbidden}` in text"
        );
        assert!(
            !structured.contains(forbidden),
            "forbidden field `{forbidden}` in JSON"
        );
        assert!(
            !stdout_str.contains(forbidden),
            "forbidden field `{forbidden}` in stdout"
        );
        assert!(
            !stderr_str.contains(forbidden),
            "forbidden field `{forbidden}` in stderr"
        );
    }

    // Verify exact allowlist of text lines and fields.
    for line in text.lines() {
        let (key, rest) = line.split_once(": ").expect("key: value text line");
        match key {
            "status" => assert!(matches!(rest, "complete" | "incomplete")),
            k if ALLOWED_TEXT_COUNT_KEYS.contains(&k) => {
                assert!(rest.parse::<usize>().is_ok(), "non-numeric count `{line}`");
            }
            "item" => {
                let mut seen_path = false;
                for token in rest.split_whitespace() {
                    let (field, val) = token.split_once('=').expect("item key=value");
                    match field {
                        "path" => {
                            assert!(is_sha256_ref(val));
                            seen_path = true;
                        }
                        "previous_path" => assert!(is_sha256_ref(val)),
                        other => panic!("disallowed item field `{other}`"),
                    }
                }
                assert!(seen_path, "item missing redacted path");
            }
            "finding" => {
                let (field, val) = rest.split_once('=').expect("finding key=value");
                assert_eq!(field, "path");
                assert!(is_sha256_ref(val));
            }
            "error" => assert_allowed_error_tokens(rest),
            other => panic!("disallowed text line key `{other}`"),
        }
    }

    // Verify exact allowlist of JSON keys.
    let bytes = structured.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if end + 1 < bytes.len() && bytes[end + 1] == b':' {
                let key = &structured[start..end];
                assert!(
                    ALLOWED_JSON_KEYS.contains(&key),
                    "disallowed JSON key `{key}`"
                );
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }

    // Verify exact allowlist of stderr lines and fields.
    let mut stderr_lines = stderr_str.lines();
    let summary = stderr_lines.next().expect("stderr summary line");
    let summary_body = summary
        .strip_prefix("ci-events: ")
        .expect("ci-events stderr prefix");
    for token in summary_body.split_whitespace() {
        let (k, v) = token.split_once('=').expect("stderr key=value");
        assert!(
            ALLOWED_STDERR_SUMMARY_KEYS.contains(&k),
            "disallowed stderr summary key `{k}`"
        );
        if k == "status" {
            assert!(matches!(v, "complete" | "incomplete"));
        } else {
            assert!(v.parse::<usize>().is_ok(), "non-numeric stderr count `{v}`");
        }
    }
    for err_line in stderr_lines {
        let rest = err_line
            .strip_prefix("ci-events: error ")
            .expect("ci-events error prefix");
        assert_allowed_error_tokens(rest);
    }
}

fn assert_rendered_outputs_exclude_tokens(outcome: &EventOutcome, forbidden: &[&str]) {
    assert_rendered_outputs_follow_allowlist(outcome);
    let text = outcome.render_text();
    let structured = outcome.render_structured();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    outcome
        .emit_streams(&mut stdout, &mut stderr)
        .expect("emit both streams");
    let stdout_str = String::from_utf8(stdout).expect("utf-8 stdout");
    let stderr_str = String::from_utf8(stderr).expect("utf-8 stderr");

    for token in forbidden {
        assert!(!text.contains(token), "forbidden token leaked into text");
        assert!(
            !structured.contains(token),
            "forbidden token leaked into structured output"
        );
        assert!(
            !stdout_str.contains(token),
            "forbidden token leaked into stdout"
        );
        assert!(
            !stderr_str.contains(token),
            "forbidden token leaked into stderr"
        );
    }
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

    let policy = pinned_policy(&base, |p| p);
    let inventory = verified_inventory_from_git(&parent, &base, &head, &policy);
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

    let policy = pinned_policy(&base, |p| p);
    let inventory = verified_inventory_from_git(&repo, &base, &head, &policy);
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

    let policy = pinned_policy(&base, |p| p);
    let inventory = verified_inventory_from_git(&parent, &base, &head, &policy);
    let classifier = GitCommandClassifier::new(parent.path());
    let validator = EventValidator::new();

    // Complete mixed run (with a sanitized finding whose RuleId itself carries the synthetic marker).
    let rule = RuleId::parse(SYNTHETIC_MARKER).unwrap();
    let complete_evidence = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(
            ScannedBlob::new(&renamed_new, renamed_oid.clone()).with_finding(
                SanitizedFinding::new(
                    &renamed_new,
                    renamed_oid.clone(),
                    rule.clone(),
                    head.clone(),
                    1,
                ),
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
    assert_rendered_outputs_exclude_tokens(
        &complete_outcome,
        &[
            base.as_str(),
            head.as_str(),
            renamed_oid.as_str(),
            app_oid.as_str(),
            sub_v2.as_str(),
        ],
    );

    // Incomplete mixed run: omit renamed blob AND attempt a head-only suppression on it.
    let incomplete_evidence = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new("src/app.rs", app_oid.clone()))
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
    assert_rendered_outputs_exclude_tokens(
        &incomplete_outcome,
        &[
            base.as_str(),
            head.as_str(),
            renamed_oid.as_str(),
            app_oid.as_str(),
            sub_v2.as_str(),
        ],
    );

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
    let policy = pinned_policy(&base, |p| {
        p.with_required_path(&required_path)
            .with_base_suppression(&required_path, None)
            .with_base_suppression(&optional_path, None)
    });
    let inventory = verified_inventory_from_git(&repo, &base, &head, &policy);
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

#[test]
fn copied_policy_identity_cannot_add_suppressions_or_omit_blobs_and_findings_must_bind() {
    let repo = GitFixture::new("policy-and-finding-binding");
    repo.write("src/a.rs", "pub fn a() -> u32 { 1 }\n");
    repo.write("src/b.rs", "pub fn b() -> u32 { 1 }\n");
    let base = repo.commit("chore: base");

    repo.write("src/a.rs", "pub fn a() -> u32 { 2 }\n");
    repo.write("src/b.rs", "pub fn b() -> u32 { 2 }\n");
    let head = repo.commit("feat: modify a and b");

    let oid_a = repo.blob_oid(&head, "src/a.rs");
    let oid_b = repo.blob_oid(&head, "src/b.rs");
    let rule = RuleId::parse(SYNTHETIC_MARKER).unwrap();

    // Base policy suppresses only `src/b.rs` (not `src/a.rs`).
    let trusted_policy = pinned_policy(&base, |p| p.with_base_suppression("src/b.rs", None));
    let inventory = verified_inventory_from_git(&repo, &base, &head, &trusted_policy);
    let classifier = GitCommandClassifier::new(repo.path());
    let validator = EventValidator::new();

    // Valid control: `src/a.rs` is scanned with a properly bound finding.
    let valid_evidence = ScanEvidence::new(base.clone(), head.clone()).with_scanned_blob(
        ScannedBlob::new("src/a.rs", oid_a.clone()).with_finding(SanitizedFinding::new(
            "src/a.rs",
            oid_a.clone(),
            rule.clone(),
            head.clone(),
            1,
        )),
    );
    let before = validator
        .validate(&inventory, &trusted_policy, &valid_evidence, &classifier)
        .complete()
        .expect("valid base-pinned policy and bound finding must pass")
        .clone();
    assert_eq!(before.counts().findings(), 1);
    assert_marker_absent_everywhere(
        &validator.validate(&inventory, &trusted_policy, &valid_evidence, &classifier),
        SYNTHETIC_MARKER,
    );

    // Regression 1: copying `inventory.policy()` to add a new suppression for `src/a.rs` (attempting
    // to authorize omitting `src/a.rs`) MUST fail closed with PolicyContentMismatch.
    let forged_policy = EventPolicy::new(inventory.policy().clone())
        .with_base_suppression("src/b.rs", None)
        .with_base_suppression("src/a.rs", None);
    let forged_outcome = validator.validate(
        &inventory,
        &forged_policy,
        &ScanEvidence::new(base.clone(), head.clone()),
        &classifier,
    );
    let forged_report = forged_outcome
        .incomplete()
        .expect("copied identity with added suppression must fail closed");
    assert!(
        forged_report
            .reasons()
            .contains(&EventIncompleteReason::PolicyContentMismatch)
    );
    assert_marker_absent_everywhere(&forged_outcome, SYNTHETIC_MARKER);

    // Regression 2: inventory policy without a snapshot digest MUST fail closed.
    let oracle = GitCommandOracle::new(repo.path());
    let local_files = oracle.local_files(&base, &head).unwrap();
    let local_commits = oracle.local_commits(&base, &head).unwrap();
    let undigested_id = ProtectedPolicyIdentity::new("refs/heads/main", base.clone()).unwrap();
    let undigested_scope = PullRequestScope::new(
        base.clone(),
        head.clone(),
        local_files.files().len(),
        local_commits.commits().len(),
        undigested_id.clone(),
    )
    .unwrap();
    let adapter = LocalMirrorAdapter {
        files: local_files.into_files(),
        commits: local_commits.into_commits(),
    };
    let undigested_inv = Reconciler::new()
        .reconcile_with_local_git(&undigested_scope, &adapter, &oracle)
        .verified()
        .unwrap()
        .clone();
    let undigested_outcome = validator.validate(
        &undigested_inv,
        &EventPolicy::new(undigested_id),
        &valid_evidence,
        &classifier,
    );
    assert!(
        undigested_outcome
            .incomplete()
            .expect("policy without base snapshot digest must fail closed")
            .reasons()
            .contains(&EventIncompleteReason::PolicyDigestMissing)
    );

    // Regression 3a: finding attached to `src/a.rs` claiming suppressed path `src/b.rs` MUST fail.
    let wrong_path_finding = ScanEvidence::new(base.clone(), head.clone()).with_scanned_blob(
        ScannedBlob::new("src/a.rs", oid_a.clone()).with_finding(SanitizedFinding::new(
            "src/b.rs",
            oid_a.clone(),
            rule.clone(),
            head.clone(),
            1,
        )),
    );
    let wrong_path_outcome = validator.validate(
        &inventory,
        &trusted_policy,
        &wrong_path_finding,
        &classifier,
    );
    assert!(
        wrong_path_outcome
            .incomplete()
            .expect("finding with mismatched path must fail closed")
            .reasons()
            .contains(&EventIncompleteReason::FindingBindingMismatch {
                path_hash: RedactedPath::from_path("src/a.rs"),
            })
    );
    assert_marker_absent_everywhere(&wrong_path_outcome, SYNTHETIC_MARKER);

    // Regression 3b: finding attached to `src/a.rs` claiming wrong blob OID MUST fail.
    let wrong_oid_finding = ScanEvidence::new(base.clone(), head.clone()).with_scanned_blob(
        ScannedBlob::new("src/a.rs", oid_a.clone()).with_finding(SanitizedFinding::new(
            "src/a.rs",
            oid_b,
            rule.clone(),
            head.clone(),
            1,
        )),
    );
    let wrong_oid_outcome =
        validator.validate(&inventory, &trusted_policy, &wrong_oid_finding, &classifier);
    assert!(
        wrong_oid_outcome
            .incomplete()
            .expect("finding with mismatched blob oid must fail closed")
            .reasons()
            .contains(&EventIncompleteReason::FindingBindingMismatch {
                path_hash: RedactedPath::from_path("src/a.rs"),
            })
    );

    // Regression 3c: finding claiming a commit outside the verified inventory MUST fail.
    let outside_commit = Revision::parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let wrong_commit_finding = ScanEvidence::new(base, head).with_scanned_blob(
        ScannedBlob::new("src/a.rs", oid_a.clone()).with_finding(SanitizedFinding::new(
            "src/a.rs",
            oid_a,
            rule,
            outside_commit,
            1,
        )),
    );
    let wrong_commit_outcome = validator.validate(
        &inventory,
        &trusted_policy,
        &wrong_commit_finding,
        &classifier,
    );
    assert!(
        wrong_commit_outcome
            .incomplete()
            .expect("finding with commit outside inventory must fail closed")
            .reasons()
            .contains(&EventIncompleteReason::FindingBindingMismatch {
                path_hash: RedactedPath::from_path("src/a.rs"),
            })
    );

    // Repeat control after all failures.
    let after_outcome =
        validator.validate(&inventory, &trusted_policy, &valid_evidence, &classifier);
    let after = after_outcome
        .complete()
        .expect("repeated control must pass");
    assert_eq!(after, &before);
}

#[test]
fn git_local_url_normalizes_unix_and_windows_extended_paths() {
    assert_eq!(
        format_git_local_url("/tmp/ruvek/sub"),
        "file:///tmp/ruvek/sub"
    );
    assert_eq!(
        format_git_local_url(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\sub"),
        "file:///C:/Users/runneradmin/AppData/Local/Temp/sub"
    );
    assert_eq!(format_git_local_url(r"C:\Temp\sub"), "file:///C:/Temp/sub");
}

#[test]
fn optional_suppressed_blob_still_validates_supplied_oid_and_finding_binding() {
    let repo = GitFixture::new("optional-suppressed-evidence");
    repo.write("src/a.rs", "pub fn a() -> u32 { 1 }\n");
    repo.write("src/opt.rs", "pub fn opt() -> u32 { 1 }\n");
    let base = repo.commit("chore: base");

    repo.write("src/a.rs", "pub fn a() -> u32 { 2 }\n");
    repo.write("src/opt.rs", "pub fn opt() -> u32 { 2 }\n");
    let head = repo.commit("feat: update a and opt");

    let oid_a = repo.blob_oid(&head, "src/a.rs");
    let oid_opt = repo.blob_oid(&head, "src/opt.rs");
    let wrong_oid = BlobOid::parse(&"9".repeat(40)).unwrap();
    let rule = RuleId::parse("optional-check").unwrap();

    // Base policy suppresses `src/opt.rs` (non-required).
    let policy = pinned_policy(&base, |p| p.with_base_suppression("src/opt.rs", None));
    let inventory = verified_inventory_from_git(&repo, &base, &head, &policy);
    let classifier = GitCommandClassifier::new(repo.path());
    let validator = EventValidator::new();

    // Positive control: supplying matching evidence for `src/opt.rs` passes cleanly.
    let valid_with_opt = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new("src/a.rs", oid_a.clone()))
        .with_scanned_blob(
            ScannedBlob::new("src/opt.rs", oid_opt.clone()).with_finding(SanitizedFinding::new(
                "src/opt.rs",
                oid_opt.clone(),
                rule.clone(),
                head.clone(),
                1,
            )),
        );
    let before = validator
        .validate(&inventory, &policy, &valid_with_opt, &classifier)
        .complete()
        .expect("matching optional suppressed blob evidence must pass")
        .clone();
    assert_eq!(before.counts().regular_blobs_expected(), 1);
    assert_eq!(before.counts().regular_blobs_scanned(), 1);
    assert_eq!(before.counts().findings(), 0);

    // Negative 1: supplied evidence for optional suppressed file with wrong OID MUST fail closed.
    let bad_oid_opt = ScanEvidence::new(base.clone(), head.clone())
        .with_scanned_blob(ScannedBlob::new("src/a.rs", oid_a.clone()))
        .with_scanned_blob(ScannedBlob::new("src/opt.rs", wrong_oid.clone()));
    let bad_oid_outcome = validator.validate(&inventory, &policy, &bad_oid_opt, &classifier);
    let bad_oid_report = bad_oid_outcome
        .incomplete()
        .expect("wrong OID on optional suppressed file must fail closed");
    assert!(
        bad_oid_report
            .reasons()
            .contains(&EventIncompleteReason::BlobOidMismatch {
                path_hash: RedactedPath::from_path("src/opt.rs"),
                expected_oid: oid_opt.clone(),
                scanned_oid: wrong_oid.clone(),
            })
    );
    assert_rendered_outputs_exclude_tokens(
        &bad_oid_outcome,
        &[
            base.as_str(),
            head.as_str(),
            oid_opt.as_str(),
            wrong_oid.as_str(),
        ],
    );

    // Negative 2: supplied evidence for optional suppressed file carrying a finding for another path
    // MUST fail closed with FindingBindingMismatch.
    let bad_finding_opt = ScanEvidence::new(base, head.clone())
        .with_scanned_blob(ScannedBlob::new("src/a.rs", oid_a))
        .with_scanned_blob(
            ScannedBlob::new("src/opt.rs", oid_opt.clone())
                .with_finding(SanitizedFinding::new("src/a.rs", oid_opt, rule, head, 1)),
        );
    let bad_finding_outcome =
        validator.validate(&inventory, &policy, &bad_finding_opt, &classifier);
    assert!(
        bad_finding_outcome
            .incomplete()
            .expect("mismatched finding path on optional suppressed file must fail closed")
            .reasons()
            .contains(&EventIncompleteReason::FindingBindingMismatch {
                path_hash: RedactedPath::from_path("src/opt.rs"),
            })
    );

    // Repeat positive control after failures.
    let after_outcome = validator.validate(&inventory, &policy, &valid_with_opt, &classifier);
    let after = after_outcome
        .complete()
        .expect("repeated control must pass");
    assert_eq!(after, &before);
}
