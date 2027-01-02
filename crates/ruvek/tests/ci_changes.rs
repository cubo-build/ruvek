// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Focused regressions for `ruvek::ci::changes` (`cubo-build/ruvek#9`).

#![cfg(feature = "ci")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::ci::changes::{
    AdapterError, CommitRecord, Cursor, FileChange, FileChangeKind, GitCommandOracle,
    IncompleteReason, InventoryAdapter, InventoryKind, Page, ProtectedPolicyIdentity,
    PullRequestScope, ReconcileLimits, Reconciler, Revision,
};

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
                "ruvek-ci-changes-{prefix}-{}-{id}",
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

struct StubAdapter {
    file_pages: BTreeMap<Option<String>, Result<Page<FileChange>, AdapterError>>,
    commit_pages: BTreeMap<Option<String>, Result<Page<CommitRecord>, AdapterError>>,
    file_calls: AtomicUsize,
    commit_calls: AtomicUsize,
}

impl StubAdapter {
    fn new() -> Self {
        Self {
            file_pages: BTreeMap::new(),
            commit_pages: BTreeMap::new(),
            file_calls: AtomicUsize::new(0),
            commit_calls: AtomicUsize::new(0),
        }
    }

    fn with_file_page(
        mut self,
        cursor: Option<&str>,
        page: Result<Page<FileChange>, AdapterError>,
    ) -> Self {
        self.file_pages.insert(cursor.map(ToOwned::to_owned), page);
        self
    }

    fn with_commit_page(
        mut self,
        cursor: Option<&str>,
        page: Result<Page<CommitRecord>, AdapterError>,
    ) -> Self {
        self.commit_pages
            .insert(cursor.map(ToOwned::to_owned), page);
        self
    }

    fn file_calls(&self) -> usize {
        self.file_calls.load(Ordering::Relaxed)
    }

    fn commit_calls(&self) -> usize {
        self.commit_calls.load(Ordering::Relaxed)
    }
}

impl InventoryAdapter for StubAdapter {
    fn fetch_files_page(
        &self,
        _scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<FileChange>, AdapterError> {
        self.file_calls.fetch_add(1, Ordering::Relaxed);
        let key = cursor.map(|token| token.as_str().to_owned());
        self.file_pages.get(&key).cloned().unwrap_or_else(|| {
            Err(AdapterError::unavailable(format!(
                "unexpected file cursor {key:?}"
            )))
        })
    }

    fn fetch_commits_page(
        &self,
        _scope: &PullRequestScope,
        cursor: Option<&Cursor>,
    ) -> Result<Page<CommitRecord>, AdapterError> {
        self.commit_calls.fetch_add(1, Ordering::Relaxed);
        let key = cursor.map(|token| token.as_str().to_owned());
        self.commit_pages.get(&key).cloned().unwrap_or_else(|| {
            Err(AdapterError::unavailable(format!(
                "unexpected commit cursor {key:?}"
            )))
        })
    }
}

struct RenameDeletionEvent {
    repo: GitFixture,
    base: Revision,
    head: Revision,
    commits: Vec<Revision>,
    policy: ProtectedPolicyIdentity,
}

impl RenameDeletionEvent {
    fn build(name: &str) -> Self {
        let repo = GitFixture::new(name);
        repo.write(
            "src/legacy.rs",
            "pub fn stable_helper(value: usize) -> usize {\n    value + 1\n}\n",
        );
        repo.write("src/obsolete.rs", "pub fn to_be_removed() {}\n");
        repo.write("src/lib.rs", "pub mod legacy;\npub mod obsolete;\n");
        let base = repo.commit("chore: base");

        repo.rename("src/legacy.rs", "src/renamed.rs");
        repo.remove("src/obsolete.rs");
        let c1 = repo.commit("refactor: rename legacy module and drop obsolete");

        repo.write("src/lib.rs", "pub mod added;\npub mod renamed;\n");
        repo.write("src/added.rs", "pub fn fresh() -> usize { 42 }\n");
        let c2 = repo.commit("feat: add fresh module");

        let policy = ProtectedPolicyIdentity::new("refs/heads/main", base.clone())
            .unwrap()
            .with_digest("sha256:base-policy-identity")
            .unwrap();

        Self {
            repo,
            base,
            head: c2.clone(),
            commits: vec![c1, c2],
            policy,
        }
    }

    fn scope(&self) -> PullRequestScope {
        PullRequestScope::new(
            self.base.clone(),
            self.head.clone(),
            4,
            2,
            self.policy.clone(),
        )
        .unwrap()
    }

    fn complete_two_page_adapter(&self) -> StubAdapter {
        StubAdapter::new()
            .with_file_page(
                None,
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
                        FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap(),
                    ],
                )
                .with_declared_total(4)
                .with_next_cursor(Cursor::new("files-page-2").unwrap())),
            )
            .with_file_page(
                Some("files-page-2"),
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        FileChange::new("src/obsolete.rs", FileChangeKind::Removed).unwrap(),
                        FileChange::renamed("src/legacy.rs", "src/renamed.rs").unwrap(),
                    ],
                )
                .with_declared_total(4)),
            )
            .with_commit_page(
                None,
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        CommitRecord::new(self.commits[0].clone())
                            .with_subject("refactor: rename legacy module and drop obsolete"),
                    ],
                )
                .with_declared_total(2)
                .with_next_cursor(Cursor::new("commits-page-2").unwrap())),
            )
            .with_commit_page(
                Some("commits-page-2"),
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        CommitRecord::new(self.commits[1].clone())
                            .with_subject("feat: add fresh module"),
                    ],
                )
                .with_declared_total(2)),
            )
    }

    fn adapter_dropping_final_file_page(&self) -> StubAdapter {
        StubAdapter::new()
            .with_file_page(
                None,
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
                        FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap(),
                    ],
                )
                .with_declared_total(4)),
            )
            .with_commit_page(
                None,
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![CommitRecord::new(self.commits[0].clone())],
                )
                .with_declared_total(2)
                .with_next_cursor(Cursor::new("commits-page-2").unwrap())),
            )
            .with_commit_page(
                Some("commits-page-2"),
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![CommitRecord::new(self.commits[1].clone())],
                )
                .with_declared_total(2)),
            )
    }

    fn adapter_dropping_final_commit_page(&self) -> StubAdapter {
        StubAdapter::new()
            .with_file_page(
                None,
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
                        FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap(),
                    ],
                )
                .with_declared_total(4)
                .with_next_cursor(Cursor::new("files-page-2").unwrap())),
            )
            .with_file_page(
                Some("files-page-2"),
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![
                        FileChange::new("src/obsolete.rs", FileChangeKind::Removed).unwrap(),
                        FileChange::renamed("src/legacy.rs", "src/renamed.rs").unwrap(),
                    ],
                )
                .with_declared_total(4)),
            )
            .with_commit_page(
                None,
                Ok(Page::new(
                    self.base.clone(),
                    self.head.clone(),
                    vec![CommitRecord::new(self.commits[0].clone())],
                )
                .with_declared_total(2)),
            )
    }
}

#[test]
fn control_multi_page_rename_and_deletion_reconciles_both_sets_and_local_git() {
    let event = RenameDeletionEvent::build("control");
    let scope = event.scope();
    let adapter = event.complete_two_page_adapter();
    let oracle = GitCommandOracle::new(event.repo.path());
    let reconciler = Reconciler::new();

    let decision = reconciler.reconcile_with_local_git(&scope, &adapter, &oracle);
    assert!(!decision.should_skip_content_decisions());

    let verified = decision.verified().expect("complete reconciled inventory");
    assert_eq!(verified.base(), &event.base);
    assert_eq!(verified.head(), &event.head);
    assert_eq!(verified.policy(), &event.policy);
    assert_eq!(verified.files().pages_fetched(), 2);
    assert_eq!(verified.files().declared_total(), 4);
    assert!(verified.files().verified_with_local_git());
    assert_eq!(verified.files().files().len(), 4);
    assert!(
        verified
            .files()
            .files()
            .contains(&FileChange::renamed("src/legacy.rs", "src/renamed.rs").unwrap())
    );
    assert!(
        verified
            .files()
            .files()
            .contains(&FileChange::new("src/obsolete.rs", FileChangeKind::Removed).unwrap())
    );

    assert_eq!(verified.commits().pages_fetched(), 2);
    assert_eq!(verified.commits().declared_total(), 2);
    assert!(verified.commits().verified_with_local_git());
    let commit_revs: Vec<Revision> = verified
        .commits()
        .commits()
        .iter()
        .map(|commit| commit.revision().clone())
        .collect();
    assert_eq!(commit_revs, event.commits);
}

#[test]
fn replay_two_page_event_dropping_file_then_commit_page_and_repeat_control() {
    let event = RenameDeletionEvent::build("replay");
    let scope = event.scope();
    let oracle = GitCommandOracle::new(event.repo.path());
    let reconciler = Reconciler::new();

    // Initial control before failures.
    let before =
        reconciler.reconcile_with_local_git(&scope, &event.complete_two_page_adapter(), &oracle);
    let before_verified = before
        .verified()
        .expect("initial control must pass")
        .clone();

    // Replay 1: remove only the final file page.
    let dropped_files = reconciler.reconcile_with_local_git(
        &scope,
        &event.adapter_dropping_final_file_page(),
        &oracle,
    );
    assert!(dropped_files.should_skip_content_decisions());
    let file_report = dropped_files
        .incomplete()
        .expect("dropped file page must not produce a clean decision");
    assert_eq!(file_report.incomplete_kinds(), vec![InventoryKind::Files]);
    assert!(file_report.skip_content_decisions());
    assert!(file_report.commits_complete().is_some());
    assert_eq!(file_report.policy(), &event.policy);
    let file_diag = file_report.files_incomplete().unwrap();
    assert_eq!(file_diag.observed_unique(), 2);
    assert_eq!(file_diag.declared_total(), 4);
    assert_eq!(file_diag.missing_count(), 2);
    assert!(
        file_diag
            .reasons()
            .contains(&IncompleteReason::CountMismatch {
                observed_unique: 2,
                declared_total: 4,
                missing_count: 2,
            })
    );

    // Replay 2: remove only the final commit page.
    let dropped_commits = reconciler.reconcile_with_local_git(
        &scope,
        &event.adapter_dropping_final_commit_page(),
        &oracle,
    );
    assert!(dropped_commits.should_skip_content_decisions());
    let commit_report = dropped_commits
        .incomplete()
        .expect("dropped commit page must not produce a clean decision");
    assert_eq!(
        commit_report.incomplete_kinds(),
        vec![InventoryKind::Commits]
    );
    assert!(commit_report.skip_content_decisions());
    assert!(commit_report.files_complete().is_some());
    assert_eq!(commit_report.policy(), &event.policy);
    let commit_diag = commit_report.commits_incomplete().unwrap();
    assert_eq!(commit_diag.observed_unique(), 1);
    assert_eq!(commit_diag.declared_total(), 2);
    assert_eq!(commit_diag.missing_count(), 1);
    assert!(
        commit_diag
            .reasons()
            .contains(&IncompleteReason::CountMismatch {
                observed_unique: 1,
                declared_total: 2,
                missing_count: 1,
            })
    );
    assert!(
        commit_diag
            .reasons()
            .contains(&IncompleteReason::HeadCommitMissing {
                expected_head: event.head.clone(),
            })
    );

    // Repeat control after failures to detect any leaked state.
    let after =
        reconciler.reconcile_with_local_git(&scope, &event.complete_two_page_adapter(), &oracle);
    let after_verified = after
        .verified()
        .expect("repeated control after failures must pass");
    assert_eq!(after_verified, &before_verified);
}

#[test]
fn regression_changed_head_stops_immediately_and_preserves_missing_coverage() {
    let event = RenameDeletionEvent::build("changed-head");
    let scope = event.scope();
    let force_pushed_head = Revision::parse("ffffffffffffffffffffffffffffffffffffffff").unwrap();

    let adapter = StubAdapter::new()
        .with_file_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![FileChange::new("src/added.rs", FileChangeKind::Added).unwrap()],
            )
            .with_next_cursor(Cursor::new("f-2").unwrap())),
        )
        .with_file_page(
            Some("f-2"),
            Ok(Page::new(
                event.base.clone(),
                force_pushed_head.clone(),
                vec![FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap()],
            )
            .with_next_cursor(Cursor::new("f-3").unwrap())),
        )
        .with_commit_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![
                    CommitRecord::new(event.commits[0].clone()),
                    CommitRecord::new(event.commits[1].clone()),
                ],
            )),
        );

    let decision = Reconciler::new().reconcile(&scope, &adapter);
    assert_eq!(
        adapter.file_calls(),
        2,
        "must not fetch page 3 after head change"
    );
    let report = decision
        .incomplete()
        .expect("changed head must fail closed");
    assert_eq!(report.incomplete_kinds(), vec![InventoryKind::Files]);
    let diag = report.files_incomplete().unwrap();
    assert_eq!(diag.observed_unique(), 1);
    assert_eq!(diag.declared_total(), 4);
    assert_eq!(diag.missing_count(), 3);
    assert!(diag.reasons().contains(&IncompleteReason::RevisionChanged {
        expected_base: event.base.clone(),
        expected_head: event.head.clone(),
        observed_base: event.base.clone(),
        observed_head: force_pushed_head,
    }));
}

#[test]
fn regression_repeated_cursor_and_page_limit_bound_pagination() {
    let event = RenameDeletionEvent::build("repeated-cursor");
    let scope = event.scope();

    // Self-repeating cursor on files; cycling cursor on commits.
    let adapter = StubAdapter::new()
        .with_file_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![FileChange::new("src/added.rs", FileChangeKind::Added).unwrap()],
            )
            .with_next_cursor(Cursor::new("loop-a").unwrap())),
        )
        .with_file_page(
            Some("loop-a"),
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap()],
            )
            .with_next_cursor(Cursor::new("loop-a").unwrap())),
        )
        .with_commit_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![CommitRecord::new(event.commits[0].clone())],
            )
            .with_next_cursor(Cursor::new("c-1").unwrap())),
        )
        .with_commit_page(
            Some("c-1"),
            Ok(Page::new(event.base.clone(), event.head.clone(), vec![])
                .with_next_cursor(Cursor::new("c-2").unwrap())),
        )
        .with_commit_page(
            Some("c-2"),
            Ok(Page::new(event.base.clone(), event.head.clone(), vec![])
                .with_next_cursor(Cursor::new("c-1").unwrap())),
        );

    let decision = Reconciler::new().reconcile(&scope, &adapter);
    assert_eq!(adapter.file_calls(), 2);
    assert_eq!(adapter.commit_calls(), 3);

    let report = decision
        .incomplete()
        .expect("repeated cursors must fail closed");
    assert_eq!(
        report.incomplete_kinds(),
        vec![InventoryKind::Files, InventoryKind::Commits]
    );

    let file_diag = report.files_incomplete().unwrap();
    assert_eq!(file_diag.observed_unique(), 2);
    assert_eq!(file_diag.missing_count(), 2);
    assert!(
        file_diag
            .reasons()
            .contains(&IncompleteReason::RepeatedCursor {
                cursor: "loop-a".to_owned(),
                page_index: 2,
            })
    );

    let commit_diag = report.commits_incomplete().unwrap();
    assert_eq!(commit_diag.observed_unique(), 1);
    assert_eq!(commit_diag.missing_count(), 1);
    assert!(
        commit_diag
            .reasons()
            .contains(&IncompleteReason::RepeatedCursor {
                cursor: "c-1".to_owned(),
                page_index: 3,
            })
    );

    // Distinct cursors exceeding max_pages are also bounded.
    let bounded_reconciler = Reconciler::with_limits(ReconcileLimits::new().with_max_pages(2));
    let long_chain = StubAdapter::new()
        .with_file_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![FileChange::new("src/added.rs", FileChangeKind::Added).unwrap()],
            )
            .with_next_cursor(Cursor::new("p2").unwrap())),
        )
        .with_file_page(
            Some("p2"),
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap()],
            )
            .with_next_cursor(Cursor::new("p3").unwrap())),
        )
        .with_commit_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![
                    CommitRecord::new(event.commits[0].clone()),
                    CommitRecord::new(event.commits[1].clone()),
                ],
            )),
        );

    let bounded_decision = bounded_reconciler.reconcile(&scope, &long_chain);
    assert_eq!(long_chain.file_calls(), 2);
    let bounded_report = bounded_decision.incomplete().unwrap();
    assert!(
        bounded_report
            .files_incomplete()
            .unwrap()
            .reasons()
            .contains(&IncompleteReason::PageLimitExceeded { max_pages: 2 })
    );
}

#[test]
fn regression_service_cap_requests_local_comparison_or_reconciles_locally() {
    let event = RenameDeletionEvent::build("service-cap");
    let scope = event.scope();
    let oracle = GitCommandOracle::new(event.repo.path());

    // Simulate a 2-file and 1-commit remote API cap.
    let capped_reconciler = Reconciler::with_limits(
        ReconcileLimits::new()
            .with_file_service_cap(Some(2))
            .with_commit_service_cap(Some(1)),
    );

    let capped_adapter = StubAdapter::new()
        .with_file_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![
                    FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
                    FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap(),
                ],
            )
            .with_declared_total(4)
            .with_truncated(true)),
        )
        .with_commit_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![CommitRecord::new(event.commits[0].clone())],
            )
            .with_declared_total(2)
            .with_next_cursor(Cursor::new("c-2").unwrap())),
        )
        .with_commit_page(
            Some("c-2"),
            Err(AdapterError::service_cap_reached(
                1,
                "commit endpoint capped at 1",
            )),
        );

    // Without local Git: stops incomplete and requests a complete local comparison.
    let without_git = capped_reconciler.reconcile(&scope, &capped_adapter);
    let report = without_git
        .incomplete()
        .expect("service cap without local Git must stop incomplete");
    assert!(report.requires_local_comparison());
    assert_eq!(
        report.incomplete_kinds(),
        vec![InventoryKind::Files, InventoryKind::Commits]
    );
    assert_eq!(report.files_incomplete().unwrap().missing_count(), 2);
    assert_eq!(report.commits_incomplete().unwrap().missing_count(), 1);
    assert!(
        report
            .commits_incomplete()
            .unwrap()
            .reasons()
            .iter()
            .any(|reason| matches!(
                reason,
                IncompleteReason::ServiceCapReached {
                    observed_unique: 1,
                    cap: 1,
                    declared_total: Some(2),
                }
            ))
    );

    // With local Git: completes the truncated comparison and reconciles both sets.
    let with_git = capped_reconciler.reconcile_with_local_git(&scope, &capped_adapter, &oracle);
    let verified = with_git
        .verified()
        .expect("local Git fallback must reconcile capped inventories");
    assert!(verified.files().verified_with_local_git());
    assert!(verified.commits().verified_with_local_git());
    assert_eq!(verified.files().files().len(), 4);
    assert_eq!(verified.commits().commits().len(), 2);
    assert_eq!(verified.policy(), &event.policy);
}

#[test]
fn duplicate_items_across_pages_cannot_inflate_unique_count() {
    let event = RenameDeletionEvent::build("duplicates");
    let scope = event.scope();

    let adapter = StubAdapter::new()
        .with_file_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![
                    FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
                    FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap(),
                ],
            )
            .with_next_cursor(Cursor::new("p2").unwrap())),
        )
        .with_file_page(
            Some("p2"),
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![
                    // Repeated items instead of the 2 remaining files.
                    FileChange::new("src/added.rs", FileChangeKind::Added).unwrap(),
                    FileChange::new("src/lib.rs", FileChangeKind::Modified).unwrap(),
                ],
            )),
        )
        .with_commit_page(
            None,
            Ok(Page::new(
                event.base.clone(),
                event.head.clone(),
                vec![
                    CommitRecord::new(event.commits[0].clone()),
                    CommitRecord::new(event.commits[1].clone()),
                ],
            )),
        );

    let decision = Reconciler::new().reconcile(&scope, &adapter);
    let report = decision
        .incomplete()
        .expect("duplicate items must not satisfy declared unique count");
    assert_eq!(report.incomplete_kinds(), vec![InventoryKind::Files]);
    let diag = report.files_incomplete().unwrap();
    assert_eq!(diag.observed_unique(), 2);
    assert_eq!(diag.declared_total(), 4);
    assert_eq!(diag.missing_count(), 2);
}
