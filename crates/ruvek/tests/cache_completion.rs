// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "cache")]

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek::build::process::{
    CancellationToken, DescendantState, IncompleteReason, ProcessPhase, ProcessPolicy,
    TerminationProof, TerminationReason,
};
use ruvek::cache::completion::{
    ArtifactRecord, CommitError, CompletionTracker, ExpectedTarget, HarnessSignal, InvocationId,
    Libtest, LibtestCompletion, LibtestTarget, Receipt, ReceiptStore, RejectionReason, StoreError,
    SupervisorTerminal, TargetEventKind, TargetId, TargetKind, TargetPhase, TestCaseId,
    Verification, run_bound_target,
};

const OBSERVER_LOG_ENV: &str = "RUVEK_COMPLETION_OBSERVER_LOG";
const SENTINEL_FILE_ENV: &str = "RUVEK_COMPLETION_SENTINEL_FILE";
const EARLY_EXIT_TEST_ENV: &str = "RUVEK_COMPLETION_EARLY_EXIT_TEST";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        loop {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "ruvek-completion-{label}-{}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create temp dir '{}': {error}", path.display()),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn inv(id: &str) -> InvocationId {
    InvocationId::new(id).expect("non-empty invocation id")
}

fn target_lib(pkg: &str, name: &str) -> TargetId {
    TargetId::new(pkg, TargetKind::Lib, name)
}

fn target_it(pkg: &str, name: &str) -> TargetId {
    TargetId::new(pkg, TargetKind::IntegrationTest, name)
}

fn artifact_for(target: &TargetId) -> ArtifactRecord {
    ArtifactRecord::new(
        target.clone(),
        Some(PathBuf::from(format!(
            "/target/debug/deps/{}",
            target.name()
        ))),
        false,
        false,
    )
}

fn passing_libtest_signal(
    invocation: &InvocationId,
    target: &TargetId,
    test_names: &[&str],
    final_sentinel_seen: bool,
) -> HarnessSignal {
    let mut parser = Libtest::new(Verification::Corroborate);
    parser.enter_target(LibtestTarget::Test(target.to_string()));
    let count = test_names.len();
    let noun = if count == 1 { "test" } else { "tests" };
    parser.line(&format!("running {count} {noun}"));
    for name in test_names {
        parser.line(&format!("test {name} ... ok"));
    }
    parser.line(&format!(
        "test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    ));
    let (tally, completion) = parser.finish();
    HarnessSignal::from_libtest(
        invocation.clone(),
        target.clone(),
        &tally,
        completion,
        final_sentinel_seen,
        false,
    )
}

fn complete_target(
    tracker: &mut CompletionTracker,
    invocation: &InvocationId,
    target: &TargetId,
    tests: &[&str],
) {
    tracker
        .record_artifact(invocation, artifact_for(target))
        .expect("artifact binds");
    tracker
        .record_supervisor_start(invocation, target)
        .expect("start succeeds");
    tracker
        .record_harness_signal(passing_libtest_signal(invocation, target, tests, true))
        .expect("harness signal succeeds");
    tracker
        .record_supervisor_terminal(
            target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect("supervisor terminal succeeds");
    assert_eq!(tracker.phase(target), Some(TargetPhase::Completed));
}

fn record_observer_event(event: &str) {
    if let Ok(path) = env::var(OBSERVER_LOG_ENV) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open observer log");
        writeln!(file, "{event}").expect("write observer event");
        file.sync_all().expect("sync observer log");
    }
}

fn run_synthetic_fixture_body(name: &str) {
    record_observer_event(&format!("START:{name}"));
    if env::var(EARLY_EXIT_TEST_ENV).ok().as_deref() == Some(name) {
        println!("\ntest result: ok. 1 passed; 0 failed; 0 ignored");
        let _ = io::stdout().flush();
        std::process::exit(0);
    }
    if let Ok(sentinel_path) = env::var(SENTINEL_FILE_ENV) {
        fs::write(sentinel_path, format!("DONE:{name}\n")).expect("write sentinel");
    }
    record_observer_event(&format!("FINISH:{name}"));
}

#[test]
fn synthetic_fixture_alpha() {
    run_synthetic_fixture_body("synthetic_fixture_alpha");
}

#[test]
fn synthetic_fixture_beta() {
    run_synthetic_fixture_body("synthetic_fixture_beta");
}

#[test]
fn control_all_expected_targets_complete_and_fresh_reader_sees_receipt() {
    let dir = TempDir::new("control");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-control-01");
    let lib = target_lib("demo", "demo");
    let it = target_it("demo", "it");

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [
            ExpectedTarget::test(lib.clone()).with_expected_tests(["unit::a"]),
            ExpectedTarget::test(it.clone()).with_expected_tests(["integ::b"]),
        ],
    )
    .expect("tracker initializes");

    complete_target(&mut tracker, &invocation, &lib, &["unit::a"]);
    complete_target(&mut tracker, &invocation, &it, &["integ::b"]);

    let published = tracker.commit(&store).expect("commit succeeds");
    assert_eq!(published.targets().len(), 2);
    assert_eq!(published.summary().executed, 2);
    assert_eq!(published.summary().passed, 2);
    assert_eq!(published.summary().failed, 0);

    let fresh_reader = ReceiptStore::new(dir.path());
    let loaded = fresh_reader
        .read(&invocation)
        .expect("fresh reader decodes receipt")
        .expect("receipt is visible to fresh reader");
    assert_eq!(loaded, published);
    assert_eq!(loaded.targets()[&lib].proof(), TerminationProof::Complete);
    assert_eq!(
        loaded.targets()[&lib].descendant_state(),
        DescendantState::AccountedFor
    );
}

#[test]
fn premature_exit_sentinel_blocks_publication_in_both_orders_and_control_recovers() {
    let dir = TempDir::new("premature-two-orders");
    let store = ReceiptStore::new(dir.path());
    let alpha = target_it("demo", "alpha");
    let beta = target_it("demo", "beta");

    let orders: [(&str, [&TargetId; 2]); 2] = [
        ("inv-order-ab", [&alpha, &beta]),
        ("inv-order-ba", [&beta, &alpha]),
    ];

    for (inv_name, [first, second]) in orders {
        let invocation = inv(inv_name);
        let mut tracker = CompletionTracker::new(
            invocation.clone(),
            [
                ExpectedTarget::test(first.clone()),
                ExpectedTarget::test(second.clone()),
            ],
        )
        .expect("tracker initializes");

        tracker
            .record_artifact(&invocation, artifact_for(first))
            .expect("first artifact binds");
        tracker
            .record_supervisor_start(&invocation, first)
            .expect("first target starts");
        let premature_signal =
            passing_libtest_signal(&invocation, first, &["sentinel::first"], false);
        let err = tracker
            .record_harness_signal(premature_signal)
            .expect_err("missing final sentinel must be rejected");
        assert!(matches!(err, RejectionReason::PrematureExit { .. }));
        assert_eq!(tracker.phase(first), Some(TargetPhase::Rejected));

        tracker
            .record_supervisor_terminal(
                first,
                SupervisorTerminal::clean_exit(invocation.clone(), first.clone(), 0),
            )
            .expect("terminal recorded after rejection does not clear rejection");
        complete_target(&mut tracker, &invocation, second, &["sentinel::second"]);

        let commit_err = tracker
            .commit(&store)
            .expect_err("premature exit must prevent atomic publication");
        let CommitError::Rejected(rejection) = commit_err else {
            panic!("expected completion rejection, got store error");
        };
        assert!(matches!(
            rejection.primary(),
            RejectionReason::PrematureExit { target, .. } if target == first
        ));

        let fresh_reader = ReceiptStore::new(dir.path());
        assert_eq!(
            fresh_reader.read(&invocation).expect("read succeeds"),
            None,
            "failed invocation must not publish any receipt"
        );
    }

    let retry = inv("inv-retry-clean");
    let mut tracker = CompletionTracker::new(
        retry.clone(),
        [
            ExpectedTarget::test(alpha.clone()),
            ExpectedTarget::test(beta.clone()),
        ],
    )
    .expect("retry tracker initializes");
    complete_target(&mut tracker, &retry, &alpha, &["sentinel::first"]);
    complete_target(&mut tracker, &retry, &beta, &["sentinel::second"]);
    let receipt = tracker.commit(&store).expect("clean retry publishes");
    assert_eq!(
        ReceiptStore::new(dir.path())
            .read(&retry)
            .expect("read succeeds"),
        Some(receipt)
    );
}

#[test]
fn forged_success_line_without_individual_results_is_rejected() {
    let invocation = inv("inv-forged-line");
    let target = target_it("demo", "forged");
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact binds");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start succeeds");

    let mut parser = Libtest::new(Verification::Corroborate);
    parser.enter_target(LibtestTarget::Test(target.to_string()));
    parser.line("running 1 test");
    parser.line("test result: ok. 1 passed; 0 failed; 0 ignored");
    let (tally, completion) = parser.finish();
    assert!(matches!(completion, LibtestCompletion::Incomplete(_)));

    let signal = HarnessSignal::from_libtest(
        invocation.clone(),
        target.clone(),
        &tally,
        completion,
        true,
        false,
    );
    let err = tracker
        .record_harness_signal(signal)
        .expect_err("forged summary without results must fail");
    assert!(matches!(err, RejectionReason::IncompleteHarness { .. }));
    let rejection = tracker.finalize().expect_err("finalize must fail");
    assert!(matches!(
        rejection.primary(),
        RejectionReason::IncompleteHarness { .. }
    ));
}

#[test]
fn rejects_reused_test_or_supervisor_results_with_wrong_target_label() {
    let invocation = inv("inv-label-mismatch");
    let alpha = target_it("demo", "alpha");
    let beta = target_it("demo", "beta");

    // 1. Libtest tally parsed under `alpha` cannot be submitted as `beta`.
    let mut parser = Libtest::new(Verification::Corroborate);
    parser.enter_target(LibtestTarget::Test(alpha.to_string()));
    parser.line("running 1 test");
    parser.line("test shared ... ok");
    parser.line("test result: ok. 1 passed; 0 failed; 0 ignored");
    let (alpha_tally, completion) = parser.finish();
    assert_eq!(completion, LibtestCompletion::Complete);

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(beta.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&beta))
        .expect("artifact binds");
    tracker
        .record_supervisor_start(&invocation, &beta)
        .expect("start");
    let reused_signal = HarnessSignal::from_libtest(
        invocation.clone(),
        beta.clone(),
        &alpha_tally,
        completion,
        true,
        false,
    );
    assert_eq!(
        reused_signal.completed_cases(),
        &BTreeSet::from([TestCaseId {
            target: alpha.to_string(),
            name: "shared".to_owned(),
        }])
    );
    let err = tracker
        .record_harness_signal(reused_signal)
        .expect_err("cross-target label reuse must be rejected");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref target,
            ref observed_label,
            ..
        } if target == &beta && observed_label == &alpha.to_string()
    ));

    // 2. SupervisorTerminal bound to `alpha` cannot be submitted for `beta`.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(beta.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&beta))
        .expect("artifact binds");
    tracker
        .record_supervisor_start(&invocation, &beta)
        .expect("start");
    let alpha_terminal = SupervisorTerminal::clean_exit(invocation.clone(), alpha, 0);
    let err = tracker
        .record_supervisor_terminal(&beta, alpha_terminal)
        .expect_err("supervisor terminal bound to another target must be rejected");
    assert!(matches!(err, RejectionReason::TargetLabelMismatch { .. }));

    // 3. SupervisorTerminal bound to a stale invocation cannot be reused.
    let stale = inv("inv-old");
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(beta.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&beta))
        .expect("artifact binds");
    tracker
        .record_supervisor_start(&invocation, &beta)
        .expect("start");
    let stale_terminal = SupervisorTerminal::clean_exit(stale.clone(), beta.clone(), 0);
    let err = tracker
        .record_supervisor_terminal(&beta, stale_terminal)
        .expect_err("supervisor terminal from stale invocation must be rejected");
    assert!(matches!(
        err,
        RejectionReason::StaleInvocation { observed, .. } if observed == stale
    ));
}

#[test]
fn validates_artifact_presence_uniqueness_and_identity() {
    let invocation = inv("inv-artifacts");
    let target = target_it("demo", "art");
    let expected_art = artifact_for(&target);

    // Missing artifact prevents finalization.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_harness_signal(passing_libtest_signal(&invocation, &target, &["a"], true))
        .expect("signal");
    tracker
        .record_supervisor_terminal(
            &target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect("terminal");
    let rejection = tracker
        .finalize()
        .expect_err("missing required artifact must fail");
    assert!(matches!(
        rejection.primary(),
        RejectionReason::MissingArtifact { target: t } if t == &target
    ));

    // Duplicate artifact is rejected.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, expected_art.clone())
        .expect("first artifact binds");
    let dup = tracker
        .record_artifact(&invocation, expected_art.clone())
        .expect_err("duplicate artifact must be rejected");
    assert!(matches!(dup, RejectionReason::DuplicateArtifact { .. }));

    // Mismatched artifact identity is rejected.
    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone()).with_expected_artifact(expected_art)],
    )
    .expect("tracker initializes");
    let wrong_art = ArtifactRecord::new(
        target.clone(),
        Some(PathBuf::from("/target/debug/deps/wrong")),
        false,
        false,
    );
    let mismatch = tracker
        .record_artifact(&invocation, wrong_art)
        .expect_err("mismatched artifact identity must be rejected");
    assert!(matches!(
        mismatch,
        RejectionReason::MismatchedArtifact { .. }
    ));
}

#[test]
fn expected_tests_always_require_harness_signal_and_coherent_counts() {
    let invocation = inv("inv-counts-and-signal");
    let target = target_it("demo", "strict");

    // Even if created via `supervisor_only`, binding `expected_tests` requires a harness signal.
    let expected = ExpectedTarget::supervisor_only(target.clone()).with_expected_tests(["t1"]);
    assert!(expected.requires_harness_signal());
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [expected]).expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_supervisor_terminal(
            &target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect("terminal accepted pending harness signal");
    assert_eq!(
        tracker.phase(&target),
        Some(TargetPhase::SupervisorFinished)
    );
    let rejection = tracker
        .finalize()
        .expect_err("exit 0 without harness signal when expected_tests is set must fail");
    assert!(matches!(
        rejection.primary(),
        RejectionReason::DeceptiveZeroExit { .. }
    ));

    // Incoherent counts (e.g., executed != passed + failed) must be rejected.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let bad_receipt = Receipt {
        listed: 2,
        picked: 2,
        executed: 2,
        passed: 1,
        failed: 0,
        skipped: 0,
        cached: 0,
    };
    let bad_signal = HarnessSignal::new(invocation.clone(), target.clone(), bad_receipt)
        .with_completed_tests(["t1"])
        .with_final_sentinel(true);
    let err = tracker
        .record_harness_signal(bad_signal)
        .expect_err("incoherent receipt counts must be rejected");
    assert!(matches!(err, RejectionReason::InconsistentCounts { .. }));
}

#[test]
fn rejects_duplicate_events_and_duplicate_expected_targets() {
    let invocation = inv("inv-duplicates");
    let target = target_lib("demo", "demo");

    let dup_expected = CompletionTracker::new(
        invocation.clone(),
        [
            ExpectedTarget::test(target.clone()),
            ExpectedTarget::test(target.clone()),
        ],
    )
    .err()
    .expect("duplicate expected target must fail");
    assert!(matches!(
        dup_expected.primary(),
        RejectionReason::DuplicateExpectedTarget { target: t } if t == &target
    ));

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("first start");
    let dup_start = tracker
        .record_supervisor_start(&invocation, &target)
        .expect_err("duplicate start must fail");
    assert!(matches!(dup_start, RejectionReason::DuplicateStart { .. }));

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_supervisor_terminal(
            &target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect("first terminal");
    let dup_term = tracker
        .record_supervisor_terminal(
            &target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect_err("duplicate terminal must fail");
    assert!(matches!(
        dup_term,
        RejectionReason::DuplicateCompletion { .. }
    ));

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_harness_signal(passing_libtest_signal(&invocation, &target, &["a"], true))
        .expect("first signal");
    let dup_sig = tracker
        .record_harness_signal(passing_libtest_signal(&invocation, &target, &["a"], true))
        .expect_err("duplicate signal must fail");
    assert!(matches!(dup_sig, RejectionReason::DuplicateSignal { .. }));
}

#[test]
fn rejects_stale_invocation_and_missing_or_unexpected_targets() {
    let invocation = inv("inv-current");
    let stale = inv("inv-previous");
    let expected = target_lib("demo", "demo");
    let missing = target_it("demo", "missing");
    let unexpected = target_it("demo", "unexpected");

    let empty = CompletionTracker::new(invocation.clone(), std::iter::empty())
        .err()
        .expect("empty expected set must fail");
    assert_eq!(empty.primary(), &RejectionReason::EmptyExpectedTargets);

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [
            ExpectedTarget::test(expected.clone()),
            ExpectedTarget::test(missing.clone()),
        ],
    )
    .expect("tracker initializes");

    let stale_err = tracker
        .record_supervisor_start(&stale, &expected)
        .expect_err("stale invocation must be rejected");
    assert!(matches!(
        stale_err,
        RejectionReason::StaleInvocation {
            expected: ref e,
            observed: ref o
        } if e == &invocation && o == &stale
    ));

    let unexpected_err = tracker
        .record_supervisor_start(&invocation, &unexpected)
        .expect_err("unexpected target must be rejected");
    assert!(matches!(
        unexpected_err,
        RejectionReason::UnexpectedTarget { target } if target == unexpected
    ));

    complete_target(&mut tracker, &invocation, &expected, &["ok"]);
    let rejection = tracker.finalize().expect_err("missing target must fail");
    assert!(
        rejection
            .reasons()
            .iter()
            .any(|r| matches!(r, RejectionReason::MissingTarget { target } if target == &missing))
    );
}

#[test]
fn rejects_missing_start_and_missing_supervisor_outcome() {
    let invocation = inv("inv-order-violations");
    let target = target_lib("demo", "demo");

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    let err = tracker
        .record_supervisor_terminal(
            &target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect_err("terminal before start must fail");
    assert!(matches!(
        err,
        RejectionReason::MissingStart {
            event: TargetEventKind::SupervisorTerminated,
            ..
        }
    ));

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_harness_signal(passing_libtest_signal(&invocation, &target, &["a"], true))
        .expect("signal");
    let rejection = tracker
        .finalize()
        .expect_err("missing supervisor outcome must fail");
    assert!(matches!(
        rejection.primary(),
        RejectionReason::MissingSupervisorOutcome { target: t } if t == &target
    ));
}

#[test]
fn rejects_truncation_deceptive_zero_and_incomplete_termination() {
    let invocation = inv("inv-soundness");
    let target = target_it("demo", "sound");

    // 1. Truncated stream with exit 0.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let truncated_terminal = SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0)
        .with_reason(TerminationReason::OutputLimitExceeded)
        .with_truncated(true, false);
    let err = tracker
        .record_supervisor_terminal(&target, truncated_terminal)
        .expect_err("truncated stream must be rejected");
    assert!(matches!(err, RejectionReason::TruncatedOutput { .. }));

    // 2. Deceptive zero exit: process exited 0 without an independent harness signal.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_supervisor_terminal(
            &target,
            SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0),
        )
        .expect("terminal accepted pending harness signal");
    let rejection = tracker
        .finalize()
        .expect_err("exit 0 without harness signal is a deceptive zero");
    assert!(matches!(
        rejection.primary(),
        RejectionReason::DeceptiveZeroExit { .. }
    ));

    // 3. Deceptive zero executed tests when non-zero execution is required.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let zero_signal = HarnessSignal::new(invocation.clone(), target.clone(), Receipt::default())
        .with_final_sentinel(true);
    let err = tracker
        .record_harness_signal(zero_signal)
        .expect_err("zero executed tests must be rejected");
    assert!(matches!(err, RejectionReason::DeceptiveZeroExit { .. }));

    // 4. Surviving descendants or incomplete termination proof with exit 0.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let surviving = SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0)
        .with_descendant_state(DescendantState::Surviving { count: 1 })
        .with_proof(TerminationProof::Incomplete {
            reason: IncompleteReason::DescendantsRemaining,
        })
        .with_final_phase(ProcessPhase::Incomplete);
    let err = tracker
        .record_supervisor_terminal(&target, surviving)
        .expect_err("surviving descendants must be rejected");
    assert!(matches!(
        err,
        RejectionReason::IncompleteTermination {
            reason: Some(IncompleteReason::DescendantsRemaining),
            descendants: DescendantState::Surviving { count: 1 },
            ..
        }
    ));
}

#[test]
fn valid_event_reordering_and_catalog_contract_work_together() {
    let invocation = inv("inv-reordered-catalog");
    let lib = target_lib("demo", "demo");
    let it = target_it("demo", "it");

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [
            ExpectedTarget::test(lib.clone()).with_expected_tests(["shared_name"]),
            ExpectedTarget::test(it.clone()).with_expected_tests(["shared_name"]),
        ],
    )
    .expect("tracker initializes");

    // Target `it` finishes with SupervisorTerminated before HarnessSignaled.
    tracker
        .record_artifact(&invocation, artifact_for(&it))
        .expect("it artifact binds");
    tracker
        .record_supervisor_start(&invocation, &it)
        .expect("it starts");
    tracker
        .record_supervisor_terminal(
            &it,
            SupervisorTerminal::clean_exit(invocation.clone(), it.clone(), 0),
        )
        .expect("it supervisor ends first");
    assert_eq!(tracker.phase(&it), Some(TargetPhase::SupervisorFinished));
    tracker
        .record_harness_signal(passing_libtest_signal(
            &invocation,
            &it,
            &["shared_name"],
            true,
        ))
        .expect("it harness signal completes target");
    assert_eq!(tracker.phase(&it), Some(TargetPhase::Completed));

    // Target `lib` finishes with HarnessSignaled before SupervisorTerminated.
    tracker
        .record_artifact(&invocation, artifact_for(&lib))
        .expect("lib artifact binds");
    tracker
        .record_supervisor_start(&invocation, &lib)
        .expect("lib starts");
    tracker
        .record_harness_signal(passing_libtest_signal(
            &invocation,
            &lib,
            &["shared_name"],
            true,
        ))
        .expect("lib harness ends first");
    assert_eq!(tracker.phase(&lib), Some(TargetPhase::HarnessFinished));
    tracker
        .record_supervisor_terminal(
            &lib,
            SupervisorTerminal::clean_exit(invocation.clone(), lib.clone(), 0),
        )
        .expect("lib supervisor completes target");
    assert_eq!(tracker.phase(&lib), Some(TargetPhase::Completed));

    let receipt = tracker.finalize().expect("reordered valid events succeed");
    assert_eq!(receipt.targets().len(), 2);
    assert_eq!(
        receipt.targets()[&lib].completed_tests(),
        &BTreeSet::from(["shared_name".to_owned()])
    );
    assert_eq!(
        receipt.targets()[&it].completed_tests(),
        &BTreeSet::from(["shared_name".to_owned()])
    );
}

#[test]
fn catalog_contract_rejects_filtered_out_expected_test_on_zero_exit() {
    let invocation = inv("inv-missing-catalog-test");
    let target = target_it("demo", "it");
    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone()).with_expected_tests(["keep", "filtered_away"])],
    )
    .expect("tracker initializes");

    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let err = tracker
        .record_harness_signal(passing_libtest_signal(
            &invocation,
            &target,
            &["keep"],
            true,
        ))
        .expect_err("missing catalog test must be rejected");
    assert!(matches!(
        err,
        RejectionReason::MissingExpectedTests { missing, .. }
            if missing == BTreeSet::from(["filtered_away".to_owned()])
    ));
}

#[test]
fn store_rejects_truncated_duplicate_and_divergent_receipts_on_reread() {
    let dir = TempDir::new("store-reread");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-store-check");
    let target = target_lib("demo", "demo");

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    complete_target(&mut tracker, &invocation, &target, &["ok"]);
    tracker.commit(&store).expect("commit succeeds");

    let path = store.receipt_path(&invocation);
    let valid = fs::read_to_string(&path).expect("read committed file");

    // 1. Truncated before END.
    fs::write(&path, valid.trim_end_matches("END\n")).expect("write truncated");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::TruncatedReceipt { .. })
    ));

    // 2. Divergent summary totals.
    let divergent = valid.replace(
        "summary\t1\t1\t1\t1\t0\t0\t0",
        "summary\t2\t2\t2\t2\t0\t0\t0",
    );
    fs::write(&path, &divergent).expect("write divergent summary");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("does not match sum")
    ));

    // 3. Duplicate target block (well-formed block repeated).
    let target_block: String = valid
        .lines()
        .skip_while(|line| !line.starts_with("target\t"))
        .take_while(|line| *line != "END")
        .map(|line| format!("{line}\n"))
        .collect();
    let dup_target = valid
        .replace("target_count\t1", "target_count\t2")
        .replace("END\n", &format!("{target_block}END\n"));
    fs::write(&path, &dup_target).expect("write duplicate target");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("duplicate target")
    ));

    // 4. Duplicate passed test line.
    let passed_line = valid
        .lines()
        .find(|line| line.starts_with("passed\t"))
        .expect("passed line");
    let dup_passed = valid.replace("END\n", &format!("{passed_line}\nEND\n"));
    fs::write(&path, &dup_passed).expect("write duplicate passed");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("duplicate passed test")
    ));

    // 5. Trailing non-empty data after END.
    let trailing = format!("{valid}extra_garbage\n");
    fs::write(&path, &trailing).expect("write trailing data");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("trailing content")
    ));
}

#[test]
fn consumes_live_supervisor_process_outcome_and_rejects_truncation() {
    let invocation = inv("inv-live-supervisor");
    let target = target_it("demo", "live");

    #[cfg(unix)]
    let cmd = {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf 'test result: ok. 1 passed; 0 failed; 0 ignored\\n'",
        ]);
        command
    };
    #[cfg(windows)]
    let cmd = {
        let mut command = Command::new("cmd");
        command.args(["/C", "echo test result: ok. 1 passed; 0 failed; 0 ignored"]);
        command
    };
    let policy = ProcessPolicy::new().with_max_stdout_bytes(16);
    let bound = run_bound_target(
        invocation.clone(),
        target.clone(),
        cmd,
        &policy,
        &CancellationToken::new(),
    )
    .expect("supervised run executes");
    assert!(bound.outcome().stdout().truncated());

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let err = tracker
        .record_supervisor_outcome(&target, &bound)
        .expect_err("truncated supervised outcome must be rejected");
    assert!(matches!(err, RejectionReason::TruncatedOutput { .. }));
}

#[test]
fn bound_outcome_from_target_a_cannot_prove_target_b_or_another_invocation() {
    let exe = env::current_exe().expect("current test binary path");
    let inv1 = inv("inv-bound-1");
    let inv2 = inv("inv-bound-2");
    let alpha = target_it("ruvek", "synthetic_fixture_alpha");
    let beta = target_it("ruvek", "synthetic_fixture_beta");

    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "synthetic_fixture_alpha",
        "--nocapture",
        "--test-threads=1",
    ])
    .env_remove(EARLY_EXIT_TEST_ENV);
    let bound_alpha = run_bound_target(
        inv1.clone(),
        alpha.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("supervised alpha executes");
    assert!(bound_alpha.outcome().is_success());

    // 1. Same bound outcome for `alpha` cannot prove `beta` in the same invocation.
    let mut tracker = CompletionTracker::new(
        inv1.clone(),
        [
            ExpectedTarget::test(alpha.clone()),
            ExpectedTarget::test(beta.clone()),
        ],
    )
    .expect("tracker initializes");
    tracker
        .record_artifact(&inv1, artifact_for(&beta))
        .expect("beta artifact");
    tracker
        .record_supervisor_start(&inv1, &beta)
        .expect("beta starts");
    let err = tracker
        .record_supervisor_outcome(&beta, &bound_alpha)
        .expect_err("outcome bound to alpha must not prove beta");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref target,
            ref observed_label,
            ..
        } if target == &beta && observed_label == &alpha.to_string()
    ));

    // 2. Same bound outcome for `inv1` cannot prove `alpha` in `inv2`.
    let mut tracker2 = CompletionTracker::new(inv2.clone(), [ExpectedTarget::test(alpha.clone())])
        .expect("tracker2 initializes");
    tracker2
        .record_artifact(&inv2, artifact_for(&alpha))
        .expect("alpha artifact");
    tracker2
        .record_supervisor_start(&inv2, &alpha)
        .expect("alpha starts");
    let err = tracker2
        .record_supervisor_outcome(&alpha, &bound_alpha)
        .expect_err("outcome bound to inv1 must not prove inv2");
    assert!(matches!(
        err,
        RejectionReason::StaleInvocation { expected, observed }
            if expected == inv2 && observed == inv1
    ));

    // 3. Positive control: `bound_alpha` succeeds for its original `(inv1, alpha)`.
    let mut control = CompletionTracker::new(inv1.clone(), [ExpectedTarget::test(alpha.clone())])
        .expect("control initializes");
    control
        .record_artifact(&inv1, artifact_for(&alpha))
        .expect("artifact");
    control
        .record_supervisor_start(&inv1, &alpha)
        .expect("start");
    control
        .record_supervisor_outcome(&alpha, &bound_alpha)
        .expect("bound outcome succeeds for its original invocation and target");
}

#[test]
fn terse_batch_preserves_target_identity_without_names_or_catalog() {
    let invocation = inv("inv-terse-identity");
    let alpha = target_it("demo", "alpha");
    let beta = target_it("demo", "beta");

    let mut parser = Libtest::new(Verification::Corroborate);
    parser.enter_target(LibtestTarget::Test(alpha.to_string()));
    parser.line("running 2 tests");
    parser.line("..");
    parser.line("test result: ok. 2 passed; 0 failed; 0 ignored");
    let (alpha_terse_tally, completion) = parser.finish();
    assert_eq!(completion, LibtestCompletion::Complete);
    assert!(alpha_terse_tally.passed_tests.is_empty());
    assert_eq!(alpha_terse_tally.batch_targets, [alpha.to_string()]);

    // 1. Terse batch from `alpha` cannot certify `beta` even without names or catalog.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(beta.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&beta))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &beta)
        .expect("start");
    let reused = HarnessSignal::from_libtest(
        invocation.clone(),
        beta.clone(),
        &alpha_terse_tally,
        completion.clone(),
        true,
        false,
    );
    let err = tracker
        .record_harness_signal(reused)
        .expect_err("terse batch from alpha must not certify beta");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref target,
            ref observed_label,
            ..
        } if target == &beta && observed_label == &alpha.to_string()
    ));

    // 2. Unnamed terse batch cannot certify a named target.
    let mut unnamed_parser = Libtest::new(Verification::Corroborate);
    unnamed_parser.line("running 2 tests");
    unnamed_parser.line("..");
    unnamed_parser.line("test result: ok. 2 passed; 0 failed; 0 ignored");
    let (unnamed_tally, unnamed_comp) = unnamed_parser.finish();
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(alpha.clone())])
            .expect("tracker initializes");
    tracker
        .record_artifact(&invocation, artifact_for(&alpha))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &alpha)
        .expect("start");
    let unnamed_signal = HarnessSignal::from_libtest(
        invocation.clone(),
        alpha.clone(),
        &unnamed_tally,
        unnamed_comp,
        true,
        false,
    );
    let err = tracker
        .record_harness_signal(unnamed_signal)
        .expect_err("unnamed terse batch must be rejected");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref observed_label,
            ..
        } if observed_label.is_empty()
    ));

    // 3. Control: terse batch from `alpha` succeeds for `alpha`.
    let mut control =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(alpha.clone())])
            .expect("control initializes");
    control
        .record_artifact(&invocation, artifact_for(&alpha))
        .expect("artifact");
    control
        .record_supervisor_start(&invocation, &alpha)
        .expect("start");
    let valid = HarnessSignal::from_libtest(
        invocation.clone(),
        alpha.clone(),
        &alpha_terse_tally,
        completion,
        true,
        false,
    );
    control
        .record_harness_signal(valid)
        .expect("terse batch for matching target succeeds");
    control
        .record_supervisor_terminal(
            &alpha,
            SupervisorTerminal::clean_exit(invocation.clone(), alpha.clone(), 0),
        )
        .expect("terminal succeeds");
    let receipt = control.finalize().expect("terse control finalizes");
    assert_eq!(receipt.summary().passed, 2);
}

#[test]
fn store_rejects_missing_required_artifact_or_passed_lines_with_intact_end() {
    let dir = TempDir::new("store-required-lines");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-required-lines");
    let target = target_lib("demo", "demo");

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone()).with_expected_tests(["ok"])],
    )
    .expect("tracker initializes");
    complete_target(&mut tracker, &invocation, &target, &["ok"]);
    tracker.commit(&store).expect("commit succeeds");

    let path = store.receipt_path(&invocation);
    let valid = fs::read_to_string(&path).expect("read committed file");

    // 1. Removing the `artifact` line while leaving END and totals intact must fail.
    let without_artifact: String = valid
        .lines()
        .filter(|line| !line.starts_with("artifact\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, &without_artifact).expect("write without artifact");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("missing required artifact")
    ));

    // 2. Removing the `passed` line while leaving END and totals intact must fail.
    let without_passed: String = valid
        .lines()
        .filter(|line| !line.starts_with("passed\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, &without_passed).expect("write without passed");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("missing required passed")
    ));

    // 3. Removing the `expected` line while leaving END and totals intact must fail.
    let without_expected: String = valid
        .lines()
        .filter(|line| !line.starts_with("expected\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, &without_expected).expect("write without expected");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("missing expected test")
    ));

    // 4. Removing the `target_req` line while leaving END and totals intact must fail.
    let without_req: String = valid
        .lines()
        .filter(|line| !line.starts_with("target_req\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, &without_req).expect("write without target_req");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("missing target_req")
    ));

    // 5. Restoring the intact file succeeds.
    fs::write(&path, &valid).expect("restore valid file");
    assert!(store.read(&invocation).expect("valid read").is_some());
}

#[test]
fn real_two_test_rust_fixture_controls_two_order_early_exit_and_clean_retry() {
    let exe = env::current_exe().expect("current test binary path");
    let dir = TempDir::new("real-two-test-fixture");
    let store = ReceiptStore::new(dir.path().join("store"));
    let alpha_target = target_it("ruvek", "synthetic_fixture_alpha");
    let beta_target = target_it("ruvek", "synthetic_fixture_beta");

    let run_real_rust_test = |invocation: &InvocationId,
                              target: &TargetId,
                              test_name: &str,
                              early_exit: bool,
                              observer_log: &Path,
                              sentinel_path: &Path| {
        let mut cmd = Command::new(&exe);
        cmd.args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(OBSERVER_LOG_ENV, observer_log)
            .env(SENTINEL_FILE_ENV, sentinel_path);
        if early_exit {
            cmd.env(EARLY_EXIT_TEST_ENV, test_name);
        } else {
            cmd.env_remove(EARLY_EXIT_TEST_ENV);
        }
        let bound = run_bound_target(
            invocation.clone(),
            target.clone(),
            cmd,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        )
        .expect("supervised real Rust test executes");
        let stdout = String::from_utf8_lossy(bound.outcome().stdout().bytes());
        let mut parser = Libtest::new(Verification::Corroborate);
        parser.enter_target(LibtestTarget::Test(target.to_string()));
        for line in stdout.lines() {
            parser.line(line);
        }
        let (tally, completion) = parser.finish();
        let sentinel_seen = fs::read_to_string(sentinel_path)
            .map(|text| text.trim() == format!("DONE:{test_name}"))
            .unwrap_or(false);
        (bound, tally, completion, sentinel_seen)
    };

    // 1. Individual uninterrupted controls BEFORE any failure.
    for (inv_name, target, test_name) in [
        ("inv-ctrl-alpha", &alpha_target, "synthetic_fixture_alpha"),
        ("inv-ctrl-beta", &beta_target, "synthetic_fixture_beta"),
    ] {
        let invocation = inv(inv_name);
        let observer = dir.path().join(format!("{inv_name}.observer"));
        let sentinel = dir.path().join(format!("{inv_name}.sentinel"));
        let mut tracker = CompletionTracker::new(
            invocation.clone(),
            [ExpectedTarget::test(target.clone())
                .with_expected_artifact(ArtifactRecord::new(
                    target.clone(),
                    Some(exe.clone()),
                    false,
                    false,
                ))
                .with_expected_tests([test_name])],
        )
        .expect("control tracker initializes");
        tracker
            .record_artifact(
                &invocation,
                ArtifactRecord::new(target.clone(), Some(exe.clone()), false, false),
            )
            .expect("artifact binds");
        tracker
            .record_supervisor_start(&invocation, target)
            .expect("start");
        let (bound, tally, completion, sentinel_seen) =
            run_real_rust_test(&invocation, target, test_name, false, &observer, &sentinel);
        assert!(bound.outcome().is_success());
        assert_eq!(completion, LibtestCompletion::Complete);
        assert!(sentinel_seen);
        let observed = fs::read_to_string(&observer).expect("read observer log");
        let events: Vec<&str> = observed.lines().collect();
        assert_eq!(
            events,
            [format!("START:{test_name}"), format!("FINISH:{test_name}")]
        );

        tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                invocation.clone(),
                target.clone(),
                &tally,
                completion,
                sentinel_seen,
                bound.outcome().stdout().truncated(),
            ))
            .expect("control harness signal succeeds");
        tracker
            .record_supervisor_outcome(target, &bound)
            .expect("control supervisor outcome succeeds");
        let published = tracker.commit(&store).expect("control publishes");
        assert_eq!(
            ReceiptStore::new(dir.path().join("store"))
                .read(&invocation)
                .expect("read control receipt"),
            Some(published)
        );
    }

    // 2. Replay BOTH orders, interrupting the first real Rust test early with a
    // success-looking stdout line and exit 0 before its terminal sentinel.
    for (inv_name, first, second) in [
        (
            "inv-real-order-ab",
            (&alpha_target, "synthetic_fixture_alpha"),
            (&beta_target, "synthetic_fixture_beta"),
        ),
        (
            "inv-real-order-ba",
            (&beta_target, "synthetic_fixture_beta"),
            (&alpha_target, "synthetic_fixture_alpha"),
        ),
    ] {
        let invocation = inv(inv_name);
        let observer = dir.path().join(format!("{inv_name}.observer"));
        let mut tracker = CompletionTracker::new(
            invocation.clone(),
            [
                ExpectedTarget::test(first.0.clone()).with_expected_tests([first.1]),
                ExpectedTarget::test(second.0.clone()).with_expected_tests([second.1]),
            ],
        )
        .expect("order tracker initializes");

        // First test exits early with exit 0 after printing a success-looking line.
        let sentinel_first = dir.path().join(format!("{inv_name}-first.sentinel"));
        tracker
            .record_artifact(
                &invocation,
                ArtifactRecord::new(first.0.clone(), Some(exe.clone()), false, false),
            )
            .expect("first artifact");
        tracker
            .record_supervisor_start(&invocation, first.0)
            .expect("first starts");
        let (bound_first, tally_first, comp_first, seen_first) = run_real_rust_test(
            &invocation,
            first.0,
            first.1,
            true,
            &observer,
            &sentinel_first,
        );
        assert!(bound_first.outcome().is_success());
        assert!(!seen_first);
        let err = tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                invocation.clone(),
                first.0.clone(),
                &tally_first,
                comp_first,
                seen_first,
                bound_first.outcome().stdout().truncated(),
            ))
            .expect_err("early exit without sentinel must be rejected");
        assert!(matches!(err, RejectionReason::PrematureExit { .. }));
        tracker
            .record_supervisor_outcome(first.0, &bound_first)
            .expect("supervisor outcome recorded after rejection");

        // Second test completes cleanly.
        let sentinel_second = dir.path().join(format!("{inv_name}-second.sentinel"));
        tracker
            .record_artifact(
                &invocation,
                ArtifactRecord::new(second.0.clone(), Some(exe.clone()), false, false),
            )
            .expect("second artifact");
        tracker
            .record_supervisor_start(&invocation, second.0)
            .expect("second starts");
        let (bound_second, tally_second, comp_second, seen_second) = run_real_rust_test(
            &invocation,
            second.0,
            second.1,
            false,
            &observer,
            &sentinel_second,
        );
        assert!(bound_second.outcome().is_success());
        assert_eq!(comp_second, LibtestCompletion::Complete);
        assert!(seen_second);
        tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                invocation.clone(),
                second.0.clone(),
                &tally_second,
                comp_second,
                seen_second,
                bound_second.outcome().stdout().truncated(),
            ))
            .expect("second harness succeeds");
        tracker
            .record_supervisor_outcome(second.0, &bound_second)
            .expect("second supervisor succeeds");

        // Independently verify which tests started and finished.
        let observed = fs::read_to_string(&observer).expect("read observer log");
        let events: Vec<&str> = observed.lines().collect();
        assert_eq!(
            events,
            [
                format!("START:{}", first.1),
                format!("START:{}", second.1),
                format!("FINISH:{}", second.1),
            ]
        );

        let commit_err = tracker
            .commit(&store)
            .expect_err("interrupted ordering must not publish receipt");
        assert!(matches!(commit_err, CommitError::Rejected(_)));
        assert_eq!(
            ReceiptStore::new(dir.path().join("store"))
                .read(&invocation)
                .expect("read succeeds"),
            None
        );
    }

    // 3. Repeat full uninterrupted control AFTER both failures to detect leaked state.
    let retry = inv("inv-real-retry-after-failures");
    let observer = dir.path().join("retry.observer");
    let mut tracker = CompletionTracker::new(
        retry.clone(),
        [
            ExpectedTarget::test(alpha_target.clone())
                .with_expected_tests(["synthetic_fixture_alpha"]),
            ExpectedTarget::test(beta_target.clone())
                .with_expected_tests(["synthetic_fixture_beta"]),
        ],
    )
    .expect("retry tracker initializes");

    for (target, test_name) in [
        (&alpha_target, "synthetic_fixture_alpha"),
        (&beta_target, "synthetic_fixture_beta"),
    ] {
        let sentinel = dir.path().join(format!("retry-{test_name}.sentinel"));
        tracker
            .record_artifact(
                &retry,
                ArtifactRecord::new(target.clone(), Some(exe.clone()), false, false),
            )
            .expect("retry artifact");
        tracker
            .record_supervisor_start(&retry, target)
            .expect("retry start");
        let (bound, tally, completion, seen) =
            run_real_rust_test(&retry, target, test_name, false, &observer, &sentinel);
        assert!(bound.outcome().is_success());
        assert_eq!(completion, LibtestCompletion::Complete);
        assert!(seen);
        tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                retry.clone(),
                target.clone(),
                &tally,
                completion,
                seen,
                bound.outcome().stdout().truncated(),
            ))
            .expect("retry harness succeeds");
        tracker
            .record_supervisor_outcome(target, &bound)
            .expect("retry supervisor succeeds");
    }

    let observed = fs::read_to_string(&observer).expect("read retry observer log");
    let events: Vec<&str> = observed.lines().collect();
    assert_eq!(
        events,
        [
            "START:synthetic_fixture_alpha",
            "FINISH:synthetic_fixture_alpha",
            "START:synthetic_fixture_beta",
            "FINISH:synthetic_fixture_beta",
        ]
    );
    let published = tracker.commit(&store).expect("retry publishes");
    assert_eq!(published.summary().passed, 2);
    assert_eq!(
        ReceiptStore::new(dir.path().join("store"))
            .read(&retry)
            .expect("read retry receipt"),
        Some(published)
    );
}
