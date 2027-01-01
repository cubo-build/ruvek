// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "cache")]

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek::build::process::{
    CancellationToken, DescendantState, IncompleteReason, ProcessPhase, ProcessPolicy,
    TerminationProof, TerminationReason, run_supervised,
};
use ruvek::cache::completion::{
    ArtifactRecord, CommitError, CompletionTracker, ExpectedTarget, HarnessSignal, InvocationId,
    Libtest, LibtestCompletion, LibtestTarget, Receipt, ReceiptStore, RejectionReason, StoreError,
    SupervisorTerminal, TargetEventKind, TargetId, TargetKind, TargetPhase, Verification,
};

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
        .record_artifact(
            invocation,
            ArtifactRecord::new(
                target.clone(),
                Some(PathBuf::from(format!(
                    "/target/debug/deps/{}",
                    target.name()
                ))),
                false,
                false,
            ),
        )
        .expect("artifact binds");
    tracker
        .record_supervisor_start(invocation, target)
        .expect("start succeeds");
    tracker
        .record_harness_signal(passing_libtest_signal(invocation, target, tests, true))
        .expect("harness signal succeeds");
    tracker
        .record_supervisor_terminal(invocation, target, SupervisorTerminal::clean_exit(0))
        .expect("supervisor terminal succeeds");
    assert_eq!(tracker.phase(target), Some(TargetPhase::Completed));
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

        // First target prints a success-looking line and exits with status 0
        // before emitting the independent final completion sentinel.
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

        // Even if the supervisor reports exit 0 and the second target runs cleanly,
        // publication must still be refused and the specific rejection preserved.
        tracker
            .record_supervisor_terminal(&invocation, first, SupervisorTerminal::clean_exit(0))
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

    // Repeat an uninterrupted control run after the failures to confirm no leaked state.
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
        .record_supervisor_terminal(&invocation, &target, SupervisorTerminal::clean_exit(0))
        .expect("first terminal");
    let dup_term = tracker
        .record_supervisor_terminal(&invocation, &target, SupervisorTerminal::clean_exit(0))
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
        .record_supervisor_terminal(&invocation, &target, SupervisorTerminal::clean_exit(0))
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
    let truncated_terminal = SupervisorTerminal::clean_exit(0)
        .with_reason(TerminationReason::OutputLimitExceeded)
        .with_truncated(true, false);
    let err = tracker
        .record_supervisor_terminal(&invocation, &target, truncated_terminal)
        .expect_err("truncated stream must be rejected");
    assert!(matches!(err, RejectionReason::TruncatedOutput { .. }));

    // 2. Deceptive zero exit: process exited 0 without an independent harness signal.
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    tracker
        .record_supervisor_terminal(&invocation, &target, SupervisorTerminal::clean_exit(0))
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
    let surviving = SupervisorTerminal::clean_exit(0)
        .with_descendant_state(DescendantState::Surviving { count: 1 })
        .with_proof(TerminationProof::Incomplete {
            reason: IncompleteReason::DescendantsRemaining,
        })
        .with_final_phase(ProcessPhase::Incomplete);
    let err = tracker
        .record_supervisor_terminal(&invocation, &target, surviving)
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

    // Duplicate test names in separate targets stay distinct under TargetId.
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
        .record_supervisor_start(&invocation, &it)
        .expect("it starts");
    tracker
        .record_supervisor_terminal(&invocation, &it, SupervisorTerminal::clean_exit(0))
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
        .record_supervisor_terminal(&invocation, &lib, SupervisorTerminal::clean_exit(0))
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
fn store_rejects_truncated_receipt_file() {
    let dir = TempDir::new("truncated-store");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-trunc-file");
    let target = target_lib("demo", "demo");

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    complete_target(&mut tracker, &invocation, &target, &["ok"]);
    tracker.commit(&store).expect("commit succeeds");

    let path = store.receipt_path(&invocation);
    let full = fs::read_to_string(&path).expect("read committed file");
    let truncated = full.trim_end_matches("END\n");
    fs::write(&path, truncated).expect("write truncated file");

    let err = store
        .read(&invocation)
        .expect_err("truncated receipt file must be rejected");
    assert!(matches!(err, StoreError::TruncatedReceipt { .. }));
}

#[test]
fn consumes_live_supervisor_process_outcome_and_rejects_truncation() {
    let invocation = inv("inv-live-supervisor");
    let target = target_it("demo", "live");

    // Child prints a success-looking line that exceeds the 16-byte stdout cap.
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
    let outcome =
        run_supervised(cmd, &policy, &CancellationToken::new()).expect("supervised run executes");
    assert!(outcome.stdout().truncated());

    let mut tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
            .expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let err = tracker
        .record_supervisor_outcome(&invocation, &target, &outcome)
        .expect_err("truncated supervised outcome must be rejected");
    assert!(matches!(err, RejectionReason::TruncatedOutput { .. }));
}

#[cfg(unix)]
#[test]
fn supervised_two_order_premature_exit_sentinel_and_clean_retry() {
    let dir = TempDir::new("supervised-two-orders");
    let store = ReceiptStore::new(dir.path().join("store"));
    let alpha = target_it("demo", "alpha");
    let beta = target_it("demo", "beta");

    let run_synthetic_child = |target: &TargetId,
                               test_name: &str,
                               emit_sentinel: bool,
                               sentinel_path: &Path| {
        let script = if emit_sentinel {
            format!(
                "printf 'running 1 test\\ntest {test_name} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored\\n'; printf 'DONE\\n' > \"$SENTINEL_FILE\"; exit 0"
            )
        } else {
            format!(
                "printf 'running 1 test\\ntest {test_name} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored\\n'; exit 0"
            )
        };
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script])
            .env("SENTINEL_FILE", sentinel_path);
        let outcome = run_supervised(cmd, &ProcessPolicy::new(), &CancellationToken::new())
            .expect("synthetic child executes");
        let stdout = String::from_utf8_lossy(outcome.stdout().bytes());
        let mut parser = Libtest::new(Verification::Corroborate);
        parser.enter_target(LibtestTarget::Test(target.to_string()));
        for line in stdout.lines() {
            parser.line(line);
        }
        let (tally, completion) = parser.finish();
        let sentinel_seen = fs::read_to_string(sentinel_path)
            .map(|text| text.trim() == "DONE")
            .unwrap_or(false);
        (outcome, tally, completion, sentinel_seen)
    };

    // Replay both orderings where the first target prints a success-looking
    // libtest summary and exits 0 without writing its independent sentinel.
    for (inv_name, [first, second]) in [
        ("inv-sup-ab", [&alpha, &beta]),
        ("inv-sup-ba", [&beta, &alpha]),
    ] {
        let invocation = inv(inv_name);
        let mut tracker = CompletionTracker::new(
            invocation.clone(),
            [
                ExpectedTarget::test(first.clone()),
                ExpectedTarget::test(second.clone()),
            ],
        )
        .expect("tracker initializes");

        let sentinel_first = dir.path().join(format!("{inv_name}-first.sentinel"));
        tracker
            .record_supervisor_start(&invocation, first)
            .expect("first starts");
        let (outcome_first, tally_first, comp_first, seen_first) =
            run_synthetic_child(first, "case_one", false, &sentinel_first);
        assert!(outcome_first.is_success());
        assert!(!seen_first);

        let err = tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                invocation.clone(),
                first.clone(),
                &tally_first,
                comp_first,
                seen_first,
                outcome_first.stdout().truncated(),
            ))
            .expect_err("missing sentinel must be rejected even on exit 0");
        assert!(matches!(err, RejectionReason::PrematureExit { .. }));
        tracker
            .record_supervisor_outcome(&invocation, first, &outcome_first)
            .expect("supervisor outcome recorded after rejection");

        let sentinel_second = dir.path().join(format!("{inv_name}-second.sentinel"));
        tracker
            .record_supervisor_start(&invocation, second)
            .expect("second starts");
        let (outcome_second, tally_second, comp_second, seen_second) =
            run_synthetic_child(second, "case_two", true, &sentinel_second);
        assert!(outcome_second.is_success());
        assert!(seen_second);
        tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                invocation.clone(),
                second.clone(),
                &tally_second,
                comp_second,
                seen_second,
                outcome_second.stdout().truncated(),
            ))
            .expect("second target harness signal succeeds");
        tracker
            .record_supervisor_outcome(&invocation, second, &outcome_second)
            .expect("second target supervisor outcome succeeds");

        let commit_err = tracker
            .commit(&store)
            .expect_err("premature first target must block publication");
        assert!(matches!(commit_err, CommitError::Rejected(_)));
        assert_eq!(
            ReceiptStore::new(dir.path().join("store"))
                .read(&invocation)
                .expect("read succeeds"),
            None
        );
    }

    // Separate uninterrupted control run after both failures must pass and publish.
    let retry = inv("inv-sup-clean-retry");
    let mut tracker = CompletionTracker::new(
        retry.clone(),
        [
            ExpectedTarget::test(alpha.clone()),
            ExpectedTarget::test(beta.clone()),
        ],
    )
    .expect("retry tracker initializes");

    for (target, test_name, tag) in [(&alpha, "case_one", "a"), (&beta, "case_two", "b")] {
        let sentinel = dir.path().join(format!("clean-{tag}.sentinel"));
        tracker
            .record_supervisor_start(&retry, target)
            .expect("start");
        let (outcome, tally, completion, seen) =
            run_synthetic_child(target, test_name, true, &sentinel);
        assert!(outcome.is_success());
        assert!(seen);
        tracker
            .record_harness_signal(HarnessSignal::from_libtest(
                retry.clone(),
                target.clone(),
                &tally,
                completion,
                seen,
                outcome.stdout().truncated(),
            ))
            .expect("harness signal succeeds");
        tracker
            .record_supervisor_outcome(&retry, target, &outcome)
            .expect("supervisor outcome succeeds");
    }

    let published = tracker.commit(&store).expect("clean retry publishes");
    assert_eq!(published.summary().passed, 2);
    assert_eq!(
        ReceiptStore::new(dir.path().join("store"))
            .read(&retry)
            .expect("read succeeds"),
        Some(published)
    );
}
