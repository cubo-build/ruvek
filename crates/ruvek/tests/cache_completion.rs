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

use ruvek::build::process::{CancellationToken, DescendantState, ProcessPolicy, TerminationProof};
use ruvek::cache::completion::{
    ArtifactRecord, BoundProcessOutcome, CommitError, CompletionTracker, ExpectedTarget,
    HarnessKind, HarnessSignal, InvocationId, Libtest, LibtestCompletion, LibtestTarget,
    ReceiptStore, RejectionReason, StoreError, TargetEventKind, TargetId, TargetKind, TargetPhase,
    TestCaseId, Verification, run_bound_target,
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
        Some(env::current_exe().expect("current test binary path")),
        false,
        false,
    )
}

fn run_bound_without_sentinel(invocation: &InvocationId, target: &TargetId) -> BoundProcessOutcome {
    let exe = env::current_exe().expect("current test binary path");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "synthetic_fixture_alpha", "--test-threads=1"])
        .env_remove(OBSERVER_LOG_ENV)
        .env_remove(SENTINEL_FILE_ENV)
        .env_remove(EARLY_EXIT_TEST_ENV);
    let bound = run_bound_target(
        invocation.clone(),
        target.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("supervised child executes");
    assert!(bound.outcome().is_success());
    bound
}

fn run_verified_bound_test(
    invocation: &InvocationId,
    target: &TargetId,
    test_name: &str,
) -> (BoundProcessOutcome, HarnessSignal) {
    let dir = TempDir::new("verified-bound");
    let sentinel_path = dir.path().join("done.sentinel");
    let exe = env::current_exe().expect("current test binary path");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test_name, "--test-threads=1"])
        .env_remove(OBSERVER_LOG_ENV)
        .env_remove(EARLY_EXIT_TEST_ENV)
        .env(SENTINEL_FILE_ENV, &sentinel_path);
    let bound = run_bound_target(
        invocation.clone(),
        target.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("supervised child executes");
    assert!(bound.outcome().is_success());
    let sentinel_seen = fs::read_to_string(&sentinel_path)
        .map(|text| text.trim() == format!("DONE:{test_name}"))
        .unwrap_or(false);
    assert!(
        sentinel_seen,
        "expected independent sentinel for {test_name}"
    );
    let signal = HarnessSignal::from_bound_libtest(&bound, sentinel_seen);
    assert_eq!(signal.run_id(), bound.run_id());
    (bound, signal)
}

fn run_verified_terse_two_tests(
    invocation: &InvocationId,
    target: &TargetId,
) -> (BoundProcessOutcome, HarnessSignal) {
    let dir = TempDir::new("verified-terse");
    let sentinel_path = dir.path().join("terse.sentinel");
    let exe = env::current_exe().expect("current test binary path");
    let mut cmd = Command::new(exe);
    cmd.args(["synthetic_fixture_", "--quiet", "--test-threads=1"])
        .env_remove(OBSERVER_LOG_ENV)
        .env_remove(EARLY_EXIT_TEST_ENV)
        .env(SENTINEL_FILE_ENV, &sentinel_path);
    let bound = run_bound_target(
        invocation.clone(),
        target.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("supervised terse child executes");
    assert!(bound.outcome().is_success());
    let expected_sentinels = BTreeSet::from([
        "DONE:synthetic_fixture_alpha".to_owned(),
        "DONE:synthetic_fixture_beta".to_owned(),
    ]);
    let observed_sentinels: BTreeSet<String> = fs::read_to_string(&sentinel_path)
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default();
    let sentinel_seen = observed_sentinels == expected_sentinels;
    assert!(
        sentinel_seen,
        "expected sentinels for both terse fixture tests, got {observed_sentinels:?}"
    );
    let signal = HarnessSignal::from_bound_libtest(&bound, sentinel_seen);
    assert_eq!(signal.run_id(), bound.run_id());
    (bound, signal)
}

fn complete_target(
    tracker: &mut CompletionTracker,
    invocation: &InvocationId,
    target: &TargetId,
    test_name: &str,
) {
    tracker
        .record_artifact(invocation, artifact_for(target))
        .expect("artifact binds");
    tracker
        .record_supervisor_start(invocation, target)
        .expect("start succeeds");
    let (bound, signal) = run_verified_bound_test(invocation, target, test_name);
    tracker
        .record_harness_signal(signal)
        .expect("harness signal succeeds");
    tracker
        .record_supervisor_outcome(target, &bound)
        .expect("supervisor outcome succeeds");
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
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(sentinel_path)
            .expect("open sentinel file");
        writeln!(file, "DONE:{name}").expect("write sentinel");
        file.sync_all().expect("sync sentinel file");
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
            ExpectedTarget::test(lib.clone()).with_expected_tests(["synthetic_fixture_alpha"]),
            ExpectedTarget::test(it.clone()).with_expected_tests(["synthetic_fixture_beta"]),
        ],
    )
    .expect("tracker initializes");

    complete_target(&mut tracker, &invocation, &lib, "synthetic_fixture_alpha");
    complete_target(&mut tracker, &invocation, &it, "synthetic_fixture_beta");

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
    assert_eq!(
        loaded.targets()[&lib].batch_targets(),
        &BTreeSet::from([lib.to_string()])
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

    #[cfg(unix)]
    let cmd = {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf 'running 1 test\\ntest result: ok. 1 passed; 0 failed; 0 ignored\\n'",
        ]);
        command
    };
    #[cfg(windows)]
    let cmd = {
        let mut command = Command::new("cmd");
        command.args([
            "/C",
            "echo running 1 test&& echo test result: ok. 1 passed; 0 failed; 0 ignored",
        ]);
        command
    };
    let bound = run_bound_target(
        invocation.clone(),
        target.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("supervised forged stream executes");
    let signal = HarnessSignal::from_bound_libtest(&bound, true);
    assert!(matches!(
        signal.libtest_completion(),
        LibtestCompletion::Incomplete(_)
    ));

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
fn rejects_reused_libtest_results_with_wrong_target_label() {
    let inv1 = inv("inv-label-mismatch-1");
    let inv2 = inv("inv-label-mismatch-2");
    let alpha = target_it("demo", "alpha");
    let beta = target_it("demo", "beta");

    let (bound_alpha, alpha_signal) =
        run_verified_bound_test(&inv1, &alpha, "synthetic_fixture_alpha");
    assert_eq!(alpha_signal.run_id(), bound_alpha.run_id());
    assert_eq!(
        alpha_signal.completed_cases(),
        &BTreeSet::from([TestCaseId {
            target: alpha.to_string(),
            name: "synthetic_fixture_alpha".to_owned(),
        }])
    );

    // 1. Signal derived from `alpha` cannot certify a tracker expecting `beta`.
    let mut beta_only = CompletionTracker::new(inv1.clone(), [ExpectedTarget::test(beta.clone())])
        .expect("tracker initializes");
    beta_only
        .record_artifact(&inv1, artifact_for(&beta))
        .expect("artifact binds");
    beta_only
        .record_supervisor_start(&inv1, &beta)
        .expect("start");
    let err = beta_only
        .record_harness_signal(alpha_signal.clone())
        .expect_err("alpha signal must not certify beta");
    assert!(matches!(
        err,
        RejectionReason::UnexpectedTarget { ref target } if target == &alpha
    ));

    // 2. Signal derived from `(inv1, alpha)` cannot be reused for `(inv2, alpha)`.
    let mut next_inv = CompletionTracker::new(inv2.clone(), [ExpectedTarget::test(alpha.clone())])
        .expect("tracker initializes");
    next_inv
        .record_artifact(&inv2, artifact_for(&alpha))
        .expect("artifact binds");
    next_inv
        .record_supervisor_start(&inv2, &alpha)
        .expect("start");
    let err = next_inv
        .record_harness_signal(alpha_signal)
        .expect_err("inv1 signal must not certify inv2");
    assert!(matches!(
        err,
        RejectionReason::StaleInvocation {
            ref expected,
            ref observed,
        } if expected == &inv2 && observed == &inv1
    ));

    // 3. Bound outcome for `alpha` cannot certify `beta` in a multi-target invocation.
    let mut both = CompletionTracker::new(
        inv1.clone(),
        [
            ExpectedTarget::test(alpha.clone()),
            ExpectedTarget::test(beta.clone()),
        ],
    )
    .expect("tracker initializes");
    both.record_artifact(&inv1, artifact_for(&beta))
        .expect("artifact binds");
    both.record_supervisor_start(&inv1, &beta).expect("start");
    let err = both
        .record_supervisor_outcome(&beta, &bound_alpha)
        .expect_err("cross-target label reuse must be rejected");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref target,
            ref observed_label,
            ..
        } if target == &beta && observed_label == &alpha.to_string()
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
    let (bound, signal) = run_verified_bound_test(&invocation, &target, "synthetic_fixture_alpha");
    tracker.record_harness_signal(signal).expect("signal");
    tracker
        .record_supervisor_outcome(&target, &bound)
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
fn expected_tests_always_require_harness_signal() {
    let invocation = inv("inv-expected-tests-signal");
    let target = target_it("demo", "strict");

    let expected = ExpectedTarget::supervisor_only(target.clone())
        .with_expected_tests(["synthetic_fixture_alpha"]);
    assert!(expected.requires_harness_signal());
    let mut tracker =
        CompletionTracker::new(invocation.clone(), [expected]).expect("tracker initializes");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let (bound, _signal) = run_verified_bound_test(&invocation, &target, "synthetic_fixture_alpha");
    tracker
        .record_supervisor_outcome(&target, &bound)
        .expect("outcome accepted pending harness signal");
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
    let (bound, signal) = run_verified_bound_test(&invocation, &target, "synthetic_fixture_alpha");
    tracker
        .record_supervisor_outcome(&target, &bound)
        .expect("first outcome");
    let dup_term = tracker
        .record_supervisor_outcome(&target, &bound)
        .expect_err("duplicate outcome must fail");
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
        .record_harness_signal(signal.clone())
        .expect("first signal");
    let dup_sig = tracker
        .record_harness_signal(signal)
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

    complete_target(
        &mut tracker,
        &invocation,
        &expected,
        "synthetic_fixture_alpha",
    );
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
    let (bound, signal) = run_verified_bound_test(&invocation, &target, "synthetic_fixture_alpha");
    let err = tracker
        .record_supervisor_outcome(&target, &bound)
        .expect_err("outcome before start must fail");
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
    tracker.record_harness_signal(signal).expect("signal");
    let rejection = tracker
        .finalize()
        .expect_err("missing supervisor outcome must fail");
    assert!(matches!(
        rejection.primary(),
        RejectionReason::MissingSupervisorOutcome { target: t } if t == &target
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
            ExpectedTarget::test(lib.clone()).with_expected_tests(["synthetic_fixture_alpha"]),
            ExpectedTarget::test(it.clone()).with_expected_tests(["synthetic_fixture_alpha"]),
        ],
    )
    .expect("tracker initializes");

    // Target `it` finishes with SupervisorTerminated before HarnessSignaled (same run_id).
    tracker
        .record_artifact(&invocation, artifact_for(&it))
        .expect("it artifact binds");
    tracker
        .record_supervisor_start(&invocation, &it)
        .expect("it starts");
    let (bound_it, signal_it) =
        run_verified_bound_test(&invocation, &it, "synthetic_fixture_alpha");
    tracker
        .record_supervisor_outcome(&it, &bound_it)
        .expect("it supervisor ends first");
    assert_eq!(tracker.phase(&it), Some(TargetPhase::SupervisorFinished));
    tracker
        .record_harness_signal(signal_it)
        .expect("it harness signal completes target");
    assert_eq!(tracker.phase(&it), Some(TargetPhase::Completed));

    // Target `lib` finishes with HarnessSignaled before SupervisorTerminated (same run_id).
    tracker
        .record_artifact(&invocation, artifact_for(&lib))
        .expect("lib artifact binds");
    tracker
        .record_supervisor_start(&invocation, &lib)
        .expect("lib starts");
    let (bound_lib, signal_lib) =
        run_verified_bound_test(&invocation, &lib, "synthetic_fixture_alpha");
    tracker
        .record_harness_signal(signal_lib)
        .expect("lib harness ends first");
    assert_eq!(tracker.phase(&lib), Some(TargetPhase::HarnessFinished));
    tracker
        .record_supervisor_outcome(&lib, &bound_lib)
        .expect("lib supervisor completes target");
    assert_eq!(tracker.phase(&lib), Some(TargetPhase::Completed));

    let receipt = tracker.finalize().expect("reordered valid events succeed");
    assert_eq!(receipt.targets().len(), 2);
    assert_eq!(
        receipt.targets()[&lib].completed_tests(),
        &BTreeSet::from(["synthetic_fixture_alpha".to_owned()])
    );
    assert_eq!(
        receipt.targets()[&it].completed_tests(),
        &BTreeSet::from(["synthetic_fixture_alpha".to_owned()])
    );
}

#[test]
fn catalog_contract_rejects_filtered_out_expected_test_on_zero_exit() {
    let invocation = inv("inv-missing-catalog-test");
    let target = target_it("demo", "it");
    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone())
            .with_expected_tests(["synthetic_fixture_alpha", "synthetic_fixture_beta"])],
    )
    .expect("tracker initializes");

    tracker
        .record_artifact(&invocation, artifact_for(&target))
        .expect("artifact");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start");
    let (_bound, signal) = run_verified_bound_test(&invocation, &target, "synthetic_fixture_alpha");
    let err = tracker
        .record_harness_signal(signal)
        .expect_err("missing catalog test must be rejected");
    assert!(matches!(
        err,
        RejectionReason::MissingExpectedTests { missing, .. }
            if missing == BTreeSet::from(["synthetic_fixture_beta".to_owned()])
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
    complete_target(
        &mut tracker,
        &invocation,
        &target,
        "synthetic_fixture_alpha",
    );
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
    let summary_line = valid
        .lines()
        .find(|line| line.starts_with("summary\t"))
        .expect("summary line");
    let divergent = valid.replace(summary_line, "summary\t99\t99\t99\t99\t0\t0\t0");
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
    let dir = TempDir::new("bound-identity-and-cross-run");
    let store = ReceiptStore::new(dir.path());
    let inv1 = inv("inv-bound-1");
    let inv2 = inv("inv-bound-2");
    let alpha = target_it("ruvek", "synthetic_fixture_alpha");
    let beta = target_it("ruvek", "synthetic_fixture_beta");

    let (bound_alpha_1, signal_alpha_1) =
        run_verified_bound_test(&inv1, &alpha, "synthetic_fixture_alpha");
    let (bound_alpha_2, signal_alpha_2) =
        run_verified_bound_test(&inv1, &alpha, "synthetic_fixture_alpha");
    assert_ne!(bound_alpha_1.run_id(), bound_alpha_2.run_id());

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
        .record_supervisor_outcome(&beta, &bound_alpha_1)
        .expect_err("outcome bound to alpha must not prove beta");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref target,
            ref observed_label,
            ..
        } if target == &beta && observed_label == &alpha.to_string()
    ));

    // 2. Same bound outcome and signal for `inv1` cannot prove `alpha` in `inv2`.
    let mut tracker2 = CompletionTracker::new(inv2.clone(), [ExpectedTarget::test(alpha.clone())])
        .expect("tracker2 initializes");
    tracker2
        .record_artifact(&inv2, artifact_for(&alpha))
        .expect("alpha artifact");
    tracker2
        .record_supervisor_start(&inv2, &alpha)
        .expect("alpha starts");
    let err = tracker2
        .record_supervisor_outcome(&alpha, &bound_alpha_1)
        .expect_err("outcome bound to inv1 must not prove inv2");
    assert!(matches!(
        err,
        RejectionReason::StaleInvocation { ref expected, ref observed }
            if expected == &inv2 && observed == &inv1
    ));
    let sig_err = tracker2
        .record_harness_signal(signal_alpha_1.clone())
        .expect_err("signal bound to inv1 must not prove inv2");
    assert!(matches!(
        sig_err,
        RejectionReason::StaleInvocation { ref expected, ref observed }
            if expected == &inv2 && observed == &inv1
    ));

    // 3. Cross-execution mixing under the SAME `(inv1, alpha)` is rejected in BOTH arrival orders.
    let inv_cross_ts = inv("inv-cross-term-then-sig");
    let (cross_b1, _cross_s1) =
        run_verified_bound_test(&inv_cross_ts, &alpha, "synthetic_fixture_alpha");
    let (_cross_b2, cross_s2) =
        run_verified_bound_test(&inv_cross_ts, &alpha, "synthetic_fixture_alpha");
    let mut cross_ts =
        CompletionTracker::new(inv_cross_ts.clone(), [ExpectedTarget::test(alpha.clone())])
            .expect("cross_ts initializes");
    cross_ts
        .record_artifact(&inv_cross_ts, artifact_for(&alpha))
        .expect("artifact");
    cross_ts
        .record_supervisor_start(&inv_cross_ts, &alpha)
        .expect("start");
    cross_ts
        .record_supervisor_outcome(&alpha, &cross_b1)
        .expect("terminal from run 1 accepted");
    let err = cross_ts
        .record_harness_signal(cross_s2.clone())
        .expect_err("signal from run 2 must not pair with terminal from run 1");
    assert_eq!(
        err,
        RejectionReason::RunIdMismatch {
            target: alpha.clone(),
            expected_run_id: cross_b1.run_id(),
            observed_run_id: cross_s2.run_id(),
        }
    );
    let CommitError::Rejected(rej_ts) = cross_ts
        .commit(&store)
        .expect_err("cross-run mix must not publish")
    else {
        panic!("expected rejection");
    };
    assert!(matches!(
        rej_ts.primary(),
        RejectionReason::RunIdMismatch { target, .. } if target == &alpha
    ));
    assert_eq!(store.read(&inv_cross_ts).expect("read"), None);

    let inv_cross_st = inv("inv-cross-sig-then-term");
    let (_cross_b3, cross_s3) =
        run_verified_bound_test(&inv_cross_st, &alpha, "synthetic_fixture_alpha");
    let (cross_b4, _cross_s4) =
        run_verified_bound_test(&inv_cross_st, &alpha, "synthetic_fixture_alpha");
    let mut cross_st =
        CompletionTracker::new(inv_cross_st.clone(), [ExpectedTarget::test(alpha.clone())])
            .expect("cross_st initializes");
    cross_st
        .record_artifact(&inv_cross_st, artifact_for(&alpha))
        .expect("artifact");
    cross_st
        .record_supervisor_start(&inv_cross_st, &alpha)
        .expect("start");
    cross_st
        .record_harness_signal(cross_s3.clone())
        .expect("signal from run 3 accepted");
    let err = cross_st
        .record_supervisor_outcome(&alpha, &cross_b4)
        .expect_err("terminal from run 4 must not pair with signal from run 3");
    assert_eq!(
        err,
        RejectionReason::RunIdMismatch {
            target: alpha.clone(),
            expected_run_id: cross_s3.run_id(),
            observed_run_id: cross_b4.run_id(),
        }
    );
    let CommitError::Rejected(rej_st) = cross_st
        .commit(&store)
        .expect_err("cross-run mix must not publish")
    else {
        panic!("expected rejection");
    };
    assert!(matches!(
        rej_st.primary(),
        RejectionReason::RunIdMismatch { target, .. } if target == &alpha
    ));
    assert_eq!(store.read(&inv_cross_st).expect("read"), None);

    // 4. Inverse control: matching `signal_alpha_1` and `bound_alpha_1` (same run_id) commits cleanly.
    let mut control = CompletionTracker::new(inv1.clone(), [ExpectedTarget::test(alpha.clone())])
        .expect("control initializes");
    control
        .record_artifact(&inv1, artifact_for(&alpha))
        .expect("artifact");
    control
        .record_supervisor_start(&inv1, &alpha)
        .expect("start");
    control
        .record_harness_signal(signal_alpha_1)
        .expect("matching bound signal succeeds");
    control
        .record_supervisor_outcome(&alpha, &bound_alpha_1)
        .expect("bound outcome succeeds for its original invocation, target, and run_id");
    let published = control.commit(&store).expect("matching bound run commits");
    assert_eq!(published.summary().passed, 1);
    assert_eq!(
        ReceiptStore::new(dir.path())
            .read(&inv1)
            .expect("fresh read"),
        Some(published)
    );
    // Keep second run referenced so compiler verifies distinct run_id values.
    assert_eq!(signal_alpha_2.run_id(), bound_alpha_2.run_id());
}

#[test]
fn terse_batch_preserves_immutable_target_identity_without_names_or_catalog() {
    let dir = TempDir::new("terse-control");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-terse-identity");
    let other_inv = inv("inv-terse-other");
    let alpha = target_it("demo", "alpha");
    let beta = target_it("demo", "beta");

    // 1. Parser corroborates terse `..` batches and preserves immutable batch_targets without names.
    let mut parser = Libtest::new(Verification::Corroborate);
    parser.enter_target(LibtestTarget::Test(alpha.to_string()));
    parser.line("running 2 tests");
    parser.line("..");
    parser.line("test result: ok. 2 passed; 0 failed; 0 ignored");
    let (alpha_terse_tally, completion) = parser.finish();
    assert_eq!(completion, LibtestCompletion::Complete);
    assert!(alpha_terse_tally.passed_tests().is_empty());
    assert_eq!(alpha_terse_tally.batch_targets(), [alpha.to_string()]);

    let mut unnamed_parser = Libtest::new(Verification::Corroborate);
    unnamed_parser.line("running 2 tests");
    unnamed_parser.line("..");
    unnamed_parser.line("test result: ok. 2 passed; 0 failed; 0 ignored");
    let (unnamed_tally, unnamed_comp) = unnamed_parser.finish();
    assert_eq!(unnamed_comp, LibtestCompletion::Complete);
    assert_eq!(unnamed_tally.batch_targets(), [""]);

    // 2. Real supervised terse `..` batch from `alpha` preserves target, invocation, and run_id.
    let (bound_terse, signal_terse) = run_verified_terse_two_tests(&invocation, &alpha);
    assert!(signal_terse.completed_cases().is_empty());
    assert_eq!(
        signal_terse.batch_targets(),
        &BTreeSet::from([alpha.to_string()])
    );
    assert_eq!(signal_terse.receipt().passed, 2);
    assert_eq!(signal_terse.run_id(), bound_terse.run_id());

    // Terse signal/outcome from `alpha` cannot certify `beta` or `other_inv`.
    let mut beta_tracker =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(beta.clone())])
            .expect("beta tracker initializes");
    beta_tracker
        .record_artifact(&invocation, artifact_for(&beta))
        .expect("artifact");
    beta_tracker
        .record_supervisor_start(&invocation, &beta)
        .expect("start");
    let err = beta_tracker
        .record_harness_signal(signal_terse.clone())
        .expect_err("terse batch from alpha must not certify beta");
    assert!(matches!(
        err,
        RejectionReason::UnexpectedTarget { ref target } if target == &alpha
    ));
    let err = beta_tracker
        .record_supervisor_outcome(&beta, &bound_terse)
        .expect_err("terse bound outcome from alpha must not certify beta");
    assert!(matches!(
        err,
        RejectionReason::TargetLabelMismatch {
            ref target,
            ref observed_label,
            ..
        } if target == &beta && observed_label == &alpha.to_string()
    ));

    let mut other_inv_tracker =
        CompletionTracker::new(other_inv.clone(), [ExpectedTarget::test(alpha.clone())])
            .expect("other_inv tracker initializes");
    other_inv_tracker
        .record_artifact(&other_inv, artifact_for(&alpha))
        .expect("artifact");
    other_inv_tracker
        .record_supervisor_start(&other_inv, &alpha)
        .expect("start");
    let err = other_inv_tracker
        .record_harness_signal(signal_terse.clone())
        .expect_err("terse signal from invocation must not certify other_inv");
    assert!(matches!(err, RejectionReason::StaleInvocation { .. }));

    // 3. Single test without sentinel cannot publish (neither 1 pass nor 2 passes via cross-run mix).
    let inv_no_sentinel = inv("inv-single-without-sentinel");
    let bound_single_no_sentinel = run_bound_without_sentinel(&inv_no_sentinel, &alpha);
    let signal_single_no_sentinel =
        HarnessSignal::from_bound_libtest(&bound_single_no_sentinel, false);
    assert_eq!(signal_single_no_sentinel.receipt().passed, 1);
    assert!(!signal_single_no_sentinel.final_sentinel_seen());

    let mut direct_no_sentinel = CompletionTracker::new(
        inv_no_sentinel.clone(),
        [ExpectedTarget::test(alpha.clone())],
    )
    .expect("direct_no_sentinel initializes");
    direct_no_sentinel
        .record_artifact(&inv_no_sentinel, artifact_for(&alpha))
        .expect("artifact");
    direct_no_sentinel
        .record_supervisor_start(&inv_no_sentinel, &alpha)
        .expect("start");
    let err = direct_no_sentinel
        .record_harness_signal(signal_single_no_sentinel)
        .expect_err("single test without sentinel must be rejected");
    assert!(matches!(err, RejectionReason::PrematureExit { .. }));
    direct_no_sentinel
        .record_supervisor_outcome(&alpha, &bound_single_no_sentinel)
        .expect("terminal recorded on rejected slot");
    assert!(direct_no_sentinel.commit(&store).is_err());
    assert_eq!(store.read(&inv_no_sentinel).expect("read"), None);

    // Even if a separate 2-pass terse run executes under the same invocation, pairing its
    // 2-pass signal with `bound_single_no_sentinel` is rejected in BOTH arrival orders.
    let (_bound_two, signal_two) = run_verified_terse_two_tests(&inv_no_sentinel, &alpha);
    assert_eq!(signal_two.receipt().passed, 2);
    assert_ne!(signal_two.run_id(), bound_single_no_sentinel.run_id());

    for signal_first in [true, false] {
        let mix_inv = inv(&format!("inv-terse-mix-{signal_first}"));
        let bound_one = run_bound_without_sentinel(&mix_inv, &alpha);
        let (_bound_terse_mix, sig_two_mix) = run_verified_terse_two_tests(&mix_inv, &alpha);
        let mut mix_tracker =
            CompletionTracker::new(mix_inv.clone(), [ExpectedTarget::test(alpha.clone())])
                .expect("mix tracker initializes");
        mix_tracker
            .record_artifact(&mix_inv, artifact_for(&alpha))
            .expect("artifact");
        mix_tracker
            .record_supervisor_start(&mix_inv, &alpha)
            .expect("start");
        if signal_first {
            mix_tracker
                .record_harness_signal(sig_two_mix.clone())
                .expect("terse signal accepted first");
            let err = mix_tracker
                .record_supervisor_outcome(&alpha, &bound_one)
                .expect_err("single-test terminal without sentinel must be rejected on run_id");
            assert_eq!(
                err,
                RejectionReason::RunIdMismatch {
                    target: alpha.clone(),
                    expected_run_id: sig_two_mix.run_id(),
                    observed_run_id: bound_one.run_id(),
                }
            );
        } else {
            mix_tracker
                .record_supervisor_outcome(&alpha, &bound_one)
                .expect("single-test terminal accepted first");
            let err = mix_tracker
                .record_harness_signal(sig_two_mix.clone())
                .expect_err("2-pass terse signal from another run must be rejected on run_id");
            assert_eq!(
                err,
                RejectionReason::RunIdMismatch {
                    target: alpha.clone(),
                    expected_run_id: bound_one.run_id(),
                    observed_run_id: sig_two_mix.run_id(),
                }
            );
        }
        let CommitError::Rejected(rej) = mix_tracker
            .commit(&store)
            .expect_err("two passes must never publish for single test without sentinel")
        else {
            panic!("expected rejection");
        };
        assert!(matches!(
            rej.primary(),
            RejectionReason::RunIdMismatch { target, .. } if target == &alpha
        ));
        assert_eq!(store.read(&mix_inv).expect("read"), None);
    }

    // 4. Inverse control: terse 2-test batch with verified sentinels and matching run_id commits.
    let mut control =
        CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(alpha.clone())])
            .expect("control initializes");
    control
        .record_artifact(&invocation, artifact_for(&alpha))
        .expect("artifact");
    control
        .record_supervisor_start(&invocation, &alpha)
        .expect("start");
    control
        .record_harness_signal(signal_terse)
        .expect("terse batch for matching target and run_id succeeds");
    control
        .record_supervisor_outcome(&alpha, &bound_terse)
        .expect("bound outcome with matching run_id succeeds");
    let published = control.commit(&store).expect("terse control commits");
    assert_eq!(published.summary().passed, 2);
    assert!(published.targets()[&alpha].completed_tests().is_empty());
    assert_eq!(
        published.targets()[&alpha].batch_targets(),
        &BTreeSet::from([alpha.to_string()])
    );
    let reloaded = ReceiptStore::new(dir.path())
        .read(&invocation)
        .expect("reload succeeds")
        .expect("receipt visible");
    assert_eq!(reloaded, published);
}

#[test]
fn store_rejects_missing_required_artifact_passed_or_batch_target_lines_with_intact_end() {
    let dir = TempDir::new("store-required-lines");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-required-lines");
    let target = target_lib("demo", "demo");

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone()).with_expected_tests(["synthetic_fixture_alpha"])],
    )
    .expect("tracker initializes");
    complete_target(
        &mut tracker,
        &invocation,
        &target,
        "synthetic_fixture_alpha",
    );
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

    // 4. Removing the `batch_target` line while leaving END and totals intact must fail.
    let without_batch: String = valid
        .lines()
        .filter(|line| !line.starts_with("batch_target\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, &without_batch).expect("write without batch_target");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("missing batch_target")
    ));

    // 5. Removing the `target_req` line while leaving END and totals intact must fail.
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

    // 6. Inverse control: restoring the intact file succeeds.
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
        let sentinel_seen = fs::read_to_string(sentinel_path)
            .map(|text| text.trim() == format!("DONE:{test_name}"))
            .unwrap_or(false);
        let signal = HarnessSignal::from_bound_libtest(&bound, sentinel_seen);
        (bound, signal, sentinel_seen)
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
        let (bound, signal, sentinel_seen) =
            run_real_rust_test(&invocation, target, test_name, false, &observer, &sentinel);
        assert!(bound.outcome().is_success());
        assert_eq!(signal.libtest_completion(), &LibtestCompletion::Complete);
        assert!(sentinel_seen);
        let observed = fs::read_to_string(&observer).expect("read observer log");
        let events: Vec<&str> = observed.lines().collect();
        assert_eq!(
            events,
            [format!("START:{test_name}"), format!("FINISH:{test_name}")]
        );

        tracker
            .record_harness_signal(signal)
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
        let (bound_first, signal_first, seen_first) = run_real_rust_test(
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
            .record_harness_signal(signal_first)
            .expect_err("early exit without sentinel must be rejected");
        assert!(matches!(
            err,
            RejectionReason::PrematureExit { ref target, .. } if target == first.0
        ));
        assert_eq!(tracker.phase(first.0), Some(TargetPhase::Rejected));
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
        let (bound_second, signal_second, seen_second) = run_real_rust_test(
            &invocation,
            second.0,
            second.1,
            false,
            &observer,
            &sentinel_second,
        );
        assert!(bound_second.outcome().is_success());
        assert_eq!(
            signal_second.libtest_completion(),
            &LibtestCompletion::Complete
        );
        assert!(seen_second);
        tracker
            .record_harness_signal(signal_second)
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
        let CommitError::Rejected(rejection) = commit_err else {
            panic!("expected completion rejection, got store error");
        };
        assert!(matches!(
            rejection.primary(),
            RejectionReason::PrematureExit { target, .. } if target == first.0
        ));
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
        let (bound, signal, seen) =
            run_real_rust_test(&retry, target, test_name, false, &observer, &sentinel);
        assert!(bound.outcome().is_success());
        assert_eq!(signal.libtest_completion(), &LibtestCompletion::Complete);
        assert!(seen);
        tracker
            .record_harness_signal(signal)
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

#[test]
fn store_versions_v2_and_reads_legacy_v1_without_inferring_harness() {
    let dir = TempDir::new("store-v1-v2-versioning");
    let store = ReceiptStore::new(dir.path());
    let invocation = inv("inv-v2-current");
    let target = target_lib("demo", "demo");

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone()).with_expected_tests(["synthetic_fixture_alpha"])],
    )
    .expect("tracker initializes");
    complete_target(
        &mut tracker,
        &invocation,
        &target,
        "synthetic_fixture_alpha",
    );
    let published = tracker.commit(&store).expect("v2 commit succeeds");
    assert_eq!(
        published.targets()[&target].harness_kind(),
        Some(HarnessKind::Libtest)
    );

    let v2_path = store.receipt_path(&invocation);
    let valid_v2 = fs::read_to_string(&v2_path).expect("read committed v2 file");
    assert!(valid_v2.starts_with("ruvek-completion-receipt-v2\n"));

    // v2 requires the explicit `harness` line and 2-column target-qualified `passed` records.
    let v2_without_harness: String = valid_v2
        .lines()
        .filter(|line| !line.starts_with("harness\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&v2_path, &v2_without_harness).expect("write v2 without harness");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { detail, .. }) if detail.contains("missing harness line")
    ));

    let v2_one_col_passed: String = valid_v2
        .lines()
        .map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["passed", _target_hex, name_hex] => format!("passed\t{name_hex}\n"),
                _ => format!("{line}\n"),
            }
        })
        .collect();
    fs::write(&v2_path, &v2_one_col_passed).expect("write v2 with 1-col passed");
    assert!(matches!(
        store.read(&invocation),
        Err(StoreError::CorruptReceipt { .. })
    ));

    // Restore valid v2 file and verify clean round-trip.
    fs::write(&v2_path, &valid_v2).expect("restore valid v2");
    assert_eq!(store.read(&invocation).expect("read v2"), Some(published));

    // Build an authentic legacy v1 receipt (v1 header, no `harness` line, 1-column `passed`).
    let hex = |s: &str| -> String { s.bytes().map(|b| format!("{b:02x}")).collect() };
    let legacy_inv = inv("inv-v1-legacy");
    let legacy_path = store.receipt_path(&legacy_inv);
    let valid_v1: String = valid_v2
        .lines()
        .filter_map(|line| {
            if line == "ruvek-completion-receipt-v2" {
                return Some("ruvek-completion-receipt-v1\n".to_owned());
            }
            if line.starts_with("invocation\t") {
                return Some(format!("invocation\t{}\n", hex(legacy_inv.as_str())));
            }
            if line.starts_with("harness\t") {
                return None;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["passed", _target_hex, name_hex] => Some(format!("passed\t{name_hex}\n")),
                _ => Some(format!("{line}\n")),
            }
        })
        .collect();
    fs::write(&legacy_path, &valid_v1).expect("write legacy v1 receipt");

    let decoded_v1 = ReceiptStore::new(dir.path())
        .read(&legacy_inv)
        .expect("legacy v1 receipt reads cleanly")
        .expect("legacy v1 receipt exists");
    assert_eq!(decoded_v1.invocation(), &legacy_inv);
    assert_eq!(decoded_v1.targets()[&target].harness_kind(), None);
    assert_eq!(
        decoded_v1.targets()[&target].completed_tests(),
        &BTreeSet::from(["synthetic_fixture_alpha".to_owned()])
    );
    assert_eq!(
        decoded_v1.targets()[&target].completed_cases(),
        &BTreeSet::from([TestCaseId {
            target: target.to_string(),
            name: "synthetic_fixture_alpha".to_owned(),
        }])
    );

    // Truncated legacy v1 receipts (missing END) still fail with `TruncatedReceipt`.
    fs::write(&legacy_path, valid_v1.trim_end_matches("END\n")).expect("write truncated v1");
    assert!(matches!(
        store.read(&legacy_inv),
        Err(StoreError::TruncatedReceipt { .. })
    ));

    // Injecting a v2 `harness` record into a v1 receipt is rejected as corrupt.
    let hybrid_v1 = valid_v1.replace("END\n", "harness\tlibtest\nEND\n");
    fs::write(&legacy_path, &hybrid_v1).expect("write hybrid v1");
    assert!(matches!(
        store.read(&legacy_inv),
        Err(StoreError::CorruptReceipt { .. })
    ));
}
