// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Paired single-factor Control vs. Candidate experiments for issue `cubo-build/ruvek#80`.
//!
//! Compares ordinary supervised Cargo restart (`ControlCargoRestart`) against a
//! consumer-supplied opt-in reload adapter (`CandidateOptInAdapter`) on identical synthetic
//! request streams without binary patching, ABI guarantees, or protocol-specific behavior.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use ruvek::build::process::{
    CancellationToken, ProcessOutcome, ProcessPolicy, TerminationProof, run_supervised,
};
use ruvek::build::watch::{
    BuildExecution, GenerationStatus, WatchError, WatchNotification, WatchPolicy, WatchRunner,
    WatchSession, WorkspaceFingerprint,
};

use ruvek_build_reload_fixture::adapter::{
    CoherentOptInAdapter, DroppingAdapter, FailingApplyAdapter, MidFlightMutatingAdapter,
    ReloadAdapter, StaleServingAdapter, TimeoutApplyAdapter,
};
use ruvek_build_reload_fixture::model::{
    AdapterDecision, EditKind, EditSpec, FallbackReason, IncompatibilityReason, LossReason,
    RequestOutcome, RetentionRejection, ScenarioInput, SyntheticRequest,
};
use ruvek_build_reload_fixture::{PairedComparison, format_metrics_row};

const HELPER_ENV: &str = "RUVEK_BUILD_RELOAD_FIXTURE_HELPER";
static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn base_stream() -> Vec<SyntheticRequest> {
    vec![
        // Completes before the edit occurs.
        SyntheticRequest::new(1, 0, 40),
        // In-flight across edit (t=100) and through compile/restart window (t=300..450).
        SyntheticRequest::new(2, 80, 320),
        // Issued after fast adapter apply (t=120), but during ordinary Cargo compile (t=100..300).
        SyntheticRequest::new(3, 140, 20),
        // Issued during ordinary restart downtime (t=300..450).
        SyntheticRequest::new(4, 340, 20),
        // Issued after ordinary restart is ready (t>=450).
        SyntheticRequest::new(5, 500, 20),
    ]
}

fn burst_stream() -> Vec<SyntheticRequest> {
    vec![
        SyntheticRequest::new(1, 10, 30),
        SyntheticRequest::new(2, 70, 120),
        SyntheticRequest::new(3, 95, 180),
        SyntheticRequest::new(4, 125, 25),
        SyntheticRequest::new(5, 210, 25),
        SyntheticRequest::new(6, 500, 25),
    ]
}

fn scenario_with_kind(
    name: &str,
    kind: EditKind,
    requests: Vec<SyntheticRequest>,
) -> ScenarioInput {
    let edit = EditSpec::new(1, 100, 2, "gen-2-reply", kind, 200, 150, 20);
    ScenarioInput::new(name, 1, "gen-1-reply", edit, requests)
}

#[test]
fn control_compatible_edit_preserves_process_and_keeps_in_flight_coherent() {
    let input = scenario_with_kind(
        "compatible-edit-in-flight-coherent",
        EditKind::Compatible,
        base_stream(),
    );
    let mut adapter = CoherentOptInAdapter;
    let cmp = PairedComparison::run(&input, Some(&mut adapter));

    // Control: ordinary supervised Cargo restart replaces process, loses straddling/downtime
    // requests, and reaches first correct response only after compile + restart (t=520).
    assert_eq!(cmp.control().initial_process_id(), 1);
    assert_eq!(cmp.control().final_process_id(), 2);
    assert_eq!(cmp.control().process_restarts(), 1);
    assert!(!cmp.control().process_preserved());
    assert_eq!(cmp.control().first_correct_response_ms(), Some(520));
    assert_eq!(cmp.control().edit_to_first_correct_ms(), Some(420));
    assert_eq!(cmp.control().lost_requests(), 2);
    assert!(matches!(
        cmp.control().decisions(),
        [AdapterDecision::NoAdapterConfigured {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
        }]
    ));

    // Candidate: preserves process identity (pid 1 -> 1), completes in-flight req #2 under
    // coherent generation 1, serves req #3 under generation 2 at t=160 (delta=60 ms vs 420 ms),
    // with zero lost, inconsistent, or stale requests.
    assert_eq!(cmp.candidate().initial_process_id(), 1);
    assert_eq!(cmp.candidate().final_process_id(), 1);
    assert_eq!(cmp.candidate().process_restarts(), 0);
    assert!(cmp.candidate().process_preserved());
    assert!(cmp.candidate().retention_accepted());
    assert_eq!(cmp.candidate().first_correct_response_ms(), Some(160));
    assert_eq!(cmp.candidate().edit_to_first_correct_ms(), Some(60));
    assert_eq!(cmp.candidate().completed_coherent(), 5);
    assert_eq!(cmp.candidate().lost_requests(), 0);
    assert_eq!(cmp.candidate().inconsistent_outputs(), 0);
    assert_eq!(cmp.candidate().stale_served_as_current(), 0);
    assert!(matches!(
        cmp.candidate().decisions(),
        [AdapterDecision::RetainedProcess {
            from_generation: 1,
            to_generation: 2,
            process_id: 1,
            drained_in_flight: 1,
        }]
    ));

    // In-flight request #2 must complete coherently under generation 1.
    assert_eq!(
        cmp.candidate().outcomes()[1],
        RequestOutcome::Completed {
            request_id: 2,
            process_id: 1,
            start_generation: 1,
            finish_generation: 1,
            reply_tag: "gen-1-reply".to_string(),
            completed_at_ms: 400,
        }
    );
    // First post-apply request #3 must reflect the edited generation 2.
    assert!(cmp.candidate().outcomes()[2].is_correct_for(2, "gen-2-reply"));
}

#[test]
fn compatible_edit_under_burst_stream_maintains_per_request_generation_coherence() {
    let input = scenario_with_kind(
        "compatible-edit-burst-stream",
        EditKind::Compatible,
        burst_stream(),
    );
    let mut adapter = CoherentOptInAdapter;
    let cmp = PairedComparison::run(&input, Some(&mut adapter));

    assert!(cmp.candidate().process_preserved());
    assert!(cmp.candidate().retention_accepted());
    assert_eq!(cmp.candidate().completed_coherent(), 6);
    assert_eq!(cmp.candidate().lost_requests(), 0);
    assert_eq!(cmp.candidate().inconsistent_outputs(), 0);
    assert_eq!(cmp.candidate().stale_served_as_current(), 0);
    assert_eq!(cmp.candidate().first_correct_response_ms(), Some(150));
    assert_eq!(cmp.candidate().edit_to_first_correct_ms(), Some(50));

    // Control restarts and reaches first correct response only at req #6 (t=525).
    assert_eq!(cmp.control().process_restarts(), 1);
    assert_eq!(cmp.control().first_correct_response_ms(), Some(525));
    assert_eq!(cmp.control().edit_to_first_correct_ms(), Some(425));

    // Requests #2 and #3 started before apply_ready_ms (120) and stay on generation 1.
    assert!(cmp.candidate().outcomes()[1].is_correct_for(1, "gen-1-reply"));
    assert!(cmp.candidate().outcomes()[2].is_correct_for(1, "gen-1-reply"));
    // Requests #4, #5, #6 started at or after apply_ready_ms (120) and serve generation 2.
    assert!(cmp.candidate().outcomes()[3].is_correct_for(2, "gen-2-reply"));
    assert!(cmp.candidate().outcomes()[4].is_correct_for(2, "gen-2-reply"));
    assert!(cmp.candidate().outcomes()[5].is_correct_for(2, "gen-2-reply"));
}

#[test]
fn negative_incompatible_edits_restart_with_explicit_reason_and_never_serve_stale() {
    let cases = [
        (
            "incompatible-signature-edit",
            IncompatibilityReason::SignatureChange,
        ),
        (
            "incompatible-state-layout-edit",
            IncompatibilityReason::StateLayoutChange,
        ),
        (
            "incompatible-startup-contract-edit",
            IncompatibilityReason::StartupContractChange,
        ),
    ];

    for (name, reason) in cases {
        let input = scenario_with_kind(
            name,
            EditKind::Incompatible {
                reason: reason.clone(),
            },
            base_stream(),
        );
        let mut adapter = CoherentOptInAdapter;
        let cmp = PairedComparison::run(&input, Some(&mut adapter));

        assert!(!cmp.candidate().process_preserved(), "{name}");
        assert!(!cmp.candidate().retention_accepted(), "{name}");
        assert_eq!(cmp.candidate().initial_process_id(), 1, "{name}");
        assert_eq!(cmp.candidate().final_process_id(), 2, "{name}");
        assert_eq!(cmp.candidate().process_restarts(), 1, "{name}");
        assert_eq!(cmp.candidate().stale_served_as_current(), 0, "{name}");
        assert_eq!(
            cmp.candidate().first_correct_response_ms(),
            cmp.control().first_correct_response_ms(),
            "{name}"
        );
        assert_eq!(
            cmp.candidate().outcomes(),
            cmp.control().outcomes(),
            "{name}"
        );
        assert_eq!(
            cmp.candidate().decisions(),
            &[AdapterDecision::FallbackToRestart {
                from_generation: 1,
                to_generation: 2,
                old_process_id: 1,
                new_process_id: 2,
                reason: FallbackReason::IncompatibleEdit(reason),
            }],
            "{name}"
        );
    }
}

#[test]
fn negative_adapter_apply_failure_and_timeout_fall_back_to_ordinary_restart() {
    let input_fail = scenario_with_kind(
        "adapter-apply-failure-fallback",
        EditKind::Compatible,
        base_stream(),
    );
    let mut failing = FailingApplyAdapter::new("route-table-lock-failed");
    let cmp_fail = PairedComparison::run(&input_fail, Some(&mut failing));
    assert!(!cmp_fail.candidate().process_preserved());
    assert_eq!(cmp_fail.candidate().process_restarts(), 1);
    assert_eq!(
        cmp_fail.candidate().outcomes(),
        cmp_fail.control().outcomes()
    );
    assert_eq!(
        cmp_fail.candidate().decisions(),
        &[AdapterDecision::FallbackToRestart {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
            reason: FallbackReason::AdapterApplyFailed("route-table-lock-failed".to_string()),
        }]
    );

    let input_timeout = scenario_with_kind(
        "adapter-apply-timeout-fallback",
        EditKind::Compatible,
        base_stream(),
    );
    let mut timeout = TimeoutApplyAdapter;
    let cmp_timeout = PairedComparison::run(&input_timeout, Some(&mut timeout));
    assert!(!cmp_timeout.candidate().process_preserved());
    assert_eq!(cmp_timeout.candidate().process_restarts(), 1);
    assert_eq!(
        cmp_timeout.candidate().outcomes(),
        cmp_timeout.control().outcomes()
    );
    assert_eq!(
        cmp_timeout.candidate().decisions(),
        &[AdapterDecision::FallbackToRestart {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
            reason: FallbackReason::AdapterTimedOut,
        }]
    );
}

#[test]
fn regression_removing_adapter_reproduces_ordinary_cargo_restart() {
    let input = scenario_with_kind(
        "adapter-removed-regression",
        EditKind::Compatible,
        base_stream(),
    );
    let cmp = PairedComparison::run(&input, None);

    assert_eq!(
        cmp.candidate().initial_process_id(),
        cmp.control().initial_process_id()
    );
    assert_eq!(
        cmp.candidate().final_process_id(),
        cmp.control().final_process_id()
    );
    assert_eq!(
        cmp.candidate().process_restarts(),
        cmp.control().process_restarts()
    );
    assert_eq!(
        cmp.candidate().first_correct_response_ms(),
        cmp.control().first_correct_response_ms()
    );
    assert_eq!(
        cmp.candidate().edit_to_first_correct_ms(),
        cmp.control().edit_to_first_correct_ms()
    );
    assert_eq!(cmp.candidate().outcomes(), cmp.control().outcomes());
    assert_eq!(
        cmp.candidate().total_transition_cost_ms(),
        cmp.control().total_transition_cost_ms()
    );
    assert!(!cmp.candidate().process_preserved());
    assert!(!cmp.candidate().retention_accepted());
    assert_eq!(
        cmp.candidate().decisions(),
        &[AdapterDecision::FallbackToRestart {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
            reason: FallbackReason::AdapterRemoved,
        }]
    );
}

#[test]
fn regression_rejects_process_retention_on_lost_inconsistent_or_stale_output() {
    // 1. Faulty adapter drops in-flight request -> reject retention & force restart.
    let drop_input = scenario_with_kind(
        "faulty-adapter-drops-in-flight",
        EditKind::Compatible,
        base_stream(),
    );
    let mut dropping = DroppingAdapter;
    let cmp_drop = PairedComparison::run(&drop_input, Some(&mut dropping));
    assert!(!cmp_drop.candidate().retention_accepted());
    assert!(!cmp_drop.candidate().process_preserved());
    assert_eq!(cmp_drop.candidate().process_restarts(), 1);
    assert_eq!(cmp_drop.candidate().lost_requests(), 1);
    assert!(matches!(
        cmp_drop.candidate().outcomes()[1],
        RequestOutcome::Lost {
            request_id: 2,
            reason: LossReason::AdapterDroppedInFlight,
            ..
        }
    ));
    assert_eq!(
        cmp_drop.candidate().decisions(),
        &[AdapterDecision::RejectedRetention {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
            reason: RetentionRejection::LostInFlightRequest { lost_count: 1 },
        }]
    );

    // 2. Faulty adapter mutates generation mid-flight -> reject retention & force restart.
    let mutate_input = scenario_with_kind(
        "faulty-adapter-mid-flight-mutation",
        EditKind::Compatible,
        base_stream(),
    );
    let mut mutating = MidFlightMutatingAdapter;
    let cmp_mutate = PairedComparison::run(&mutate_input, Some(&mut mutating));
    assert!(!cmp_mutate.candidate().retention_accepted());
    assert!(!cmp_mutate.candidate().process_preserved());
    assert_eq!(cmp_mutate.candidate().process_restarts(), 1);
    assert_eq!(cmp_mutate.candidate().inconsistent_outputs(), 1);
    assert!(matches!(
        cmp_mutate.candidate().outcomes()[1],
        RequestOutcome::Inconsistent {
            request_id: 2,
            start_generation: 1,
            finish_generation: 2,
            ..
        }
    ));
    assert_eq!(
        cmp_mutate.candidate().decisions(),
        &[AdapterDecision::RejectedRetention {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
            reason: RetentionRejection::InconsistentGenerationOutput {
                inconsistent_count: 1,
            },
        }]
    );

    // 3. Faulty adapter serves stale generation as current on incompatible edit -> reject & restart.
    let stale_input = scenario_with_kind(
        "faulty-adapter-stale-on-incompatible",
        EditKind::Incompatible {
            reason: IncompatibilityReason::SignatureChange,
        },
        base_stream(),
    );
    let mut stale = StaleServingAdapter;
    let cmp_stale = PairedComparison::run(&stale_input, Some(&mut stale));
    assert!(!cmp_stale.candidate().retention_accepted());
    assert!(!cmp_stale.candidate().process_preserved());
    assert_eq!(cmp_stale.candidate().process_restarts(), 1);
    assert_eq!(cmp_stale.candidate().stale_served_as_current(), 3);
    assert_eq!(
        cmp_stale.candidate().decisions(),
        &[AdapterDecision::RejectedRetention {
            from_generation: 1,
            to_generation: 2,
            old_process_id: 1,
            new_process_id: 2,
            reason: RetentionRejection::StaleResultServedAsCurrent { stale_count: 3 },
        }]
    );
}

#[test]
fn regression_incompatible_edit_rejects_retention_without_post_apply_traffic() {
    let pre_activation_only = vec![
        SyntheticRequest::new(1, 0, 40),
        SyntheticRequest::new(2, 80, 120),
    ];

    for (name, requests) in [
        (
            "incompatible-stale-adapter-pre-apply-only",
            pre_activation_only,
        ),
        ("incompatible-stale-adapter-empty-stream", Vec::new()),
    ] {
        let input = scenario_with_kind(
            name,
            EditKind::Incompatible {
                reason: IncompatibilityReason::SignatureChange,
            },
            requests,
        );
        let mut stale = StaleServingAdapter;
        let cmp = PairedComparison::run(&input, Some(&mut stale));

        assert!(!cmp.candidate().retention_accepted(), "{name}");
        assert!(!cmp.candidate().process_preserved(), "{name}");
        assert_eq!(cmp.candidate().initial_process_id(), 1, "{name}");
        assert_eq!(cmp.candidate().final_process_id(), 2, "{name}");
        assert_eq!(cmp.candidate().process_restarts(), 1, "{name}");
        assert_eq!(cmp.candidate().stale_served_as_current(), 0, "{name}");
        assert_eq!(
            cmp.candidate().decisions(),
            &[AdapterDecision::RejectedRetention {
                from_generation: 1,
                to_generation: 2,
                old_process_id: 1,
                new_process_id: 2,
                reason: RetentionRejection::IncompatibleEditNotReloadable,
            }],
            "{name}"
        );
    }
}

#[test]
fn first_correct_response_selects_earliest_completion_over_input_order() {
    // Earlier-issued post-apply/post-restart requests take longer than later-issued ones.
    // Candidate apply_ready_ms = 120: req #1 finishes at 330, req #2 finishes at 160 -> earliest is 160.
    // Control restart_ready_ms = 450: req #3 finishes at 700, req #4 finishes at 500 -> earliest is 500.
    let out_of_order_finishes = vec![
        SyntheticRequest::new(1, 130, 200),
        SyntheticRequest::new(2, 140, 20),
        SyntheticRequest::new(3, 460, 240),
        SyntheticRequest::new(4, 480, 20),
    ];
    let input = scenario_with_kind(
        "earliest-completion-order",
        EditKind::Compatible,
        out_of_order_finishes,
    );
    let mut adapter = CoherentOptInAdapter;
    let cmp = PairedComparison::run(&input, Some(&mut adapter));

    assert_eq!(cmp.candidate().first_correct_response_ms(), Some(160));
    assert_eq!(cmp.candidate().edit_to_first_correct_ms(), Some(60));
    assert_eq!(cmp.control().first_correct_response_ms(), Some(500));
    assert_eq!(cmp.control().edit_to_first_correct_ms(), Some(400));

    let row = format_metrics_row(cmp.candidate());
    // 13 Markdown columns => 14 pipe delimiters.
    assert_eq!(row.matches('|').count(), 14);
    assert!(row.contains("| 20 | `true` |"));
}

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "ruvek-build-reload-fixture-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(&full, content).expect("write workspace file");
        full
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct HelperWatchRunner;

impl WatchRunner for HelperWatchRunner {
    fn build(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError> {
        let exe = env::current_exe().map_err(WatchError::Io)?;
        let mut cmd = Command::new(exe);
        cmd.args(["--exact", "boundary_helper_noop"])
            .env(HELPER_ENV, "1");
        let outcome = run_supervised(cmd, policy, cancel).map_err(WatchError::Io)?;
        Ok(BuildExecution::from_process_outcome(&outcome))
    }

    fn run(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        _policy: &ProcessPolicy,
        _cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError> {
        Ok(None)
    }
}

#[test]
fn boundary_helper_noop() {
    if env::var_os(HELPER_ENV).is_some() {
        // Exits cleanly when spawned by `watch_session_boundary_reproduces_ordinary_restart`.
    }
}

#[test]
fn watch_session_boundary_reproduces_ordinary_restart() {
    if env::var_os(HELPER_ENV).is_some() {
        return;
    }

    let ws = TempWorkspace::new("watch-boundary");
    let src_file = ws.write(
        "src/lib.rs",
        "pub fn reply() -> &'static str { \"gen-1\" }\n",
    );

    let policy = WatchPolicy::new().with_debounce(Duration::from_millis(5));
    let (sender, session) =
        WatchSession::new(&ws.path, policy, HelperWatchRunner).expect("create watch session");
    let (gen_done_tx, gen_done_rx) = mpsc::channel();
    let session = session.with_observer(move |event| {
        if let WatchNotification::GenerationFinished {
            generation, status, ..
        } = event
        {
            let _ = gen_done_tx.send((generation, status));
        }
    });

    let handle = thread::spawn(move || session.run());

    let (g1, s1) = gen_done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("generation 1 finishes");
    assert_eq!(g1, 1);
    assert_eq!(s1, GenerationStatus::Succeeded);

    ws.write(
        "src/lib.rs",
        "pub fn reply() -> &'static str { \"gen-2\" }\n",
    );
    sender.notify_changed(src_file);

    let (g2, s2) = gen_done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("generation 2 finishes");
    assert_eq!(g2, 2);
    assert_eq!(s2, GenerationStatus::Succeeded);

    sender.shutdown();
    let report = handle
        .join()
        .expect("join watch session")
        .expect("watch report");

    assert_eq!(report.generations().len(), 2);
    assert!(report.all_children_reaped());
    let gen2 = &report.generations()[1];
    assert_eq!(gen2.previous_generation(), Some(1));
    assert!(gen2.previous_reaped_before_start());
    assert_eq!(gen2.previous_reap_proof(), Some(TerminationProof::Complete));
}

#[test]
fn observed_comparison_summary() {
    if env::var_os(HELPER_ENV).is_some() {
        return;
    }

    let scenarios: Vec<(ScenarioInput, Option<Box<dyn ReloadAdapter>>)> = vec![
        (
            scenario_with_kind(
                "compatible-edit-in-flight-coherent",
                EditKind::Compatible,
                base_stream(),
            ),
            Some(Box::new(CoherentOptInAdapter)),
        ),
        (
            scenario_with_kind(
                "compatible-edit-burst-stream",
                EditKind::Compatible,
                burst_stream(),
            ),
            Some(Box::new(CoherentOptInAdapter)),
        ),
        (
            scenario_with_kind(
                "incompatible-signature-edit",
                EditKind::Incompatible {
                    reason: IncompatibilityReason::SignatureChange,
                },
                base_stream(),
            ),
            Some(Box::new(CoherentOptInAdapter)),
        ),
        (
            scenario_with_kind(
                "incompatible-state-layout-edit",
                EditKind::Incompatible {
                    reason: IncompatibilityReason::StateLayoutChange,
                },
                base_stream(),
            ),
            Some(Box::new(CoherentOptInAdapter)),
        ),
        (
            scenario_with_kind(
                "incompatible-startup-contract-edit",
                EditKind::Incompatible {
                    reason: IncompatibilityReason::StartupContractChange,
                },
                base_stream(),
            ),
            Some(Box::new(CoherentOptInAdapter)),
        ),
        (
            scenario_with_kind(
                "adapter-apply-failure-fallback",
                EditKind::Compatible,
                base_stream(),
            ),
            Some(Box::new(FailingApplyAdapter::new(
                "route-table-lock-failed",
            ))),
        ),
        (
            scenario_with_kind(
                "adapter-apply-timeout-fallback",
                EditKind::Compatible,
                base_stream(),
            ),
            Some(Box::new(TimeoutApplyAdapter)),
        ),
        (
            scenario_with_kind(
                "adapter-removed-regression",
                EditKind::Compatible,
                base_stream(),
            ),
            None,
        ),
        (
            scenario_with_kind(
                "faulty-adapter-drops-in-flight",
                EditKind::Compatible,
                base_stream(),
            ),
            Some(Box::new(DroppingAdapter)),
        ),
        (
            scenario_with_kind(
                "faulty-adapter-mid-flight-mutation",
                EditKind::Compatible,
                base_stream(),
            ),
            Some(Box::new(MidFlightMutatingAdapter)),
        ),
        (
            scenario_with_kind(
                "faulty-adapter-stale-on-incompatible",
                EditKind::Incompatible {
                    reason: IncompatibilityReason::SignatureChange,
                },
                base_stream(),
            ),
            Some(Box::new(StaleServingAdapter)),
        ),
    ];

    println!(
        "| Scenario | Strategy | PID | Restarts | Edit_ms | FirstOk_ms | Delta_ms | Coherent | Lost | Inconsistent | Stale | Cost_ms | RetentionAccepted |"
    );
    println!(
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
    );
    for (input, mut adapter) in scenarios {
        let cmp = PairedComparison::run(&input, adapter.as_deref_mut());
        println!("{}", format_metrics_row(cmp.control()));
        println!("{}", format_metrics_row(cmp.candidate()));
    }
}
