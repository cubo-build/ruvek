// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "cache")]

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek::build::process::{CancellationToken, ProcessPolicy};
use ruvek::cache::completion::{
    ArtifactRecord, BoundProcessOutcome, CompletionReceipt, CompletionTracker, ExpectedTarget,
    HarnessSignal, InvocationId, ReceiptStore, TargetId, TargetKind, run_bound_target,
};
use ruvek::cache::inputs::{
    CacheDecision, ColorMode, EffectKind, EnvValueFingerprint, InputClass, InputError,
    InputReceipt, InputSnapshot, LocalFileMeta, ObservedEffect, PathKind, PathPresence,
    ProcessInputRecord, RelativePath, Scan, Settle, Timestamp, ToolSettings, TrackedPath,
    UncacheableReason, ValidationMode, capture_path, evaluate_cache, revalidate_against_workspace,
};

const WORKSPACE_ENV: &str = "RUVEK_INPUTS_FIXTURE_WS";
const SENTINEL_ENV: &str = "RUVEK_INPUTS_FIXTURE_SENTINEL";
const COLOR_MODE_ENV: &str = "RUVEK_INPUTS_COLOR_MODE";
const MODE_ENV: &str = "MODE";
const NO_COLOR_ENV: &str = "NO_COLOR";

const ANSI_STATUS_OK: &[u8] = b"\x1b[32mSTATUS:OK\x1b[0m\n";
const PLAIN_STATUS_OK: &[u8] = b"STATUS:OK\n";
const DELIBERATE_FAILURE_MARKER: &str = "deliberate failure for MODE=b";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static INV_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        loop {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("ruvek-inputs-{label}-{}-{seq}", std::process::id()));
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

    fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, bytes).expect("write fixture file");
        full
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn next_invocation(prefix: &str) -> InvocationId {
    let seq = INV_SEQ.fetch_add(1, Ordering::Relaxed);
    InvocationId::new(format!("{prefix}-{seq}")).expect("non-empty invocation id")
}

fn fixture_target() -> TargetId {
    TargetId::new("synthetic-inputs", TargetKind::IntegrationTest, "probe")
}

fn default_tool_settings(color_mode: ColorMode) -> ToolSettings {
    ToolSettings::new("rustc 1.100.1-synthetic", "aarch64-apple-darwin", "test")
        .with_flags(["--test-threads=1"])
        .with_color_mode(color_mode)
}

/// Synthetic child-process test body invoked by the integration tests below.
///
/// Only activates when `RUVEK_INPUTS_FIXTURE_WS` is set; otherwise exits
/// cleanly as a no-op during normal `cargo test` execution.
#[test]
fn synthetic_input_probe() {
    let Ok(ws) = env::var(WORKSPACE_ENV) else {
        return;
    };
    let ws = PathBuf::from(ws);
    let payload = fs::read(ws.join("fixtures/payload.bin")).unwrap_or_default();
    let override_state = match fs::read(ws.join("fixtures/override.txt")) {
        Ok(bytes) => format!("present:{}", String::from_utf8_lossy(&bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => "absent".to_owned(),
        Err(err) => panic!("unexpected error reading override.txt: {err}"),
    };

    let mode_state = match env::var(MODE_ENV) {
        Err(env::VarError::NotPresent) => "absent".to_owned(),
        Ok(val) if val.is_empty() => "empty".to_owned(),
        Ok(val) => val,
        Err(env::VarError::NotUnicode(_)) => panic!("non-unicode MODE"),
    };

    let color_mode = env::var(COLOR_MODE_ENV).unwrap_or_else(|_| "conditional".to_owned());
    let no_color = EnvValueFingerprint::capture_current(NO_COLOR_ENV);
    let mode_enum = if color_mode == "forced" {
        ColorMode::Forced
    } else {
        ColorMode::Conditional
    };
    let status_bytes = if mode_enum.effective_color_enabled(no_color) {
        ANSI_STATUS_OK
    } else {
        PLAIN_STATUS_OK
    };

    let mut out = io::stdout().lock();
    let _ = out.write_all(status_bytes);
    let _ = writeln!(
        out,
        "PROBE mode={mode_state} payload={} override={override_state}",
        String::from_utf8_lossy(&payload)
    );
    let _ = out.flush();

    if mode_state == "b" {
        panic!("{DELIBERATE_FAILURE_MARKER}");
    }

    if let Ok(sentinel_path) = env::var(SENTINEL_ENV) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(sentinel_path)
            .expect("open sentinel file");
        writeln!(file, "DONE:synthetic_input_probe").expect("write sentinel");
        file.sync_all().expect("sync sentinel");
    }
}

/// Clean uncached execution result used exclusively as an external reference
/// comparator outside `cache::inputs`.
#[derive(Debug)]
struct CleanRunResult {
    passed: bool,
    exit_code: Option<i32>,
    failure_detail: String,
    status_line: Vec<u8>,
    probe_line: String,
    bound: BoundProcessOutcome,
    completion: Option<CompletionReceipt>,
}

/// Executes `synthetic_input_probe` cleanly from scratch without consulting
/// any input cache, producing an issue-25 [`CompletionReceipt`] on pass and
/// capturing the exit code and failure detail on failure.
fn run_clean_comparator(
    workspace: &Path,
    receipt_store: &ReceiptStore,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
) -> CleanRunResult {
    let sentinel_dir = TempDir::new("sentinel");
    let sentinel_path = sentinel_dir.path().join("done.sentinel");
    let invocation = next_invocation("clean");
    let target = fixture_target();
    let exe = env::current_exe().expect("current test binary path");

    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "synthetic_input_probe",
        "--test-threads=1",
        "--nocapture",
    ])
    .env(WORKSPACE_ENV, workspace)
    .env(SENTINEL_ENV, &sentinel_path)
    .env(
        COLOR_MODE_ENV,
        match color_mode {
            ColorMode::Forced => "forced",
            _ => "conditional",
        },
    );

    match mode_env {
        Some(value) => {
            cmd.env(MODE_ENV, value);
        }
        None => {
            cmd.env_remove(MODE_ENV);
        }
    }
    match no_color_env {
        Some(value) => {
            cmd.env(NO_COLOR_ENV, value);
        }
        None => {
            cmd.env_remove(NO_COLOR_ENV);
        }
    }

    let bound: BoundProcessOutcome = run_bound_target(
        invocation.clone(),
        target.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("supervised child executes");

    let stdout_bytes = bound.outcome().stdout().bytes();
    let stderr_bytes = bound.outcome().stderr().bytes();
    let status_line = extract_status_line(stdout_bytes);
    let probe_line = extract_probe_line(stdout_bytes);
    let exit_code = bound.outcome().terminal_record().exit_code();

    let sentinel_seen = fs::read_to_string(&sentinel_path)
        .map(|text| text.trim() == "DONE:synthetic_input_probe")
        .unwrap_or(false);

    if !bound.outcome().is_success() {
        let mut combined = String::from_utf8_lossy(stdout_bytes).into_owned();
        combined.push('\n');
        combined.push_str(&String::from_utf8_lossy(stderr_bytes));
        return CleanRunResult {
            passed: false,
            exit_code,
            failure_detail: combined,
            status_line,
            probe_line,
            bound,
            completion: None,
        };
    }

    let mut tracker = CompletionTracker::new(
        invocation.clone(),
        [ExpectedTarget::test(target.clone()).with_expected_tests(["synthetic_input_probe"])],
    )
    .expect("tracker initializes");
    tracker
        .record_artifact(
            &invocation,
            ArtifactRecord::new(target.clone(), Some(exe), false, false),
        )
        .expect("artifact binds");
    tracker
        .record_supervisor_start(&invocation, &target)
        .expect("start succeeds");
    let signal = HarnessSignal::from_bound_libtest(&bound, sentinel_seen);
    tracker
        .record_harness_signal(signal)
        .expect("harness signal succeeds");
    tracker
        .record_supervisor_outcome(&target, &bound)
        .expect("supervisor outcome succeeds");
    let completion = tracker.commit(receipt_store).expect("commit succeeds");

    CleanRunResult {
        passed: true,
        exit_code,
        failure_detail: String::new(),
        status_line,
        probe_line,
        bound,
        completion: Some(completion),
    }
}

fn extract_status_line(stdout: &[u8]) -> Vec<u8> {
    if stdout
        .windows(ANSI_STATUS_OK.len())
        .any(|w| w == ANSI_STATUS_OK)
    {
        return ANSI_STATUS_OK.to_vec();
    }
    if stdout
        .windows(PLAIN_STATUS_OK.len())
        .any(|w| w == PLAIN_STATUS_OK)
    {
        return PLAIN_STATUS_OK.to_vec();
    }
    Vec::new()
}

fn extract_probe_line(stdout: &[u8]) -> String {
    String::from_utf8_lossy(stdout)
        .lines()
        .find(|line| line.starts_with("PROBE "))
        .unwrap_or_default()
        .to_owned()
}

fn populate_process_record(
    proc_rec: &mut ProcessInputRecord,
    workspace: &Path,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
    scan: Option<&Scan>,
) {
    let payload_rel = RelativePath::new("fixtures/payload.bin").expect("valid relative path");
    let override_rel = RelativePath::new("fixtures/override.txt").expect("valid relative path");

    let payload = capture_path(workspace, payload_rel, PathKind::File, scan).expect("capture file");
    let override_path =
        capture_path(workspace, override_rel, PathKind::File, scan).expect("capture absent/file");

    proc_rec
        .record_declared_path(payload)
        .expect("record declared payload");
    proc_rec
        .record_observed_path(override_path)
        .expect("record observed override");
    proc_rec.record_observed_env(
        MODE_ENV,
        EnvValueFingerprint::from_str_opt(MODE_ENV, mode_env),
    );
    // Always pass NO_COLOR through record_terminal_color_env without manually omitting it.
    proc_rec.record_terminal_color_env(
        color_mode,
        EnvValueFingerprint::from_str_opt(NO_COLOR_ENV, no_color_env),
    );
    proc_rec.record_effect(ObservedEffect::new(
        EffectKind::DeclaredRead,
        "fixtures/payload.bin",
    ));
    proc_rec.record_effect(ObservedEffect::new(
        EffectKind::ObservedRead,
        "fixtures/override.txt",
    ));
    proc_rec.record_effect(ObservedEffect::new(EffectKind::ObservedEnv, MODE_ENV));
}

fn build_bound_snapshot(
    bound: &BoundProcessOutcome,
    workspace: &Path,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
    scan: Option<&Scan>,
) -> InputSnapshot {
    let mut proc_rec = ProcessInputRecord::from_bound(bound);
    populate_process_record(
        &mut proc_rec,
        workspace,
        mode_env,
        no_color_env,
        color_mode,
        scan,
    );
    let mut snapshot = InputSnapshot::for_invocation(
        bound.invocation().clone(),
        default_tool_settings(color_mode),
    );
    snapshot.insert_process(proc_rec);
    snapshot
}

fn build_lookup_snapshot(
    workspace: &Path,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
    scan: Option<&Scan>,
) -> InputSnapshot {
    let mut proc_rec = ProcessInputRecord::for_lookup(fixture_target());
    populate_process_record(
        &mut proc_rec,
        workspace,
        mode_env,
        no_color_env,
        color_mode,
        scan,
    );
    let mut snapshot = InputSnapshot::for_lookup(default_tool_settings(color_mode));
    snapshot.insert_process(proc_rec);
    snapshot
}

#[test]
fn control_equivalent_checkouts_yield_matching_portable_identity() {
    let checkout_a = TempDir::new("checkout-alpha");
    let checkout_b = TempDir::new("checkout-beta");
    let store_dir = TempDir::new("receipt-store");
    let store = ReceiptStore::new(store_dir.path());

    checkout_a.write("fixtures/payload.bin", b"PORTABLE");
    checkout_b.write("fixtures/payload.bin", b"PORTABLE");

    let clean_a = run_clean_comparator(
        checkout_a.path(),
        &store,
        Some("a"),
        None,
        ColorMode::Conditional,
    );
    assert!(clean_a.passed);
    let completion_a = clean_a.completion.expect("passing completion receipt");

    let snap_a = build_bound_snapshot(
        &clean_a.bound,
        checkout_a.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        Some(&Scan::now()),
    );
    let snap_b = build_lookup_snapshot(
        checkout_b.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        Some(&Scan::now()),
    );

    let id_a = snap_a.portable_identity().expect("portable identity A");
    let id_b = snap_b.portable_identity().expect("portable identity B");
    assert_eq!(id_a, id_b);
    assert_eq!(id_a.tool_digest(), id_b.tool_digest());
    assert_eq!(id_a.declared_digest(), id_b.declared_digest());
    assert_eq!(id_a.observed_digest(), id_b.observed_digest());

    let certified = InputReceipt::certify(completion_a.clone(), snap_a).expect("certifies");
    let decision = evaluate_cache(&certified, &snap_b);
    assert!(
        matches!(decision, CacheDecision::Hit { identity, receipt } if identity == id_b && receipt == completion_a)
    );

    // Neither PortableIdentity nor InputReceipt Debug leaks checkout paths.
    let rendered = format!("{id_a} {id_a:?} {certified:?}");
    assert!(!rendered.contains("checkout-alpha"));
    assert!(!rendered.contains("checkout-beta"));
}

#[test]
fn negative_mode_transitions_reproduce_deliberate_failure_and_preserve_clean_control() {
    let ws = TempDir::new("mode-transitions");
    let store_dir = TempDir::new("mode-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"MODE-DAT");

    let mut cached: Option<(InputReceipt, Vec<u8>, String)> = None;

    let transitions: [(&str, Option<&str>, bool, Option<&str>); 6] = [
        ("initial absent", None, true, None),
        ("absent -> empty", Some(""), true, Some("absent -> empty")),
        ("empty -> a", Some("a"), true, Some("empty -> present")),
        ("warm hit on a", Some("a"), true, None),
        (
            "a -> b deliberate failure",
            Some("b"),
            false,
            Some("present -> present"),
        ),
        ("post-failure control repeat on a", Some("a"), true, None),
    ];

    for (label, mode_val, expected_pass, expected_reason_substr) in transitions {
        let lookup_snap =
            build_lookup_snapshot(ws.path(), mode_val, None, ColorMode::Conditional, None);

        let (inc_pass, inc_exit, inc_fail_detail, inc_status, inc_probe, was_hit) =
            if let Some((ref receipt, ref cached_status, ref cached_probe)) = cached {
                match evaluate_cache(receipt, &lookup_snap) {
                    CacheDecision::Hit { .. } => (
                        true,
                        Some(0),
                        String::new(),
                        cached_status.clone(),
                        cached_probe.clone(),
                        true,
                    ),
                    CacheDecision::Miss { report } => {
                        assert_eq!(
                            report.first_class(),
                            InputClass::ObservedEnv,
                            "{label}: expected ObservedEnv mismatch"
                        );
                        assert_eq!(report.first_mismatch().subject(), MODE_ENV);
                        let explanation = report.explain();
                        if let Some(substr) = expected_reason_substr {
                            assert!(
                                explanation.contains(substr),
                                "{label}: explanation '{explanation}' missing '{substr}'"
                            );
                        }
                        assert!(!explanation.contains("=a"));
                        assert!(!explanation.contains("=b"));
                        assert!(!explanation.contains("'a'"));
                        assert!(!explanation.contains("'b'"));

                        let rerun = run_clean_comparator(
                            ws.path(),
                            &store,
                            mode_val,
                            None,
                            ColorMode::Conditional,
                        );
                        if rerun.passed {
                            let bound_snap = build_bound_snapshot(
                                &rerun.bound,
                                ws.path(),
                                mode_val,
                                None,
                                ColorMode::Conditional,
                                None,
                            );
                            let new_receipt = InputReceipt::certify(
                                rerun.completion.clone().expect("completion"),
                                bound_snap,
                            )
                            .expect("certifies passing rerun");
                            cached = Some((
                                new_receipt,
                                rerun.status_line.clone(),
                                rerun.probe_line.clone(),
                            ));
                        } else {
                            // Verify a passing completion receipt from MODE=a cannot certify MODE=b's bound snapshot.
                            let failed_snap = build_bound_snapshot(
                                &rerun.bound,
                                ws.path(),
                                mode_val,
                                None,
                                ColorMode::Conditional,
                                None,
                            );
                            assert!(matches!(
                                InputReceipt::certify(receipt.completion().clone(), failed_snap),
                                Err(UncacheableReason::ExecutionBindingMismatch { .. })
                            ));
                        }
                        (
                            rerun.passed,
                            rerun.exit_code,
                            rerun.failure_detail,
                            rerun.status_line,
                            rerun.probe_line,
                            false,
                        )
                    }
                    CacheDecision::Uncacheable { reason } => {
                        panic!("{label}: unexpected uncacheable decision: {reason}");
                    }
                }
            } else {
                let initial =
                    run_clean_comparator(ws.path(), &store, mode_val, None, ColorMode::Conditional);
                let bound_snap = build_bound_snapshot(
                    &initial.bound,
                    ws.path(),
                    mode_val,
                    None,
                    ColorMode::Conditional,
                    None,
                );
                let new_receipt = InputReceipt::certify(
                    initial.completion.clone().expect("initial completion"),
                    bound_snap,
                )
                .expect("certifies initial");
                cached = Some((
                    new_receipt,
                    initial.status_line.clone(),
                    initial.probe_line.clone(),
                ));
                (
                    initial.passed,
                    initial.exit_code,
                    initial.failure_detail,
                    initial.status_line,
                    initial.probe_line,
                    false,
                )
            };

        if label == "warm hit on a" || label == "post-failure control repeat on a" {
            assert!(was_hit, "{label}: expected cache hit");
        } else if label != "initial absent" {
            assert!(!was_hit, "{label}: expected cache miss");
        }

        // Independent clean comparator (outside cache decision) must agree on every transition.
        let reference =
            run_clean_comparator(ws.path(), &store, mode_val, None, ColorMode::Conditional);
        assert_eq!(inc_pass, expected_pass, "{label}");
        assert_eq!(inc_pass, reference.passed, "{label}");
        assert_eq!(inc_exit, reference.exit_code, "{label}");
        assert_eq!(inc_status, reference.status_line, "{label}");
        assert_eq!(inc_probe, reference.probe_line, "{label}");
        if !expected_pass {
            assert_ne!(inc_exit, Some(0), "{label}: expected non-zero exit");
            assert!(
                inc_fail_detail.contains(DELIBERATE_FAILURE_MARKER),
                "{label}: incremental failure missing expected panic cause"
            );
            assert!(
                reference.failure_detail.contains(DELIBERATE_FAILURE_MARKER),
                "{label}: clean reference missing expected panic cause"
            );
        }
    }
}

#[test]
fn regression_absent_file_creation_and_same_size_preserved_timestamp_replacement() {
    let ws = TempDir::new("fs-transitions");
    let store_dir = TempDir::new("fs-store");
    let store = ReceiptStore::new(store_dir.path());
    let payload_path = ws.write("fixtures/payload.bin", b"ALPHA-01");

    let env_map = BTreeMap::from([(MODE_ENV.to_owned(), OsString::from("a"))]);
    let env_lookup = |name: &str| env_map.get(name).cloned();

    // 0. Warm initial state: payload="ALPHA-01", override.txt absent.
    let initial_run =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(initial_run.passed);
    let initial_snap = build_bound_snapshot(
        &initial_run.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        Some(&Scan::now()),
    );
    let mut cached =
        InputReceipt::certify(initial_run.completion.expect("completion"), initial_snap)
            .expect("certifies");

    // 1. Create previously absent `fixtures/override.txt` -> ObservedPath miss in both modes.
    ws.write("fixtures/override.txt", b"enabled");
    for mode in [
        ValidationMode::ContentAlways,
        ValidationMode::SettledStatAccelerated,
    ] {
        let decision = revalidate_against_workspace(
            &cached,
            ws.path(),
            &default_tool_settings(ColorMode::Conditional),
            env_lookup,
            &[],
            mode,
        );
        let CacheDecision::Miss { report } = decision else {
            panic!("creating previously absent file must invalidate ({mode:?})");
        };
        assert_eq!(report.first_class(), InputClass::ObservedPath);
        assert_eq!(report.first_mismatch().subject(), "fixtures/override.txt");
        assert!(
            report
                .explain()
                .contains("previously absent path now exists")
        );
    }
    // Recompute and compare against independent clean reference.
    let recomputed_create =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    let ref_create =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(recomputed_create.passed && ref_create.passed);
    assert_eq!(recomputed_create.probe_line, ref_create.probe_line);
    assert_eq!(recomputed_create.status_line, ref_create.status_line);
    assert!(
        recomputed_create
            .probe_line
            .contains("override=present:enabled")
    );

    // 2. Remove override.txt back to absent, recompute & re-certify.
    fs::remove_file(ws.path().join("fixtures/override.txt")).expect("remove override");
    let rerun_removed =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    let snap_removed = build_bound_snapshot(
        &rerun_removed.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        Some(&Scan::now()),
    );
    cached = InputReceipt::certify(rerun_removed.completion.expect("completion"), snap_removed)
        .expect("certifies");

    // 3. Replace same-size bytes (8 bytes -> 8 bytes) while preserving exact mtime.
    let original_mtime = fs::metadata(&payload_path)
        .expect("payload metadata")
        .modified()
        .expect("payload mtime");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&payload_path)
            .expect("open payload for overwrite");
        file.write_all(b"BRAVO-02").expect("write same-size bytes");
        file.sync_all().expect("sync payload");
        file.set_modified(original_mtime)
            .expect("restore original mtime");
    }
    let new_meta = fs::metadata(&payload_path).expect("new metadata");
    assert_eq!(new_meta.len(), 8);
    assert_eq!(new_meta.modified().expect("new mtime"), original_mtime);

    for mode in [
        ValidationMode::ContentAlways,
        ValidationMode::SettledStatAccelerated,
    ] {
        let decision = revalidate_against_workspace(
            &cached,
            ws.path(),
            &default_tool_settings(ColorMode::Conditional),
            env_lookup,
            &[],
            mode,
        );
        let CacheDecision::Miss { report } = decision else {
            panic!("same-size byte replacement with preserved mtime must invalidate ({mode:?})");
        };
        assert_eq!(report.first_class(), InputClass::DeclaredPath);
        assert_eq!(report.first_mismatch().subject(), "fixtures/payload.bin");
        assert!(report.explain().contains("content digest changed"));
    }

    let recomputed_replace =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    let ref_replace =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(recomputed_replace.passed && ref_replace.passed);
    assert_eq!(recomputed_replace.probe_line, ref_replace.probe_line);
    assert_eq!(recomputed_replace.status_line, ref_replace.status_line);
    assert!(recomputed_replace.probe_line.contains("payload=BRAVO-02"));
    assert!(recomputed_replace.probe_line.contains("override=absent"));

    // 4. Stale boot ID on a settled FileStat cannot reuse fast-path stat metadata.
    let stale_settled = LocalFileMeta::new(
        cached.snapshot().processes()[&fixture_target()].declared_paths()
            [&RelativePath::new("fixtures/payload.bin").unwrap()]
            .local_meta()
            .unwrap()
            .stat(),
        Settle::Settled(0xDEAD_BEEF),
    );
    let _ = (
        stale_settled.stat(),
        stale_settled.settle(),
        Timestamp::new(1, 0),
    );
    assert!(!stale_settled.settle().can_reuse());
}

#[test]
fn regression_no_color_distinguishes_conditional_color_from_forced_color() {
    let ws = TempDir::new("no-color");
    let store_dir = TempDir::new("no-color-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"COLOR-01");

    // --- Conditional color (NO_COLOR always passed through record_terminal_color_env) ---
    let cond_absent =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(cond_absent.passed);
    assert_eq!(cond_absent.status_line, ANSI_STATUS_OK);

    let cond_snap_absent = build_bound_snapshot(
        &cond_absent.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        None,
    );
    let cond_receipt = InputReceipt::certify(
        cond_absent.completion.expect("cond completion"),
        cond_snap_absent,
    )
    .expect("certifies conditional");

    // Empty NO_COLOR still emits ANSI bytes (per no-color.org), while env transition is tracked.
    let cond_empty_lookup =
        build_lookup_snapshot(ws.path(), Some("a"), Some(""), ColorMode::Conditional, None);
    assert!(matches!(
        evaluate_cache(&cond_receipt, &cond_empty_lookup),
        CacheDecision::Miss { ref report }
            if report.first_class() == InputClass::ObservedEnv
                && report.first_mismatch().subject() == NO_COLOR_ENV
    ));
    let cond_empty_ref = run_clean_comparator(
        ws.path(),
        &store,
        Some("a"),
        Some(""),
        ColorMode::Conditional,
    );
    assert!(cond_empty_ref.passed);
    assert_eq!(cond_empty_ref.status_line, ANSI_STATUS_OK);

    // Non-empty NO_COLOR=1 disables ANSI color and invalidates conditional cache entry.
    let cond_set_lookup = build_lookup_snapshot(
        ws.path(),
        Some("a"),
        Some("1"),
        ColorMode::Conditional,
        None,
    );
    let CacheDecision::Miss { report } = evaluate_cache(&cond_receipt, &cond_set_lookup) else {
        panic!("toggling NO_COLOR must invalidate conditional color receipt");
    };
    assert_eq!(report.first_class(), InputClass::ObservedEnv);
    assert_eq!(report.first_mismatch().subject(), NO_COLOR_ENV);

    let cond_set_ref = run_clean_comparator(
        ws.path(),
        &store,
        Some("a"),
        Some("1"),
        ColorMode::Conditional,
    );
    assert!(cond_set_ref.passed);
    assert_eq!(cond_set_ref.status_line, PLAIN_STATUS_OK);
    assert_ne!(cond_absent.status_line, cond_set_ref.status_line);

    // --- Forced color (NO_COLOR still passed through record_terminal_color_env, never omitted manually) ---
    let forced_absent = run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Forced);
    let forced_empty =
        run_clean_comparator(ws.path(), &store, Some("a"), Some(""), ColorMode::Forced);
    let forced_set =
        run_clean_comparator(ws.path(), &store, Some("a"), Some("1"), ColorMode::Forced);
    assert!(forced_absent.passed && forced_empty.passed && forced_set.passed);
    assert_eq!(forced_absent.status_line, ANSI_STATUS_OK);
    assert_eq!(forced_empty.status_line, ANSI_STATUS_OK);
    assert_eq!(forced_set.status_line, ANSI_STATUS_OK);

    let forced_snap_absent = build_bound_snapshot(
        &forced_absent.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Forced,
        None,
    );
    let forced_receipt = InputReceipt::certify(
        forced_absent.completion.expect("forced completion"),
        forced_snap_absent,
    )
    .expect("certifies forced");

    for no_color_val in [None, Some(""), Some("1")] {
        let lookup =
            build_lookup_snapshot(ws.path(), Some("a"), no_color_val, ColorMode::Forced, None);
        assert!(
            matches!(
                evaluate_cache(&forced_receipt, &lookup),
                CacheDecision::Hit { .. }
            ),
            "forced color must remain a cache hit for NO_COLOR={no_color_val:?}"
        );
    }

    // Switching Forced -> Conditional invalidates via ToolSettings ("color_mode").
    let switched_to_cond = build_lookup_snapshot(
        ws.path(),
        Some("a"),
        Some("1"),
        ColorMode::Conditional,
        None,
    );
    let CacheDecision::Miss { report } = evaluate_cache(&forced_receipt, &switched_to_cond) else {
        panic!("switching Forced -> Conditional color mode must invalidate");
    };
    assert_eq!(report.first_class(), InputClass::ToolSettings);
    assert_eq!(report.first_mismatch().subject(), "color_mode");
}

#[test]
fn refuses_cross_execution_certification_unfingerprinted_effects_and_path_conflicts() {
    let ws = TempDir::new("strict-certification");
    let store_dir = TempDir::new("strict-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"STRICT01");

    let run_a = run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    let completion_a = run_a.completion.expect("completion A");

    // 1. Unbound lookup snapshot cannot be certified.
    let unbound = build_lookup_snapshot(ws.path(), Some("a"), None, ColorMode::Conditional, None);
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), unbound),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 2. Snapshot bound to a different run (MODE=b failure) cannot be certified by MODE=a completion.
    let run_b = run_clean_comparator(ws.path(), &store, Some("b"), None, ColorMode::Conditional);
    assert!(!run_b.passed);
    let snap_b = build_bound_snapshot(
        &run_b.bound,
        ws.path(),
        Some("b"),
        None,
        ColorMode::Conditional,
        None,
    );
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), snap_b),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 3. Extra uncertified process in snapshot is rejected (exact 1-to-1 coverage).
    let mut extra_snap = build_bound_snapshot(
        &run_a.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        None,
    );
    extra_snap.insert_process(ProcessInputRecord::for_lookup(TargetId::new(
        "synthetic-inputs",
        TargetKind::IntegrationTest,
        "extra-target",
    )));
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), extra_snap),
        Err(UncacheableReason::IncompleteCompletionReceipt { .. })
    ));

    // 4. Unfingerprinted ObservedEnv / ObservedRead effects are rejected fail-closed.
    let mut unfp_env = build_bound_snapshot(
        &run_a.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        None,
    );
    let mut rec_env = unfp_env.processes()[&fixture_target()].clone();
    rec_env.record_effect(ObservedEffect::new(
        EffectKind::ObservedEnv,
        "UNTRACKED_VAR",
    ));
    unfp_env.insert_process(rec_env);
    assert!(matches!(
        unfp_env.portable_identity(),
        Err(UncacheableReason::UnfingerprintedEffect {
            kind: EffectKind::ObservedEnv,
            ..
        })
    ));

    let mut unfp_read = build_bound_snapshot(
        &run_a.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        None,
    );
    let mut rec_read = unfp_read.processes()[&fixture_target()].clone();
    rec_read.record_effect(ObservedEffect::new(
        EffectKind::ObservedRead,
        "fixtures/unrecorded.txt",
    ));
    unfp_read.insert_process(rec_read);
    assert!(matches!(
        unfp_read.portable_identity(),
        Err(UncacheableReason::UnfingerprintedEffect {
            kind: EffectKind::ObservedRead,
            ..
        })
    ));

    // Revalidation also rejects an ObservedEnv effect that was never fingerprinted in cached receipt.
    let valid_snap = build_bound_snapshot(
        &run_a.bound,
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        None,
    );
    let certified = InputReceipt::certify(completion_a, valid_snap).expect("certifies");
    let target = fixture_target();
    let reval_unfp = revalidate_against_workspace(
        &certified,
        ws.path(),
        &default_tool_settings(ColorMode::Conditional),
        |_| None,
        &[(
            &target,
            ObservedEffect::new(EffectKind::ObservedEnv, "UNTRACKED_VAR"),
        )],
        ValidationMode::ContentAlways,
    );
    assert!(matches!(
        reval_unfp,
        CacheDecision::Uncacheable {
            reason: UncacheableReason::UnfingerprintedEffect {
                kind: EffectKind::ObservedEnv,
                ..
            }
        }
    ));

    // 5. File followed by consistent Metadata preserves File content digest; conflicts fail closed.
    let rel = RelativePath::new("fixtures/payload.bin").unwrap();
    let file_tracked = capture_path(ws.path(), rel.clone(), PathKind::File, None).unwrap();
    let meta_tracked = capture_path(ws.path(), rel.clone(), PathKind::Metadata, None).unwrap();
    let mut proc_rec = ProcessInputRecord::for_lookup(target);
    proc_rec
        .record_declared_path(file_tracked.clone())
        .expect("record File");
    proc_rec
        .record_declared_path(meta_tracked)
        .expect("consistent Metadata preserves File");
    assert_eq!(proc_rec.declared_paths()[&rel].kind(), PathKind::File);
    assert_eq!(
        proc_rec.declared_paths()[&rel].presence(),
        file_tracked.presence()
    );

    let conflicting = TrackedPath::new(rel.clone(), PathKind::File, PathPresence::Absent, None);
    assert!(matches!(
        proc_rec.record_declared_path(conflicting),
        Err(InputError::ConflictingPathRecord { .. })
    ));
}

#[test]
fn refuses_unknown_effects_and_redacts_all_synthetic_markers_in_debug_and_errors() {
    let ws = TempDir::new("redaction-ws");
    let store_dir = TempDir::new("redaction-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"SECRET-TEST");

    let clean = run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    let completion = clean.completion.expect("completion");

    let secret_toolchain = "rustc-SYNTH_TOOLCHAIN_PATH_555";
    let secret_flag = "--cfg=SYNTH_FLAG_SECRET_777";
    let secret_extra = "SYNTH_EXTRA_SECRET_888";
    let secret_tag = "SYNTH_TAG_SECRET_999";
    let secret_env = "SYNTH_ENV_SECRET_666";

    let tool = ToolSettings::new(secret_toolchain, "aarch64-apple-darwin", "test")
        .with_flags([secret_flag])
        .with_setting("custom_opt", secret_extra)
        .with_color_mode(ColorMode::Conditional);

    let unknown_effect = ObservedEffect::unknown("network", secret_tag);

    let mut snap_unknown =
        InputSnapshot::for_invocation(clean.bound.invocation().clone(), tool.clone());
    let mut bad_proc = ProcessInputRecord::from_bound(&clean.bound);
    populate_process_record(
        &mut bad_proc,
        ws.path(),
        Some(secret_env),
        None,
        ColorMode::Conditional,
        None,
    );
    bad_proc.record_effect(unknown_effect.clone());
    snap_unknown.insert_process(bad_proc);

    let err = InputReceipt::certify(completion.clone(), snap_unknown.clone())
        .expect_err("unknown effect must fail closed");
    assert!(matches!(
        err,
        UncacheableReason::UnknownEffect { ref category, .. } if category == "network"
    ));

    // Clean certified receipt with synthetic secret markers in tool & env.
    let mut clean_snap =
        InputSnapshot::for_invocation(clean.bound.invocation().clone(), tool.clone());
    let mut ok_proc = ProcessInputRecord::from_bound(&clean.bound);
    populate_process_record(
        &mut ok_proc,
        ws.path(),
        Some(secret_env),
        None,
        ColorMode::Conditional,
        None,
    );
    clean_snap.insert_process(ok_proc);
    let certified = InputReceipt::certify(completion, clean_snap.clone()).expect("certifies");

    // Multi-class mismatch reports highest-priority InputClass::ToolSettings.
    let mut diff_snap = build_lookup_snapshot(
        ws.path(),
        Some("OTHER_SECRET_111"),
        None,
        ColorMode::Forced,
        None,
    );
    let mut proc_diff = diff_snap.processes()[&fixture_target()].clone();
    proc_diff
        .record_declared_path(TrackedPath::new(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
            PathPresence::Absent,
            None,
        ))
        .expect_err("cannot overwrite existing declared path with conflicting presence");
    // Build fresh conflicting lookup snapshot to exercise multi-class mismatch ordering.
    let mut fresh_diff_proc = ProcessInputRecord::for_lookup(fixture_target());
    fresh_diff_proc
        .record_declared_path(TrackedPath::new(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
            PathPresence::Absent,
            None,
        ))
        .unwrap();
    fresh_diff_proc.record_observed_env(
        MODE_ENV,
        EnvValueFingerprint::from_str_opt(MODE_ENV, Some("OTHER_SECRET_111")),
    );
    diff_snap.insert_process(fresh_diff_proc);

    let CacheDecision::Miss { report } = evaluate_cache(&certified, &diff_snap) else {
        panic!("expected multi-class mismatch");
    };
    assert_eq!(report.first_class(), InputClass::ToolSettings);
    assert!(report.mismatches().len() >= 3);

    let all_rendered = format!(
        "{tool:?}\n{unknown_effect:?}\n{snap_unknown:?}\n{clean_snap:?}\n{certified:?}\n{err}\n{err:?}\n{report}\n{report:?}"
    );
    for marker in [
        secret_toolchain,
        secret_flag,
        secret_extra,
        secret_tag,
        secret_env,
        "OTHER_SECRET_111",
        &ws.path().display().to_string(),
    ] {
        assert!(
            !all_rendered.contains(marker),
            "synthetic marker '{marker}' leaked into formatted output"
        );
    }
}

#[test]
fn tree_capture_tracks_empty_directories_and_listing_tree_separate_non_utf8_names() {
    let ws = TempDir::new("tree-empty-dir");
    fs::create_dir_all(ws.path().join("tree_root/sub")).expect("create tree_root");
    ws.write("tree_root/sub/a.txt", b"hello");

    let rel = RelativePath::new("tree_root").expect("valid rel");
    let before = capture_path(ws.path(), rel.clone(), PathKind::Tree, None).expect("tree before");

    // Adding an empty directory must change the PathKind::Tree digest.
    fs::create_dir(ws.path().join("tree_root/empty_child")).expect("create empty dir");
    let after_add =
        capture_path(ws.path(), rel.clone(), PathKind::Tree, None).expect("tree after add");
    assert_ne!(before.presence(), after_add.presence());

    // Removing the empty directory restores the exact original digest.
    fs::remove_dir(ws.path().join("tree_root/empty_child")).expect("remove empty dir");
    let after_remove =
        capture_path(ws.path(), rel, PathKind::Tree, None).expect("tree after remove");
    assert_eq!(before.presence(), after_remove.presence());
}

#[cfg(target_os = "linux")]
#[test]
fn listing_and_tree_separate_distinct_non_utf8_filenames() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let ws_a = TempDir::new("non-utf8-a");
    let ws_b = TempDir::new("non-utf8-b");
    fs::create_dir_all(ws_a.path().join("dir")).unwrap();
    fs::create_dir_all(ws_b.path().join("dir")).unwrap();

    let name_a = OsStr::from_bytes(b"entry-\xff.txt");
    let name_b = OsStr::from_bytes(b"entry-\xfe.txt");
    fs::write(ws_a.path().join("dir").join(name_a), b"same").unwrap();
    fs::write(ws_b.path().join("dir").join(name_b), b"same").unwrap();

    let dir_rel = RelativePath::new("dir").unwrap();
    let list_a = capture_path(ws_a.path(), dir_rel.clone(), PathKind::Listing, None).unwrap();
    let list_b = capture_path(ws_b.path(), dir_rel.clone(), PathKind::Listing, None).unwrap();
    assert_ne!(
        list_a.presence(),
        list_b.presence(),
        "distinct non-UTF-8 filenames must not collide in Listing"
    );

    let tree_a = capture_path(ws_a.path(), dir_rel.clone(), PathKind::Tree, None).unwrap();
    let tree_b = capture_path(ws_b.path(), dir_rel, PathKind::Tree, None).unwrap();
    assert_ne!(
        tree_a.presence(),
        tree_b.presence(),
        "distinct non-UTF-8 filenames must not collide in Tree"
    );
}

#[cfg(unix)]
#[test]
fn symlink_escaping_checkout_root_fails_closed_without_exposing_external_path() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new("symlink-ws");
    let outside = TempDir::new("symlink-secret-outside");
    let secret_file = outside.write("private.txt", b"do-not-read");
    fs::create_dir_all(ws.path().join("fixtures")).expect("create fixtures dir");
    symlink(&secret_file, ws.path().join("fixtures/escape.txt")).expect("create escape symlink");

    let rel = RelativePath::new("fixtures/escape.txt").expect("valid relative path");
    let err = capture_path(ws.path(), rel, PathKind::File, None).expect_err("must reject escape");
    assert!(matches!(err, InputError::SymlinkEscape { .. }));
    let rendered = err.to_string();
    assert!(rendered.contains("fixtures/escape.txt"));
    assert!(!rendered.contains("symlink-secret-outside"));
    assert!(!rendered.contains("private.txt"));
}
