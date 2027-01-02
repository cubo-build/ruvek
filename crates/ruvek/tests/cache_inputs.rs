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
        panic!("deliberate failure for MODE=b");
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
#[derive(Debug, PartialEq, Eq)]
struct CleanRunResult {
    passed: bool,
    status_line: Vec<u8>,
    probe_line: String,
    completion: Option<CompletionReceipt>,
}

/// Executes `synthetic_input_probe` cleanly from scratch without consulting
/// any input cache, producing an issue-25 [`CompletionReceipt`] on pass.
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
    let status_line = extract_status_line(stdout_bytes);
    let probe_line = extract_probe_line(stdout_bytes);

    let sentinel_seen = fs::read_to_string(&sentinel_path)
        .map(|text| text.trim() == "DONE:synthetic_input_probe")
        .unwrap_or(false);

    if !bound.outcome().is_success() {
        return CleanRunResult {
            passed: false,
            status_line,
            probe_line,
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
        status_line,
        probe_line,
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

fn build_snapshot(
    workspace: &Path,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
    track_no_color_observed: bool,
    scan: Option<&Scan>,
) -> InputSnapshot {
    let target = fixture_target();
    let mut proc_rec = ProcessInputRecord::new(target);

    let payload_rel = RelativePath::new("fixtures/payload.bin").expect("valid relative path");
    let override_rel = RelativePath::new("fixtures/override.txt").expect("valid relative path");

    let payload = capture_path(workspace, payload_rel, PathKind::File, scan).expect("capture file");
    let override_path =
        capture_path(workspace, override_rel, PathKind::File, scan).expect("capture absent/file");

    proc_rec.record_declared_path(payload);
    proc_rec.record_observed_path(override_path);
    proc_rec.record_observed_env(
        MODE_ENV,
        EnvValueFingerprint::from_str_opt(MODE_ENV, mode_env),
    );
    if track_no_color_observed {
        proc_rec.record_observed_env(
            NO_COLOR_ENV,
            EnvValueFingerprint::from_str_opt(NO_COLOR_ENV, no_color_env),
        );
    }
    proc_rec.record_effect(ObservedEffect::new(
        EffectKind::DeclaredRead,
        "fixtures/payload.bin",
    ));
    proc_rec.record_effect(ObservedEffect::new(
        EffectKind::ObservedRead,
        "fixtures/override.txt",
    ));
    proc_rec.record_effect(ObservedEffect::new(EffectKind::ObservedEnv, MODE_ENV));

    let mut snapshot = InputSnapshot::new(default_tool_settings(color_mode));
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

    let snap_a = build_snapshot(
        checkout_a.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        true,
        Some(&Scan::now()),
    );
    let snap_b = build_snapshot(
        checkout_b.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        true,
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

    // Neither PortableIdentity nor Debug/Display of InputReceipt leaks checkout paths.
    let rendered = format!("{id_a} {id_a:?}");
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
        let current_snap = build_snapshot(
            ws.path(),
            mode_val,
            None,
            ColorMode::Conditional,
            false,
            None,
        );

        let (incremental_pass, incremental_status, incremental_probe, was_hit) =
            if let Some((ref receipt, ref cached_status, ref cached_probe)) = cached {
                match evaluate_cache(receipt, &current_snap) {
                    CacheDecision::Hit { .. } => {
                        (true, cached_status.clone(), cached_probe.clone(), true)
                    }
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
                        // Privacy invariant: raw env values must never appear in explanation.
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
                            let new_receipt = InputReceipt::certify(
                                rerun.completion.clone().expect("completion"),
                                current_snap,
                            )
                            .expect("certifies passing rerun");
                            cached = Some((
                                new_receipt,
                                rerun.status_line.clone(),
                                rerun.probe_line.clone(),
                            ));
                        }
                        (rerun.passed, rerun.status_line, rerun.probe_line, false)
                    }
                    CacheDecision::Uncacheable { reason } => {
                        panic!("{label}: unexpected uncacheable decision: {reason}");
                    }
                }
            } else {
                let initial =
                    run_clean_comparator(ws.path(), &store, mode_val, None, ColorMode::Conditional);
                let new_receipt = InputReceipt::certify(
                    initial.completion.clone().expect("initial completion"),
                    current_snap,
                )
                .expect("certifies initial");
                cached = Some((
                    new_receipt,
                    initial.status_line.clone(),
                    initial.probe_line.clone(),
                ));
                (
                    initial.passed,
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

        // External clean comparator (outside cache decision) must agree on every transition.
        let reference =
            run_clean_comparator(ws.path(), &store, mode_val, None, ColorMode::Conditional);
        assert_eq!(incremental_pass, expected_pass, "{label}");
        assert_eq!(incremental_pass, reference.passed, "{label}");
        assert_eq!(incremental_status, reference.status_line, "{label}");
        assert_eq!(incremental_probe, reference.probe_line, "{label}");
    }
}

#[test]
fn regression_absent_file_creation_and_same_size_preserved_timestamp_replacement() {
    let ws = TempDir::new("fs-transitions");
    let store_dir = TempDir::new("fs-store");
    let store = ReceiptStore::new(store_dir.path());
    let payload_path = ws.write("fixtures/payload.bin", b"ALPHA-01");

    // Warm with payload = "ALPHA-01" and override.txt absent.
    let initial_run =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(initial_run.passed);
    let initial_snap = build_snapshot(
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        false,
        Some(&Scan::now()),
    );
    let certified =
        InputReceipt::certify(initial_run.completion.expect("completion"), initial_snap)
            .expect("certifies");

    let env_map = BTreeMap::from([(MODE_ENV.to_owned(), OsString::from("a"))]);
    let env_lookup = |name: &str| env_map.get(name).cloned();

    // 1. Create previously absent `fixtures/override.txt` -> ObservedPath miss.
    ws.write("fixtures/override.txt", b"enabled");
    for mode in [
        ValidationMode::ContentAlways,
        ValidationMode::SettledStatAccelerated,
    ] {
        let decision = revalidate_against_workspace(
            &certified,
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
    let clean_after_create =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(clean_after_create.passed);
    assert!(
        clean_after_create
            .probe_line
            .contains("override=present:enabled")
    );

    // Remove override.txt again so we isolate same-size preserved-timestamp replacement.
    fs::remove_file(ws.path().join("fixtures/override.txt")).expect("remove override");

    // 2. Replace same-size bytes (8 bytes -> 8 bytes) while preserving exact mtime!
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
            &certified,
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

    let clean_after_replace =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(clean_after_replace.passed);
    assert!(clean_after_replace.probe_line.contains("payload=BRAVO-02"));
    assert!(clean_after_replace.probe_line.contains("override=absent"));

    // 3. Even with a synthetic settled stat carrying a stale boot ID, fast-path must re-hash.
    let stale_settled = LocalFileMeta::new(
        certified.snapshot().processes()[&fixture_target()].declared_paths()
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

    // --- Conditional color ---
    let cond_absent =
        run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    assert!(cond_absent.passed);
    assert_eq!(cond_absent.status_line, ANSI_STATUS_OK);

    let cond_snap_absent = build_snapshot(
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        true,
        None,
    );
    let cond_receipt = InputReceipt::certify(
        cond_absent.completion.expect("cond completion"),
        cond_snap_absent,
    )
    .expect("certifies conditional");

    // Empty NO_COLOR still yields ANSI output (per no-color.org) while env transition is tracked.
    let cond_empty = run_clean_comparator(
        ws.path(),
        &store,
        Some("a"),
        Some(""),
        ColorMode::Conditional,
    );
    assert!(cond_empty.passed);
    assert_eq!(cond_empty.status_line, ANSI_STATUS_OK);

    // Non-empty NO_COLOR=1 disables ANSI color and invalidates conditional cache entry.
    let cond_set = run_clean_comparator(
        ws.path(),
        &store,
        Some("a"),
        Some("1"),
        ColorMode::Conditional,
    );
    assert!(cond_set.passed);
    assert_eq!(cond_set.status_line, PLAIN_STATUS_OK);
    assert_ne!(cond_absent.status_line, cond_set.status_line);

    let cond_snap_set = build_snapshot(
        ws.path(),
        Some("a"),
        Some("1"),
        ColorMode::Conditional,
        true,
        None,
    );
    let CacheDecision::Miss { report } = evaluate_cache(&cond_receipt, &cond_snap_set) else {
        panic!("toggling NO_COLOR must invalidate conditional color receipt");
    };
    assert_eq!(report.first_class(), InputClass::ObservedEnv);
    assert_eq!(report.first_mismatch().subject(), NO_COLOR_ENV);

    // --- Forced color ---
    let forced_absent = run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Forced);
    let forced_set =
        run_clean_comparator(ws.path(), &store, Some("a"), Some("1"), ColorMode::Forced);
    assert!(forced_absent.passed && forced_set.passed);
    assert_eq!(forced_absent.status_line, ANSI_STATUS_OK);
    assert_eq!(forced_set.status_line, ANSI_STATUS_OK);
    assert_eq!(forced_absent.status_line, forced_set.status_line);

    // Forced color does not depend on NO_COLOR, so NO_COLOR=1 stays a Hit,
    // while switching color mode from Forced -> Conditional invalidates via ToolSettings.
    let forced_snap_absent =
        build_snapshot(ws.path(), Some("a"), None, ColorMode::Forced, false, None);
    let forced_receipt = InputReceipt::certify(
        forced_absent.completion.expect("forced completion"),
        forced_snap_absent,
    )
    .expect("certifies forced");

    let forced_snap_set = build_snapshot(
        ws.path(),
        Some("a"),
        Some("1"),
        ColorMode::Forced,
        false,
        None,
    );
    assert!(matches!(
        evaluate_cache(&forced_receipt, &forced_snap_set),
        CacheDecision::Hit { .. }
    ));

    let switched_to_cond = build_snapshot(
        ws.path(),
        Some("a"),
        Some("1"),
        ColorMode::Conditional,
        true,
        None,
    );
    let CacheDecision::Miss { report } = evaluate_cache(&forced_receipt, &switched_to_cond) else {
        panic!("switching Forced -> Conditional color mode must invalidate");
    };
    assert_eq!(report.first_class(), InputClass::ToolSettings);
    assert_eq!(report.first_mismatch().subject(), "color_mode");
}

#[test]
fn refuses_unknown_effects_and_exposes_first_mismatched_class_without_leaking_secrets() {
    let ws = TempDir::new("unknown-effects");
    let store_dir = TempDir::new("unknown-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"SECRET-TEST");

    let clean = run_clean_comparator(ws.path(), &store, Some("a"), None, ColorMode::Conditional);
    let completion = clean.completion.expect("completion");

    // 1. Unknown effect refuses portable identity & receipt certification fail-closed.
    let mut snap_unknown = build_snapshot(
        ws.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        false,
        None,
    );
    let mut bad_proc = snap_unknown.processes()[&fixture_target()].clone();
    bad_proc.record_effect(ObservedEffect::unknown("network", "untracked-socket"));
    snap_unknown.insert_process(bad_proc);

    assert!(matches!(
        snap_unknown.portable_identity(),
        Err(UncacheableReason::UnknownEffect { ref category, .. }) if category == "network"
    ));
    assert!(matches!(
        InputReceipt::certify(completion.clone(), snap_unknown.clone()),
        Err(UncacheableReason::UnknownEffect { ref category, .. }) if category == "network"
    ));

    // 2. Clean certified receipt still refuses reuse when revalidation observes an unknown effect.
    let clean_snap = build_snapshot(
        ws.path(),
        Some("SUPER_SECRET_VALUE_42"),
        None,
        ColorMode::Conditional,
        false,
        None,
    );
    let certified = InputReceipt::certify(completion, clean_snap).expect("certifies");

    let unknown_eff = ObservedEffect::unknown("clock", "wall-time-read");
    let target = fixture_target();
    let decision = revalidate_against_workspace(
        &certified,
        ws.path(),
        &default_tool_settings(ColorMode::Conditional),
        |_| None,
        &[(&target, unknown_eff)],
        ValidationMode::ContentAlways,
    );
    assert!(matches!(
        decision,
        CacheDecision::Uncacheable {
            reason: UncacheableReason::UnknownEffect { ref category, .. }
        } if category == "clock"
    ));

    // 3. Multiple simultaneous mismatches report the first class in deterministic priority order
    //    and NEVER leak secret values or private checkout paths.
    let mut multi_snap = build_snapshot(
        ws.path(),
        Some("ANOTHER_SECRET_VALUE_99"),
        None,
        ColorMode::Forced,
        false,
        None,
    );
    let mut proc_rec = multi_snap.processes()[&target].clone();
    proc_rec.record_declared_path(TrackedPath::new(
        RelativePath::new("fixtures/payload.bin").unwrap(),
        PathKind::File,
        PathPresence::Absent,
        None,
    ));
    multi_snap.insert_process(proc_rec);

    let CacheDecision::Miss { report } = evaluate_cache(&certified, &multi_snap) else {
        panic!("expected multi-class mismatch");
    };
    assert_eq!(report.first_class(), InputClass::ToolSettings);
    assert!(report.mismatches().len() >= 3);
    let explanation = format!("{report} {report:?}");
    assert!(!explanation.contains("SUPER_SECRET_VALUE_42"));
    assert!(!explanation.contains("ANOTHER_SECRET_VALUE_99"));
    assert!(!explanation.contains(&ws.path().display().to_string()));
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
