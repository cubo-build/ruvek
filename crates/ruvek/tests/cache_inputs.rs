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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ruvek::build::process::{CancellationToken, ProcessPolicy};
use ruvek::cache::completion::{
    ArtifactRecord, BoundProcessOutcome, CompletionReceipt, CompletionTracker, ExpectedTarget,
    HarnessSignal, InvocationId, ReceiptStore, TargetId, TargetKind, run_bound_target,
};
use ruvek::cache::inputs::{
    CacheDecision, CapturedProcessInputs, ColorMode, EffectKind, EnvValueFingerprint, InputClass,
    InputError, InputReceipt, InputSnapshot, ObservedEffect, PathKind, PathPresence,
    ProcessInputRecord, RelativePath, Scan, Timestamp, ToolSettings, TrackedPath, TrackedRunSpec,
    UncacheableReason, UnknownEffectKind, ValidationMode, capture_path, evaluate_cache,
    revalidate_against_workspace, run_tracked_target,
};

const WORKSPACE_ENV: &str = "RUVEK_INPUTS_FIXTURE_WS";
const SENTINEL_ENV: &str = "RUVEK_INPUTS_FIXTURE_SENTINEL";
const COLOR_MODE_ENV: &str = "RUVEK_INPUTS_COLOR_MODE";
const CREATE_OVERRIDE_ENV: &str = "RUVEK_INPUTS_CREATE_OVERRIDE";
const TRANSIENT_ABA_ENV: &str = "RUVEK_INPUTS_TRANSIENT_ABA";
const AMBIENT_NOCOLOR_CHILD_ENV: &str = "RUVEK_AMBIENT_NOCOLOR_CHILD";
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

fn second_target() -> TargetId {
    TargetId::new("synthetic-inputs", TargetKind::IntegrationTest, "probe-aux")
}

fn default_tool_settings(color_mode: ColorMode) -> ToolSettings {
    ToolSettings::new("rustc 1.100.1-synthetic", "aarch64-apple-darwin", "test")
        .with_flags(["--test-threads=1"])
        .with_color_mode(color_mode)
}

/// Synthetic child-process test body invoked by the integration tests below.
///
/// Only activates when `RUVEK_INPUTS_FIXTURE_WS` or
/// `RUVEK_AMBIENT_NOCOLOR_CHILD` is set; otherwise exits cleanly as a no-op
/// during normal `cargo test` execution.
#[test]
fn synthetic_input_probe() {
    if env::var_os(AMBIENT_NOCOLOR_CHILD_ENV).is_some() {
        run_ambient_no_color_parent_harness();
        return;
    }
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
    let mode_enum = match color_mode.as_str() {
        "forced" => ColorMode::Forced,
        "never" => ColorMode::Never,
        _ => ColorMode::Conditional,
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

    if env::var(CREATE_OVERRIDE_ENV).ok().as_deref() == Some("1") {
        fs::write(ws.join("fixtures/override.txt"), b"created-by-child")
            .expect("child creates override.txt");
    }

    if let Ok(aba_mode) = env::var(TRANSIENT_ABA_ENV) {
        perform_transient_aba_mutation(&ws, &aba_mode);
    }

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

fn perform_transient_aba_mutation(ws: &Path, aba_mode: &str) {
    match aba_mode {
        "inplace_restore_mtime" => {
            let target = ws.join("fixtures/payload.bin");
            let orig_bytes = fs::read(&target).expect("read original payload");
            let orig_mtime = fs::metadata(&target)
                .expect("payload metadata")
                .modified()
                .expect("payload mtime");
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&target)
                    .expect("open payload for transient B");
                f.write_all(b"TRANSIEN").expect("write transient B");
                f.sync_all().expect("sync transient B");
            }
            let transient_read = fs::read(&target).expect("read transient B");
            if transient_read != b"TRANSIEN" {
                panic!("transient B read did not observe TRANSIEN");
            }
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&target)
                    .expect("open payload to restore A");
                f.write_all(&orig_bytes).expect("restore original A");
                f.sync_all().expect("sync restored A");
                f.set_modified(orig_mtime).expect("restore original mtime");
            }
        }
        "atomic_restore_mtime" => {
            let target = ws.join("fixtures/payload.bin");
            let staged = ws.join("fixtures/payload.aba.staged");
            let orig_bytes = fs::read(&target).expect("read original payload");
            let orig_mtime = fs::metadata(&target)
                .expect("payload metadata")
                .modified()
                .expect("payload mtime");
            fs::write(&staged, b"TRANSIEN").expect("stage transient B");
            fs::rename(&staged, &target).expect("atomic swap to B");
            let transient_read = fs::read(&target).expect("read transient B");
            if transient_read != b"TRANSIEN" {
                panic!("atomic transient B read did not observe TRANSIEN");
            }
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&staged)
                    .expect("stage restored A");
                f.write_all(&orig_bytes).expect("write restored A");
                f.sync_all().expect("sync restored A");
                f.set_modified(orig_mtime)
                    .expect("restore original mtime on staged A");
            }
            fs::rename(&staged, &target).expect("atomic swap back to A");
        }
        "absent_create_remove" => {
            let absent_target = ws.join("fixtures/override.txt");
            fs::write(&absent_target, b"transient-override").expect("create transient absent file");
            let read_back = fs::read(&absent_target).expect("read transient absent file");
            if read_back != b"transient-override" {
                panic!("transient absent file read mismatch");
            }
            fs::remove_file(&absent_target).expect("remove transient absent file before exit");
        }
        "tree_nested_aba" => {
            let ephemeral = ws.join("tree_root/sub/ephemeral.txt");
            fs::write(&ephemeral, b"transient-tree-leaf").expect("create transient tree leaf");
            let read_back = fs::read(&ephemeral).expect("read transient tree leaf");
            if read_back != b"transient-tree-leaf" {
                panic!("transient tree leaf read mismatch");
            }
            fs::remove_file(&ephemeral).expect("remove transient tree leaf before exit");
        }
        "parent_dir_swap_restore" => {
            let fixtures = ws.join("fixtures");
            let staging = ws.join("fixtures.staging");
            fs::rename(&fixtures, &staging).expect("rename fixtures directory out");
            fs::create_dir_all(&fixtures).expect("create replacement fixtures directory");
            fs::write(fixtures.join("payload.bin"), b"TARGET-B")
                .expect("write replacement payload B");
            let read_b =
                fs::read(fixtures.join("payload.bin")).expect("read replacement payload B");
            if read_b != b"TARGET-B" {
                panic!("parent directory swap did not observe TARGET-B");
            }
            fs::remove_dir_all(&fixtures).expect("remove replacement fixtures directory");
            fs::rename(&staging, &fixtures).expect("restore original fixtures directory");
        }
        #[cfg(unix)]
        "symlink_swap_restore" => {
            use std::os::unix::fs::symlink;

            let link_path = ws.join("fixtures/payload.bin");
            fs::remove_file(&link_path).expect("remove symlink A");
            symlink("../real/b.bin", &link_path).expect("point symlink to B");
            let read_b = fs::read(&link_path).expect("read through swapped symlink B");
            if read_b != b"TARGET-B" {
                panic!("swapped symlink did not read TARGET-B");
            }
            fs::remove_file(&link_path).expect("remove symlink B");
            symlink("../real/a.bin", &link_path).expect("restore symlink to A");
        }
        #[cfg(unix)]
        "symlink_dir_absent_aba" => {
            let physical_file = ws.join("real_dir/override.txt");
            let through_link = ws.join("link_dir/override.txt");
            fs::write(&physical_file, b"via-symlink-dir").expect("create file in real_dir");
            let read_back = fs::read(&through_link).expect("read file through link_dir");
            if read_back != b"via-symlink-dir" {
                panic!("symlink dir absent read mismatch");
            }
            fs::remove_file(&physical_file).expect("remove file in real_dir before exit");
        }
        other => panic!("unknown transient ABA mode: {other}"),
    }
}

fn copy_essential_cleared_env(cmd: &mut Command, workspace: &Path, sentinel_path: &Path) {
    cmd.env_clear();
    for key in ["PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR"] {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env(WORKSPACE_ENV, workspace)
        .env(SENTINEL_ENV, sentinel_path)
        .env(COLOR_MODE_ENV, "conditional");
}

fn run_ambient_no_color_parent_harness() {
    if env::var_os(NO_COLOR_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        panic!("ambient parent harness expected NO_COLOR=1 in process environment");
    }
    let ws = TempDir::new("ambient-nocolor-ws");
    ws.write("fixtures/payload.bin", b"AMB-NC01");
    let sentinel_dir = TempDir::new("ambient-nocolor-sentinel");
    let sentinel = sentinel_dir.path().join("done.sentinel");
    let spec = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_declared_path(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
        )
        .with_observed_path(
            RelativePath::new("fixtures/override.txt").unwrap(),
            PathKind::File,
        )
        .with_observed_env(MODE_ENV, Some("a"));

    // 1. Explicit `cmd.env_remove("NO_COLOR")` must NOT be overwritten by ambient `NO_COLOR=1`.
    let (_exe_rem, mut cmd_removed) =
        build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_removed.env_remove(NO_COLOR_ENV);
    let (bound_rem, cap_rem) = run_tracked_target(
        next_invocation("ambient-removed"),
        fixture_target(),
        ws.path(),
        &spec,
        cmd_removed,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("tracked target with Command::env_remove(NO_COLOR) succeeds");
    if !bound_rem.outcome().is_success() {
        panic!("grandchild with removed NO_COLOR failed");
    }
    if extract_status_line(bound_rem.outcome().stdout().bytes()) != ANSI_STATUS_OK {
        panic!(
            "Command::env_remove(NO_COLOR) must re-enable ANSI color despite ambient NO_COLOR=1"
        );
    }
    let clean_removed = run_clean_comparator(ws.path(), Some("a"), None, ColorMode::Conditional);
    if extract_status_line(bound_rem.outcome().stdout().bytes()) != clean_removed.status_line {
        panic!("removed NO_COLOR output diverged from clean comparator");
    }
    let rec_rem_fp = cap_rem.record().observed_env()[NO_COLOR_ENV];
    if !rec_rem_fp.is_absent() {
        panic!(
            "Command::env_remove(NO_COLOR) must fingerprint NO_COLOR as absent, got {rec_rem_fp}"
        );
    }

    // 2. Ambiguous Command + spec lacking explicit NO_COLOR policy fails closed before spawn.
    let sentinel_missing = sentinel_dir.path().join("missing-policy.sentinel");
    let (_exe_miss, cmd_missing_policy) =
        build_probe_command(ws.path(), &sentinel_missing, ColorMode::Conditional);
    let miss_res = run_tracked_target(
        next_invocation("ambient-missing-policy"),
        fixture_target(),
        ws.path(),
        &spec,
        cmd_missing_policy,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    if !matches!(miss_res, Err(InputError::PolicyMismatch)) || sentinel_missing.exists() {
        panic!("omitting explicit NO_COLOR policy must fail closed before spawn");
    }

    // 3. `Command::env_clear()` without explicit NO_COLOR policy fails closed before spawn
    //    rather than re-injecting parent `NO_COLOR=1`.
    let sentinel_clear_unspec = sentinel_dir.path().join("clear-unspec.sentinel");
    let (_exe_cu, mut cmd_clear_unspec) =
        build_probe_command(ws.path(), &sentinel_clear_unspec, ColorMode::Conditional);
    copy_essential_cleared_env(&mut cmd_clear_unspec, ws.path(), &sentinel_clear_unspec);
    let clear_unspec_res = run_tracked_target(
        next_invocation("ambient-env-clear-unspec"),
        fixture_target(),
        ws.path(),
        &spec,
        cmd_clear_unspec,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    );
    if !matches!(clear_unspec_res, Err(InputError::PolicyMismatch))
        || sentinel_clear_unspec.exists()
    {
        panic!("Command::env_clear() without explicit NO_COLOR policy must fail closed");
    }

    // 4. `Command::env_clear()` with explicit `spec.with_no_color(None)` keeps `NO_COLOR` absent
    //    (never re-injecting parent `NO_COLOR=1`) and fingerprints it as absent.
    let sentinel_clear_ok = sentinel_dir.path().join("clear-ok.sentinel");
    let (_exe_co, mut cmd_clear_ok) =
        build_probe_command(ws.path(), &sentinel_clear_ok, ColorMode::Conditional);
    copy_essential_cleared_env(&mut cmd_clear_ok, ws.path(), &sentinel_clear_ok);
    let spec_explicit_absent = spec.with_no_color(None::<&str>);
    let (bound_clear, cap_clear) = run_tracked_target(
        next_invocation("ambient-env-clear-explicit"),
        fixture_target(),
        ws.path(),
        &spec_explicit_absent,
        cmd_clear_ok,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("Command::env_clear() with explicit absent NO_COLOR policy succeeds");
    if !bound_clear.outcome().is_success() {
        panic!("grandchild after Command::env_clear() failed");
    }
    if extract_status_line(bound_clear.outcome().stdout().bytes()) != ANSI_STATUS_OK {
        panic!("Command::env_clear() must not have parent NO_COLOR=1 re-injected");
    }
    if !cap_clear.record().observed_env()[NO_COLOR_ENV].is_absent() {
        panic!("Command::env_clear() with absent NO_COLOR policy must record absent fingerprint");
    }
}

/// Independent clean uncached execution result used exclusively as an external
/// reference comparator outside `cache::inputs`.
#[derive(Debug)]
struct CleanRunResult {
    passed: bool,
    exit_code: Option<i32>,
    failure_detail: String,
    status_line: Vec<u8>,
    probe_line: String,
}

/// Result of an execution-bound tracked run using [`run_tracked_target`].
struct TrackedRunOutcome {
    passed: bool,
    exit_code: Option<i32>,
    failure_detail: String,
    status_line: Vec<u8>,
    probe_line: String,
    bound: BoundProcessOutcome,
    captured: CapturedProcessInputs,
    completion: Option<CompletionReceipt>,
}

fn build_probe_command(
    workspace: &Path,
    sentinel_path: &Path,
    color_mode: ColorMode,
) -> (PathBuf, Command) {
    let exe = env::current_exe().expect("current test binary path");
    let mut cmd = Command::new(&exe);
    cmd.args([
        "--exact",
        "synthetic_input_probe",
        "--test-threads=1",
        "--nocapture",
    ])
    .env_remove(AMBIENT_NOCOLOR_CHILD_ENV)
    .env_remove(CREATE_OVERRIDE_ENV)
    .env_remove(TRANSIENT_ABA_ENV)
    .env(WORKSPACE_ENV, workspace)
    .env(SENTINEL_ENV, sentinel_path)
    .env(
        COLOR_MODE_ENV,
        match color_mode {
            ColorMode::Forced => "forced",
            ColorMode::Never => "never",
            _ => "conditional",
        },
    );
    (exe, cmd)
}

fn build_run_spec(
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
    extra_effects: Vec<ObservedEffect>,
) -> TrackedRunSpec {
    build_run_spec_with_tool(
        default_tool_settings(color_mode),
        mode_env,
        no_color_env,
        extra_effects,
    )
}

fn build_run_spec_with_tool(
    tool: ToolSettings,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    extra_effects: Vec<ObservedEffect>,
) -> TrackedRunSpec {
    let mut spec = TrackedRunSpec::new(tool)
        .with_declared_path(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
        )
        .with_observed_path(
            RelativePath::new("fixtures/override.txt").unwrap(),
            PathKind::File,
        )
        .with_observed_env(MODE_ENV, mode_env)
        .with_no_color(no_color_env);
    for effect in extra_effects {
        spec = spec.with_effect(effect);
    }
    spec
}

/// Executes `synthetic_input_probe` cleanly from scratch without consulting
/// `cache::inputs`, serving as the independent external reference comparator.
fn run_clean_comparator(
    workspace: &Path,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
) -> CleanRunResult {
    let sentinel_dir = TempDir::new("clean-sentinel");
    let sentinel_path = sentinel_dir.path().join("done.sentinel");
    let invocation = next_invocation("clean-ref");
    let target = fixture_target();
    let (_exe, mut cmd) = build_probe_command(workspace, &sentinel_path, color_mode);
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

    let bound = run_bound_target(
        invocation,
        target,
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("clean comparator executes");

    let stdout_bytes = bound.outcome().stdout().bytes();
    let stderr_bytes = bound.outcome().stderr().bytes();
    let status_line = extract_status_line(stdout_bytes);
    let probe_line = extract_probe_line(stdout_bytes);
    let exit_code = bound.outcome().terminal_record().exit_code();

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
        };
    }

    CleanRunResult {
        passed: true,
        exit_code,
        failure_detail: String::new(),
        status_line,
        probe_line,
    }
}

/// Executes `synthetic_input_probe` through [`run_tracked_target`] and commits
/// an issue-25 [`CompletionReceipt`] when it passes.
fn run_tracked_and_commit(
    workspace: &Path,
    receipt_store: &ReceiptStore,
    target: TargetId,
    spec: &TrackedRunSpec,
) -> TrackedRunOutcome {
    let sentinel_dir = TempDir::new("tracked-sentinel");
    let sentinel_path = sentinel_dir.path().join("done.sentinel");
    let invocation = next_invocation("tracked");
    let (exe, cmd) = build_probe_command(workspace, &sentinel_path, spec.tool().color_mode());

    let (bound, captured) = run_tracked_target(
        invocation.clone(),
        target.clone(),
        workspace,
        spec,
        cmd,
        spec.tool().process_policy(),
        &CancellationToken::new(),
    )
    .expect("tracked target executes");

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
        return TrackedRunOutcome {
            passed: false,
            exit_code,
            failure_detail: combined,
            status_line,
            probe_line,
            bound,
            captured,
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

    TrackedRunOutcome {
        passed: true,
        exit_code,
        failure_detail: String::new(),
        status_line,
        probe_line,
        bound,
        captured,
        completion: Some(completion),
    }
}

fn certify_single_run(outcome: &TrackedRunOutcome, tool: ToolSettings) -> InputReceipt {
    assert_eq!(
        outcome.captured.binding().run_id(),
        outcome.bound.run_id(),
        "captured inputs must bind the exact supervised BoundProcessOutcome run_id"
    );
    assert_eq!(
        outcome.captured.binding().tool(),
        &tool,
        "captured inputs must bind the exact pre-spawn ToolSettings and ProcessPolicy"
    );
    let completion = outcome
        .completion
        .clone()
        .expect("passing run must produce completion receipt");
    assert_eq!(
        completion.targets()[outcome.bound.target()].run_id(),
        Some(outcome.bound.run_id()),
        "completion receipt must carry the tracker-proven run_id"
    );
    let snapshot = InputSnapshot::from_captured(
        completion.invocation().clone(),
        tool,
        [outcome.captured.clone()],
    )
    .expect("captured snapshot builds");
    InputReceipt::certify(completion, snapshot).expect("certifies")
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

fn build_lookup_snapshot(
    workspace: &Path,
    mode_env: Option<&str>,
    no_color_env: Option<&str>,
    color_mode: ColorMode,
    scan: Option<&Scan>,
) -> InputSnapshot {
    let mut proc_rec = ProcessInputRecord::for_lookup(fixture_target());
    let payload_rel = RelativePath::new("fixtures/payload.bin").expect("valid relative path");
    let override_rel = RelativePath::new("fixtures/override.txt").expect("valid relative path");

    let payload = capture_path(workspace, payload_rel, PathKind::File, scan).expect("capture file");
    let override_path =
        capture_path(workspace, override_rel, PathKind::File, scan).expect("capture absent/file");

    proc_rec.record_declared_path(payload).unwrap();
    proc_rec.record_observed_path(override_path).unwrap();
    proc_rec
        .record_observed_env(
            MODE_ENV,
            EnvValueFingerprint::from_str_opt(MODE_ENV, mode_env),
        )
        .unwrap();
    proc_rec
        .record_terminal_color_env(
            color_mode,
            EnvValueFingerprint::from_str_opt(NO_COLOR_ENV, no_color_env),
        )
        .unwrap();
    proc_rec.record_effect(ObservedEffect::new(
        EffectKind::DeclaredRead,
        "fixtures/payload.bin",
    ));
    proc_rec.record_effect(ObservedEffect::new(
        EffectKind::ObservedRead,
        "fixtures/override.txt",
    ));
    proc_rec.record_effect(ObservedEffect::new(EffectKind::ObservedEnv, MODE_ENV));

    let mut snapshot = InputSnapshot::for_lookup(default_tool_settings(color_mode));
    snapshot.insert_process(proc_rec).unwrap();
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

    let spec_a =
        build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new()).with_scan(Scan::now());
    let run_a = run_tracked_and_commit(checkout_a.path(), &store, fixture_target(), &spec_a);
    assert!(run_a.passed);
    let certified = certify_single_run(&run_a, default_tool_settings(ColorMode::Conditional));

    let snap_b = build_lookup_snapshot(
        checkout_b.path(),
        Some("a"),
        None,
        ColorMode::Conditional,
        Some(&Scan::now()),
    );

    let id_a = certified.identity();
    let id_b = snap_b.portable_identity().expect("portable identity B");
    assert_eq!(id_a, id_b);
    assert_eq!(id_a.tool_digest(), id_b.tool_digest());
    assert_eq!(id_a.declared_digest(), id_b.declared_digest());
    assert_eq!(id_a.observed_digest(), id_b.observed_digest());

    let decision = evaluate_cache(&certified, &snap_b);
    let rendered_decision = format!("{decision:?}");
    assert!(
        matches!(decision, CacheDecision::Hit { identity, receipt } if identity == id_b && receipt == *certified.completion())
    );

    let exe_str = env::current_exe()
        .expect("current exe")
        .display()
        .to_string();
    let rendered = format!("{id_a} {id_a:?} {certified:?} {rendered_decision}");
    assert!(!rendered.contains("checkout-alpha"));
    assert!(!rendered.contains("checkout-beta"));
    assert!(
        !rendered_decision.contains(&exe_str),
        "CacheDecision::Hit Debug must not expose executable path"
    );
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

                        let spec =
                            build_run_spec(mode_val, None, ColorMode::Conditional, Vec::new());
                        let rerun =
                            run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec);
                        if rerun.passed {
                            let new_receipt = certify_single_run(
                                &rerun,
                                default_tool_settings(ColorMode::Conditional),
                            );
                            cached = Some((
                                new_receipt,
                                rerun.status_line.clone(),
                                rerun.probe_line.clone(),
                            ));
                        } else {
                            // Passing MODE=a completion cannot certify MODE=b's captured snapshot.
                            let failed_snap = InputSnapshot::from_captured(
                                receipt.completion().invocation().clone(),
                                default_tool_settings(ColorMode::Conditional),
                                [rerun.captured.clone()],
                            )
                            .unwrap();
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
                    other => {
                        panic!("{label}: unexpected CacheDecision variant: {other:?}");
                    }
                }
            } else {
                let spec = build_run_spec(mode_val, None, ColorMode::Conditional, Vec::new());
                let initial = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec);
                let new_receipt =
                    certify_single_run(&initial, default_tool_settings(ColorMode::Conditional));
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
        let reference = run_clean_comparator(ws.path(), mode_val, None, ColorMode::Conditional);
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
fn regression_absent_file_creation_removal_and_same_size_preserved_timestamp_with_settled_stat() {
    let ws = TempDir::new("fs-transitions");
    let store_dir = TempDir::new("fs-store");
    let store = ReceiptStore::new(store_dir.path());
    let payload_path = ws.write("fixtures/payload.bin", b"ALPHA-01");

    let env_map = BTreeMap::from([(MODE_ENV.to_owned(), OsString::from("a"))]);
    let env_lookup = |_target: &TargetId, name: &str| env_map.get(name).cloned();

    // Helper: future-anchored scan so FileStat is genuinely Settle::Settled(boot_id) on Unix/macOS.
    let future_scan = || {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs();
        Scan::new(Timestamp::new(now_secs + 30, 0))
    };

    // 0. Warm initial state: payload="ALPHA-01", override.txt absent.
    let spec_settled = || {
        build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new()).with_scan(future_scan())
    };
    let initial_run = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_settled());
    assert!(initial_run.passed);
    let mut cached =
        certify_single_run(&initial_run, default_tool_settings(ColorMode::Conditional));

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
    let inc_create = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_settled());
    let ref_create = run_clean_comparator(ws.path(), Some("a"), None, ColorMode::Conditional);
    assert!(inc_create.passed && ref_create.passed);
    assert_eq!(inc_create.exit_code, ref_create.exit_code);
    assert_eq!(inc_create.probe_line, ref_create.probe_line);
    assert_eq!(inc_create.status_line, ref_create.status_line);
    assert!(inc_create.probe_line.contains("override=present:enabled"));
    cached = certify_single_run(&inc_create, default_tool_settings(ColorMode::Conditional));

    // 2. Remove override.txt -> ObservedPath miss in both modes, recompute & compare with clean ref.
    fs::remove_file(ws.path().join("fixtures/override.txt")).expect("remove override");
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
            panic!("removing observed file must invalidate ({mode:?})");
        };
        assert_eq!(report.first_class(), InputClass::ObservedPath);
        assert_eq!(report.first_mismatch().subject(), "fixtures/override.txt");
    }
    let inc_removed = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_settled());
    let ref_removed = run_clean_comparator(ws.path(), Some("a"), None, ColorMode::Conditional);
    assert!(inc_removed.passed && ref_removed.passed);
    assert_eq!(inc_removed.exit_code, ref_removed.exit_code);
    assert_eq!(inc_removed.probe_line, ref_removed.probe_line);
    assert_eq!(inc_removed.status_line, ref_removed.status_line);
    assert!(inc_removed.probe_line.contains("override=absent"));
    cached = certify_single_run(&inc_removed, default_tool_settings(ColorMode::Conditional));

    // 3. Replace same-size bytes (8 -> 8) in-place while preserving exact mtime -> real SettledStatAccelerated decision invalidates.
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

    let inc_replace = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_settled());
    let ref_replace = run_clean_comparator(ws.path(), Some("a"), None, ColorMode::Conditional);
    assert!(inc_replace.passed && ref_replace.passed);
    assert_eq!(inc_replace.exit_code, ref_replace.exit_code);
    assert_eq!(inc_replace.probe_line, ref_replace.probe_line);
    assert_eq!(inc_replace.status_line, ref_replace.status_line);
    assert!(inc_replace.probe_line.contains("payload=BRAVO-02"));
    cached = certify_single_run(&inc_replace, default_tool_settings(ColorMode::Conditional));

    // 4. Atomic rename replacement (new inode, same size 8 bytes, preserved mtime) also invalidates
    //    inside the real SettledStatAccelerated cache decision!
    let staged = ws.path().join("fixtures/payload.staged");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&staged)
            .expect("create staged");
        file.write_all(b"DELTA-03").expect("write staged bytes");
        file.sync_all().expect("sync staged");
        file.set_modified(original_mtime)
            .expect("preserve mtime on staged");
    }
    fs::rename(&staged, &payload_path).expect("atomic rename replacement");
    let atomic_decision = revalidate_against_workspace(
        &cached,
        ws.path(),
        &default_tool_settings(ColorMode::Conditional),
        env_lookup,
        &[],
        ValidationMode::SettledStatAccelerated,
    );
    let CacheDecision::Miss { report } = atomic_decision else {
        panic!(
            "atomic same-size replacement with preserved mtime must invalidate SettledStatAccelerated"
        );
    };
    assert_eq!(report.first_class(), InputClass::DeclaredPath);
    assert_eq!(report.first_mismatch().subject(), "fixtures/payload.bin");
    assert!(report.explain().contains("content digest changed"));

    let inc_atomic = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_settled());
    let ref_atomic = run_clean_comparator(ws.path(), Some("a"), None, ColorMode::Conditional);
    assert!(inc_atomic.passed && ref_atomic.passed);
    assert_eq!(inc_atomic.exit_code, ref_atomic.exit_code);
    assert_eq!(inc_atomic.probe_line, ref_atomic.probe_line);
    assert_eq!(inc_atomic.status_line, ref_atomic.status_line);
    assert!(inc_atomic.probe_line.contains("payload=DELTA-03"));
}

#[test]
fn regression_no_color_incremental_vs_clean_comparator_conditional_and_forced() {
    let ws = TempDir::new("no-color");
    let store_dir = TempDir::new("no-color-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"COLOR-01");

    // --- Conditional color: NO_COLOR transitions compared incrementally against clean reference ---
    let mut cond_cached: Option<(InputReceipt, Vec<u8>, String)> = None;
    let cond_steps: [(&str, Option<&str>, &[u8], bool); 4] = [
        ("cond initial absent", None, ANSI_STATUS_OK, false),
        ("cond absent -> empty", Some(""), ANSI_STATUS_OK, false),
        ("cond empty -> 1", Some("1"), PLAIN_STATUS_OK, false),
        ("cond warm hit on 1", Some("1"), PLAIN_STATUS_OK, true),
    ];

    for (label, no_color_val, expected_status, expect_hit) in cond_steps {
        let lookup = build_lookup_snapshot(
            ws.path(),
            Some("a"),
            no_color_val,
            ColorMode::Conditional,
            None,
        );
        let (inc_pass, inc_status, inc_probe, was_hit) =
            if let Some((ref receipt, ref cached_status, ref cached_probe)) = cond_cached {
                match evaluate_cache(receipt, &lookup) {
                    CacheDecision::Hit { .. } => {
                        (true, cached_status.clone(), cached_probe.clone(), true)
                    }
                    CacheDecision::Miss { report } => {
                        assert_eq!(report.first_class(), InputClass::ObservedEnv, "{label}");
                        assert_eq!(report.first_mismatch().subject(), NO_COLOR_ENV, "{label}");
                        let spec = build_run_spec(
                            Some("a"),
                            no_color_val,
                            ColorMode::Conditional,
                            Vec::new(),
                        );
                        let rerun =
                            run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec);
                        let new_rec = certify_single_run(
                            &rerun,
                            default_tool_settings(ColorMode::Conditional),
                        );
                        cond_cached =
                            Some((new_rec, rerun.status_line.clone(), rerun.probe_line.clone()));
                        (rerun.passed, rerun.status_line, rerun.probe_line, false)
                    }
                    other => panic!("{label}: unexpected decision {other:?}"),
                }
            } else {
                let spec =
                    build_run_spec(Some("a"), no_color_val, ColorMode::Conditional, Vec::new());
                let initial = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec);
                let new_rec =
                    certify_single_run(&initial, default_tool_settings(ColorMode::Conditional));
                cond_cached = Some((
                    new_rec,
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

        assert_eq!(was_hit, expect_hit, "{label}");
        assert_eq!(inc_status, expected_status, "{label}");
        let clean_ref =
            run_clean_comparator(ws.path(), Some("a"), no_color_val, ColorMode::Conditional);
        assert_eq!(inc_pass, clean_ref.passed, "{label}");
        assert_eq!(inc_status, clean_ref.status_line, "{label}");
        assert_eq!(inc_probe, clean_ref.probe_line, "{label}");
    }

    // --- Forced color: NO_COLOR always passed via TrackedRunSpec/record_terminal_color_env ---
    let forced_spec = build_run_spec(Some("a"), None, ColorMode::Forced, Vec::new());
    let forced_initial = run_tracked_and_commit(ws.path(), &store, fixture_target(), &forced_spec);
    assert!(forced_initial.passed);
    assert_eq!(forced_initial.status_line, ANSI_STATUS_OK);
    let forced_receipt =
        certify_single_run(&forced_initial, default_tool_settings(ColorMode::Forced));

    for no_color_val in [None, Some(""), Some("1")] {
        let lookup =
            build_lookup_snapshot(ws.path(), Some("a"), no_color_val, ColorMode::Forced, None);
        let (inc_status, inc_probe) = match evaluate_cache(&forced_receipt, &lookup) {
            CacheDecision::Hit { .. } => (
                forced_initial.status_line.clone(),
                forced_initial.probe_line.clone(),
            ),
            other => panic!("forced color must hit for NO_COLOR={no_color_val:?}, got {other:?}"),
        };
        let clean_ref = run_clean_comparator(ws.path(), Some("a"), no_color_val, ColorMode::Forced);
        assert!(clean_ref.passed);
        assert_eq!(inc_status, ANSI_STATUS_OK);
        assert_eq!(inc_status, clean_ref.status_line);
        assert_eq!(inc_probe, clean_ref.probe_line);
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
fn refuses_cross_execution_duplicates_unfingerprinted_effects_and_supports_per_target_env() {
    let ws = TempDir::new("strict-certification");
    let store_dir = TempDir::new("strict-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"STRICT01");

    let spec_a = build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new());
    let run_a = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_a);
    let completion_a = run_a.completion.clone().expect("completion A");

    // 1. Unbound lookup snapshot cannot be certified.
    let unbound = build_lookup_snapshot(ws.path(), Some("a"), None, ColorMode::Conditional, None);
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), unbound),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 2. Even under the EXACT SAME InvocationId, a second passing run (MODE=c) cannot certify
    //    receipt A because CompletionReceipt carries tracker-proven run_id of run A!
    let same_inv = completion_a.invocation().clone();
    let sentinel_dir_same = TempDir::new("same-inv-sentinel");
    let s_same = sentinel_dir_same.path().join("same.sentinel");
    let (_exe_same, cmd_same) = build_probe_command(ws.path(), &s_same, ColorMode::Conditional);
    let (_bound_same, captured_same) = run_tracked_target(
        same_inv.clone(),
        fixture_target(),
        ws.path(),
        &build_run_spec(Some("c"), None, ColorMode::Conditional, Vec::new()),
        cmd_same,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .unwrap();
    let snap_same_inv_diff_run = InputSnapshot::from_captured(
        same_inv,
        default_tool_settings(ColorMode::Conditional),
        [captured_same],
    )
    .unwrap();
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), snap_same_inv_diff_run),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 2b. Mutating a cloned record() from a passing capture cannot be reinserted into a sealed
    //     snapshot or certified through a lookup snapshot.
    let mut sealed_snap = InputSnapshot::from_captured(
        completion_a.invocation().clone(),
        default_tool_settings(ColorMode::Conditional),
        [run_a.captured.clone()],
    )
    .unwrap();
    let mut cloned_record = run_a.captured.record().clone();
    cloned_record
        .record_declared_env(
            "TAMPERED",
            EnvValueFingerprint::from_str_opt("TAMPERED", Some("b")),
        )
        .unwrap();
    assert!(matches!(
        sealed_snap.insert_process(cloned_record.clone()),
        Err(InputError::SealedSnapshot)
    ));
    let mut forged_lookup =
        InputSnapshot::for_lookup(default_tool_settings(ColorMode::Conditional));
    forged_lookup.insert_process(cloned_record).unwrap();
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), forged_lookup),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 2c. A CompletionReceipt loaded from disk (lacking live tracker run_id) fails closed.
    let disk_loaded = store
        .read(completion_a.invocation())
        .unwrap()
        .expect("persisted completion receipt");
    assert!(matches!(
        InputReceipt::certify(disk_loaded, sealed_snap),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 2d. MODE=a pass cannot certify MODE=b's captured inputs.
    let spec_b = build_run_spec(Some("b"), None, ColorMode::Conditional, Vec::new());
    let run_b = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_b);
    assert!(!run_b.passed);
    let snap_b = InputSnapshot::from_captured(
        completion_a.invocation().clone(),
        default_tool_settings(ColorMode::Conditional),
        [run_b.captured.clone()],
    )
    .unwrap();
    assert!(matches!(
        InputReceipt::certify(completion_a.clone(), snap_b),
        Err(UncacheableReason::ExecutionBindingMismatch { .. })
    ));

    // 3. Duplicate process record in InputSnapshot is refused without overwriting unknown effects.
    let mut dup_snap = InputSnapshot::for_lookup(default_tool_settings(ColorMode::Conditional));
    let mut proc_with_unknown = ProcessInputRecord::for_lookup(fixture_target());
    proc_with_unknown.record_effect(ObservedEffect::unknown(
        UnknownEffectKind::Network,
        "socket-1",
    ));
    dup_snap.insert_process(proc_with_unknown).unwrap();

    let clean_proc = ProcessInputRecord::for_lookup(fixture_target());
    assert!(matches!(
        dup_snap.insert_process(clean_proc),
        Err(InputError::DuplicateProcessRecord { .. })
    ));
    assert!(dup_snap.first_unknown_effect().is_some());

    // 4. Conflicting duplicate env values in ProcessInputRecord are refused.
    let mut env_proc = ProcessInputRecord::for_lookup(fixture_target());
    env_proc
        .record_observed_env(
            MODE_ENV,
            EnvValueFingerprint::from_str_opt(MODE_ENV, Some("a")),
        )
        .unwrap();
    assert!(matches!(
        env_proc.record_observed_env(
            MODE_ENV,
            EnvValueFingerprint::from_str_opt(MODE_ENV, Some("b"))
        ),
        Err(InputError::ConflictingEnvRecord { .. })
    ));

    // 5. Unfingerprinted ObservedEnv / ObservedRead effects fail closed.
    let mut unfp_proc = ProcessInputRecord::for_lookup(fixture_target());
    unfp_proc.record_effect(ObservedEffect::new(
        EffectKind::ObservedEnv,
        "UNTRACKED_VAR",
    ));
    let mut unfp_snap = InputSnapshot::for_lookup(default_tool_settings(ColorMode::Conditional));
    unfp_snap.insert_process(unfp_proc).unwrap();
    assert!(matches!(
        unfp_snap.portable_identity(),
        Err(UncacheableReason::UnfingerprintedEffect {
            kind: EffectKind::ObservedEnv,
            ..
        })
    ));

    let certified_a = certify_single_run(&run_a, default_tool_settings(ColorMode::Conditional));
    let target = fixture_target();
    let reval_unfp = revalidate_against_workspace(
        &certified_a,
        ws.path(),
        &default_tool_settings(ColorMode::Conditional),
        |_, _| None,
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

    // 6. Per-target environment lookup in revalidate_against_workspace distinguishes two targets.
    let t1 = fixture_target();
    let t2 = second_target();
    let inv_multi = next_invocation("multi-env");
    let sentinel_dir = TempDir::new("multi-sentinel");
    let s1 = sentinel_dir.path().join("s1.sentinel");
    let s2 = sentinel_dir.path().join("s2.sentinel");
    let (exe1, cmd1) = build_probe_command(ws.path(), &s1, ColorMode::Conditional);
    let (exe2, cmd2) = build_probe_command(ws.path(), &s2, ColorMode::Conditional);

    let (b1, c1) = run_tracked_target(
        inv_multi.clone(),
        t1.clone(),
        ws.path(),
        &build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new()),
        cmd1,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .unwrap();
    let (b2, c2) = run_tracked_target(
        inv_multi.clone(),
        t2.clone(),
        ws.path(),
        &build_run_spec(Some("c"), None, ColorMode::Conditional, Vec::new()),
        cmd2,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .unwrap();
    let mut tracker = CompletionTracker::new(
        inv_multi.clone(),
        [
            ExpectedTarget::test(t1.clone()).with_expected_tests(["synthetic_input_probe"]),
            ExpectedTarget::test(t2.clone()).with_expected_tests(["synthetic_input_probe"]),
        ],
    )
    .unwrap();
    for (t, exe, b) in [(&t1, exe1, &b1), (&t2, exe2, &b2)] {
        tracker
            .record_artifact(
                &inv_multi,
                ArtifactRecord::new(t.clone(), Some(exe), false, false),
            )
            .unwrap();
        tracker.record_supervisor_start(&inv_multi, t).unwrap();
        tracker
            .record_harness_signal(HarnessSignal::from_bound_libtest(b, true))
            .unwrap();
        tracker.record_supervisor_outcome(t, b).unwrap();
    }
    let multi_comp = tracker.commit(&store).unwrap();
    let multi_snap = InputSnapshot::from_captured(
        inv_multi,
        default_tool_settings(ColorMode::Conditional),
        [c1, c2],
    )
    .unwrap();
    let multi_cert = InputReceipt::certify(multi_comp, multi_snap).unwrap();

    // Matching per-target env hits; changing only t2's MODE invalidates specifically t2.
    let hit = revalidate_against_workspace(
        &multi_cert,
        ws.path(),
        &default_tool_settings(ColorMode::Conditional),
        |target, name| {
            if name == MODE_ENV {
                if target == &t1 {
                    Some(OsString::from("a"))
                } else {
                    Some(OsString::from("c"))
                }
            } else {
                None
            }
        },
        &[],
        ValidationMode::ContentAlways,
    );
    assert!(matches!(hit, CacheDecision::Hit { .. }));

    let miss = revalidate_against_workspace(
        &multi_cert,
        ws.path(),
        &default_tool_settings(ColorMode::Conditional),
        |target, name| {
            if name == MODE_ENV {
                if target == &t1 {
                    Some(OsString::from("a"))
                } else {
                    Some(OsString::from("d"))
                }
            } else {
                None
            }
        },
        &[],
        ValidationMode::ContentAlways,
    );
    let CacheDecision::Miss { report } = miss else {
        panic!("changing t2's MODE must invalidate");
    };
    assert_eq!(report.first_class(), InputClass::ObservedEnv);
    assert_eq!(report.first_mismatch().process(), Some(&t2));
    assert_eq!(report.first_mismatch().subject(), MODE_ENV);

    // 7. File followed by consistent Metadata preserves File content digest; conflicts fail closed.
    let rel = RelativePath::new("fixtures/payload.bin").unwrap();
    let file_tracked = capture_path(ws.path(), rel.clone(), PathKind::File, None).unwrap();
    let meta_tracked = capture_path(ws.path(), rel.clone(), PathKind::Metadata, None).unwrap();
    let mut path_proc = ProcessInputRecord::for_lookup(t1);
    path_proc
        .record_declared_path(file_tracked.clone())
        .unwrap();
    path_proc.record_declared_path(meta_tracked).unwrap();
    assert_eq!(path_proc.declared_paths()[&rel].kind(), PathKind::File);
    assert_eq!(
        path_proc.declared_paths()[&rel].presence(),
        file_tracked.presence()
    );
    let conflicting = TrackedPath::new(rel, PathKind::File, PathPresence::Absent, None);
    assert!(matches!(
        path_proc.record_declared_path(conflicting),
        Err(InputError::ConflictingPathRecord { .. })
    ));
}

#[test]
fn refuses_unknown_effects_and_redacts_all_synthetic_markers_in_debug_and_errors() {
    let ws = TempDir::new("redaction-ws");
    let store_dir = TempDir::new("redaction-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"SECRET-TEST");

    let secret_toolchain = "rustc-SYNTH_TOOLCHAIN_PATH_555";
    let secret_flag = "--cfg=SYNTH_FLAG_SECRET_777";
    let secret_extra = "SYNTH_EXTRA_SECRET_888";
    let secret_tag = "SYNTH_TAG_SECRET_999";
    let secret_env = "SYNTH_ENV_SECRET_666";

    let tool = ToolSettings::new(secret_toolchain, "aarch64-apple-darwin", "test")
        .with_flags([secret_flag])
        .with_setting("custom_opt", secret_extra)
        .with_color_mode(ColorMode::Conditional);

    let unknown_effect = ObservedEffect::unknown(UnknownEffectKind::Network, secret_tag);

    // 1. Real execution with secret_env and an unknown effect fails closed at certify.
    let spec_unknown = build_run_spec_with_tool(
        tool.clone(),
        Some(secret_env),
        None,
        vec![unknown_effect.clone()],
    );
    let run_unknown = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_unknown);
    assert!(run_unknown.passed);
    let comp_unknown = run_unknown.completion.clone().expect("completion");
    let snap_unknown = InputSnapshot::from_captured(
        comp_unknown.invocation().clone(),
        tool.clone(),
        [run_unknown.captured.clone()],
    )
    .unwrap();
    let err = InputReceipt::certify(comp_unknown, snap_unknown.clone())
        .expect_err("unknown effect must fail closed");
    assert!(matches!(
        err,
        UncacheableReason::UnknownEffect {
            kind: UnknownEffectKind::Network,
            ..
        }
    ));

    // 2. Real passing execution WITH secret_env (never reusing a MODE=a pass!) certifies cleanly.
    let spec_clean = build_run_spec_with_tool(tool.clone(), Some(secret_env), None, Vec::new());
    let run_clean = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_clean);
    assert!(run_clean.passed);
    let certified = certify_single_run(&run_clean, tool.clone());
    let clean_snap = certified.snapshot().clone();

    // 3. Multi-class mismatch reports InputClass::ToolSettings without leaking any synthetic marker.
    let mut diff_snap = InputSnapshot::for_lookup(default_tool_settings(ColorMode::Forced));
    let mut fresh_diff_proc = ProcessInputRecord::for_lookup(fixture_target());
    fresh_diff_proc
        .record_declared_path(TrackedPath::new(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
            PathPresence::Absent,
            None,
        ))
        .unwrap();
    fresh_diff_proc
        .record_observed_env(
            MODE_ENV,
            EnvValueFingerprint::from_str_opt(MODE_ENV, Some("OTHER_SECRET_111")),
        )
        .unwrap();
    diff_snap.insert_process(fresh_diff_proc).unwrap();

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
fn tree_capture_tracks_empty_directories() {
    let ws = TempDir::new("tree-empty-dir");
    fs::create_dir_all(ws.path().join("tree_root/sub")).expect("create tree_root");
    ws.write("tree_root/sub/a.txt", b"hello");

    let rel = RelativePath::new("tree_root").expect("valid rel");
    let before = capture_path(ws.path(), rel.clone(), PathKind::Tree, None).expect("tree before");

    fs::create_dir(ws.path().join("tree_root/empty_child")).expect("create empty dir");
    let after_add =
        capture_path(ws.path(), rel.clone(), PathKind::Tree, None).expect("tree after add");
    assert_ne!(before.presence(), after_add.presence());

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

#[test]
fn run_tracked_target_unifies_env_preserves_generic_no_color_and_rejects_mid_run_mutation() {
    let ws = TempDir::new("mid-run-mutation");
    ws.write("fixtures/payload.bin", b"MIDRUN01");

    // 1. Generic NO_COLOR=1 in observed_env without calling with_no_color() is preserved on child.
    let sentinel_dir = TempDir::new("generic-nocolor-sentinel");
    let sentinel = sentinel_dir.path().join("done.sentinel");
    let (_exe, cmd) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    let spec_generic_nc = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_declared_path(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
        )
        .with_observed_path(
            RelativePath::new("fixtures/override.txt").unwrap(),
            PathKind::File,
        )
        .with_observed_env(MODE_ENV, Some("a"))
        .with_observed_env(NO_COLOR_ENV, Some("1"));
    let (bound, _captured) = run_tracked_target(
        next_invocation("generic-nc"),
        fixture_target(),
        ws.path(),
        &spec_generic_nc,
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("generic NO_COLOR succeeds");
    assert!(bound.outcome().is_success());
    assert_eq!(
        extract_status_line(bound.outcome().stdout().bytes()),
        PLAIN_STATUS_OK,
        "generic NO_COLOR=1 in observed_env must not be overwritten before spawn"
    );

    // 2. Conflicting env value between observed_env and with_no_color fails closed before spawn.
    let (_exe2, cmd2) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    let spec_conflict = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_observed_env(NO_COLOR_ENV, Some("1"))
        .with_no_color(None::<&str>);
    assert!(matches!(
        run_tracked_target(
            next_invocation("conflict-nc"),
            fixture_target(),
            ws.path(),
            &spec_conflict,
            cmd2,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        ),
        Err(InputError::ConflictingEnvRecord { ref name }) if name == NO_COLOR_ENV
    ));

    // 3. Child creating a previously absent tracked file during execution fails closed.
    let (_exe3, mut cmd3) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd3.env(CREATE_OVERRIDE_ENV, "1");
    let spec_absent = build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new());
    let err = run_tracked_target(
        next_invocation("child-creates-absent"),
        fixture_target(),
        ws.path(),
        &spec_absent,
        cmd3,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("child creating previously absent tracked file must fail closed");
    assert!(matches!(
        err,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "fixtures/override.txt"
    ));
}

#[test]
fn tool_settings_and_process_policy_are_bound_before_spawn_and_validated_on_lookup() {
    let ws = TempDir::new("pre-spawn-policy-ws");
    let store_dir = TempDir::new("pre-spawn-policy-store");
    let store = ReceiptStore::new(store_dir.path());
    ws.write("fixtures/payload.bin", b"POLICY01");

    let custom_policy = ProcessPolicy::new()
        .with_max_stdout_bytes(32 * 1024)
        .with_total_deadline(Duration::from_secs(30));
    let custom_tool = default_tool_settings(ColorMode::Forced).with_process_policy(custom_policy);
    let spec_custom =
        build_run_spec_with_tool(custom_tool.clone(), Some("a"), Some("1"), Vec::new());

    // 1. Passing a ProcessPolicy to run_tracked_target that disagrees with spec.tool()
    //    fails closed BEFORE spawning the child process.
    let unspawned_sentinel_dir = TempDir::new("unspawned-policy-sentinel");
    let unspawned_sentinel = unspawned_sentinel_dir.path().join("never.sentinel");
    let (_exe_bad, cmd_bad) =
        build_probe_command(ws.path(), &unspawned_sentinel, ColorMode::Forced);
    let policy_err = run_tracked_target(
        next_invocation("policy-mismatch-pre-spawn"),
        fixture_target(),
        ws.path(),
        &spec_custom,
        cmd_bad,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("mismatched ProcessPolicy must fail closed before spawn");
    assert!(matches!(policy_err, InputError::PolicyMismatch));
    assert!(
        !unspawned_sentinel.exists(),
        "child process must not spawn when pre-spawn ProcessPolicy disagrees with ToolSettings"
    );

    // 2. Executing with matching pre-spawn ToolSettings and ProcessPolicy succeeds,
    //    while post-spawn tampering of ColorMode, ProcessPolicy, flags, or empty capture fails closed.
    let run_forced = run_tracked_and_commit(ws.path(), &store, fixture_target(), &spec_custom);
    assert!(run_forced.passed);
    let inv = run_forced
        .completion
        .as_ref()
        .expect("completion")
        .invocation()
        .clone();

    let tampered_color = custom_tool.clone().with_color_mode(ColorMode::Conditional);
    assert!(matches!(
        InputSnapshot::from_captured(inv.clone(), tampered_color, [run_forced.captured.clone()]),
        Err(InputError::PolicyMismatch)
    ));

    let tampered_policy = custom_tool
        .clone()
        .with_process_policy(ProcessPolicy::new());
    assert!(matches!(
        InputSnapshot::from_captured(
            inv.clone(),
            tampered_policy.clone(),
            [run_forced.captured.clone()],
        ),
        Err(InputError::PolicyMismatch)
    ));

    let tampered_flags = custom_tool.clone().with_flags(["--test-threads=2"]);
    assert!(matches!(
        InputSnapshot::from_captured(inv.clone(), tampered_flags, [run_forced.captured.clone()]),
        Err(InputError::ToolSettingsMismatch)
    ));

    assert!(matches!(
        InputSnapshot::from_captured(inv, custom_tool.clone(), std::iter::empty()),
        Err(InputError::ToolSettingsMismatch)
    ));

    // 3. ProcessPolicy participates in PortableIdentity, evaluate_cache, and revalidate_against_workspace.
    let certified = certify_single_run(&run_forced, custom_tool.clone());
    let matching_lookup =
        build_lookup_snapshot(ws.path(), Some("a"), Some("1"), ColorMode::Forced, None);
    // Default lookup snapshot uses ProcessPolicy::new(), which must miss against custom_policy!
    let CacheDecision::Miss { report } = evaluate_cache(&certified, &matching_lookup) else {
        panic!("different ProcessPolicy must miss in evaluate_cache");
    };
    assert_eq!(report.first_class(), InputClass::ToolSettings);
    assert_eq!(report.first_mismatch().subject(), "process_policy");

    let mut custom_lookup = InputSnapshot::for_lookup(custom_tool);
    custom_lookup
        .insert_process(run_forced.captured.record().clone())
        .expect("matching record inserts");
    assert!(matches!(
        evaluate_cache(&certified, &custom_lookup),
        CacheDecision::Hit { .. }
    ));

    let env_map = BTreeMap::from([(MODE_ENV.to_owned(), OsString::from("a"))]);
    let CacheDecision::Miss { report: ws_report } = revalidate_against_workspace(
        &certified,
        ws.path(),
        &tampered_policy,
        |_, name| env_map.get(name).cloned(),
        &[],
        ValidationMode::ContentAlways,
    ) else {
        panic!("different ProcessPolicy must miss in revalidate_against_workspace");
    };
    assert_eq!(ws_report.first_class(), InputClass::ToolSettings);
    assert_eq!(ws_report.first_mismatch().subject(), "process_policy");

    // 4. Conditional lookup snapshot omitting NO_COLOR or mixing Forced color observations fails closed.
    let mut mixed_proc = ProcessInputRecord::for_lookup(fixture_target());
    mixed_proc
        .record_terminal_color_env(
            ColorMode::Forced,
            EnvValueFingerprint::from_str_opt(NO_COLOR_ENV, Some("1")),
        )
        .unwrap();
    let mut cond_lookup = InputSnapshot::for_lookup(default_tool_settings(ColorMode::Conditional));
    assert!(matches!(
        cond_lookup.insert_process(mixed_proc),
        Err(InputError::PolicyMismatch)
    ));

    let bare_proc = ProcessInputRecord::for_lookup(fixture_target());
    cond_lookup.insert_process(bare_proc).unwrap();
    assert!(matches!(
        cond_lookup.portable_identity(),
        Err(UncacheableReason::UnfingerprintedEffect {
            kind: EffectKind::ObservedEnv,
            ..
        })
    ));
    assert!(matches!(
        evaluate_cache(&certified, &cond_lookup),
        CacheDecision::Uncacheable {
            reason: UncacheableReason::UnfingerprintedEffect {
                kind: EffectKind::ObservedEnv,
                ..
            }
        }
    ));
}

#[test]
fn command_no_color_is_respected_including_removal_and_conflicts_fail_closed() {
    let ws = TempDir::new("cmd-nocolor-ws");
    ws.write("fixtures/payload.bin", b"CMDNC-01");
    let sentinel_dir = TempDir::new("cmd-nocolor-sentinel");
    let sentinel = sentinel_dir.path().join("done.sentinel");

    let spec_without_nc = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_declared_path(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
        )
        .with_observed_path(
            RelativePath::new("fixtures/override.txt").unwrap(),
            PathKind::File,
        )
        .with_observed_env(MODE_ENV, Some("a"));

    // 1. Explicit `cmd.env("NO_COLOR", "1")` on Command (without spec.with_no_color) is honored and fingerprinted.
    let (_exe1, mut cmd_set) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_set.env(NO_COLOR_ENV, "1");
    let (bound_set, cap_set) = run_tracked_target(
        next_invocation("cmd-nc-set"),
        fixture_target(),
        ws.path(),
        &spec_without_nc,
        cmd_set,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect("Command::env(NO_COLOR, 1) succeeds");
    assert!(bound_set.outcome().is_success());
    assert_eq!(
        extract_status_line(bound_set.outcome().stdout().bytes()),
        PLAIN_STATUS_OK
    );
    let clean_set = run_clean_comparator(ws.path(), Some("a"), Some("1"), ColorMode::Conditional);
    assert_eq!(
        extract_status_line(bound_set.outcome().stdout().bytes()),
        clean_set.status_line
    );
    assert_eq!(
        cap_set.record().observed_env()[NO_COLOR_ENV],
        EnvValueFingerprint::from_str_opt(NO_COLOR_ENV, Some("1"))
    );

    // 2. Conflicting Command NO_COLOR vs TrackedRunSpec::with_no_color fails closed before spawn.
    let (_exe2, mut cmd_conflict_set) =
        build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_conflict_set.env(NO_COLOR_ENV, "1");
    let spec_conflict_none = spec_without_nc.clone().with_no_color(None::<&str>);
    assert!(matches!(
        run_tracked_target(
            next_invocation("cmd-nc-conflict-1"),
            fixture_target(),
            ws.path(),
            &spec_conflict_none,
            cmd_conflict_set,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        ),
        Err(InputError::ConflictingEnvRecord { ref name }) if name == NO_COLOR_ENV
    ));

    let (_exe3, mut cmd_conflict_rem) =
        build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_conflict_rem.env_remove(NO_COLOR_ENV);
    let spec_conflict_some = spec_without_nc.with_no_color(Some("1"));
    assert!(matches!(
        run_tracked_target(
            next_invocation("cmd-nc-conflict-2"),
            fixture_target(),
            ws.path(),
            &spec_conflict_some,
            cmd_conflict_rem,
            &ProcessPolicy::new(),
            &CancellationToken::new(),
        ),
        Err(InputError::ConflictingEnvRecord { ref name }) if name == NO_COLOR_ENV
    ));

    // 3. Isolated subprocess born with ambient `NO_COLOR=1` verifies `cmd.env_remove("NO_COLOR")`
    //    removes inherited `NO_COLOR=1` and fingerprints it as absent without unsafe global mutation.
    let exe = env::current_exe().expect("current test binary");
    let child_output = Command::new(exe)
        .args([
            "--exact",
            "synthetic_input_probe",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(AMBIENT_NOCOLOR_CHILD_ENV, "1")
        .env(NO_COLOR_ENV, "1")
        .output()
        .expect("spawn isolated ambient NO_COLOR=1 parent harness");
    assert!(
        child_output.status.success(),
        "ambient NO_COLOR=1 removal harness failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&child_output.stdout),
        String::from_utf8_lossy(&child_output.stderr)
    );
}

#[test]
fn refuses_transient_a_to_b_to_a_reads_across_files_absent_paths_and_trees() {
    let ws = TempDir::new("transient-aba-ws");
    let payload_path = ws.write("fixtures/payload.bin", b"MIDRUN01");
    fs::create_dir_all(ws.path().join("tree_root/sub")).expect("create tree_root/sub");
    ws.write("tree_root/sub/leaf.txt", b"LEAF-001");

    let orig_mtime = fs::metadata(&payload_path)
        .expect("payload metadata")
        .modified()
        .expect("payload mtime");
    let sentinel_dir = TempDir::new("transient-aba-sentinel");
    let sentinel = sentinel_dir.path().join("done.sentinel");
    let base_spec = build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new());

    // 1. In-place A -> B -> A with preserved size and restored mtime fails closed.
    let (_exe1, mut cmd_inplace) =
        build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_inplace.env(TRANSIENT_ABA_ENV, "inplace_restore_mtime");
    let err_inplace = run_tracked_target(
        next_invocation("aba-inplace"),
        fixture_target(),
        ws.path(),
        &base_spec,
        cmd_inplace,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("in-place A -> B -> A with restored mtime must fail closed");
    assert_eq!(fs::read(&payload_path).unwrap(), b"MIDRUN01");
    assert_eq!(
        fs::metadata(&payload_path).unwrap().modified().unwrap(),
        orig_mtime
    );
    assert!(matches!(
        err_inplace,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "fixtures/payload.bin"
    ));

    // 2. Atomic rename A -> B -> A with preserved size and restored mtime fails closed.
    let (_exe2, mut cmd_atomic) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_atomic.env(TRANSIENT_ABA_ENV, "atomic_restore_mtime");
    let err_atomic = run_tracked_target(
        next_invocation("aba-atomic"),
        fixture_target(),
        ws.path(),
        &base_spec,
        cmd_atomic,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("atomic rename A -> B -> A with restored mtime must fail closed");
    assert_eq!(fs::read(&payload_path).unwrap(), b"MIDRUN01");
    assert_eq!(
        fs::metadata(&payload_path).unwrap().modified().unwrap(),
        orig_mtime
    );
    assert!(matches!(
        err_atomic,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "fixtures/payload.bin"
    ));

    // 3. Previously absent path transiently created, read, and removed (Absent -> B -> Absent) fails closed.
    let (_exe3, mut cmd_absent) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_absent.env(TRANSIENT_ABA_ENV, "absent_create_remove");
    let err_absent = run_tracked_target(
        next_invocation("aba-absent"),
        fixture_target(),
        ws.path(),
        &base_spec,
        cmd_absent,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("transient Absent -> B -> Absent read must fail closed");
    assert!(!ws.path().join("fixtures/override.txt").exists());
    assert!(matches!(
        err_absent,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "fixtures/override.txt"
    ));

    // 4. Nested directory Tree transient A -> B -> A (ephemeral leaf created and deleted) fails closed.
    let tree_spec = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_declared_path(RelativePath::new("tree_root").unwrap(), PathKind::Tree)
        .with_observed_env(MODE_ENV, Some("a"))
        .with_no_color(None::<&str>);
    let (_exe4, mut cmd_tree) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_tree.env(TRANSIENT_ABA_ENV, "tree_nested_aba");
    let err_tree = run_tracked_target(
        next_invocation("aba-tree"),
        fixture_target(),
        ws.path(),
        &tree_spec,
        cmd_tree,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("transient nested Tree A -> B -> A read must fail closed");
    assert!(!ws.path().join("tree_root/sub/ephemeral.txt").exists());
    assert!(matches!(
        err_tree,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "tree_root"
    ));
}

#[test]
fn refuses_transient_parent_directory_swap_during_run() {
    let ws = TempDir::new("parent-dir-swap-ws");
    let payload_path = ws.write("fixtures/payload.bin", b"PARENT-A");
    let orig_mtime = fs::metadata(&payload_path)
        .expect("payload metadata")
        .modified()
        .expect("payload mtime");

    let sentinel_dir = TempDir::new("parent-dir-swap-sentinel");
    let sentinel = sentinel_dir.path().join("done.sentinel");
    let spec = build_run_spec(Some("a"), None, ColorMode::Conditional, Vec::new());

    let (_exe, mut cmd) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd.env(TRANSIENT_ABA_ENV, "parent_dir_swap_restore");
    let err = run_tracked_target(
        next_invocation("parent-dir-swap"),
        fixture_target(),
        ws.path(),
        &spec,
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("transient parent-directory rename swap must fail closed");

    assert_eq!(
        fs::read(&payload_path).unwrap(),
        b"PARENT-A",
        "original fixtures directory must be restored intact"
    );
    assert_eq!(
        fs::metadata(&payload_path).unwrap().modified().unwrap(),
        orig_mtime,
        "original payload mtime must be preserved by the restore"
    );
    assert!(
        matches!(
            err,
            InputError::InputMutatedDuringRun { ref path }
                if path.as_str() == "fixtures/payload.bin"
        ),
        "expected InputMutatedDuringRun on fixtures/payload.bin, got {err:?}"
    );
}

#[cfg(unix)]
#[test]
fn refuses_internal_symlink_swap_restore_absent_symlink_ancestor_aba_and_listing_loop_errors() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new("internal-symlink-chain");
    ws.write("real/a.bin", b"TARGET-A");
    ws.write("real/b.bin", b"TARGET-B");
    fs::create_dir_all(ws.path().join("fixtures")).expect("create fixtures");
    fs::create_dir_all(ws.path().join("real_dir")).expect("create real_dir");
    symlink("../real/a.bin", ws.path().join("fixtures/payload.bin"))
        .expect("create internal file symlink");
    symlink("real_dir", ws.path().join("link_dir")).expect("create internal dir symlink");

    let orig_a_meta = fs::metadata(ws.path().join("real/a.bin")).expect("real/a.bin meta");
    let sentinel_dir = TempDir::new("internal-symlink-sentinel");
    let sentinel = sentinel_dir.path().join("done.sentinel");

    // 1. Swapping internal symlink `fixtures/payload.bin` A -> B -> A without modifying `real/a.bin`
    //    is caught via full symlink chain validation.
    let spec_link_file = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_declared_path(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
        )
        .with_observed_env(MODE_ENV, Some("a"))
        .with_no_color(None::<&str>);
    let (_exe1, mut cmd_swap) = build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_swap.env(TRANSIENT_ABA_ENV, "symlink_swap_restore");
    let err_swap = run_tracked_target(
        next_invocation("symlink-swap-aba"),
        fixture_target(),
        ws.path(),
        &spec_link_file,
        cmd_swap,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("swapping and restoring internal symlink A -> B -> A must fail closed");
    let post_a_meta = fs::metadata(ws.path().join("real/a.bin")).expect("post real/a.bin meta");
    assert_eq!(
        orig_a_meta.modified().unwrap(),
        post_a_meta.modified().unwrap()
    );
    assert!(matches!(
        err_swap,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "fixtures/payload.bin"
    ));

    // 2. Absent path through an internal directory symlink (`link_dir/override.txt` -> `real_dir`)
    //    measures the resolved target ancestor `real_dir` and catches Absent -> B -> Absent.
    let spec_link_absent = TrackedRunSpec::new(default_tool_settings(ColorMode::Conditional))
        .with_declared_path(
            RelativePath::new("fixtures/payload.bin").unwrap(),
            PathKind::File,
        )
        .with_observed_path(
            RelativePath::new("link_dir/override.txt").unwrap(),
            PathKind::File,
        )
        .with_observed_env(MODE_ENV, Some("a"))
        .with_no_color(None::<&str>);
    let (_exe2, mut cmd_link_absent) =
        build_probe_command(ws.path(), &sentinel, ColorMode::Conditional);
    cmd_link_absent.env(TRANSIENT_ABA_ENV, "symlink_dir_absent_aba");
    let err_link_absent = run_tracked_target(
        next_invocation("symlink-dir-absent-aba"),
        fixture_target(),
        ws.path(),
        &spec_link_absent,
        cmd_link_absent,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .expect_err("transient Absent -> B -> Absent through directory symlink must fail closed");
    assert!(!ws.path().join("real_dir/override.txt").exists());
    assert!(matches!(
        err_link_absent,
        InputError::InputMutatedDuringRun { ref path } if path.as_str() == "link_dir/override.txt"
    ));

    // 3. `PathKind::Listing` propagates metadata / symlink-loop errors instead of ignoring them.
    fs::create_dir_all(ws.path().join("list_root")).expect("create list_root");
    symlink("loop_link", ws.path().join("list_root/loop_link")).expect("create self-loop symlink");
    let list_err = capture_path(
        ws.path(),
        RelativePath::new("list_root").unwrap(),
        PathKind::Listing,
        None,
    )
    .expect_err("Listing must propagate metadata / symlink loop error");
    assert!(matches!(list_err, InputError::Io { .. }));
}
