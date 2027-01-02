// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "bench")]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ruvek::bench::bench::{
    BenchConfig, BenchError, BenchStatus, CURRENT_BENCH_SCHEMA_VERSION, CommandSpec,
    CommandWorkload, IncompleteReason, InterruptHandle, Phase, RoundOrder, ValidationOutcome,
    Variant, Workload, cli, run, validate_line_outputs,
};
use ruvek::sdk::contract::{CommandInventory, ContractError, OperationSafety, parse_bench_args};

struct TempFixture(PathBuf);

impl TempFixture {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-bench-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write_script(&self, name: &str, unix_body: &str, windows_body: &str) -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = windows_body;
            let path = self.0.join(format!("{name}.sh"));
            fs::write(&path, format!("#!/bin/sh\nset -eu\n{unix_body}\n")).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
            path
        }
        #[cfg(windows)]
        {
            let _ = unix_body;
            let path = self.0.join(format!("{name}.cmd"));
            fs::write(&path, format!("@echo off\r\n{windows_body}\r\n")).unwrap();
            path
        }
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct QueryFixtureWorkload {
    drop_row: bool,
    control_extra_work: usize,
    setup_count: usize,
    teardown_count: usize,
    interrupt_after_calls: Option<(usize, InterruptHandle)>,
    calls: usize,
}

impl QueryFixtureWorkload {
    fn equivalent() -> Self {
        Self {
            drop_row: false,
            control_extra_work: 200,
            setup_count: 0,
            teardown_count: 0,
            interrupt_after_calls: None,
            calls: 0,
        }
    }

    fn faster_dropping_one() -> Self {
        Self {
            drop_row: true,
            control_extra_work: 20_000,
            setup_count: 0,
            teardown_count: 0,
            interrupt_after_calls: None,
            calls: 0,
        }
    }
}

impl Workload for QueryFixtureWorkload {
    type State = Vec<String>;
    type Output = Vec<String>;

    fn setup(&mut self, _variant: Variant) -> Result<Self::State, BenchError> {
        self.setup_count += 1;
        Ok(vec![
            "id=1;name=alpha".to_owned(),
            "id=2;name=beta".to_owned(),
            "id=3;name=gamma".to_owned(),
        ])
    }

    fn run(
        &mut self,
        variant: Variant,
        _phase: Phase,
        state: &mut Self::State,
    ) -> Result<Self::Output, BenchError> {
        self.calls += 1;
        if let Some((limit, handle)) = &self.interrupt_after_calls
            && self.calls == *limit
        {
            handle.interrupt();
        }
        match variant {
            Variant::Control => {
                // Deterministic CPU work so control is strictly slower than a dropping candidate.
                let mut acc = 0usize;
                for i in 0..self.control_extra_work {
                    acc = acc.wrapping_add(i);
                }
                std::hint::black_box(acc);
                Ok(state.clone())
            }
            Variant::Candidate => {
                if self.drop_row {
                    Ok(vec![state[0].clone(), state[2].clone()])
                } else {
                    Ok(state.clone())
                }
            }
            _ => Err(BenchError::Execution("unsupported variant".to_owned())),
        }
    }

    fn validate(&self, control: &Self::Output, candidate: &Self::Output) -> ValidationOutcome {
        validate_line_outputs(control, candidate)
    }

    fn teardown(&mut self, _variant: Variant, state: Self::State) -> Result<(), BenchError> {
        drop(state);
        self.teardown_count += 1;
        Ok(())
    }
}

#[test]
fn control_negative_missing_output_and_post_failure_control_repeat() {
    let config = BenchConfig::new(4)
        .unwrap()
        .with_warmup_rounds(1)
        .with_workload_name("query-equivalence");
    let interrupt = InterruptHandle::new();

    // 1. Control: identical query results compared against themselves without sandbox or account.
    let mut control_workload = QueryFixtureWorkload::equivalent();
    let control_report = run(&config, &mut control_workload, &interrupt);
    assert_eq!(
        control_report.schema_version(),
        CURRENT_BENCH_SCHEMA_VERSION
    );
    assert_eq!(control_report.status(), BenchStatus::Valid);
    assert_eq!(control_report.exit_code(), 0);
    assert_eq!(control_report.warmup_rounds_completed(), 1);
    assert_eq!(control_report.raw_samples().len(), 4);
    assert_eq!(
        control_report
            .raw_samples()
            .iter()
            .map(ruvek::bench::bench::RawSample::order)
            .collect::<Vec<_>>(),
        vec![
            RoundOrder::ControlFirst,
            RoundOrder::CandidateFirst,
            RoundOrder::ControlFirst,
            RoundOrder::CandidateFirst,
        ]
    );
    assert!(control_report.timing_summary().is_some());
    assert!(!control_report.metadata().profiling_available());
    assert!(control_report.teardown().all_succeeded());
    assert_eq!(control_workload.setup_count, 2);
    assert_eq!(control_workload.teardown_count, 2);

    // 2. Negative: a faster candidate dropping one expected result invalidates comparison before timing.
    let mut dropping_workload = QueryFixtureWorkload::faster_dropping_one();
    let invalid_report = run(&config, &mut dropping_workload, &interrupt);
    assert_eq!(invalid_report.status(), BenchStatus::InvalidComparison);
    assert_eq!(invalid_report.exit_code(), 1);
    assert!(invalid_report.timing_summary().is_none());
    assert!(!invalid_report.metadata().profiling_available());
    let mismatch = invalid_report.invalid_reason().expect("mismatch recorded");
    assert_eq!(mismatch.missing_outputs(), &["id=2;name=beta".to_owned()]);
    assert!(invalid_report.teardown().all_succeeded());
    assert_eq!(dropping_workload.setup_count, 2);
    assert_eq!(dropping_workload.teardown_count, 2);

    // 3. Post-failure control repeat: verify no leaked state after the invalid comparison.
    let mut repeat_workload = QueryFixtureWorkload::equivalent();
    let repeat_report = run(&config, &mut repeat_workload, &interrupt);
    assert_eq!(repeat_report.status(), BenchStatus::Valid);
    assert_eq!(repeat_report.exit_code(), 0);
    assert_eq!(repeat_report.raw_samples().len(), 4);
    assert!(repeat_report.timing_summary().is_some());
    assert!(repeat_report.teardown().all_succeeded());
}

#[test]
fn cli_and_sdk_parity_for_valid_invalid_and_post_failure_repeat() {
    let fixture = TempFixture::new("cli-parity");
    let log_file = fixture.path().join("lifecycle.log");

    let setup = fixture.write_script(
        "setup",
        &format!(
            "echo \"setup:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            log_file.display()
        ),
        &format!(
            "echo setup:%RUVEK_BENCH_VARIANT%>> \"{}\"",
            log_file.display()
        ),
    );
    let teardown = fixture.write_script(
        "teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            log_file.display()
        ),
        &format!(
            "echo teardown:%RUVEK_BENCH_VARIANT%>> \"{}\"",
            log_file.display()
        ),
    );
    let control = fixture.write_script(
        "control",
        &format!(
            "echo \"run:$RUVEK_BENCH_PHASE:$RUVEK_BENCH_VARIANT\" >> \"{}\"\nprintf 'row-1\\nrow-2\\nrow-3\\n'",
            log_file.display()
        ),
        &format!(
            "echo run:%RUVEK_BENCH_PHASE%:%RUVEK_BENCH_VARIANT%>> \"{}\"\r\necho row-1\r\necho row-2\r\necho row-3",
            log_file.display()
        ),
    );
    let dropping_candidate = fixture.write_script(
        "candidate_drop",
        "printf 'row-1\\nrow-3\\n'",
        "echo row-1\r\necho row-3",
    );

    // SDK vs CLI valid control comparison.
    let sdk_config = BenchConfig::new(2)
        .unwrap()
        .with_warmup_rounds(1)
        .with_workload_name("cli-control");
    let mut sdk_workload =
        CommandWorkload::new(CommandSpec::new(&control), CommandSpec::new(&control))
            .with_setup(CommandSpec::new(&setup))
            .with_teardown(CommandSpec::new(&teardown));
    let sdk_report = run(&sdk_config, &mut sdk_workload, &InterruptHandle::new());
    assert_eq!(sdk_report.status(), BenchStatus::Valid);
    assert_eq!(sdk_report.exit_code(), 0);

    let cli_valid = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["bench", "--control"])
        .arg(&control)
        .arg("--candidate")
        .arg(&control)
        .arg("--setup")
        .arg(&setup)
        .arg("--teardown")
        .arg(&teardown)
        .args([
            "--warmup",
            "1",
            "--rounds",
            "2",
            "--name",
            "cli-control",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cli_valid.status.code(),
        Some(i32::from(sdk_report.exit_code())),
        "stderr: {}",
        String::from_utf8_lossy(&cli_valid.stderr)
    );
    let cli_valid_json = String::from_utf8(cli_valid.stdout).unwrap();
    assert!(
        cli_valid_json.contains("\"schema_version\":1"),
        "{cli_valid_json}"
    );
    assert!(
        cli_valid_json.contains("\"status\":\"valid\""),
        "{cli_valid_json}"
    );
    assert!(
        cli_valid_json.contains("\"order\":\"control_first\""),
        "{cli_valid_json}"
    );
    assert!(
        cli_valid_json.contains("\"order\":\"candidate_first\""),
        "{cli_valid_json}"
    );
    assert!(
        cli_valid_json.contains("\"profiling_available\":false"),
        "{cli_valid_json}"
    );
    assert!(
        !cli_valid_json.contains("\"timing_summary\":null"),
        "{cli_valid_json}"
    );

    // Negative: candidate dropping `row-2` invalidates comparison on both SDK and CLI.
    let mut sdk_invalid_workload = CommandWorkload::new(
        CommandSpec::new(&control),
        CommandSpec::new(&dropping_candidate),
    )
    .with_setup(CommandSpec::new(&setup))
    .with_teardown(CommandSpec::new(&teardown));
    let sdk_invalid = run(
        &sdk_config,
        &mut sdk_invalid_workload,
        &InterruptHandle::new(),
    );
    assert_eq!(sdk_invalid.status(), BenchStatus::InvalidComparison);
    assert_eq!(sdk_invalid.exit_code(), 1);
    assert!(sdk_invalid.timing_summary().is_none());

    let cli_invalid = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["bench", "--control"])
        .arg(&control)
        .arg("--candidate")
        .arg(&dropping_candidate)
        .arg("--setup")
        .arg(&setup)
        .arg("--teardown")
        .arg(&teardown)
        .args(["--warmup", "1", "--rounds", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        cli_invalid.status.code(),
        Some(i32::from(sdk_invalid.exit_code())),
        "stderr: {}",
        String::from_utf8_lossy(&cli_invalid.stderr)
    );
    let cli_invalid_json = String::from_utf8(cli_invalid.stdout).unwrap();
    assert!(
        cli_invalid_json.contains("\"status\":\"invalid_comparison\""),
        "{cli_invalid_json}"
    );
    assert!(
        cli_invalid_json.contains("\"missing_outputs\":[\"row-2\"]"),
        "{cli_invalid_json}"
    );
    assert!(
        cli_invalid_json.contains("\"timing_summary\":null"),
        "{cli_invalid_json}"
    );
    assert!(
        cli_invalid_json.contains(
            "\"control_succeeded\":true,\"candidate_attempted\":true,\"candidate_succeeded\":true"
        ),
        "{cli_invalid_json}"
    );

    // Repeat control after failure to confirm zero leaked state.
    let cli_repeat = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["bench", "--control"])
        .arg(&control)
        .arg("--candidate")
        .arg(&control)
        .args(["--warmup", "0", "--rounds", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(cli_repeat.status.code(), Some(0));
    let cli_repeat_json = String::from_utf8(cli_repeat.stdout).unwrap();
    assert!(
        cli_repeat_json.contains("\"status\":\"valid\""),
        "{cli_repeat_json}"
    );

    let lifecycle = fs::read_to_string(&log_file).unwrap();
    assert!(lifecycle.contains("setup:control"), "{lifecycle}");
    assert!(lifecycle.contains("setup:candidate"), "{lifecycle}");
    assert!(lifecycle.contains("run:warmup:control"), "{lifecycle}");
    assert!(lifecycle.contains("run:warmup:candidate"), "{lifecycle}");
    assert!(lifecycle.contains("run:measure:control"), "{lifecycle}");
    assert!(lifecycle.contains("run:measure:candidate"), "{lifecycle}");
    assert!(lifecycle.contains("teardown:control"), "{lifecycle}");
    assert!(lifecycle.contains("teardown:candidate"), "{lifecycle}");
}

#[test]
fn interruption_triggers_teardown_and_matches_cli_parity() {
    // 1. SDK interruption mid-round.
    let interrupt = InterruptHandle::new();
    let mut workload = QueryFixtureWorkload::equivalent();
    workload.interrupt_after_calls = Some((3, interrupt.clone()));
    let config = BenchConfig::new(4).unwrap().with_warmup_rounds(0);

    let report = run(&config, &mut workload, &interrupt);
    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.timing_summary().is_none());
    assert_eq!(
        report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Measure,
            completed_rounds: 1,
        })
    );
    assert!(report.teardown().all_succeeded());
    assert_eq!(workload.teardown_count, 2);

    // 2. CLI library entry point parity with cooperative InterruptHandle.
    let fixture = TempFixture::new("cli-interrupt");
    let control = fixture.write_script("control", "printf 'row-1\\n'", "echo row-1");
    let pre_interrupted = InterruptHandle::new();
    pre_interrupted.interrupt();

    let parsed = parse_bench_args([
        OsString::from("--control"),
        control.as_os_str().to_os_string(),
        OsString::from("--candidate"),
        control.as_os_str().to_os_string(),
        OsString::from("--warmup"),
        OsString::from("0"),
        OsString::from("--rounds"),
        OsString::from("2"),
        OsString::from("--json"),
    ])
    .unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = cli::run_parsed(parsed, &pre_interrupted, &mut stdout, &mut stderr);
    assert_eq!(code, 2, "stderr: {}", String::from_utf8_lossy(&stderr));
    let json = String::from_utf8(stdout).unwrap();
    assert!(json.contains("\"status\":\"incomplete\""), "{json}");
    assert!(json.contains("\"kind\":\"interrupted\""), "{json}");
    assert!(json.contains("\"timing_summary\":null"), "{json}");
}

#[cfg(unix)]
#[test]
fn real_cli_sigint_interrupts_round_and_runs_teardown() {
    use std::process::Stdio;
    use std::thread;

    let fixture = TempFixture::new("sigint");
    let ready_marker = fixture.path().join("round-started");
    let teardown_log = fixture.path().join("teardown.log");

    let setup = fixture.write_script("setup", "true", "exit /b 0");
    let teardown = fixture.write_script(
        "teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            teardown_log.display()
        ),
        "exit /b 0",
    );
    let slow_workload = fixture.write_script(
        "slow",
        &format!(
            "touch \"{}\"\nsleep 30\nprintf 'row-1\\n'",
            ready_marker.display()
        ),
        "exit /b 0",
    );

    let child = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["bench", "--control"])
        .arg(&slow_workload)
        .arg("--candidate")
        .arg(&slow_workload)
        .arg("--setup")
        .arg(&setup)
        .arg("--teardown")
        .arg(&teardown)
        .args(["--warmup", "0", "--rounds", "4", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait deterministically for the first workload process to start.
    for _ in 0..1000 {
        if ready_marker.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready_marker.exists(), "workload did not start in time");

    let started = std::time::Instant::now();
    let pid = child.id().to_string();
    let kill_status = Command::new("kill").args(["-INT", &pid]).status().unwrap();
    assert!(kill_status.success(), "kill -INT failed");

    let output = child.wait_with_output().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "SIGINT should kill and reap the 30s blocked child promptly, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"status\":\"incomplete\""), "{json}");
    assert!(json.contains("\"kind\":\"interrupted\""), "{json}");
    assert!(json.contains("\"timing_summary\":null"), "{json}");
    assert!(
        json.contains("\"control_attempted\":true,\"control_succeeded\":true,\"candidate_attempted\":true,\"candidate_succeeded\":true"),
        "{json}"
    );

    let td = fs::read_to_string(&teardown_log).unwrap();
    assert!(td.contains("teardown:control"), "{td}");
    assert!(td.contains("teardown:candidate"), "{td}");
}

#[test]
fn cli_contract_inventory_and_help_include_bench() {
    let inventory = CommandInventory::installed();

    let help_cmd = ["ruvek", "bench", "--help"];
    let parsed_help = inventory.validate_safe_replay(&help_cmd).unwrap();
    assert!(parsed_help.is_help());
    assert_eq!(parsed_help.safety(), OperationSafety::SafeReadOnly);

    let run_cmd = ["ruvek", "bench", "--control", "a", "--candidate", "b"];
    assert!(matches!(
        inventory.validate_safe_replay(&run_cmd),
        Err(ContractError::DestructiveOptInRequired { .. })
    ));

    let help_output = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(help_output.status.code(), Some(0));
    let help_text = String::from_utf8(help_output.stdout).unwrap();
    inventory.verify_help_text(&help_text).unwrap();

    let bench_help = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["bench", "--help"])
        .output()
        .unwrap();
    assert_eq!(bench_help.status.code(), Some(0));
}

#[test]
fn blocked_command_child_is_cancelled_reaped_within_deadline_and_control_repeats_cleanly() {
    use std::thread;
    use std::time::Instant;

    let fixture = TempFixture::new("blocked-cancel");
    let ready_marker = fixture.path().join("blocked-started");
    let teardown_log = fixture.path().join("teardown.log");

    let setup = fixture.write_script("setup", "true", "exit /b 0");
    let teardown = fixture.write_script(
        "teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            teardown_log.display()
        ),
        &format!(
            "echo teardown:%RUVEK_BENCH_VARIANT%>> \"{}\"",
            teardown_log.display()
        ),
    );
    let blocked = fixture.write_script(
        "blocked",
        &format!(
            "touch \"{}\"\nsleep 30\nprintf 'row-1\\n'",
            ready_marker.display()
        ),
        &format!(
            "type nul > \"{}\"\r\nping -n 31 127.0.0.1 >nul\r\necho row-1",
            ready_marker.display()
        ),
    );
    let fast_control = fixture.write_script("fast", "printf 'row-1\\n'", "echo row-1");

    let interrupt = InterruptHandle::new();
    let trigger = interrupt.clone();
    let marker_for_thread = ready_marker.clone();
    let watcher = thread::spawn(move || {
        for _ in 0..1000 {
            if marker_for_thread.exists() {
                trigger.interrupt();
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    });

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);
    let mut blocked_workload =
        CommandWorkload::new(CommandSpec::new(&blocked), CommandSpec::new(&blocked))
            .with_setup(CommandSpec::new(&setup))
            .with_teardown(CommandSpec::new(&teardown))
            .with_interrupt(interrupt.clone());

    let started = Instant::now();
    let report = run(&config, &mut blocked_workload, &interrupt);
    let elapsed = started.elapsed();

    assert!(watcher.join().unwrap(), "blocked child never started");
    assert!(
        elapsed < Duration::from_secs(5),
        "blocked 30s child should be killed and reaped promptly, took {elapsed:?}"
    );
    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.timing_summary().is_none());
    assert_eq!(
        report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Measure,
            completed_rounds: 0,
        })
    );
    assert!(report.teardown().all_succeeded());

    let td = fs::read_to_string(&teardown_log).unwrap();
    assert!(td.contains("teardown:control"), "{td}");
    assert!(td.contains("teardown:candidate"), "{td}");

    // Post-failure control repeat verifies no leaked state after child cancellation.
    let mut repeat_workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    );
    let repeat_report = run(&config, &mut repeat_workload, &InterruptHandle::new());
    assert_eq!(repeat_report.status(), BenchStatus::Valid);
    assert_eq!(repeat_report.exit_code(), 0);
    assert!(repeat_report.timing_summary().is_some());
}

#[test]
fn cli_parser_rejects_oversized_rounds_and_warmup_without_panic() {
    let huge = usize::MAX.to_string();
    assert!(
        parse_bench_args([
            OsString::from("--control"),
            OsString::from("a"),
            OsString::from("--candidate"),
            OsString::from("b"),
            OsString::from("--rounds"),
            OsString::from(&huge),
        ])
        .is_err()
    );
    assert!(
        parse_bench_args([
            OsString::from("--control"),
            OsString::from("a"),
            OsString::from("--candidate"),
            OsString::from("b"),
            OsString::from("--warmup"),
            OsString::from(&huge),
        ])
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn leader_exits_while_descendant_holds_pipes_respects_timeout_and_cancellation() {
    use std::thread;
    use std::time::Instant;

    let fixture = TempFixture::new("descendant-pipes");
    let descendant_pid_file = fixture.path().join("descendant.pid");
    let teardown_log = fixture.path().join("teardown.log");

    let setup = fixture.write_script("setup", "true", "exit /b 0");
    let teardown = fixture.write_script(
        "teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            teardown_log.display()
        ),
        "exit /b 0",
    );
    // Leader prints a row, spawns a background descendant holding stdout/stderr open for 30s,
    // records its PID, and exits 0 immediately.
    let leader_exits = fixture.write_script(
        "leader_exits",
        &format!(
            "printf 'row-1\\n'\nsleep 30 &\necho $! > \"{}\"\nexit 0",
            descendant_pid_file.display()
        ),
        "exit /b 0",
    );
    let fast_control = fixture.write_script("fast", "printf 'row-1\\n'", "echo row-1");

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);

    // 1. Timeout must fire even after leader exited while descendant holds pipes open.
    let mut timeout_workload = CommandWorkload::new(
        CommandSpec::new(&leader_exits),
        CommandSpec::new(&leader_exits),
    )
    .with_teardown(CommandSpec::new(&teardown))
    .with_command_timeout(Duration::from_millis(2500));

    let started = Instant::now();
    let timeout_report = run(&config, &mut timeout_workload, &InterruptHandle::new());
    let timeout_elapsed = started.elapsed();
    assert!(
        timeout_elapsed < Duration::from_secs(8),
        "descendant holding pipes after leader exit must time out and be reaped promptly, took {timeout_elapsed:?}"
    );
    assert_eq!(timeout_report.status(), BenchStatus::Incomplete);
    assert_eq!(timeout_report.exit_code(), 2);
    assert!(timeout_report.timing_summary().is_none());
    assert!(
        matches!(
            timeout_report.incomplete_reason(),
            Some(IncompleteReason::ExecutionFailed {
                phase: Phase::Measure,
                message,
                ..
            }) if message.contains("timed out")
        ),
        "expected timeout ExecutionFailed, got {:?}",
        timeout_report.incomplete_reason()
    );
    assert!(timeout_report.teardown().all_succeeded());

    // Confirm the descendant PID is no longer alive after timeout (kill -0 fails).
    let timeout_pid_text = fs::read_to_string(&descendant_pid_file).unwrap();
    let timeout_pid = timeout_pid_text.trim();
    assert!(!timeout_pid.is_empty());
    let timeout_alive = Command::new("kill")
        .args(["-0", timeout_pid])
        .status()
        .unwrap();
    assert!(
        !timeout_alive.success(),
        "descendant PID {timeout_pid} should have been killed and reaped after timeout"
    );

    // 2. Cooperative cancellation must also terminate the lingering descendant holding pipes.
    let _ = fs::remove_file(&descendant_pid_file);
    let interrupt = InterruptHandle::new();
    let trigger = interrupt.clone();
    let pid_file_for_thread = descendant_pid_file.clone();
    let watcher = thread::spawn(move || {
        for _ in 0..1000 {
            if pid_file_for_thread.exists() {
                thread::sleep(Duration::from_millis(30));
                trigger.interrupt();
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    });

    let mut cancel_workload = CommandWorkload::new(
        CommandSpec::new(&leader_exits),
        CommandSpec::new(&leader_exits),
    )
    .with_setup(CommandSpec::new(&setup))
    .with_teardown(CommandSpec::new(&teardown))
    .with_interrupt(interrupt.clone());

    let started = Instant::now();
    let cancel_report = run(&config, &mut cancel_workload, &interrupt);
    let cancel_elapsed = started.elapsed();
    assert!(watcher.join().unwrap(), "descendant never started");
    assert!(
        cancel_elapsed < Duration::from_secs(5),
        "descendant holding pipes after leader exit must be cancelled and reaped promptly, took {cancel_elapsed:?}"
    );
    assert_eq!(cancel_report.status(), BenchStatus::Incomplete);
    assert_eq!(cancel_report.exit_code(), 2);
    assert!(cancel_report.timing_summary().is_none());
    assert_eq!(
        cancel_report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Measure,
            completed_rounds: 0,
        })
    );
    assert!(cancel_report.teardown().all_succeeded());

    // Confirm the descendant PID is no longer alive (kill -0 fails).
    let pid_text = fs::read_to_string(&descendant_pid_file).unwrap();
    let pid_trimmed = pid_text.trim();
    assert!(!pid_trimmed.is_empty());
    let alive = Command::new("kill")
        .args(["-0", pid_trimmed])
        .status()
        .unwrap();
    assert!(
        !alive.success(),
        "descendant PID {pid_trimmed} should have been killed and reaped"
    );

    // 3. Post-failure control repeat confirms zero leaked state.
    let mut repeat_workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    );
    let repeat_report = run(&config, &mut repeat_workload, &InterruptHandle::new());
    assert_eq!(repeat_report.status(), BenchStatus::Valid);
    assert_eq!(repeat_report.exit_code(), 0);
    assert!(repeat_report.timing_summary().is_some());
}

#[cfg(unix)]
#[test]
fn concurrent_cli_run_parsed_calls_never_mutate_process_sigint_handler() {
    use std::ffi::c_int;
    use std::thread;

    const SIGINT: c_int = 2;

    unsafe extern "C" {
        fn signal(sig: c_int, handler: usize) -> usize;
    }

    extern "C" fn sentinel_handler(_sig: c_int) {}

    struct RestoreGuard(usize);
    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            // SAFETY: Restores the original SIGINT disposition captured earlier in this test.
            unsafe {
                let _ = signal(SIGINT, self.0);
            }
        }
    }

    let sentinel_addr = sentinel_handler as *const () as usize;
    // SAFETY: Installs a no-op async-signal-safe `extern "C"` handler to verify isolation.
    let original = unsafe { signal(SIGINT, sentinel_addr) };
    let _restore = RestoreGuard(original);

    let fixture = TempFixture::new("sigint-isolated");
    let ok = fixture.write_script("ok", "printf 'row-1\\n'", "echo row-1");

    let run_one = |path: PathBuf| {
        thread::spawn(move || {
            let cmd = parse_bench_args([
                OsString::from("--control"),
                path.as_os_str().to_os_string(),
                OsString::from("--candidate"),
                path.as_os_str().to_os_string(),
                OsString::from("--warmup"),
                OsString::from("0"),
                OsString::from("--rounds"),
                OsString::from("1"),
                OsString::from("--json"),
            ])
            .unwrap();
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            cli::run_parsed(cmd, &InterruptHandle::new(), &mut stdout, &mut stderr)
        })
    };

    let t1 = run_one(ok.clone());
    let t2 = run_one(ok);
    assert_eq!(t1.join().unwrap(), 0);
    assert_eq!(t2.join().unwrap(), 0);

    // SAFETY: Re-installs the same no-op handler to read back the current SIGINT disposition.
    let after = unsafe { signal(SIGINT, sentinel_addr) };
    assert_eq!(
        after, sentinel_addr,
        "library cli::run_parsed must never mutate process-wide SIGINT disposition"
    );
}

#[cfg(unix)]
#[test]
fn blocked_teardown_respects_timeout_and_new_interrupt_and_reaps_descendant() {
    use std::thread;
    use std::time::Instant;

    let fixture = TempFixture::new("blocked-teardown");
    let candidate_pid_file = fixture.path().join("teardown-candidate.pid");
    let control_pid_file = fixture.path().join("teardown-control.pid");
    let repeat_teardown_log = fixture.path().join("repeat-teardown.log");

    let fast_control = fixture.write_script("fast", "printf 'row-1\\n'", "echo row-1");
    let blocked_teardown = fixture.write_script(
        "blocked_teardown",
        &format!(
            "sleep 30 &\nprintf '%s\\n' \"$!\" > \"{0}/teardown-$RUVEK_BENCH_VARIANT.pid.tmp\"\nmv \"{0}/teardown-$RUVEK_BENCH_VARIANT.pid.tmp\" \"{0}/teardown-$RUVEK_BENCH_VARIANT.pid\"\nwait",
            fixture.path().display()
        ),
        "exit /b 0",
    );
    let healthy_teardown = fixture.write_script(
        "healthy_teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            repeat_teardown_log.display()
        ),
        "exit /b 0",
    );

    let config = BenchConfig::new(1).unwrap().with_warmup_rounds(0);

    // 1. Blocked teardown gives each variant its own deadline, kills/reaps both descendants, and prevents Valid.
    let mut timeout_workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    )
    .with_teardown(CommandSpec::new(&blocked_teardown))
    .with_teardown_timeout(Duration::from_millis(600));

    let started = Instant::now();
    let timeout_report = run(&config, &mut timeout_workload, &InterruptHandle::new());
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(8),
        "blocked teardowns must time out and be reaped promptly, took {elapsed:?}"
    );
    assert_eq!(timeout_report.status(), BenchStatus::Incomplete);
    assert_eq!(timeout_report.exit_code(), 2);
    assert!(timeout_report.timing_summary().is_none());
    assert!(timeout_report.teardown().candidate_attempted());
    assert!(!timeout_report.teardown().candidate_succeeded());
    assert!(timeout_report.teardown().control_attempted());
    assert!(!timeout_report.teardown().control_succeeded());
    assert_eq!(timeout_report.teardown().errors().len(), 2);
    assert!(!timeout_report.teardown().all_succeeded());
    assert!(
        matches!(
            timeout_report.incomplete_reason(),
            Some(IncompleteReason::TeardownFailed { message }) if message.contains("timed out")
        ),
        "expected TeardownFailed timeout, got {:?}",
        timeout_report.incomplete_reason()
    );
    for (variant_label, pid_file) in [
        ("candidate", &candidate_pid_file),
        ("control", &control_pid_file),
    ] {
        let pid_text = fs::read_to_string(pid_file)
            .unwrap_or_else(|e| panic!("missing {variant_label} teardown pid file: {e}"));
        let pid = pid_text.trim();
        assert!(!pid.is_empty(), "empty {variant_label} teardown pid");
        let alive = Command::new("kill").args(["-0", pid]).status().unwrap();
        assert!(
            !alive.success(),
            "{variant_label} teardown descendant PID {pid} should have been killed and reaped after teardown timeout"
        );
    }

    // 2. Each variant gets its own interrupt counter: interrupting candidate teardown still attempts
    //    control teardown, and a subsequent interrupt cancels the blocked control teardown too.
    let _ = fs::remove_file(&candidate_pid_file);
    let _ = fs::remove_file(&control_pid_file);
    let interrupt = InterruptHandle::new();
    let trigger = interrupt.clone();
    let cand_pid_for_thread = candidate_pid_file.clone();
    let ctrl_pid_for_thread = control_pid_file.clone();
    let watcher = thread::spawn(move || {
        let mut candidate_signalled = false;
        for _ in 0..1000 {
            if cand_pid_for_thread.exists() {
                trigger.interrupt();
                candidate_signalled = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if !candidate_signalled {
            return false;
        }
        for _ in 0..1000 {
            if ctrl_pid_for_thread.exists() {
                trigger.interrupt();
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    });

    let mut signal_workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    )
    .with_teardown(CommandSpec::new(&blocked_teardown))
    .with_interrupt(interrupt.clone())
    .with_teardown_timeout(Duration::from_secs(30));

    let started = Instant::now();
    let signal_report = run(&config, &mut signal_workload, &interrupt);
    let elapsed = started.elapsed();
    assert!(
        watcher.join().unwrap(),
        "both candidate and control teardown descendants must start and receive their own signals"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "blocked teardowns must cancel promptly on per-variant interrupts, took {elapsed:?}"
    );
    assert_eq!(signal_report.status(), BenchStatus::Incomplete);
    assert_eq!(signal_report.exit_code(), 2);
    assert!(signal_report.timing_summary().is_none());
    assert!(signal_report.teardown().candidate_attempted());
    assert!(!signal_report.teardown().candidate_succeeded());
    assert!(signal_report.teardown().control_attempted());
    assert!(!signal_report.teardown().control_succeeded());
    assert_eq!(signal_report.teardown().errors().len(), 2);
    assert!(!signal_report.teardown().all_succeeded());
    for (variant_label, pid_file) in [
        ("candidate", &candidate_pid_file),
        ("control", &control_pid_file),
    ] {
        let pid_text = fs::read_to_string(pid_file)
            .unwrap_or_else(|e| panic!("missing {variant_label} teardown pid file: {e}"));
        let pid = pid_text.trim();
        assert!(!pid.is_empty(), "empty {variant_label} teardown pid");
        let alive = Command::new("kill").args(["-0", pid]).status().unwrap();
        assert!(
            !alive.success(),
            "{variant_label} teardown descendant PID {pid} should have been killed and reaped on interrupt"
        );
    }

    // 3. Post-failure control repeat WITH teardown confirms zero leaked state across runs.
    let mut repeat_workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    )
    .with_teardown(CommandSpec::new(&healthy_teardown));
    let repeat_report = run(&config, &mut repeat_workload, &InterruptHandle::new());
    assert_eq!(repeat_report.status(), BenchStatus::Valid);
    assert_eq!(repeat_report.exit_code(), 0);
    assert!(repeat_report.timing_summary().is_some());
    assert!(repeat_report.teardown().all_succeeded());
    let repeat_log = fs::read_to_string(&repeat_teardown_log).unwrap();
    assert!(repeat_log.contains("teardown:candidate"), "{repeat_log}");
    assert!(repeat_log.contains("teardown:control"), "{repeat_log}");
}

#[test]
fn signal_during_candidate_teardown_still_executes_control_teardown_and_writes_marker() {
    use std::thread;
    use std::time::Instant;

    let fixture = TempFixture::new("candidate-signal-control-marker");
    let candidate_started = fixture.path().join("candidate-teardown-started");
    let control_marker = fixture.path().join("control-cleaned.marker");
    let repeat_marker = fixture.path().join("repeat-teardown.log");

    let fast_control = fixture.write_script("fast", "printf 'row-1\\n'", "echo row-1");
    let teardown = fixture.write_script(
        "teardown",
        &format!(
            "if [ \"$RUVEK_BENCH_VARIANT\" = \"candidate\" ]; then\n  touch \"{}\"\n  sleep 30\nelse\n  printf 'cleaned:%s\\n' \"$RUVEK_BENCH_VARIANT\" > \"{}\"\nfi",
            candidate_started.display(),
            control_marker.display()
        ),
        &format!(
            "if \"%RUVEK_BENCH_VARIANT%\"==\"candidate\" (\r\ntype nul > \"{}\"\r\nping -n 31 127.0.0.1 >nul\r\n) else (\r\necho cleaned:%RUVEK_BENCH_VARIANT%>> \"{}\"\r\n)",
            candidate_started.display(),
            control_marker.display()
        ),
    );
    let healthy_teardown = fixture.write_script(
        "healthy_teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            repeat_marker.display()
        ),
        &format!(
            "echo teardown:%RUVEK_BENCH_VARIANT%>> \"{}\"",
            repeat_marker.display()
        ),
    );

    let interrupt = InterruptHandle::new();
    let trigger = interrupt.clone();
    let started_for_thread = candidate_started.clone();
    let watcher = thread::spawn(move || {
        for _ in 0..1000 {
            if started_for_thread.exists() {
                trigger.interrupt();
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    });

    let config = BenchConfig::new(1).unwrap().with_warmup_rounds(0);
    let mut workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    )
    .with_teardown(CommandSpec::new(&teardown))
    .with_interrupt(interrupt.clone())
    .with_teardown_timeout(Duration::from_secs(30));

    let started = Instant::now();
    let report = run(&config, &mut workload, &interrupt);
    let elapsed = started.elapsed();

    assert!(watcher.join().unwrap(), "candidate teardown never started");
    assert!(
        elapsed < Duration::from_secs(8),
        "candidate teardown should cancel promptly while control teardown finishes cleanly, took {elapsed:?}"
    );
    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.timing_summary().is_none());
    assert!(report.teardown().candidate_attempted());
    assert!(!report.teardown().candidate_succeeded());
    assert!(report.teardown().control_attempted());
    assert!(report.teardown().control_succeeded());
    assert!(!report.teardown().all_succeeded());
    assert_eq!(report.teardown().errors().len(), 1);
    assert!(matches!(
        report.incomplete_reason(),
        Some(IncompleteReason::TeardownFailed { .. })
    ));

    let marker_contents = fs::read_to_string(&control_marker)
        .expect("control teardown executable must run and write cleanup marker");
    assert_eq!(marker_contents.trim(), "cleaned:control");

    // Post-failure control repeat with teardown confirms zero leaked state.
    let mut repeat_workload = CommandWorkload::new(
        CommandSpec::new(&fast_control),
        CommandSpec::new(&fast_control),
    )
    .with_teardown(CommandSpec::new(&healthy_teardown));
    let repeat_report = run(&config, &mut repeat_workload, &InterruptHandle::new());
    assert_eq!(repeat_report.status(), BenchStatus::Valid);
    assert_eq!(repeat_report.exit_code(), 0);
    assert!(repeat_report.teardown().all_succeeded());
    let repeat_log = fs::read_to_string(&repeat_marker).unwrap();
    assert!(repeat_log.contains("teardown:candidate"), "{repeat_log}");
    assert!(repeat_log.contains("teardown:control"), "{repeat_log}");
}

#[test]
fn mismatch_followed_by_teardown_timeout_or_failure_exits_2_and_preserves_invalid_reason() {
    use std::time::Instant;

    let fixture = TempFixture::new("mismatch-plus-teardown-failure");
    let attempts_log = fixture.path().join("teardown-attempts.log");
    let repeat_log_file = fixture.path().join("repeat-teardown.log");

    let control = fixture.write_script(
        "control",
        "printf 'row-1\\nrow-2\\nrow-3\\n'",
        "echo row-1\r\necho row-2\r\necho row-3",
    );
    let dropping_candidate = fixture.write_script(
        "dropping_candidate",
        "printf 'row-1\\nrow-3\\n'",
        "echo row-1\r\necho row-3",
    );
    let hanging_teardown = fixture.write_script(
        "hanging_teardown",
        &format!(
            "echo \"attempt:$RUVEK_BENCH_VARIANT\" >> \"{}\"\nsleep 30",
            attempts_log.display()
        ),
        &format!(
            "echo attempt:%RUVEK_BENCH_VARIANT%>> \"{}\"\r\nping -n 31 127.0.0.1 >nul",
            attempts_log.display()
        ),
    );
    let failing_teardown = fixture.write_script(
        "failing_teardown",
        "echo 'teardown boom' >&2\nexit 7",
        "echo teardown boom 1>&2\r\nexit /b 7",
    );
    let healthy_teardown = fixture.write_script(
        "healthy_teardown",
        &format!(
            "echo \"teardown:$RUVEK_BENCH_VARIANT\" >> \"{}\"",
            repeat_log_file.display()
        ),
        &format!(
            "echo teardown:%RUVEK_BENCH_VARIANT%>> \"{}\"",
            repeat_log_file.display()
        ),
    );

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);

    // 1. SDK: output mismatch followed by teardown timeout must report Incomplete (exit 2)
    //    while preserving invalid_reason and attempting teardown for both variants.
    let mut timeout_workload = CommandWorkload::new(
        CommandSpec::new(&control),
        CommandSpec::new(&dropping_candidate),
    )
    .with_teardown(CommandSpec::new(&hanging_teardown))
    .with_teardown_timeout(Duration::from_millis(600));

    let started = Instant::now();
    let timeout_report = run(&config, &mut timeout_workload, &InterruptHandle::new());
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(8),
        "mismatch + hanging teardowns must time out promptly, took {elapsed:?}"
    );
    assert_eq!(timeout_report.status(), BenchStatus::Incomplete);
    assert_eq!(timeout_report.exit_code(), 2);
    assert!(timeout_report.timing_summary().is_none());
    let mismatch = timeout_report
        .invalid_reason()
        .expect("mismatch must be preserved when teardown times out");
    assert_eq!(mismatch.missing_outputs(), &["row-2".to_owned()]);
    assert!(
        matches!(
            timeout_report.incomplete_reason(),
            Some(IncompleteReason::TeardownFailed { message }) if message.contains("timed out")
        ),
        "expected TeardownFailed timeout, got {:?}",
        timeout_report.incomplete_reason()
    );
    assert!(timeout_report.teardown().candidate_attempted());
    assert!(!timeout_report.teardown().candidate_succeeded());
    assert!(timeout_report.teardown().control_attempted());
    assert!(!timeout_report.teardown().control_succeeded());
    let attempts = fs::read_to_string(&attempts_log).unwrap();
    assert!(attempts.contains("attempt:candidate"), "{attempts}");
    assert!(attempts.contains("attempt:control"), "{attempts}");

    // 2. CLI subprocess + library entry point parity: mismatch + teardown failure exits 2
    //    and preserves both invalid_reason and incomplete_reason in JSON and text formats.
    let cli_output = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["bench", "--control"])
        .arg(&control)
        .arg("--candidate")
        .arg(&dropping_candidate)
        .arg("--teardown")
        .arg(&failing_teardown)
        .args(["--warmup", "0", "--rounds", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        cli_output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&cli_output.stderr)
    );
    let cli_json = String::from_utf8(cli_output.stdout).unwrap();
    assert!(cli_json.contains("\"status\":\"incomplete\""), "{cli_json}");
    assert!(
        cli_json.contains("\"missing_outputs\":[\"row-2\"]"),
        "{cli_json}"
    );
    assert!(
        cli_json.contains("\"kind\":\"teardown_failed\""),
        "{cli_json}"
    );
    assert!(cli_json.contains("\"timing_summary\":null"), "{cli_json}");

    let parsed_text = parse_bench_args([
        OsString::from("--control"),
        control.as_os_str().to_os_string(),
        OsString::from("--candidate"),
        dropping_candidate.as_os_str().to_os_string(),
        OsString::from("--teardown"),
        failing_teardown.as_os_str().to_os_string(),
        OsString::from("--warmup"),
        OsString::from("0"),
        OsString::from("--rounds"),
        OsString::from("2"),
    ])
    .unwrap();
    let mut text_stdout = Vec::new();
    let mut text_stderr = Vec::new();
    let text_code = cli::run_parsed(
        parsed_text,
        &InterruptHandle::new(),
        &mut text_stdout,
        &mut text_stderr,
    );
    assert_eq!(text_code, 2);
    let rendered_text = String::from_utf8(text_stdout).unwrap();
    assert!(
        rendered_text.contains("status: incomplete"),
        "{rendered_text}"
    );
    assert!(
        rendered_text.contains("invalid_comparison:"),
        "{rendered_text}"
    );
    assert!(
        rendered_text.contains("missing_outputs: row-2"),
        "{rendered_text}"
    );
    assert!(
        rendered_text.contains("incomplete: TeardownFailed"),
        "{rendered_text}"
    );

    // 3. Post-failure control repeat with teardown confirms zero leaked state.
    let mut repeat_workload =
        CommandWorkload::new(CommandSpec::new(&control), CommandSpec::new(&control))
            .with_teardown(CommandSpec::new(&healthy_teardown));
    let repeat_report = run(&config, &mut repeat_workload, &InterruptHandle::new());
    assert_eq!(repeat_report.status(), BenchStatus::Valid);
    assert_eq!(repeat_report.exit_code(), 0);
    assert!(repeat_report.teardown().all_succeeded());
    let repeat_log = fs::read_to_string(&repeat_log_file).unwrap();
    assert!(repeat_log.contains("teardown:candidate"), "{repeat_log}");
    assert!(repeat_log.contains("teardown:control"), "{repeat_log}");
}
