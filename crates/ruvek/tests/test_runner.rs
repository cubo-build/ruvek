// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "cache")]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek::build::process::{CancellationToken, ProcessPolicy};
use ruvek::cache::completion::{HarnessKind, InvocationId, ReceiptStore, TestCaseId};
use ruvek::test::runner::{
    CatalogBuilder, CompletionProof, ExecutionOptions, NormalizedOutcome, Phase,
    ReconciliationIssue, ReconciliationPolicy, RunStatus, RunnerAvailability, RunnerEnvironment,
    RunnerKind, SelectionSpec, TargetId, TestId, discover_catalog, execute_plan,
    reconcile_completion_receipt, route_plan,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFixture {
    root: PathBuf,
    target_dir: PathBuf,
}

impl TempFixture {
    fn new(label: &str, include_ignored_unit: bool) -> Self {
        let base = env::temp_dir();
        let root = loop {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "ruvek-test-runner-{label}-{}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!(
                    "failed to create temp fixture '{}': {error}",
                    path.display()
                ),
            }
        };

        let target_dir = root.join("target");
        fs::create_dir_all(root.join("src")).expect("create src dir");
        fs::create_dir_all(root.join("tests")).expect("create tests dir");

        fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "fixture_pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
        )
        .expect("write Cargo.toml");

        let ignored_block = if include_ignored_unit {
            r#"
    #[test]
    #[ignore = "intentional skip regression"]
    fn skipped_unit() {
        assert_eq!(add(2, 2), 4);
    }
"#
        } else {
            ""
        };

        fs::write(
            root.join("src/lib.rs"),
            format!(
                r#"/// Adds two numbers.
///
/// ```
/// assert_eq!(fixture_pkg::add(2, 3), 5);
/// ```
pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

/// Subtracts two numbers.
///
/// ```
/// assert_eq!(fixture_pkg::sub(5, 2), 3);
/// ```
pub fn sub(a: i32, b: i32) -> i32 {{
    a - b
}}

#[cfg(test)]
mod tests {{
    use super::{{add, sub}};

    #[test]
    fn alpha() {{
        assert_eq!(add(1, 1), 2);
    }}

    #[test]
    fn smoke() {{
        assert_eq!(sub(2, 2), 0);
    }}
{ignored_block}}}
"#
            ),
        )
        .expect("write src/lib.rs");

        fs::write(
            root.join("src/main.rs"),
            r#"fn main() {
    let _ = fixture_pkg::add(1, 2);
}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(fixture_pkg::add(3, 4), 7);
    }
}
"#,
        )
        .expect("write src/main.rs");

        fs::write(
            root.join("tests/it.rs"),
            r#"#[test]
fn beta() {
    assert_eq!(fixture_pkg::add(10, 5), 15);
}

#[test]
fn smoke() {
    assert_eq!(fixture_pkg::add(2, 2), 4);
}
"#,
        )
        .expect("write tests/it.rs");

        Self { root, target_dir }
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn target_dir(&self) -> &Path {
        &self.target_dir
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn inv(id: &str) -> InvocationId {
    InvocationId::new(id).expect("non-empty invocation id")
}

fn policy() -> ProcessPolicy {
    ProcessPolicy::new().with_max_output_bytes(4 * 1024 * 1024)
}

const NEXTEST_SHIM_SOURCE: &str = r#"
use std::collections::BTreeSet;
use std::env;
use std::io::{self, Write};
use std::process::{Command, exit};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let real_cargo = env::var_os("RUVEK_TEST_REAL_CARGO").unwrap_or_else(|| "cargo".into());
    if args.first().map(String::as_str) != Some("nextest") {
        let status = Command::new(real_cargo)
            .args(&args)
            .status()
            .expect("delegate to cargo");
        exit(status.code().unwrap_or(1));
    }
    if args.get(1).map(String::as_str) == Some("--version") {
        println!("cargo-nextest 0.9.155-shim");
        return;
    }
    if args.get(1).map(String::as_str) != Some("run") {
        eprintln!("unsupported nextest subcommand: {args:?}");
        exit(2);
    }

    let mut pkg = String::new();
    let mut target_flag = ("--lib", String::new());
    let mut filters: Vec<String> = Vec::new();
    let mut idx = 2usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "-p" => {
                idx += 1;
                pkg.clone_from(&args[idx]);
            }
            "--lib" => {
                target_flag = ("--lib", String::new());
            }
            "--bin" => {
                idx += 1;
                target_flag = ("--bin", args[idx].clone());
            }
            "--test" => {
                idx += 1;
                target_flag = ("--test", args[idx].clone());
            }
            "--example" => {
                idx += 1;
                target_flag = ("--example", args[idx].clone());
            }
            "--bench" => {
                idx += 1;
                target_flag = ("--bench", args[idx].clone());
            }
            "-E" => {
                idx += 1;
                filters.push(args[idx].clone());
            }
            _ => {}
        }
        idx += 1;
    }

    let (target_args, binary_label) = match target_flag {
        ("--lib", _) => (vec!["--lib".to_owned()], pkg.clone()),
        ("--bin", name) => (vec!["--bin".to_owned(), name.clone()], format!("{pkg}::bin/{name}")),
        ("--test", name) => (vec!["--test".to_owned(), name.clone()], format!("{pkg}::{name}")),
        ("--example", name) => (
            vec!["--example".to_owned(), name.clone()],
            format!("{pkg}::example/{name}"),
        ),
        ("--bench", name) => (
            vec!["--bench".to_owned(), name.clone()],
            format!("{pkg}::bench/{name}"),
        ),
        _ => unreachable!(),
    };

    let build_out = Command::new(&real_cargo)
        .args([
            "test",
            "--no-run",
            "--message-format=json",
            "--color=never",
            "--offline",
            "-p",
            &pkg,
        ])
        .args(&target_args)
        .output()
        .expect("run cargo test --no-run");
    io::stdout().write_all(&build_out.stdout).unwrap();
    io::stdout().flush().unwrap();
    if !build_out.status.success() {
        io::stderr().write_all(&build_out.stderr).unwrap();
        exit(build_out.status.code().unwrap_or(101));
    }

    let stdout_str = String::from_utf8_lossy(&build_out.stdout);
    let exe = extract_test_executable(&stdout_str).expect("unique test executable in JSON");

    let all_out = Command::new(&exe)
        .args(["--list", "--format", "terse"])
        .output()
        .expect("list all tests");
    assert!(all_out.status.success());
    let ign_out = Command::new(&exe)
        .args(["--list", "--format", "terse", "--ignored"])
        .output()
        .expect("list ignored tests");
    assert!(ign_out.status.success());

    let all_tests = parse_terse(&String::from_utf8_lossy(&all_out.stdout));
    let ignored_tests: BTreeSet<String> = parse_terse(&String::from_utf8_lossy(&ign_out.stdout))
        .into_iter()
        .collect();

    let matches_all = |name: &str| filters.iter().all(|expr| eval_filter(expr, name));
    let total_to_run = all_tests
        .iter()
        .filter(|name| matches_all(name) && !ignored_tests.contains(*name))
        .count();

    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut skipped = 0u64;
    let mut run_index = 0usize;

    for name in &all_tests {
        if !matches_all(name) || ignored_tests.contains(name) {
            eprintln!("        SKIP [          ] {binary_label} {name}");
            skipped += 1;
            continue;
        }
        run_index += 1;
        let test_out = Command::new(&exe)
            .args(["--test-threads=1", "--exact", name])
            .output()
            .expect("execute test case");
        if test_out.status.success() {
            eprintln!("        PASS [   0.002s] ({run_index}/{total_to_run}) {binary_label} {name}");
            passed += 1;
        } else {
            eprintln!("        FAIL [   0.002s] ({run_index}/{total_to_run}) {binary_label} {name}");
            failed += 1;
        }
    }

    let executed = passed + failed;
    let noun = if executed == 1 { "test" } else { "tests" };
    eprintln!(
        "     Summary [   0.005s] {executed} {noun} run: {passed} passed, {failed} failed, {skipped} skipped"
    );
    if failed > 0 {
        exit(100);
    }
}

fn parse_terse(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|raw| raw.trim().strip_suffix(": test"))
        .map(|name| name.trim().to_owned())
        .collect()
}

fn eval_filter(expr: &str, test_name: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed == "none()" {
        return false;
    }
    trimmed.split('|').any(|clause| {
        clause
            .trim()
            .strip_prefix("test(=")
            .and_then(|rest| rest.strip_suffix(')'))
            == Some(test_name)
    })
}

fn is_test_profile(line: &str) -> bool {
    let Some(start) = line.find("\"profile\":{") else {
        return false;
    };
    let rest = &line[start + "\"profile\":{".len()..];
    let Some(end) = rest.find('}') else {
        return false;
    };
    rest[..end].contains("\"test\":true")
}

fn extract_test_executable(stdout: &str) -> Option<String> {
    let mut found = None;
    for line in stdout.lines() {
        if !line.contains("\"reason\":\"compiler-artifact\"") || !is_test_profile(line) {
            continue;
        }
        let marker = "\"executable\":\"";
        let Some(start) = line.find(marker) else {
            continue;
        };
        let bytes = &line.as_bytes()[start + marker.len()..];
        let mut out = String::new();
        let mut idx = 0usize;
        while idx < bytes.len() {
            match bytes[idx] {
                b'"' => {
                    found = Some(out);
                    break;
                }
                b'\\' => {
                    idx += 1;
                    match *bytes.get(idx)? {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => out.push(char::from(other)),
                    }
                }
                byte if byte.is_ascii() => out.push(char::from(byte)),
                _ => {
                    let rest = std::str::from_utf8(&bytes[idx..]).ok()?;
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    idx += ch.len_utf8() - 1;
                }
            }
            idx += 1;
        }
    }
    found
}
"#;

fn compile_nextest_shim(root: &Path) -> PathBuf {
    let shim_dir = root.join("nextest-shim");
    fs::create_dir_all(&shim_dir).expect("create shim dir");
    let src = shim_dir.join("main.rs");
    let bin = shim_dir.join(if cfg!(windows) {
        "cargo_nextest_shim.exe"
    } else {
        "cargo_nextest_shim"
    });
    fs::write(&src, NEXTEST_SHIM_SOURCE).expect("write nextest shim source");
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let status = Command::new(rustc)
        .arg("--edition=2024")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("compile nextest shim with rustc");
    assert!(status.success(), "failed to compile nextest shim");
    bin
}

#[test]
fn control_partial_selection_two_doctests_homonym_total_filter_and_nextest() {
    let fixture = TempFixture::new("control-partial-negative", false);
    let cancel = CancellationToken::new();
    let cargo = Path::new("cargo");
    let catalog = discover_catalog(
        fixture.root(),
        cargo,
        Some(fixture.target_dir()),
        &policy(),
        &cancel,
    )
    .expect("discover mixed fixture catalog");

    let lib = TargetId::lib("fixture_pkg").unwrap();
    let bin = TargetId::bin("fixture_pkg", "fixture_pkg").unwrap();
    let it = TargetId::integration("fixture_pkg", "it").unwrap();
    let doc = TargetId::doctest("fixture_pkg").unwrap();

    let lib_alpha = TestId::new(lib.clone(), "tests::alpha").unwrap();
    let lib_smoke = TestId::new(lib.clone(), "tests::smoke").unwrap();
    let bin_smoke = TestId::new(bin.clone(), "tests::smoke").unwrap();
    let it_smoke = TestId::new(it.clone(), "smoke").unwrap();
    let it_beta = TestId::new(it.clone(), "beta").unwrap();
    let doctests: Vec<TestId> = catalog
        .ids()
        .filter(|id| id.target() == &doc)
        .cloned()
        .collect();

    // Homonymous `smoke` tests across lib, bin, and integration targets remain distinct,
    // and both doctests (`add` and `sub`) are discovered explicitly.
    assert!(catalog.contains(&lib_alpha));
    assert!(catalog.contains(&lib_smoke));
    assert!(catalog.contains(&bin_smoke));
    assert!(catalog.contains(&it_smoke));
    assert!(catalog.contains(&it_beta));
    assert_eq!(doctests.len(), 2, "expected two doctests in catalog");
    assert_eq!(catalog.len(), 7);
    assert!(catalog.duplicates().is_empty());

    let env = RunnerEnvironment::both_available();
    let full_plan = SelectionSpec::all().select(&catalog).unwrap();

    // 1. Control run: all 7 mixed tests (lib, bin, integration, 2 doctests) pass with #25 receipts.
    let mut control_opts = ExecutionOptions::new(fixture.root(), inv("control-1"));
    control_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    control_opts.runner = RunnerKind::Cargo;
    let control = execute_plan(&full_plan, &env, &control_opts, &cancel).expect("execute control");
    assert_eq!(
        control.summary().status(),
        RunStatus::Passed,
        "summary={:?} rejection={:?}",
        control.summary(),
        control.completion_rejection()
    );
    assert!(control.summary().issues().is_empty());
    assert_eq!(control.summary().counts().selected, 7);
    assert_eq!(control.summary().counts().completed, 7);
    assert!(control.completion_receipt().is_some());
    assert!(control.completion_rejection().is_none());

    let store_dir = fixture.root().join("receipt-store");
    let store = ReceiptStore::new(&store_dir);

    // Persist the Cargo CompletionReceipt to ReceiptStore, reload via a fresh reader,
    // verify explicit Libtest harness origin + qualified cases, and run real reconciliation.
    let real_receipt = control
        .completion_receipt()
        .expect("verified completion receipt");
    assert_eq!(real_receipt.invocation().as_str(), "control-1");
    store
        .publish(real_receipt)
        .expect("publish cargo completion receipt");
    let loaded_cargo = ReceiptStore::new(&store_dir)
        .read(&inv("control-1"))
        .expect("read persisted cargo receipt")
        .expect("persisted cargo receipt exists");
    assert_eq!(&loaded_cargo, real_receipt);
    assert_eq!(
        loaded_cargo.targets()[&lib.to_completion_target()].harness_kind(),
        Some(HarnessKind::Libtest)
    );
    assert!(
        !CompletionProof::from_completion_receipt(&loaded_cargo, &lib, RunnerKind::Nextest)
            .is_verified(),
        "must reject relabeling a persisted Cargo libtest receipt as Nextest"
    );
    let revalidated = reconcile_completion_receipt(
        &full_plan,
        control.routing(),
        &loaded_cargo,
        ReconciliationPolicy::default(),
    );
    assert_eq!(revalidated.status(), RunStatus::Passed);
    assert!(revalidated.issues().is_empty());
    assert_eq!(revalidated.counts().completed, 7);

    // Relabeling the persisted Cargo receipt under a Nextest routing plan must fail real reconciliation.
    let nextest_routing = route_plan(&full_plan, RunnerKind::Nextest, &env);
    let relabeled_cargo = reconcile_completion_receipt(
        &full_plan,
        &nextest_routing,
        &loaded_cargo,
        ReconciliationPolicy::default(),
    );
    assert_eq!(relabeled_cargo.status(), RunStatus::Incomplete);
    assert!(relabeled_cargo.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &lib
    )));

    // 2. Partial selection: selecting ONLY `lib::tests::alpha` executes ONLY `alpha` (not `smoke`).
    let partial_plan = SelectionSpec::all()
        .with_tests([lib_alpha.clone()])
        .select(&catalog)
        .unwrap();
    let mut partial_opts = ExecutionOptions::new(fixture.root(), inv("partial-1"));
    partial_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    partial_opts.runner = RunnerKind::Cargo;
    let partial =
        execute_plan(&partial_plan, &env, &partial_opts, &cancel).expect("execute partial");
    assert_eq!(partial.summary().status(), RunStatus::Passed);
    assert!(partial.summary().issues().is_empty());
    assert_eq!(partial.summary().counts().selected, 1);
    assert_eq!(partial.summary().counts().completed, 1);
    assert_eq!(
        partial.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Completed)
    );
    assert!(partial.completion_receipt().is_some());

    // 3. Partial doctest selection: selecting 1 of 2 doctests executes only that doctest.
    let one_doc_plan = SelectionSpec::all()
        .with_tests([doctests[0].clone()])
        .select(&catalog)
        .unwrap();
    let mut one_doc_opts = ExecutionOptions::new(fixture.root(), inv("one-doc-1"));
    one_doc_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    one_doc_opts.runner = RunnerKind::Cargo;
    let one_doc =
        execute_plan(&one_doc_plan, &env, &one_doc_opts, &cancel).expect("execute single doctest");
    assert_eq!(one_doc.summary().status(), RunStatus::Passed);
    assert_eq!(one_doc.summary().counts().selected, 1);
    assert_eq!(one_doc.summary().counts().completed, 1);
    assert!(one_doc.completion_receipt().is_some());

    // 4. Homonym selection: selecting ONLY `it::smoke` executes only the integration target's `smoke`.
    let homonym_plan = SelectionSpec::all()
        .with_tests([it_smoke.clone()])
        .select(&catalog)
        .unwrap();
    let mut homonym_opts = ExecutionOptions::new(fixture.root(), inv("homonym-1"));
    homonym_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    homonym_opts.runner = RunnerKind::Cargo;
    let homonym =
        execute_plan(&homonym_plan, &env, &homonym_opts, &cancel).expect("execute homonym");
    assert_eq!(homonym.summary().status(), RunStatus::Passed);
    assert_eq!(homonym.summary().counts().selected, 1);
    assert_eq!(homonym.summary().counts().completed, 1);
    assert!(homonym.completion_receipt().is_some());

    // 5. Negative case (total filter with zero exit): filtering out the selected test while
    //    preserving exit code 0 marks the run Incomplete and prevents a completion receipt.
    let mut total_filter_opts = ExecutionOptions::new(fixture.root(), inv("total-filter-1"));
    total_filter_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    total_filter_opts.runner = RunnerKind::Cargo;
    total_filter_opts.extra_harness_args = vec!["--skip".to_owned(), "tests::alpha".to_owned()];
    let total_filter = execute_plan(&partial_plan, &env, &total_filter_opts, &cancel)
        .expect("execute total filter");
    assert_eq!(total_filter.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        total_filter.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Missing)
    );
    assert!(
        total_filter
            .summary()
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: lib_alpha.clone(),
                exit_code: Some(0),
            })
    );
    assert!(total_filter.completion_receipt().is_none());

    // 6. Negative case (partial filter with zero exit on full plan): drops `tests::alpha`, exits 0.
    let mut negative_opts = ExecutionOptions::new(fixture.root(), inv("negative-1"));
    negative_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    negative_opts.runner = RunnerKind::Cargo;
    negative_opts.extra_harness_args = vec!["--skip".to_owned(), "tests::alpha".to_owned()];
    let negative =
        execute_plan(&full_plan, &env, &negative_opts, &cancel).expect("execute negative");
    assert_eq!(negative.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        negative.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Missing)
    );
    assert!(
        negative
            .summary()
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: lib_alpha.clone(),
                exit_code: Some(0),
            })
    );
    assert!(negative.completion_receipt().is_none());
    assert!(negative.completion_rejection().is_some());

    // 7. Repeat control after negative cases to verify zero leaked state.
    let mut repeat_opts = ExecutionOptions::new(fixture.root(), inv("control-2"));
    repeat_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    repeat_opts.runner = RunnerKind::Cargo;
    let repeat = execute_plan(&full_plan, &env, &repeat_opts, &cancel).expect("repeat control");
    assert_eq!(repeat.summary().status(), RunStatus::Passed);
    assert!(repeat.summary().issues().is_empty());
    assert_eq!(repeat.summary().counts().completed, 7);
    assert!(repeat.completion_receipt().is_some());

    // Shard contract compatibility for JUnit consumers (#38).
    let shard_ids = full_plan.expected_shard_ids(false);
    assert_eq!(shard_ids.len(), 5);
    assert!(shard_ids.contains(&"fixture_pkg::lib::tests::smoke".to_owned()));
    assert!(shard_ids.contains(&"fixture_pkg::bin/fixture_pkg::tests::smoke".to_owned()));
    assert!(shard_ids.contains(&"fixture_pkg::test/it::smoke".to_owned()));

    // 8. Unconditional Nextest full + partial execution (with `--status-level=all` filtered-sibling
    //    SKIP lines), ReceiptStore persistence, and real post-persistence reconciliation.
    let shim_bin = compile_nextest_shim(fixture.root());
    let shim_probed = RunnerEnvironment::probe(&shim_bin, &policy(), &cancel);
    assert_eq!(shim_probed.nextest, RunnerAvailability::Available);

    let mut shim_full_opts = ExecutionOptions::new(fixture.root(), inv("nextest-shim-full-1"));
    shim_full_opts.cargo.clone_from(&shim_bin);
    shim_full_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    shim_full_opts.runner = RunnerKind::Nextest;
    let shim_full = execute_plan(&full_plan, &shim_probed, &shim_full_opts, &cancel)
        .expect("execute nextest full via shim");
    assert!(matches!(
        &shim_full.routing().phases()[0],
        Phase::Harness {
            runner: RunnerKind::Nextest,
            ..
        }
    ));
    assert!(matches!(
        &shim_full.routing().phases()[1],
        Phase::Doctest {
            runner: RunnerKind::Cargo,
            ..
        }
    ));
    assert_eq!(
        shim_full.summary().status(),
        RunStatus::Passed,
        "shim_full summary={:?} rejection={:?}",
        shim_full.summary(),
        shim_full.completion_rejection()
    );
    assert_eq!(shim_full.summary().counts().completed, 7);
    let shim_receipt = shim_full
        .completion_receipt()
        .expect("verified nextest completion receipt");
    store
        .publish(shim_receipt)
        .expect("publish nextest completion receipt");
    let loaded_nextest = ReceiptStore::new(&store_dir)
        .read(&inv("nextest-shim-full-1"))
        .expect("read persisted nextest receipt")
        .expect("persisted nextest receipt exists");
    assert_eq!(&loaded_nextest, shim_receipt);

    let lib_ct = lib.to_completion_target();
    let doc_ct = doc.to_completion_target();
    assert_eq!(
        loaded_nextest.targets()[&lib_ct].harness_kind(),
        Some(HarnessKind::Nextest)
    );
    assert_eq!(
        loaded_nextest.targets()[&doc_ct].harness_kind(),
        Some(HarnessKind::Libtest)
    );
    assert_eq!(
        loaded_nextest.targets()[&lib_ct].completed_cases(),
        &BTreeSet::from([
            TestCaseId {
                target: lib_ct.to_string(),
                name: "tests::alpha".to_owned(),
            },
            TestCaseId {
                target: lib_ct.to_string(),
                name: "tests::smoke".to_owned(),
            },
        ])
    );
    assert!(
        !CompletionProof::from_completion_receipt(&loaded_nextest, &lib, RunnerKind::Cargo)
            .is_verified(),
        "must reject relabeling a persisted Nextest receipt as Cargo"
    );

    let nextest_revalidated = reconcile_completion_receipt(
        &full_plan,
        shim_full.routing(),
        &loaded_nextest,
        ReconciliationPolicy::default(),
    );
    assert_eq!(nextest_revalidated.status(), RunStatus::Passed);
    assert!(nextest_revalidated.issues().is_empty());
    assert_eq!(nextest_revalidated.counts().completed, 7);

    // Relabeling the persisted Nextest receipt under Cargo routing must fail real reconciliation.
    let relabeled_nextest = reconcile_completion_receipt(
        &full_plan,
        control.routing(),
        &loaded_nextest,
        ReconciliationPolicy::default(),
    );
    assert_eq!(relabeled_nextest.status(), RunStatus::Incomplete);
    assert!(relabeled_nextest.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &lib
    )));

    // Nextest partial selection (`tests::alpha` only while `tests::smoke` emits a filtered-sibling
    // `SKIP` line under `--status-level=all`) reconciles cleanly before and after persistence.
    let mut shim_partial_opts =
        ExecutionOptions::new(fixture.root(), inv("nextest-shim-partial-1"));
    shim_partial_opts.cargo.clone_from(&shim_bin);
    shim_partial_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    shim_partial_opts.runner = RunnerKind::Nextest;
    let shim_partial = execute_plan(&partial_plan, &shim_probed, &shim_partial_opts, &cancel)
        .expect("execute nextest partial via shim");
    assert_eq!(shim_partial.summary().status(), RunStatus::Passed);
    assert!(shim_partial.summary().issues().is_empty());
    assert_eq!(shim_partial.summary().counts().selected, 1);
    assert_eq!(shim_partial.summary().counts().completed, 1);
    let partial_receipt = shim_partial
        .completion_receipt()
        .expect("verified nextest partial receipt");
    store
        .publish(partial_receipt)
        .expect("publish nextest partial receipt");
    let loaded_partial = ReceiptStore::new(&store_dir)
        .read(&inv("nextest-shim-partial-1"))
        .expect("read persisted nextest partial receipt")
        .expect("persisted nextest partial receipt exists");
    let partial_revalidated = reconcile_completion_receipt(
        &partial_plan,
        shim_partial.routing(),
        &loaded_partial,
        ReconciliationPolicy::default(),
    );
    assert_eq!(partial_revalidated.status(), RunStatus::Passed);
    assert!(partial_revalidated.issues().is_empty());
    assert_eq!(partial_revalidated.counts().completed, 1);

    // Negative case under `allow_ignored: true`: two selected active tests (`tests::alpha` and
    // `tests::smoke`) where an extra Nextest filter causes `PASS alpha` + `SKIP smoke`
    // (`1 test run: 1 passed, 0 failed, 1 skipped`). Must NEVER be accepted as `Ignored`/`Passed`
    // or produce a `CompletionReceipt`.
    let two_active_plan = SelectionSpec::all()
        .with_tests([lib_alpha.clone(), lib_smoke.clone()])
        .select(&catalog)
        .unwrap();
    assert!(two_active_plan.catalog_ignored().is_empty());
    let mut filtered_active_opts =
        ExecutionOptions::new(fixture.root(), inv("nextest-filtered-active-allow-ignored"));
    filtered_active_opts.cargo = shim_bin;
    filtered_active_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    filtered_active_opts.runner = RunnerKind::Nextest;
    filtered_active_opts.reconciliation_policy = ReconciliationPolicy {
        allow_ignored: true,
    };
    filtered_active_opts.extra_harness_args =
        vec!["-E".to_owned(), "test(=tests::alpha)".to_owned()];
    let filtered_active = execute_plan(
        &two_active_plan,
        &shim_probed,
        &filtered_active_opts,
        &cancel,
    )
    .expect("execute nextest with filtered active test under allow_ignored");
    assert_eq!(filtered_active.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        filtered_active.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Completed)
    );
    assert_eq!(
        filtered_active.summary().outcome_of(&lib_smoke),
        Some(NormalizedOutcome::Missing)
    );
    assert_eq!(filtered_active.summary().counts().ignored, 0);
    assert!(filtered_active.completion_receipt().is_none());
    assert!(filtered_active.completion_rejection().is_some());
    assert!(
        filtered_active
            .summary()
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: lib_smoke,
                exit_code: Some(0),
            })
    );

    // 9. Also exercise host `cargo-nextest` directly when installed in the environment.
    let probed = RunnerEnvironment::probe(cargo, &policy(), &cancel);
    if matches!(probed.nextest, RunnerAvailability::Available) {
        let mut nextest_opts = ExecutionOptions::new(fixture.root(), inv("nextest-full-1"));
        nextest_opts.target_dir = Some(fixture.target_dir().to_path_buf());
        nextest_opts.runner = RunnerKind::Nextest;
        let nextest =
            execute_plan(&full_plan, &probed, &nextest_opts, &cancel).expect("execute nextest");
        assert_eq!(nextest.summary().status(), RunStatus::Passed);
        assert_eq!(nextest.summary().counts().completed, 7);
        let nextest_receipt = nextest
            .completion_receipt()
            .expect("verified nextest completion receipt");
        store
            .publish(nextest_receipt)
            .expect("publish host nextest receipt");
        let loaded_host_nextest = ReceiptStore::new(&store_dir)
            .read(&inv("nextest-full-1"))
            .expect("read host nextest receipt")
            .expect("host nextest receipt exists");
        let host_revalidated = reconcile_completion_receipt(
            &full_plan,
            nextest.routing(),
            &loaded_host_nextest,
            ReconciliationPolicy::default(),
        );
        assert_eq!(host_revalidated.status(), RunStatus::Passed);
        assert!(host_revalidated.issues().is_empty());

        let mut nextest_partial_opts =
            ExecutionOptions::new(fixture.root(), inv("nextest-partial-1"));
        nextest_partial_opts.target_dir = Some(fixture.target_dir().to_path_buf());
        nextest_partial_opts.runner = RunnerKind::Nextest;
        let nextest_partial = execute_plan(&partial_plan, &probed, &nextest_partial_opts, &cancel)
            .expect("execute nextest partial");
        assert_eq!(nextest_partial.summary().status(), RunStatus::Passed);
        assert_eq!(nextest_partial.summary().counts().selected, 1);
        assert_eq!(nextest_partial.summary().counts().completed, 1);
        assert!(nextest_partial.completion_receipt().is_some());
    }
}

#[test]
fn regression_ignored_discovery_explicit_request_unexpected_skip_and_unavailable_runner() {
    let fixture = TempFixture::new("ignored-and-unavailable", true);
    let cancel = CancellationToken::new();
    let cargo = Path::new("cargo");
    let catalog = discover_catalog(
        fixture.root(),
        cargo,
        Some(fixture.target_dir()),
        &policy(),
        &cancel,
    )
    .expect("discover fixture with ignored test");

    let lib = TargetId::lib("fixture_pkg").unwrap();
    let alpha = TestId::new(lib.clone(), "tests::alpha").unwrap();
    let skipped = TestId::new(lib, "tests::skipped_unit").unwrap();
    assert!(
        catalog
            .get(&skipped)
            .expect("ignored test discovered")
            .ignored
    );

    // Default selection excludes `#[ignore]` tests.
    let default_plan = SelectionSpec::all().select(&catalog).unwrap();
    assert!(!default_plan.selected().contains(&skipped));
    assert!(default_plan.excluded().contains(&skipped));

    // Explicitly requesting both an active and an ignored test reconciles BOTH and marks
    // the run Incomplete when the ignored test is skipped.
    let explicit_both_plan = SelectionSpec::all()
        .with_tests([alpha.clone(), skipped.clone()])
        .select(&catalog)
        .unwrap();
    assert!(explicit_both_plan.selected().contains(&alpha));
    assert!(explicit_both_plan.selected().contains(&skipped));

    let mut opts = ExecutionOptions::new(fixture.root(), inv("skip-1"));
    opts.target_dir = Some(fixture.target_dir().to_path_buf());
    opts.runner = RunnerKind::Cargo;
    let skip_report = execute_plan(
        &explicit_both_plan,
        &RunnerEnvironment::both_available(),
        &opts,
        &cancel,
    )
    .expect("execute skip regression");
    assert_eq!(skip_report.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        skip_report.summary().outcome_of(&alpha),
        Some(NormalizedOutcome::Completed)
    );
    assert_eq!(
        skip_report.summary().outcome_of(&skipped),
        Some(NormalizedOutcome::Ignored)
    );
    assert!(
        skip_report
            .summary()
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip {
                id: skipped.clone(),
            })
    );
    assert!(skip_report.completion_receipt().is_none());

    // Nextest with explicit active (`alpha`) + ignored (`skipped_unit`) selection while sibling
    // `smoke` is filtered out: separates filtered-sibling `SKIP` from selected-ignored `SKIP`
    // and persists qualified Nextest `completed_cases` + `ignored_cases` when `allow_ignored` is set.
    let shim_bin = compile_nextest_shim(fixture.root());
    let mut nextest_skip_opts = ExecutionOptions::new(fixture.root(), inv("nextest-skip-1"));
    nextest_skip_opts.cargo.clone_from(&shim_bin);
    nextest_skip_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    nextest_skip_opts.runner = RunnerKind::Nextest;
    let nextest_skip_report = execute_plan(
        &explicit_both_plan,
        &RunnerEnvironment::both_available(),
        &nextest_skip_opts,
        &cancel,
    )
    .expect("execute nextest skip separation");
    assert_eq!(
        nextest_skip_report.summary().status(),
        RunStatus::Incomplete
    );
    assert_eq!(
        nextest_skip_report.summary().outcome_of(&alpha),
        Some(NormalizedOutcome::Completed)
    );
    assert_eq!(
        nextest_skip_report.summary().outcome_of(&skipped),
        Some(NormalizedOutcome::Ignored)
    );
    assert_eq!(
        nextest_skip_report.summary().issues(),
        std::slice::from_ref(&ReconciliationIssue::UnexpectedSkip {
            id: skipped.clone(),
        })
    );
    assert!(nextest_skip_report.completion_receipt().is_none());

    let mut nextest_allow_opts =
        ExecutionOptions::new(fixture.root(), inv("nextest-allow-ignored-1"));
    nextest_allow_opts.cargo = shim_bin;
    nextest_allow_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    nextest_allow_opts.runner = RunnerKind::Nextest;
    nextest_allow_opts.reconciliation_policy = ReconciliationPolicy {
        allow_ignored: true,
    };
    let nextest_allow_report = execute_plan(
        &explicit_both_plan,
        &RunnerEnvironment::both_available(),
        &nextest_allow_opts,
        &cancel,
    )
    .expect("execute nextest with allow_ignored");
    assert_eq!(nextest_allow_report.summary().status(), RunStatus::Passed);
    assert!(nextest_allow_report.summary().issues().is_empty());
    assert_eq!(nextest_allow_report.summary().counts().completed, 1);
    assert_eq!(nextest_allow_report.summary().counts().ignored, 1);
    let store = ReceiptStore::new(fixture.root().join("ignored-store"));
    let allow_receipt = nextest_allow_report
        .completion_receipt()
        .expect("verified nextest allow_ignored receipt");
    store
        .publish(allow_receipt)
        .expect("publish nextest allow_ignored receipt");
    let loaded_allow = store
        .read(&inv("nextest-allow-ignored-1"))
        .expect("read nextest allow_ignored receipt")
        .expect("persisted nextest allow_ignored receipt");
    let revalidated_allow = reconcile_completion_receipt(
        &explicit_both_plan,
        nextest_allow_report.routing(),
        &loaded_allow,
        ReconciliationPolicy {
            allow_ignored: true,
        },
    );
    assert_eq!(revalidated_allow.status(), RunStatus::Passed);
    assert_eq!(revalidated_allow.counts().completed, 1);
    assert_eq!(revalidated_allow.counts().ignored, 1);
    let revalidated_disallow = reconcile_completion_receipt(
        &explicit_both_plan,
        nextest_allow_report.routing(),
        &loaded_allow,
        ReconciliationPolicy {
            allow_ignored: false,
        },
    );
    assert_eq!(revalidated_disallow.status(), RunStatus::Incomplete);
    assert_eq!(
        revalidated_disallow.issues(),
        std::slice::from_ref(&ReconciliationIssue::UnexpectedSkip {
            id: skipped.clone(),
        })
    );

    // Post-persistence reconstruction against a catalog where `tests::skipped_unit` is active
    // (no longer marked `#[ignore]`) must reject the persisted `Ignored` outcome even when
    // `allow_ignored: true`.
    let mut rebuilt_active_builder = CatalogBuilder::default();
    rebuilt_active_builder.add(alpha).add(skipped.clone());
    if let Some(meta) = catalog.target_metadata(skipped.target()) {
        rebuilt_active_builder.register_target(meta.clone());
    }
    let rebuilt_active_plan = SelectionSpec::all()
        .select(&rebuilt_active_builder.build())
        .unwrap();
    assert!(rebuilt_active_plan.catalog_ignored().is_empty());
    let reconstructed_active_skip = reconcile_completion_receipt(
        &rebuilt_active_plan,
        nextest_allow_report.routing(),
        &loaded_allow,
        ReconciliationPolicy {
            allow_ignored: true,
        },
    );
    assert_eq!(reconstructed_active_skip.status(), RunStatus::Incomplete);
    assert!(
        reconstructed_active_skip
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip { id: skipped })
    );

    // Unavailable nextest runner is recorded explicitly without silently falling back to Cargo.
    let unavailable_env = RunnerEnvironment::cargo_only("cargo-nextest not installed");
    let mut unavail_opts = ExecutionOptions::new(fixture.root(), inv("unavail-1"));
    unavail_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    unavail_opts.runner = RunnerKind::Nextest;
    unavail_opts.reconciliation_policy = ReconciliationPolicy {
        allow_ignored: false,
    };
    let unavail_report = execute_plan(&default_plan, &unavailable_env, &unavail_opts, &cancel)
        .expect("execute unavailable runner regression");
    assert_eq!(unavail_report.summary().status(), RunStatus::Incomplete);
    assert!(unavail_report.completion_receipt().is_none());
    assert!(
        unavail_report
            .summary()
            .issues()
            .iter()
            .any(|issue| matches!(
                issue,
                ReconciliationIssue::UnavailableRunner {
                    runner: RunnerKind::Nextest,
                    ..
                }
            ))
    );
}
