// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use ruvek::check::suggestions::ScopedCargoRunner;
use ruvek::check::suggestions::{
    Selection, SourceSnapshot, SuggestionError, SuggestionOrigin, ValidationPolicy, apply_selected,
    apply_selected_with_runner, capture, parse_suggestions, preview,
};
use ruvek::check::tools::{CommandRunner, ToolOutput};

const UNUSED_MUT_SOURCE: &str = "\
pub fn compute() -> i32 {
    let mut counter = 41;
    counter + 1
}
";

#[cfg(any(target_os = "macos", target_os = "linux"))]
const EXPECTED_FIXED_SOURCE: &str = "\
pub fn compute() -> i32 {
    let counter = 41;
    counter + 1
}
";

struct DisposableFixture {
    root: PathBuf,
    target_dir: PathBuf,
    stage_parent: PathBuf,
}

impl DisposableFixture {
    fn new(lib_rs: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let base = loop {
            let candidate = temp.join(format!(
                "ruvek-suggest-it-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create fixture dir: {error}"),
            }
        };
        let root = base.join("crate");
        let target_dir = base.join("target");
        let stage_parent = base.join("stages");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(&stage_parent).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"unused_mut_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
        Self {
            root,
            target_dir,
            stage_parent,
        }
    }

    fn policy(&self) -> ValidationPolicy {
        ValidationPolicy::new()
            .with_origin(SuggestionOrigin::Rustc)
            .with_offline(true)
            .with_cargo_jobs(Some(1))
            .with_incremental(false)
            .with_target_dir(self.target_dir.clone())
            .with_stage_parent_dir(self.stage_parent.clone())
    }

    fn read_lib(&self) -> String {
        fs::read_to_string(self.root.join("src/lib.rs")).unwrap()
    }
}

impl Drop for DisposableFixture {
    fn drop(&mut self) {
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

struct InterruptingRunner {
    staged_dir: RefCell<Option<PathBuf>>,
}

impl CommandRunner for InterruptingRunner {
    fn run(&self, dir: &Path, _program: &str, _args: &[&str]) -> io::Result<ToolOutput> {
        *self.staged_dir.borrow_mut() = Some(dir.to_path_buf());
        Ok(ToolOutput {
            status: None,
            stdout: String::new(),
            stderr: "interrupted".to_owned(),
        })
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assert_clean_cargo_check(
    root: &Path,
    target_dir: &Path,
    policy: &ValidationPolicy,
    expected_target: &str,
    absent_rule: &str,
) {
    let runner = ScopedCargoRunner::from_policy(policy);
    let target_arg = target_dir.to_string_lossy().into_owned();
    let args = [
        "check",
        "--message-format=json",
        "--target-dir",
        target_arg.as_str(),
        "-j",
        "1",
        "--offline",
        "--lib",
    ];
    let output = runner.run(root, "cargo", &args).unwrap();
    assert_eq!(
        output.status,
        Some(0),
        "second cargo check must exit 0; stderr={}",
        output.stderr
    );

    let mut saw_build_finished_ok = false;
    let mut saw_target_artifact = false;
    for line in output.stdout.lines().filter(|line| !line.trim().is_empty()) {
        if line.contains("\"reason\":\"build-finished\"") && line.contains("\"success\":true") {
            saw_build_finished_ok = true;
        }
        if line.contains("\"reason\":\"compiler-artifact\"")
            && line.contains(&format!("\"name\":\"{expected_target}\""))
        {
            saw_target_artifact = true;
        }
        if line.contains("\"reason\":\"compiler-message\"") {
            assert!(
                !line.contains(&format!("\"code\":\"{absent_rule}\"")),
                "second cargo check still emitted `{absent_rule}`: {line}"
            );
            assert!(
                !line.contains("\"level\":\"error\"") && !line.contains("\"level\":\"warning\""),
                "second cargo check emitted unexpected diagnostic: {line}"
            );
        }
    }
    assert!(
        saw_build_finished_ok,
        "second cargo check did not emit build-finished success=true: {}",
        output.stdout
    );
    assert!(
        saw_target_artifact,
        "second cargo check did not emit compiler-artifact for `{expected_target}`: {}",
        output.stdout
    );
}

#[test]
fn control_captures_real_unused_mut_previews_validates_and_removes_diagnostic() {
    let fixture = DisposableFixture::new(UNUSED_MUT_SOURCE);
    let policy = fixture.policy();

    let catalog = capture(&fixture.root, &policy).unwrap();
    assert!(
        catalog.rejected().is_empty(),
        "unexpected rejected suggestions: {:?}",
        catalog.rejected()
    );
    assert_eq!(
        catalog.candidates().len(),
        1,
        "expected exactly one unused_mut candidate, got {:?}",
        catalog.candidates()
    );
    let candidate = &catalog.candidates()[0];
    assert_eq!(candidate.rule(), "unused_mut");
    assert_eq!(candidate.source().path(), Path::new("src/lib.rs"));
    assert_eq!(candidate.source().byte_len(), UNUSED_MUT_SOURCE.len());

    let diff_preview = preview(&fixture.root, candidate).unwrap();
    assert!(diff_preview.diff().contains("--- a/src/lib.rs"));
    assert!(diff_preview.diff().contains("-    let mut counter = 41;"));
    assert!(diff_preview.diff().contains("+    let counter = 41;"));
    assert_eq!(
        fixture.read_lib(),
        UNUSED_MUT_SOURCE,
        "preview must not modify source on disk"
    );

    let result = apply_selected(
        &fixture.root,
        &catalog,
        &Selection::exact(candidate.id().clone()),
        &policy,
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let outcome = result.unwrap();
        assert_eq!(outcome.path(), Path::new("src/lib.rs"));
        assert_eq!(fixture.read_lib(), EXPECTED_FIXED_SOURCE);
        assert_eq!(
            outcome.applied_sha256_hex(),
            diff_preview.proposed_sha256_hex()
        );

        // Second real cargo check must exit 0, compile the target, and emit no unused_mut diagnostic.
        assert_clean_cargo_check(
            &fixture.root,
            &fixture.target_dir,
            &policy,
            "unused_mut_fixture",
            "unused_mut",
        );
        let second_catalog = capture(&fixture.root, &policy).unwrap();
        assert!(
            second_catalog.candidates().is_empty(),
            "second check should have no unused_mut suggestion: {:?}",
            second_catalog.candidates()
        );
        assert!(second_catalog.rejected().is_empty());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        assert!(matches!(result.unwrap_err(), SuggestionError::Io { .. }));
        assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);
    }
}

#[test]
fn negative_cases_refuse_edits_preserve_source_and_post_failure_control_passes() {
    let fixture = DisposableFixture::new(UNUSED_MUT_SOURCE);
    let policy = fixture.policy();

    let snapshot = SourceSnapshot::capture(&fixture.root).unwrap();

    // 1. Overlapping ranges refuse edit and preserve source.
    let mut_start = UNUSED_MUT_SOURCE.find("mut ").unwrap();
    let overlap_json = format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"overlap","spans":[],"children":[{{"level":"help","message":"overlap","spans":[{{"file_name":"src/lib.rs","byte_start":{},"byte_end":{},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}},{{"file_name":"src/lib.rs","byte_start":{},"byte_end":{},"line_start":2,"line_end":2,"column_start":11,"column_end":15,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
        mut_start,
        mut_start + 4,
        mut_start + 2,
        mut_start + 6
    );
    let overlap_catalog = parse_suggestions(&fixture.root, &snapshot, &overlap_json).unwrap();
    assert!(overlap_catalog.candidates().is_empty());
    assert!(matches!(
        overlap_catalog.rejected()[0].reason(),
        SuggestionError::ConflictingRanges { .. }
    ));
    assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);

    // 2. Ambiguous alternatives refuse edit and preserve source.
    let ambiguous_json = format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"ambiguous","spans":[],"children":[{{"level":"help","message":"alt 1","spans":[{{"file_name":"src/lib.rs","byte_start":{},"byte_end":{},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}},{{"level":"help","message":"alt 2","spans":[{{"file_name":"src/lib.rs","byte_start":{},"byte_end":{},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"/* keep */ ","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
        mut_start,
        mut_start + 4,
        mut_start,
        mut_start + 4
    );
    let ambiguous_catalog = parse_suggestions(&fixture.root, &snapshot, &ambiguous_json).unwrap();
    assert!(ambiguous_catalog.candidates().is_empty());
    assert!(matches!(
        ambiguous_catalog.rejected()[0].reason(),
        SuggestionError::AmbiguousSuggestion { .. }
    ));
    assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);

    // 3. Changed input bytes refuse edit and preserve modified source.
    let captured = capture(&fixture.root, &policy).unwrap();
    let id = captured.candidates()[0].id().clone();
    let changed_source = UNUSED_MUT_SOURCE.replace("41", "99");
    fs::write(fixture.root.join("src/lib.rs"), &changed_source).unwrap();
    let changed_err =
        apply_selected(&fixture.root, &captured, &Selection::exact(id), &policy).unwrap_err();
    assert!(matches!(changed_err, SuggestionError::SourceChanged { .. }));
    assert_eq!(fixture.read_lib(), changed_source);

    // 4. Repeat full real control after failures to verify zero leaked state.
    fs::write(fixture.root.join("src/lib.rs"), UNUSED_MUT_SOURCE).unwrap();
    let control_catalog = capture(&fixture.root, &policy).unwrap();
    assert_eq!(control_catalog.candidates().len(), 1);
    let control_id = control_catalog.candidates()[0].id().clone();
    let control_result = apply_selected(
        &fixture.root,
        &control_catalog,
        &Selection::exact(control_id),
        &policy,
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        control_result.unwrap();
        assert_eq!(fixture.read_lib(), EXPECTED_FIXED_SOURCE);
        assert_clean_cargo_check(
            &fixture.root,
            &fixture.target_dir,
            &policy,
            "unused_mut_fixture",
            "unused_mut",
        );
        let post_check = capture(&fixture.root, &policy).unwrap();
        assert!(post_check.candidates().is_empty());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        assert!(matches!(
            control_result.unwrap_err(),
            SuggestionError::Io { .. }
        ));
        assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);
    }
}

#[test]
fn regression_interrupt_validation_and_retry_after_apply_preserves_exact_bytes() {
    let fixture = DisposableFixture::new(UNUSED_MUT_SOURCE);
    let policy = fixture.policy();

    let catalog = capture(&fixture.root, &policy).unwrap();
    assert_eq!(catalog.candidates().len(), 1);
    let id = catalog.candidates()[0].id().clone();

    // 1. Interrupt staged validation before atomic swap.
    let runner = InterruptingRunner {
        staged_dir: RefCell::new(None),
    };
    let interrupted = apply_selected_with_runner(
        &fixture.root,
        &catalog,
        &Selection::exact(id.clone()),
        &policy,
        &runner,
    )
    .unwrap_err();
    assert!(matches!(
        interrupted,
        SuggestionError::ValidationInterrupted { .. }
    ));
    assert_eq!(
        fixture.read_lib(),
        UNUSED_MUT_SOURCE,
        "interrupted validation must preserve original source bytes"
    );
    let staged_path = runner.staged_dir.borrow().clone().unwrap();
    assert!(
        !staged_path.exists(),
        "disposable staging directory must be removed after interruption"
    );

    // 2. Apply cleanly with real Cargo validation (or refuse on platforms without atomic exchange).
    let apply_result = apply_selected(
        &fixture.root,
        &catalog,
        &Selection::exact(id.clone()),
        &policy,
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let outcome = apply_result.unwrap();
        let bytes_after_first_apply = fs::read(fixture.root.join("src/lib.rs")).unwrap();
        assert_eq!(
            String::from_utf8(bytes_after_first_apply.clone()).unwrap(),
            EXPECTED_FIXED_SOURCE
        );
        assert_eq!(outcome.path(), Path::new("src/lib.rs"));

        // 3. Retry applying the same selection after the edit is already on disk.
        let retry_err =
            apply_selected(&fixture.root, &catalog, &Selection::exact(id), &policy).unwrap_err();
        assert!(matches!(retry_err, SuggestionError::AlreadyApplied { .. }));
        let bytes_after_retry = fs::read(fixture.root.join("src/lib.rs")).unwrap();
        assert_eq!(
            bytes_after_retry, bytes_after_first_apply,
            "retry after apply must preserve exact bytes with no duplicate replacement"
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        assert!(matches!(
            apply_result.unwrap_err(),
            SuggestionError::Io { .. }
        ));
        assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);
    }
}

#[test]
fn refuses_when_lib_path_switches_to_another_file_in_same_package_and_recovers() {
    let fixture = DisposableFixture::new(UNUSED_MUT_SOURCE);
    let policy = fixture.policy();

    let catalog = capture(&fixture.root, &policy).unwrap();
    assert_eq!(catalog.candidates().len(), 1);
    let candidate = &catalog.candidates()[0];
    let id = candidate.id().clone();
    let diff_preview = preview(&fixture.root, candidate).unwrap();

    // Redirect `[lib] path` in Cargo.toml to `src/other.rs` within the same package while
    // keeping `src/lib.rs` byte-identical; real Cargo validation must refuse because
    // `target.src_path` changed from `src/lib.rs` to `src/other.rs`.
    fs::write(
        fixture.root.join("src/other.rs"),
        "pub fn compute() -> i32 {\n    42\n}\n",
    )
    .unwrap();
    fs::write(
        fixture.root.join("Cargo.toml"),
        "[package]\nname = \"unused_mut_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\npath = \"src/other.rs\"\n",
    )
    .unwrap();

    let switched_err = apply_selected(
        &fixture.root,
        &catalog,
        &Selection::exact(id.clone()),
        &policy,
    )
    .unwrap_err();
    assert!(
        matches!(switched_err, SuggestionError::ValidationFailed { .. }),
        "expected ValidationFailed when lib.path changed, got {switched_err:?}"
    );
    assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);

    // Restore `[lib] path = "src/lib.rs"` and verify recovery control passes cleanly.
    fs::write(
        fixture.root.join("Cargo.toml"),
        "[package]\nname = \"unused_mut_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\npath = \"src/lib.rs\"\n",
    )
    .unwrap();
    let recovered = apply_selected(&fixture.root, &catalog, &Selection::exact(id), &policy);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let outcome = recovered.unwrap();
        assert_eq!(fixture.read_lib(), EXPECTED_FIXED_SOURCE);
        assert_eq!(
            outcome.applied_sha256_hex(),
            diff_preview.proposed_sha256_hex()
        );
        assert_clean_cargo_check(
            &fixture.root,
            &fixture.target_dir,
            &policy,
            "unused_mut_fixture",
            "unused_mut",
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = diff_preview;
        assert!(matches!(recovered.unwrap_err(), SuggestionError::Io { .. }));
        assert_eq!(fixture.read_lib(), UNUSED_MUT_SOURCE);
    }
}
