// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    Selection, SourceSnapshot, SuggestionError, SuggestionId, SuggestionOrigin, ValidationPolicy,
    apply, apply_selected_with_runner, capture_with_runner, parse_suggestions, preview, sha256,
};
use crate::check::tools::{CommandRunner, ToolOutput};

struct TempCrate {
    root: PathBuf,
}

impl TempCrate {
    fn new(lib_rs: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let candidate = base.join(format!(
                "ruvek-suggest-unit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create temp dir: {error}"),
            }
        };
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn snapshot(&self) -> SourceSnapshot {
        SourceSnapshot::capture(self.path()).unwrap()
    }

    fn read_lib(&self) -> String {
        fs::read_to_string(self.root.join("src/lib.rs")).unwrap()
    }
}

impl Drop for TempCrate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ClosureRunner<F> {
    func: F,
}

fn runner<F>(func: F) -> ClosureRunner<F>
where
    F: Fn(&Path, &str, &[&str]) -> io::Result<ToolOutput>,
{
    ClosureRunner { func }
}

impl<F> CommandRunner for ClosureRunner<F>
where
    F: Fn(&Path, &str, &[&str]) -> io::Result<ToolOutput>,
{
    fn run(&self, dir: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput> {
        (self.func)(dir, program, args)
    }
}

fn build_finished_ok() -> ToolOutput {
    ToolOutput {
        status: Some(0),
        stdout: "{\"reason\":\"build-finished\",\"success\":true}\n".to_owned(),
        stderr: String::new(),
    }
}

fn json_path_for(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let unverbatim = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    unverbatim.replace('\\', "/")
}

fn package_id_for(dir: &Path, spec: &str) -> String {
    let raw = dir.to_string_lossy();
    let unverbatim = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut encoded = String::with_capacity(unverbatim.len() + 16);
    for ch in unverbatim.chars() {
        match ch {
            '\\' => encoded.push('/'),
            ' ' => encoded.push_str("%20"),
            '%' => encoded.push_str("%25"),
            '#' => encoded.push_str("%23"),
            other => encoded.push(other),
        }
    }
    let prefix = if encoded.starts_with('/') {
        "path+file://"
    } else {
        "path+file:///"
    };
    format!("{prefix}{encoded}#{spec}")
}

fn staged_artifact_ok(stage_dir: &Path) -> ToolOutput {
    let pkg_id = package_id_for(stage_dir, "sample@0.1.0");
    let src_path = json_path_for(&stage_dir.join("src/lib.rs"));
    ToolOutput {
        status: Some(0),
        stdout: format!(
            "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{src_path}\"}}}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
        ),
        stderr: String::new(),
    }
}

fn line_col(source: &str, byte_offset: usize) -> (usize, usize) {
    let clamped = byte_offset.min(source.len());
    let prefix = &source[..clamped];
    let line = prefix.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |pos| pos + 1);
    let col = source[line_start..clamped].chars().count() + 1;
    (line, col)
}

fn single_span_diagnostic(
    rule: &str,
    file_name: &str,
    byte_start: usize,
    byte_end: usize,
    replacement: &str,
    applicability: &str,
) -> String {
    format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"{rule}","explanation":null}},"level":"warning","message":"diagnostic message","spans":[{{"file_name":"{file_name}","byte_start":{byte_start},"byte_end":{byte_end},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"apply fix","spans":[{{"file_name":"{file_name}","byte_start":{byte_start},"byte_end":{byte_end},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"{replacement}","suggestion_applicability":"{applicability}"}}]}}]}}}}"#
    )
}

fn targeted_diagnostic_for_source(
    root: &Path,
    source: &str,
    rule: &str,
    file_name: &str,
    span: (usize, usize),
    replacement: &str,
    applicability: &str,
) -> String {
    let (byte_start, byte_end) = span;
    let (ls, cs) = line_col(source, byte_start);
    let (le, ce) = line_col(source, byte_end);
    let pkg_id = package_id_for(root, "sample@0.1.0");
    let src_path = json_path_for(&root.join(file_name));
    format!(
        r#"{{"reason":"compiler-message","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"message":{{"code":{{"code":"{rule}","explanation":null}},"level":"warning","message":"diagnostic message","spans":[{{"file_name":"{file_name}","byte_start":{byte_start},"byte_end":{byte_end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"apply fix","spans":[{{"file_name":"{file_name}","byte_start":{byte_start},"byte_end":{byte_end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":"{replacement}","suggestion_applicability":"{applicability}"}}]}}]}}}}"#
    )
}

fn diagnostic_for_source(
    source: &str,
    rule: &str,
    file_name: &str,
    byte_start: usize,
    byte_end: usize,
    replacement: &str,
    applicability: &str,
) -> String {
    let (ls, cs) = line_col(source, byte_start);
    let (le, ce) = line_col(source, byte_end);
    format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"{rule}","explanation":null}},"level":"warning","message":"diagnostic message","spans":[{{"file_name":"{file_name}","byte_start":{byte_start},"byte_end":{byte_end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"apply fix","spans":[{{"file_name":"{file_name}","byte_start":{byte_start},"byte_end":{byte_end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":"{replacement}","suggestion_applicability":"{applicability}"}}]}}]}}}}"#
    )
}

#[test]
fn parses_and_deduplicates_multi_span_machine_applicable_suggestion() {
    let source = "pub fn answer() -> u32 {\n    return 1;\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let ret_start = source.find("return 1").unwrap();
    let ret_end = ret_start + "return 1".len();
    let semi_end = ret_end + 1;

    let line = format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"clippy::needless_return","explanation":null}},"level":"warning","message":"unneeded `return` statement","spans":[{{"file_name":"src/lib.rs","byte_start":{ret_start},"byte_end":{ret_end},"line_start":2,"line_end":2,"column_start":5,"column_end":13,"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"remove `return`","spans":[{{"file_name":"src/lib.rs","byte_start":{ret_start},"byte_end":{ret_end},"line_start":2,"line_end":2,"column_start":5,"column_end":13,"is_primary":true,"suggested_replacement":"1","suggestion_applicability":"MachineApplicable"}},{{"file_name":"src/lib.rs","byte_start":{ret_end},"byte_end":{semi_end},"line_start":2,"line_end":2,"column_start":13,"column_end":14,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#
    );
    // Emit twice (simulating lib + test targets).
    let stream = format!("{line}\n{line}\n{{\"reason\":\"build-finished\",\"success\":true}}\n");

    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    assert!(catalog.rejected().is_empty());
    assert_eq!(catalog.candidates().len(), 1);
    let candidate = &catalog.candidates()[0];
    assert_eq!(candidate.origin(), SuggestionOrigin::Clippy);
    assert_eq!(candidate.rule(), "clippy::needless_return");
    assert_eq!(candidate.replacements().len(), 2);

    let diff_preview = preview(project.path(), candidate).unwrap();
    assert!(diff_preview.diff().contains("--- a/src/lib.rs"));
    assert!(diff_preview.diff().contains("-    return 1;"));
    assert!(diff_preview.diff().contains("+    1"));
    assert_eq!(project.read_lib(), source);
}

#[test]
fn rejects_non_machine_applicable_suggestions() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();

    for applicability in ["MaybeIncorrect", "HasPlaceholders", "Unspecified"] {
        let stream =
            single_span_diagnostic("unused_mut", "src/lib.rs", start, end, "", applicability);
        let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
        assert!(catalog.candidates().is_empty(), "{applicability}");
        assert_eq!(catalog.rejected().len(), 1);
        assert!(matches!(
            catalog.rejected()[0].reason(),
            SuggestionError::NotMachineApplicable { .. }
        ));
    }
    assert_eq!(project.read_lib(), source);
}

#[test]
fn rejects_ambiguous_alternatives_and_preserves_source() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();

    let stream = format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"variable does not need to be mutable","spans":[],"children":[{{"level":"help","message":"option A","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}},{{"level":"help","message":"option B","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"/* keep */ ","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#
    );

    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    assert!(catalog.candidates().is_empty());
    assert_eq!(catalog.rejected().len(), 1);
    assert!(matches!(
        catalog.rejected()[0].reason(),
        SuggestionError::AmbiguousSuggestion { .. }
    ));
    assert_eq!(project.read_lib(), source);
}

#[test]
fn rejects_overlapping_and_invalid_byte_ranges() {
    let source = "pub fn demo() -> &'static str {\n    let mut é = \"ok\";\n    é\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();

    // Overlapping byte ranges
    let overlap_stream = format!(
        r#"{{"reason":"compiler-message","message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"overlap","spans":[],"children":[{{"level":"help","message":"overlap","spans":[{{"file_name":"src/lib.rs","byte_start":{},"byte_end":{},"line_start":2,"line_end":2,"column_start":9,"column_end":13,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}},{{"file_name":"src/lib.rs","byte_start":{},"byte_end":{},"line_start":2,"line_end":2,"column_start":11,"column_end":15,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
        start,
        start + 4,
        start + 2,
        start + 5
    );
    let catalog = parse_suggestions(project.path(), &snap, &overlap_stream).unwrap();
    assert!(catalog.candidates().is_empty());
    assert!(matches!(
        catalog.rejected()[0].reason(),
        SuggestionError::ConflictingRanges { .. }
    ));

    // Non-UTF-8 char boundary inside 'é'
    let e_pos = source.find('é').unwrap();
    let utf8_stream = single_span_diagnostic(
        "unused_mut",
        "src/lib.rs",
        e_pos + 1,
        e_pos + 2,
        "e",
        "MachineApplicable",
    );
    let catalog = parse_suggestions(project.path(), &snap, &utf8_stream).unwrap();
    assert!(catalog.candidates().is_empty());
    assert!(matches!(
        catalog.rejected()[0].reason(),
        SuggestionError::ConflictingRanges { .. }
    ));

    // Out-of-bounds range
    let oob_stream = single_span_diagnostic(
        "unused_mut",
        "src/lib.rs",
        0,
        source.len() + 10,
        "",
        "MachineApplicable",
    );
    let catalog = parse_suggestions(project.path(), &snap, &oob_stream).unwrap();
    assert!(catalog.candidates().is_empty());
    assert!(matches!(
        catalog.rejected()[0].reason(),
        SuggestionError::ConflictingRanges { .. }
    ));
    assert_eq!(project.read_lib(), source);
}

#[test]
fn excludes_config_and_non_rust_repairs() {
    let source = "pub fn clean() {}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    fs::write(project.path().join("ruvek.toml"), "preset = \"strict\"\n").unwrap();

    for config_path in ["Cargo.toml", "ruvek.toml"] {
        let stream =
            single_span_diagnostic("config_lint", config_path, 0, 5, "", "MachineApplicable");
        let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
        assert!(catalog.candidates().is_empty(), "{config_path}");
        assert!(matches!(
            catalog.rejected()[0].reason(),
            SuggestionError::UnsupportedConfigRepair { .. }
        ));
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_parent_escape() {
    use std::os::unix::fs::symlink;

    let project = TempCrate::new("pub fn clean() {}\n");
    let snap = project.snapshot();
    let outside = TempCrate::new("pub fn outside() {}\n");
    symlink(
        outside.path().join("src/lib.rs"),
        project.path().join("src/link.rs"),
    )
    .unwrap();

    for bad_path in ["src/link.rs", "../outside.rs"] {
        let stream = single_span_diagnostic("unused_mut", bad_path, 0, 3, "", "MachineApplicable");
        let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
        assert!(catalog.candidates().is_empty(), "{bad_path}");
        assert!(matches!(
            catalog.rejected()[0].reason(),
            SuggestionError::UnauthorizedSource { .. }
        ));
    }
}

#[test]
fn refuses_changed_source_before_preview_and_during_validation_toctou() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let stream = targeted_diagnostic_for_source(
        project.path(),
        source,
        "unused_mut",
        "src/lib.rs",
        (start, end),
        "",
        "MachineApplicable",
    );

    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    let candidate = &catalog.candidates()[0];

    // TOCTOU: mutate live source while staged validation is running.
    let live_path = project.path().join("src/lib.rs");
    let mutated = "pub fn demo() -> i32 {\n    let mut x = 2;\n    x\n}\n";
    let runner = runner(|dir, _program, _args| {
        fs::write(&live_path, mutated).unwrap();
        Ok(staged_artifact_ok(dir))
    });
    let error = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(candidate.id().clone()),
        &ValidationPolicy::new(),
        &runner,
    )
    .unwrap_err();
    let (changed_path, exp_hex, act_hex) = assert_source_changed_digests(&error);
    assert_eq!(changed_path, Path::new("src/lib.rs"));
    assert_eq!(exp_hex, sha256::to_hex(&sha256::digest(source.as_bytes())));
    assert_eq!(act_hex, sha256::to_hex(&sha256::digest(mutated.as_bytes())));
    assert_eq!(project.read_lib(), mutated);

    // Subsequent preview also sees SourceChanged with pure 64-char hex digests.
    let preview_err = preview(project.path(), candidate).unwrap_err();
    assert_source_changed_digests(&preview_err);

    // Preview on already-applied bytes returns AlreadyApplied with a pure 64-char hex digest.
    let applied_text = "pub fn demo() -> i32 {\n    let x = 1;\n    x\n}\n";
    fs::write(&live_path, applied_text).unwrap();
    let preview_applied_err = preview(project.path(), candidate).unwrap_err();
    let (applied_path, applied_hex) = assert_already_applied_digest(&preview_applied_err);
    assert_eq!(applied_path, Path::new("src/lib.rs"));
    assert_eq!(
        applied_hex,
        sha256::to_hex(&sha256::digest(applied_text.as_bytes()))
    );
    fs::write(&live_path, mutated).unwrap();
}

#[test]
fn refuses_when_validation_is_interrupted_and_cleans_up_staging() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let stream = targeted_diagnostic_for_source(
        project.path(),
        source,
        "unused_mut",
        "src/lib.rs",
        (start, end),
        "",
        "MachineApplicable",
    );
    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    let id = catalog.candidates()[0].id().clone();

    let seen_stage_dir = RefCell::new(None);
    let interrupting_runner = runner(|dir, _program, _args| {
        *seen_stage_dir.borrow_mut() = Some(dir.to_path_buf());
        assert!(dir.exists());
        Ok(ToolOutput {
            status: None,
            stdout: String::new(),
            stderr: "killed".to_owned(),
        })
    });

    let err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &interrupting_runner,
    )
    .unwrap_err();
    assert!(matches!(err, SuggestionError::ValidationInterrupted { .. }));
    assert_eq!(project.read_lib(), source);
    let stage_path = seen_stage_dir.borrow().clone().unwrap();
    assert!(!stage_path.exists(), "staging directory must be cleaned up");

    // Clean retry succeeds on platforms with verified atomic exchange; fails closed on others.
    let ok_runner = runner(|dir, _program, _args| Ok(staged_artifact_ok(dir)));
    let result = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &ok_runner,
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let outcome = result.unwrap();
        let expected_after = "pub fn demo() -> i32 {\n    let x = 1;\n    x\n}\n";
        assert_eq!(project.read_lib(), expected_after);
        assert_eq!(outcome.path(), Path::new("src/lib.rs"));

        let retry_err = apply_selected_with_runner(
            project.path(),
            &catalog,
            &Selection::exact(id),
            &ValidationPolicy::new(),
            &ok_runner,
        )
        .unwrap_err();
        assert!(matches!(retry_err, SuggestionError::AlreadyApplied { .. }));
        assert_eq!(project.read_lib(), expected_after);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        assert!(matches!(result.unwrap_err(), SuggestionError::Io { .. }));
        assert_eq!(project.read_lib(), source);
    }
}

#[test]
fn refuses_when_originating_rule_still_fires_and_unknown_selection() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let stream = targeted_diagnostic_for_source(
        project.path(),
        source,
        "unused_mut",
        "src/lib.rs",
        (start, end),
        "",
        "MachineApplicable",
    );
    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    let id = catalog.candidates()[0].id().clone();

    let missing_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(SuggestionId("sugg-0000000000000000".to_owned())),
        &ValidationPolicy::new(),
        &runner(|_, _, _| Ok(build_finished_ok())),
    )
    .unwrap_err();
    assert!(matches!(
        missing_err,
        SuggestionError::SelectionNotFound { .. }
    ));

    let still_firing_stdout = format!(
        "{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
        single_span_diagnostic(
            "unused_mut",
            "src/lib.rs",
            start,
            start,
            "",
            "MachineApplicable"
        )
    );
    let err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id),
        &ValidationPolicy::new(),
        &runner(|_, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: still_firing_stdout.clone(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(err, SuggestionError::ValidationFailed { .. }));
    assert_eq!(project.read_lib(), source);
}

#[test]
fn capture_binds_to_pre_cargo_snapshot_and_rejects_mid_cargo_edit() {
    let original = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(original);
    let start = original.find("mut ").unwrap();
    let end = start + "mut ".len();
    let stream = format!(
        "{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
        single_span_diagnostic(
            "unused_mut",
            "src/lib.rs",
            start,
            end,
            "",
            "MachineApplicable"
        )
    );

    // Negative case: file changes while Cargo is running -> rejected as SourceChanged.
    let live_path = project.path().join("src/lib.rs");
    let mutated = "pub fn demo() -> i32 {\n    let mut x = 99999;\n    x\n}\n";
    let mutating_runner = runner(|_, _, _| {
        fs::write(&live_path, mutated).unwrap();
        Ok(ToolOutput {
            status: Some(0),
            stdout: stream.clone(),
            stderr: String::new(),
        })
    });
    let catalog =
        capture_with_runner(project.path(), &ValidationPolicy::new(), &mutating_runner).unwrap();
    assert!(catalog.candidates().is_empty());
    assert_eq!(catalog.rejected().len(), 1);
    assert!(matches!(
        catalog.rejected()[0].reason(),
        SuggestionError::SourceChanged { .. }
    ));

    // Inverse control: restore original bytes and run without concurrent edit -> accepted.
    fs::write(&live_path, original).unwrap();
    let stable_runner = runner(|_, _, _| {
        Ok(ToolOutput {
            status: Some(0),
            stdout: stream.clone(),
            stderr: String::new(),
        })
    });
    let clean_catalog =
        capture_with_runner(project.path(), &ValidationPolicy::new(), &stable_runner).unwrap();
    assert!(clean_catalog.rejected().is_empty());
    assert_eq!(clean_catalog.candidates().len(), 1);
    assert_eq!(
        clean_catalog.candidates()[0].source().sha256_hex(),
        sha256::to_hex(&sha256::digest(original.as_bytes()))
    );
}

#[test]
fn rejects_clippy_downgrade_to_check_and_requires_originating_target_artifact() {
    let source = "pub fn answer() -> u32 {\n    return 1;\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let ret_start = source.find("return 1").unwrap();
    let ret_end = ret_start + "return 1".len();
    let semi_end = ret_end + 1;

    let orig_src_path = json_path_for(&project.path().join("src/lib.rs"));
    let stream = format!(
        r#"{{"reason":"compiler-message","target":{{"name":"sample","kind":["lib"],"src_path":"{orig_src_path}"}},"message":{{"code":{{"code":"clippy::needless_return","explanation":null}},"level":"warning","message":"unneeded `return` statement","spans":[{{"file_name":"src/lib.rs","byte_start":{ret_start},"byte_end":{ret_end},"line_start":2,"line_end":2,"column_start":5,"column_end":13,"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"remove `return`","spans":[{{"file_name":"src/lib.rs","byte_start":{ret_start},"byte_end":{ret_end},"line_start":2,"line_end":2,"column_start":5,"column_end":13,"is_primary":true,"suggested_replacement":"1","suggestion_applicability":"MachineApplicable"}},{{"file_name":"src/lib.rs","byte_start":{ret_end},"byte_end":{semi_end},"line_start":2,"line_end":2,"column_start":13,"column_end":14,"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#
    );
    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    let candidate = &catalog.candidates()[0];
    assert_eq!(candidate.origin(), SuggestionOrigin::Clippy);
    assert_eq!(candidate.target().unwrap().name(), "sample");
    let id = candidate.id().clone();

    // Negative 1: policy attempting to substitute `cargo check` for a Clippy suggestion must fail
    // closed without invoking Cargo.
    let called = RefCell::new(false);
    let spy_runner = runner(|_, _, _| {
        *called.borrow_mut() = true;
        Ok(build_finished_ok())
    });
    let downgrade_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new().with_origin(SuggestionOrigin::Rustc),
        &spy_runner,
    )
    .unwrap_err();
    assert!(matches!(
        downgrade_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert!(
        !*called.borrow(),
        "runner must not be invoked on origin mismatch"
    );
    assert_eq!(project.read_lib(), source);

    // Negative 2: validation finishing without compiling originating target `sample (lib)` fails.
    let missing_target_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|_, _, _| Ok(build_finished_ok())),
    )
    .unwrap_err();
    assert!(matches!(
        missing_target_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert_eq!(project.read_lib(), source);

    // Inverse control: validation runs `cargo clippy ... --lib` and emits originating artifact.
    let observed_args = RefCell::new(Vec::<String>::new());
    let valid_runner = runner(|stage_dir, program, args| {
        assert_eq!(program, "cargo");
        *observed_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
        Ok(staged_artifact_ok(stage_dir))
    });
    let result = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id),
        &ValidationPolicy::new(),
        &valid_runner,
    );
    let args = observed_args.borrow();
    assert_eq!(args.first().map(String::as_str), Some("clippy"));
    assert!(args.iter().any(|arg| arg == "--lib"), "args={args:?}");
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let outcome = result.unwrap();
        assert_eq!(outcome.path(), Path::new("src/lib.rs"));
        assert_eq!(project.read_lib(), "pub fn answer() -> u32 {\n    1\n}\n");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        assert!(matches!(result.unwrap_err(), SuggestionError::Io { .. }));
        assert_eq!(project.read_lib(), source);
    }
}

fn assert_sha256_hex_digest(value: &str) {
    assert_eq!(
        value.len(),
        64,
        "SHA-256 field must be a 64-char hex digest, got `{value}`"
    );
    assert!(
        value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "SHA-256 field must contain lowercase hex digits only, got `{value}`"
    );
}

fn assert_source_changed_digests(err: &SuggestionError) -> (&Path, &str, &str) {
    match err {
        SuggestionError::SourceChanged {
            path,
            expected_sha256,
            actual_sha256,
        } => {
            assert_sha256_hex_digest(expected_sha256);
            assert_sha256_hex_digest(actual_sha256);
            (
                path.as_path(),
                expected_sha256.as_str(),
                actual_sha256.as_str(),
            )
        }
        other => panic!("expected SourceChanged with pure hex digests, got {other:?}"),
    }
}

fn assert_already_applied_digest(err: &SuggestionError) -> (&Path, &str) {
    match err {
        SuggestionError::AlreadyApplied { path, sha256 } => {
            assert_sha256_hex_digest(sha256);
            (path.as_path(), sha256.as_str())
        }
        other => panic!("expected AlreadyApplied with pure hex digest, got {other:?}"),
    }
}

fn assert_io_outcome(err: &SuggestionError) -> (Option<PathBuf>, &str) {
    match err {
        SuggestionError::Io { path, message } => (path.clone(), message.as_str()),
        other => panic!("expected SuggestionError::Io outcome, got {other:?}"),
    }
}

#[test]
fn atomic_swap_preserves_concurrent_edits_including_between_swap_and_rollback() {
    let original = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let proposed = "pub fn demo() -> i32 {\n    let x = 1;\n    x\n}\n";
    let project = TempCrate::new(original);
    let abs_path = project.path().join("src/lib.rs");
    let rel_path = Path::new("src/lib.rs");
    let expected_hash = sha256::digest(original.as_bytes());
    let proposed_hash = sha256::digest(proposed.as_bytes());
    let swap_target = apply::SwapTarget {
        target_abs: &abs_path,
        rel_path,
        expected_sha256: &expected_hash,
        proposed_sha256: &proposed_hash,
    };

    // Direct helper check on all platforms: unsupported refusal is a fail-closed I/O error.
    let refusal = apply::refuse_unsupported_atomic_exchange(rel_path, None);
    let (refusal_path, refusal_msg) = assert_io_outcome(&refusal);
    assert_eq!(refusal_path.as_deref(), Some(rel_path));
    assert!(refusal_msg.contains("without verified atomic exchange support"));

    // Cross-platform guard invariant: `TempFileGuard::drop` with `owned == None` (before first
    // `bind_owned`) must NEVER delete bytes at `path` on any platform (including Windows).
    let unproven_guard_path = project.path().join("src/.unproven-prebind.tmp");
    let foreign_prebind = "pub fn foreign_prebind() -> i32 { 7 }\n";
    fs::write(&unproven_guard_path, foreign_prebind).unwrap();
    {
        let _guard = apply::TempFileGuard::new(unproven_guard_path.clone());
    }
    assert_eq!(
        fs::read_to_string(&unproven_guard_path).unwrap(),
        foreign_prebind,
        "TempFileGuard::drop with owned=None must never delete bytes"
    );
    fs::remove_file(&unproven_guard_path).unwrap();

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let count_suggest_temps = || -> Vec<fs::DirEntry> {
            fs::read_dir(project.path().join("src"))
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .contains(".ruvek-suggest-")
                })
                .collect()
        };

        let concurrent_a = "pub fn demo() -> i32 {\n    let mut x = 777;\n    x\n}\n";
        let concurrent_b = "pub fn demo() -> i32 {\n    let mut x = 888;\n    x\n}\n";
        let concurrent_c = "pub fn demo() -> i32 {\n    let mut x = 999;\n    x\n}\n";
        let concurrent_d = "pub fn demo() -> i32 {\n    let mut x = 555;\n    x\n}\n";

        // Negative 1: concurrent atomic rename arrives after temp write+sync, before pre-commit check.
        let other_tmp_a = project.path().join("src/.concurrent-a.tmp");
        let err_a = apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {
                    fs::write(&other_tmp_a, concurrent_a).unwrap();
                    fs::rename(&other_tmp_a, &abs_path).unwrap();
                },
                before_commit: || {},
                before_rollback: || {},
            },
        )
        .unwrap_err();
        let (err_a_path, err_a_exp, err_a_act) = assert_source_changed_digests(&err_a);
        assert_eq!(err_a_path, Path::new("src/lib.rs"));
        assert_eq!(err_a_exp, sha256::to_hex(&expected_hash));
        assert_eq!(
            err_a_act,
            sha256::to_hex(&sha256::digest(concurrent_a.as_bytes()))
        );
        assert_eq!(project.read_lib(), concurrent_a);
        assert!(count_suggest_temps().is_empty());

        // Negative 2: concurrent atomic rename arrives right before commit exchange -> rolled back
        // and truthfully reports verified restoration at `src/lib.rs` via `Io { path: Some(...) }`.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_b = project.path().join("src/.concurrent-b.tmp");
        let err_b = apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_b, concurrent_b).unwrap();
                    fs::rename(&other_tmp_b, &abs_path).unwrap();
                },
                before_rollback: || {},
            },
        )
        .unwrap_err();
        let (err_b_path, err_b_msg) = assert_io_outcome(&err_b);
        assert_eq!(err_b_path.as_deref(), Some(Path::new("src/lib.rs")));
        assert!(
            err_b_msg.contains("recoverable source restored at src/lib.rs"),
            "confirmed rollback must report restoration at src/lib.rs: {err_b}"
        );
        assert_eq!(project.read_lib(), concurrent_b);
        assert!(count_suggest_temps().is_empty());

        // Negative 3: SECOND concurrent edit (`concurrent_c`) arrives BETWEEN swap and rollback!
        // `target_abs` must keep `concurrent_c`, `Drop` must NOT delete `concurrent_b`, and the
        // error must separate `path: Some(tmp_path)` WITHOUT claiming restoration at `src/lib.rs`.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_b2 = project.path().join("src/.concurrent-b2.tmp");
        let other_tmp_c = project.path().join("src/.concurrent-c.tmp");
        let err_c = apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_b2, concurrent_b).unwrap();
                    fs::rename(&other_tmp_b2, &abs_path).unwrap();
                },
                before_rollback: || {
                    fs::write(&other_tmp_c, concurrent_c).unwrap();
                    fs::rename(&other_tmp_c, &abs_path).unwrap();
                },
            },
        )
        .unwrap_err();
        let (err_c_path, err_c_msg) = assert_io_outcome(&err_c);
        assert!(
            !err_c_msg.contains("recoverable source restored at"),
            "unrestored rollback must never announce restoration: {err_c}"
        );
        assert_eq!(
            project.read_lib(),
            concurrent_c,
            "second concurrent edit between swap and rollback must be preserved"
        );
        let preserved_b = count_suggest_temps();
        assert_eq!(
            preserved_b.len(),
            1,
            "displaced first concurrent edit must not be deleted by Drop"
        );
        assert_eq!(err_c_path, Some(preserved_b[0].path()));
        assert!(
            err_c_msg.contains(&preserved_b[0].path().to_string_lossy().into_owned()),
            "second-edit conflict must identify where displaced bytes were saved: {err_c}"
        );
        assert_eq!(
            fs::read_to_string(preserved_b[0].path()).unwrap(),
            concurrent_b
        );
        fs::remove_file(preserved_b[0].path()).unwrap();

        // Negative 4: SECOND concurrent edit (`concurrent_d`) races in AFTER `target_still_ours`
        // check, immediately before the rollback exchange. Post-rollback check swaps `concurrent_d`
        // back to `target_abs`, preserves `concurrent_b` at `tmp_path`, and identifies `tmp_path`
        // without claiming restoration of `concurrent_b` at `src/lib.rs`.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_b3 = project.path().join("src/.concurrent-b3.tmp");
        let other_tmp_d = project.path().join("src/.concurrent-d.tmp");
        let err_d = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_b3, concurrent_b).unwrap();
                    fs::rename(&other_tmp_b3, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {
                    fs::write(&other_tmp_d, concurrent_d).unwrap();
                    fs::rename(&other_tmp_d, &abs_path).unwrap();
                },
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (err_d_path, err_d_msg) = assert_io_outcome(&err_d);
        assert!(
            !err_d_msg.contains("recoverable source restored at"),
            "3rd-swap recovery must not claim 1st displaced edit was restored at target: {err_d}"
        );
        assert_eq!(
            project.read_lib(),
            concurrent_d,
            "second concurrent edit racing right before rollback swap must stay live"
        );
        let preserved_after_race = count_suggest_temps();
        assert_eq!(preserved_after_race.len(), 1);
        assert_eq!(err_d_path, Some(preserved_after_race[0].path()));
        assert!(
            err_d_msg.contains(
                &preserved_after_race[0]
                    .path()
                    .to_string_lossy()
                    .into_owned()
            ),
            "post-rollback 3rd-swap recovery must identify saved path: {err_d}"
        );
        assert_eq!(
            fs::read_to_string(preserved_after_race[0].path()).unwrap(),
            concurrent_b
        );
        fs::remove_file(preserved_after_race[0].path()).unwrap();

        // Negative 5: rollback exchange (2nd swap) fails after displacing `concurrent_b` ->
        // disarms guard so `concurrent_b` is never deleted on Drop, reports recoverable `tmp_path`,
        // and NEVER claims restoration at `src/lib.rs`.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_b4 = project.path().join("src/.concurrent-b4.tmp");
        let mut exchange_calls = 0usize;
        let rollback_fail_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_b4, concurrent_b).unwrap();
                    fs::rename(&other_tmp_b4, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            |from, to| {
                exchange_calls += 1;
                if exchange_calls == 1 {
                    apply::atomic_exchange_paths(from, to)
                } else {
                    Err(io::Error::other("simulated rollback failure"))
                }
            },
        )
        .unwrap_err();
        let (rb_fail_path, rb_fail_msg) = assert_io_outcome(&rollback_fail_err);
        assert!(
            !rb_fail_msg.contains("recoverable source restored at"),
            "failed 2nd swap must never claim restoration: {rollback_fail_err}"
        );
        let preserved_on_fail = count_suggest_temps();
        assert_eq!(preserved_on_fail.len(), 1);
        assert_eq!(rb_fail_path, Some(preserved_on_fail[0].path()));
        assert!(
            rb_fail_msg.contains(&preserved_on_fail[0].path().to_string_lossy().into_owned()),
            "rollback failure must report recoverable path: {rollback_fail_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_on_fail[0].path()).unwrap(),
            concurrent_b
        );
        fs::remove_file(preserved_on_fail[0].path()).unwrap();

        // Negative 6: third-swap recovery failure (`exchange_calls == 3`) after a second
        // concurrent edit (`concurrent_d`) raced into `target_abs` right before rollback ->
        // preserves `concurrent_b` at `target_abs`, preserves `concurrent_d` at `tmp_path`,
        // reports the recoverable `tmp_path`, and NEVER claims clean restoration.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_b5 = project.path().join("src/.concurrent-b5.tmp");
        let other_tmp_d2 = project.path().join("src/.concurrent-d2.tmp");
        let mut third_swap_calls = 0usize;
        let third_swap_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_b5, concurrent_b).unwrap();
                    fs::rename(&other_tmp_b5, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {
                    fs::write(&other_tmp_d2, concurrent_d).unwrap();
                    fs::rename(&other_tmp_d2, &abs_path).unwrap();
                },
                after_rollback_swap: || {},
            },
            |from, to| {
                third_swap_calls += 1;
                if third_swap_calls <= 2 {
                    apply::atomic_exchange_paths(from, to)
                } else {
                    Err(io::Error::other("simulated third-swap failure"))
                }
            },
        )
        .unwrap_err();
        assert_eq!(third_swap_calls, 3);
        let (third_path, third_msg) = assert_io_outcome(&third_swap_err);
        assert!(
            !third_msg.contains("recoverable source restored at"),
            "failed 3rd swap must never claim clean restoration: {third_swap_err}"
        );
        assert_eq!(project.read_lib(), concurrent_b);
        let preserved_third = count_suggest_temps();
        assert_eq!(preserved_third.len(), 1);
        let recoverable_third_path = preserved_third[0].path();
        assert_eq!(
            third_path.as_deref(),
            Some(recoverable_third_path.as_path())
        );
        assert!(
            third_msg.contains(&recoverable_third_path.to_string_lossy().into_owned()),
            "third-swap failure must report recoverable path: {third_swap_err}"
        );
        assert_eq!(
            fs::read_to_string(&recoverable_third_path).unwrap(),
            concurrent_d
        );
        fs::remove_file(recoverable_third_path).unwrap();

        // Negative 7: SAME-INODE truncation edit (`O_TRUNC` keeping `(dev, ino)` and even with
        // identical byte length to `proposed`!) arriving immediately after commit exchange
        // (`after_commit_swap`) must NEVER be deleted: keeps the truncated concurrent edit intact
        // at `target_abs`, preserves `original` at `tmp_path`, and identifies `tmp_path`.
        let same_len_trunc = "pub fn demo() -> i32 {\n    let x = 9;\n    x\n}\n";
        assert_eq!(same_len_trunc.len(), proposed.len());
        fs::write(&abs_path, original).unwrap();
        let trunc_after_swap_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&abs_path)
                        .unwrap();
                    io::Write::write_all(&mut f, same_len_trunc.as_bytes()).unwrap();
                },
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (trunc_after_path, trunc_after_msg) = assert_io_outcome(&trunc_after_swap_err);
        assert!(!trunc_after_msg.contains("recoverable source restored at"));
        assert_eq!(
            project.read_lib(),
            same_len_trunc,
            "same-inode truncation edit after swap must never be deleted"
        );
        let preserved_orig_on_trunc = count_suggest_temps();
        assert_eq!(preserved_orig_on_trunc.len(), 1);
        assert_eq!(trunc_after_path, Some(preserved_orig_on_trunc[0].path()));
        assert!(
            trunc_after_msg.contains(
                &preserved_orig_on_trunc[0]
                    .path()
                    .to_string_lossy()
                    .into_owned()
            ),
            "error must report where displaced original bytes were saved: {trunc_after_swap_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_orig_on_trunc[0].path()).unwrap(),
            original
        );
        fs::remove_file(preserved_orig_on_trunc[0].path()).unwrap();

        // Negative 7b: SAME-INODE same-length truncation racing right before rollback exchange
        // (`before_rollback_swap`) when 3rd swap FAILS -> preserves `concurrent_b` at `target_abs`,
        // preserves the truncated edit `same_len_trunc` at `tmp_path` (Drop must NEVER unlink it!),
        // and reports `tmp_path` without claiming clean restoration.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_b6 = project.path().join("src/.concurrent-b6.tmp");
        let mut trunc_third_calls = 0usize;
        let trunc_third_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_b6, concurrent_b).unwrap();
                    fs::rename(&other_tmp_b6, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&abs_path)
                        .unwrap();
                    io::Write::write_all(&mut f, same_len_trunc.as_bytes()).unwrap();
                },
                after_rollback_swap: || {},
            },
            |from, to| {
                trunc_third_calls += 1;
                if trunc_third_calls <= 2 {
                    apply::atomic_exchange_paths(from, to)
                } else {
                    Err(io::Error::other(
                        "simulated third-swap failure on truncation",
                    ))
                }
            },
        )
        .unwrap_err();
        assert_eq!(trunc_third_calls, 3);
        let (trunc_third_path, trunc_third_msg) = assert_io_outcome(&trunc_third_err);
        assert!(
            !trunc_third_msg.contains("recoverable source restored at"),
            "failed 3rd-swap truncation recovery must not claim clean restoration: {trunc_third_err}"
        );
        assert_eq!(project.read_lib(), concurrent_b);
        let preserved_trunc = count_suggest_temps();
        assert_eq!(
            preserved_trunc.len(),
            1,
            "same-inode truncated edit must be preserved on failed 3rd-swap recovery"
        );
        assert_eq!(trunc_third_path, Some(preserved_trunc[0].path()));
        assert!(
            trunc_third_msg.contains(&preserved_trunc[0].path().to_string_lossy().into_owned()),
            "failed 3rd-swap recovery must identify preserved path: {trunc_third_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_trunc[0].path()).unwrap(),
            same_len_trunc
        );
        fs::remove_file(preserved_trunc[0].path()).unwrap();

        // Negative 8: post-swap verification catches a concurrent atomic rename arriving
        // immediately after commit exchange (`after_commit_swap`), keeping the new concurrent
        // edit live at `target_abs` and preserving `original` at the reported temp path.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_post = project.path().join("src/.concurrent-post.tmp");
        let post_swap_race_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {
                    fs::write(&other_tmp_post, concurrent_c).unwrap();
                    fs::rename(&other_tmp_post, &abs_path).unwrap();
                },
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (post_race_path, post_race_msg) = assert_io_outcome(&post_swap_race_err);
        assert!(!post_race_msg.contains("recoverable source restored at"));
        assert_eq!(project.read_lib(), concurrent_c);
        let preserved_orig = count_suggest_temps();
        assert_eq!(preserved_orig.len(), 1);
        assert_eq!(post_race_path, Some(preserved_orig[0].path()));
        assert!(
            post_race_msg.contains(&preserved_orig[0].path().to_string_lossy().into_owned()),
            "post-swap replacement must report preserved original path: {post_swap_race_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_orig[0].path()).unwrap(),
            original
        );
        fs::remove_file(preserved_orig[0].path()).unwrap();

        // Negative 9: pre-commit same-length truncation of `.ruvek-suggest-*.tmp` before exchange
        // is caught before `target_abs` is touched, preserves the divergent temp bytes on disk
        // (Drop must NOT delete divergent bytes!), and reports the preserved temp path.
        fs::write(&abs_path, original).unwrap();
        let tamper_pre_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    for entry in count_suggest_temps() {
                        let mut f = fs::OpenOptions::new()
                            .write(true)
                            .truncate(true)
                            .open(entry.path())
                            .unwrap();
                        io::Write::write_all(&mut f, same_len_trunc.as_bytes()).unwrap();
                    }
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (tamper_pre_path, tamper_pre_msg) = assert_io_outcome(&tamper_pre_err);
        assert_eq!(project.read_lib(), original);
        let preserved_pre_tamper = count_suggest_temps();
        assert_eq!(
            preserved_pre_tamper.len(),
            1,
            "TempFileGuard::drop must not delete same-inode same-length divergent bytes"
        );
        assert_eq!(tamper_pre_path, Some(preserved_pre_tamper[0].path()));
        assert!(
            tamper_pre_msg.contains(
                &preserved_pre_tamper[0]
                    .path()
                    .to_string_lossy()
                    .into_owned()
            ),
            "pre-commit divergent temp check must report preserved path: {tamper_pre_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_pre_tamper[0].path()).unwrap(),
            same_len_trunc
        );
        fs::remove_file(preserved_pre_tamper[0].path()).unwrap();

        // Negative 10: filesystem/OS without atomic exchange support (`ErrorKind::Unsupported`)
        // fails closed, preserves original source bytes, and cleans up owned temp file.
        fs::write(&abs_path, original).unwrap();
        let unsupported_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            |_from, _to| Err(io::Error::from(io::ErrorKind::Unsupported)),
        )
        .unwrap_err();
        assert!(matches!(unsupported_err, SuggestionError::Io { .. }));
        assert!(
            unsupported_err
                .to_string()
                .contains("without verified atomic exchange support")
        );
        assert_eq!(project.read_lib(), original);
        assert!(count_suggest_temps().is_empty());

        // Negative 11 (Window 2A — swap before first `bind_owned`, `owned == None`):
        // Replacing `tmp_path` via atomic rename before `bind_owned` must NEVER be unlinked by
        // `TempFileGuard::drop` and must report `Some(tmp_path)` in the returned error.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_prebind = project.path().join("src/.concurrent-prebind-swap.tmp");
        let foreign_swapped_prebind = "pub fn swapped_before_bind() -> i32 {\n    77\n}\n";
        let prebind_swap_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |tmp_path: &Path| {
                    fs::write(&other_tmp_prebind, foreign_swapped_prebind).unwrap();
                    fs::rename(&other_tmp_prebind, tmp_path).unwrap();
                },
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (prebind_swap_path, prebind_swap_msg) = assert_io_outcome(&prebind_swap_err);
        assert!(
            prebind_swap_msg.contains("before ownership bind"),
            "expected pre-bind path verification refusal: {prebind_swap_err}"
        );
        assert_eq!(project.read_lib(), original);
        let preserved_prebind_swap = count_suggest_temps();
        assert_eq!(
            preserved_prebind_swap.len(),
            1,
            "Drop with owned=None must preserve file swapped onto tmp_path before bind_owned: {prebind_swap_err}"
        );
        assert_eq!(prebind_swap_path, Some(preserved_prebind_swap[0].path()));
        assert!(
            prebind_swap_msg.contains(
                &preserved_prebind_swap[0]
                    .path()
                    .to_string_lossy()
                    .into_owned()
            ),
            "pre-bind swap refusal must report preserved path: {prebind_swap_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_prebind_swap[0].path()).unwrap(),
            foreign_swapped_prebind
        );
        fs::remove_file(preserved_prebind_swap[0].path()).unwrap();

        // Negative 12 (Window 2B — in-place divergent edit before first `bind_owned`, `owned == None`):
        // Truncating/modifying `tmp_path` before `synced_bytes` verification / `bind_owned` must
        // preserve the divergent bytes on disk and report `Some(tmp_path)`.
        fs::write(&abs_path, original).unwrap();
        let prebind_trunc_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |tmp_path: &Path| {
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(tmp_path)
                        .unwrap();
                    io::Write::write_all(&mut f, same_len_trunc.as_bytes()).unwrap();
                },
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (prebind_trunc_path, prebind_trunc_msg) = assert_io_outcome(&prebind_trunc_err);
        assert!(
            prebind_trunc_msg.contains("before ownership bind"),
            "expected pre-bind digest verification refusal: {prebind_trunc_err}"
        );
        assert_eq!(project.read_lib(), original);
        let preserved_prebind_trunc = count_suggest_temps();
        assert_eq!(
            preserved_prebind_trunc.len(),
            1,
            "Drop with owned=None must preserve divergent bytes written before bind_owned: {prebind_trunc_err}"
        );
        assert_eq!(prebind_trunc_path, Some(preserved_prebind_trunc[0].path()));
        assert!(
            prebind_trunc_msg.contains(
                &preserved_prebind_trunc[0]
                    .path()
                    .to_string_lossy()
                    .into_owned()
            ),
            "pre-bind digest mismatch must report preserved path: {prebind_trunc_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_prebind_trunc[0].path()).unwrap(),
            same_len_trunc
        );
        fs::remove_file(preserved_prebind_trunc[0].path()).unwrap();

        // Negative 12b: missing `tmp_path` before `bind_owned` must report `path: None` and must
        // NEVER claim a preserved file at the absent temporary path.
        fs::write(&abs_path, original).unwrap();
        let prebind_missing_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |tmp_path: &Path| {
                    fs::remove_file(tmp_path).unwrap();
                },
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (prebind_missing_path, prebind_missing_msg) = assert_io_outcome(&prebind_missing_err);
        assert_eq!(prebind_missing_path, None);
        assert!(!prebind_missing_msg.contains("preserved at"));
        assert!(!prebind_missing_msg.contains("restored at"));
        assert_eq!(project.read_lib(), original);
        assert!(count_suggest_temps().is_empty());

        // Negative 13 (Window 1A — open writer descriptor modifies displaced original during
        // installed-target verification): caught by final pre-unlink SHA-256 + descriptor check,
        // never unlinked, restored to `src/lib.rs`, and truthfully reports proven restoration.
        fs::write(&abs_path, original).unwrap();
        let preopened_writer = RefCell::new(Some(
            fs::OpenOptions::new().write(true).open(&abs_path).unwrap(),
        ));
        let open_fd_edit = "pub fn demo() -> i32 {\n    let x = 7;\n    x\n}\n";
        let post_displaced_fd_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {
                    let mut f = preopened_writer.borrow_mut().take().unwrap();
                    f.set_len(0).unwrap();
                    io::Seek::seek(&mut f, io::SeekFrom::Start(0)).unwrap();
                    io::Write::write_all(&mut f, open_fd_edit.as_bytes()).unwrap();
                    f.sync_all().unwrap();
                },
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (post_fd_path, post_fd_msg) = assert_io_outcome(&post_displaced_fd_err);
        assert_eq!(post_fd_path.as_deref(), Some(Path::new("src/lib.rs")));
        assert!(
            post_fd_msg.contains("recoverable source restored at src/lib.rs"),
            "error must report confirmed restoration at src/lib.rs: {post_displaced_fd_err}"
        );
        assert_eq!(
            project.read_lib(),
            open_fd_edit,
            "open-descriptor edit during target verification must never be lost"
        );
        assert!(count_suggest_temps().is_empty());

        // Same Window 1A when 2nd swap (rollback) fails -> preserves open-descriptor edit at
        // `tmp_path`, reports `Some(tmp_path)`, and NEVER announces restoration at `src/lib.rs`.
        fs::write(&abs_path, original).unwrap();
        let preopened_writer_fail = RefCell::new(Some(
            fs::OpenOptions::new().write(true).open(&abs_path).unwrap(),
        ));
        let mut w1_calls = 0usize;
        let post_displaced_rollback_fail_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {
                    let mut f = preopened_writer_fail.borrow_mut().take().unwrap();
                    f.set_len(0).unwrap();
                    io::Seek::seek(&mut f, io::SeekFrom::Start(0)).unwrap();
                    io::Write::write_all(&mut f, open_fd_edit.as_bytes()).unwrap();
                    f.sync_all().unwrap();
                },
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            |from, to| {
                w1_calls += 1;
                if w1_calls == 1 {
                    apply::atomic_exchange_paths(from, to)
                } else {
                    Err(io::Error::other(
                        "simulated rollback failure after open-fd edit",
                    ))
                }
            },
        )
        .unwrap_err();
        let (post_fd_fail_path, post_fd_fail_msg) =
            assert_io_outcome(&post_displaced_rollback_fail_err);
        assert!(
            !post_fd_fail_msg.contains("recoverable source restored at"),
            "failed 2nd swap after open-fd edit must never claim restoration: {post_displaced_rollback_fail_err}"
        );
        let preserved_w1 = count_suggest_temps();
        assert_eq!(preserved_w1.len(), 1);
        assert_eq!(post_fd_fail_path, Some(preserved_w1[0].path()));
        assert!(
            post_fd_fail_msg.contains(&preserved_w1[0].path().to_string_lossy().into_owned()),
            "failed rollback after open-fd edit must identify saved temp path: {post_displaced_rollback_fail_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_w1[0].path()).unwrap(),
            open_fd_edit
        );
        fs::remove_file(preserved_w1[0].path()).unwrap();

        // Negative 14 (Window 1B — missing link-count proof `nlink == 2 != 1` on displaced
        // original during target verification): refuses `unlink`, restores cleanly when 2nd swap
        // succeeds, and never announces restoration when 2nd or 3rd swap cannot restore `target_abs`.
        fs::write(&abs_path, original).unwrap();
        let extra_link = project.path().join("src/.extra-hardlink.bak");
        let nlink_restored_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {
                    let temps = count_suggest_temps();
                    assert_eq!(temps.len(), 1);
                    fs::hard_link(temps[0].path(), &extra_link).unwrap();
                },
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (nlink_ok_path, nlink_ok_msg) = assert_io_outcome(&nlink_restored_err);
        assert_eq!(nlink_ok_path.as_deref(), Some(Path::new("src/lib.rs")));
        assert!(
            nlink_ok_msg.contains("recoverable source restored at src/lib.rs"),
            "confirmed rollback on nlink!=1 must report restoration: {nlink_restored_err}"
        );
        assert_eq!(project.read_lib(), original);
        assert!(count_suggest_temps().is_empty());
        fs::remove_file(&extra_link).unwrap();

        // Same `nlink == 2 != 1` when a 2nd concurrent edit also modified `target_abs` before
        // rollback (`!target_still_ours`) -> keeps `concurrent_c` at `target_abs`, preserves
        // `tmp_path`, and does NOT falsely announce restoration at `src/lib.rs`!
        fs::write(&abs_path, original).unwrap();
        let other_tmp_nlink_c = project.path().join("src/.concurrent-nlink-c.tmp");
        let nlink_unrestored_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {
                    let temps = count_suggest_temps();
                    assert_eq!(temps.len(), 1);
                    fs::hard_link(temps[0].path(), &extra_link).unwrap();
                },
                before_rollback: || {
                    fs::write(&other_tmp_nlink_c, concurrent_c).unwrap();
                    fs::rename(&other_tmp_nlink_c, &abs_path).unwrap();
                },
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (nlink_unres_path, nlink_unres_msg) = assert_io_outcome(&nlink_unrestored_err);
        assert!(
            !nlink_unres_msg.contains("recoverable source restored at"),
            "unrestored nlink!=1 conflict must never announce restoration: {nlink_unrestored_err}"
        );
        assert_eq!(project.read_lib(), concurrent_c);
        let preserved_nlink = count_suggest_temps();
        assert_eq!(preserved_nlink.len(), 1);
        assert_eq!(nlink_unres_path, Some(preserved_nlink[0].path()));
        assert!(
            nlink_unres_msg.contains(&preserved_nlink[0].path().to_string_lossy().into_owned()),
            "must report preserved temp path: {nlink_unrestored_err}"
        );
        assert_eq!(
            fs::read_to_string(preserved_nlink[0].path()).unwrap(),
            original
        );
        fs::remove_file(preserved_nlink[0].path()).unwrap();
        fs::remove_file(&extra_link).unwrap();

        // Negative 15a (`TmpPathDiverged` — missing displaced `tmp_path` before unlink):
        // Never point to a recoverable original (`path: None`), never claim restoration or
        // preservation, and attempt no further removals or exchanges.
        fs::write(&abs_path, original).unwrap();
        let missing_displaced_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {
                    let temps = count_suggest_temps();
                    assert_eq!(temps.len(), 1);
                    fs::remove_file(temps[0].path()).unwrap();
                },
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (miss_disp_path, miss_disp_msg) = assert_io_outcome(&missing_displaced_err);
        assert_eq!(miss_disp_path, None);
        assert!(
            miss_disp_msg.contains("recovery unverified"),
            "missing displaced path must report unverified recovery: {missing_displaced_err}"
        );
        assert!(!miss_disp_msg.contains("preserved at"));
        assert!(!miss_disp_msg.contains("restored at"));
        assert_eq!(project.read_lib(), proposed);
        assert!(count_suggest_temps().is_empty());

        // Negative 15b (`TmpPathDiverged` — different inode replaced displaced `tmp_path` before
        // unlink): must NOT unlink the foreign file, must NOT point to it as a recoverable
        // original (`path: None`), and must NOT attempt extra exchanges.
        fs::write(&abs_path, original).unwrap();
        let foreign_displaced_tmp = project.path().join("src/.foreign-displaced-inode.tmp");
        let foreign_displaced_bytes = "pub fn foreign_displaced() -> i32 {\n    42\n}\n";
        let changed_displaced_id_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {},
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {
                    let temps = count_suggest_temps();
                    assert_eq!(temps.len(), 1);
                    fs::write(&foreign_displaced_tmp, foreign_displaced_bytes).unwrap();
                    fs::rename(&foreign_displaced_tmp, temps[0].path()).unwrap();
                },
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {},
            },
            apply::atomic_exchange_paths,
        )
        .unwrap_err();
        let (chg_disp_path, chg_disp_msg) = assert_io_outcome(&changed_displaced_id_err);
        assert_eq!(chg_disp_path, None);
        assert!(
            chg_disp_msg.contains("recovery unverified"),
            "changed displaced inode must report unverified recovery: {changed_displaced_id_err}"
        );
        assert!(!chg_disp_msg.contains("preserved at"));
        assert!(!chg_disp_msg.contains("restored at"));
        assert_eq!(project.read_lib(), proposed);
        let untouched_foreign_disp = count_suggest_temps();
        assert_eq!(
            untouched_foreign_disp.len(),
            1,
            "foreign inode at tmp_path must never be unlinked"
        );
        assert_eq!(
            fs::read_to_string(untouched_foreign_disp[0].path()).unwrap(),
            foreign_displaced_bytes
        );
        fs::remove_file(untouched_foreign_disp[0].path()).unwrap();

        // Negative 16a (Post-Swap-2 restoration proof — missing target path after rollback):
        // Must treat missing target as unverified recovery (`path: None`), never claim restoration,
        // and attempt no further removals or exchanges (`tmp_path` stays preserved on disk).
        fs::write(&abs_path, original).unwrap();
        let other_tmp_16a = project.path().join("src/.concurrent-16a.tmp");
        let mut swaps_16a = 0usize;
        let missing_restored_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_16a, concurrent_b).unwrap();
                    fs::rename(&other_tmp_16a, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {
                    fs::remove_file(&abs_path).unwrap();
                },
            },
            |from, to| {
                swaps_16a += 1;
                apply::atomic_exchange_paths(from, to)
            },
        )
        .unwrap_err();
        assert_eq!(swaps_16a, 2, "must not attempt extra swaps on uncertainty");
        let (miss_res_path, miss_res_msg) = assert_io_outcome(&missing_restored_err);
        assert_eq!(miss_res_path, None);
        assert!(miss_res_msg.contains("recovery unverified"));
        assert!(!miss_res_msg.contains("restored at"));
        assert!(!miss_res_msg.contains("preserved at"));
        assert!(!abs_path.exists());
        let untouched_prop_16a = count_suggest_temps();
        assert_eq!(
            untouched_prop_16a.len(),
            1,
            "must not unlink temp proposal when target restoration is unverified"
        );
        assert_eq!(
            fs::read_to_string(untouched_prop_16a[0].path()).unwrap(),
            proposed
        );
        fs::remove_file(untouched_prop_16a[0].path()).unwrap();

        // Negative 16b (Post-Swap-2 restoration proof — different regular-file inode at target
        // even with identical content bytes): regular file alone does NOT prove restoration!
        fs::write(&abs_path, original).unwrap();
        let other_tmp_16b = project.path().join("src/.concurrent-16b.tmp");
        let impostor_tmp_16b = project.path().join("src/.impostor-16b.tmp");
        let mut swaps_16b = 0usize;
        let other_inode_restored_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_16b, concurrent_b).unwrap();
                    fs::rename(&other_tmp_16b, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {
                    fs::write(&impostor_tmp_16b, concurrent_b).unwrap();
                    fs::rename(&impostor_tmp_16b, &abs_path).unwrap();
                },
            },
            |from, to| {
                swaps_16b += 1;
                apply::atomic_exchange_paths(from, to)
            },
        )
        .unwrap_err();
        assert_eq!(swaps_16b, 2, "must not attempt extra swaps on uncertainty");
        let (other_ino_path, other_ino_msg) = assert_io_outcome(&other_inode_restored_err);
        assert_eq!(other_ino_path, None);
        assert!(other_ino_msg.contains("recovery unverified"));
        assert!(other_ino_msg.contains("different file identity"));
        assert!(!other_ino_msg.contains("restored at"));
        assert!(!other_ino_msg.contains("preserved at"));
        assert_eq!(project.read_lib(), concurrent_b);
        let untouched_prop_16b = count_suggest_temps();
        assert_eq!(
            untouched_prop_16b.len(),
            1,
            "must preserve temp without removal on different-inode uncertainty"
        );
        fs::remove_file(untouched_prop_16b[0].path()).unwrap();

        // Negative 16c (Post-Swap-2 restoration proof — divergent content on SAME restored inode):
        // Same `(dev, ino)` with modified content bytes must treat recovery as unverified,
        // preserve both versions on disk, and perform no further removals or exchanges.
        fs::write(&abs_path, original).unwrap();
        let other_tmp_16c = project.path().join("src/.concurrent-16c.tmp");
        let mut swaps_16c = 0usize;
        let divergent_restored_err = apply::atomic_replace_with_exchange(
            &swap_target,
            proposed.as_bytes(),
            apply::PrepareSwapHooks {
                before_temp_bind: |_: &Path| {},
                after_temp_sync: || {},
                before_commit: || {
                    fs::write(&other_tmp_16c, concurrent_b).unwrap();
                    fs::rename(&other_tmp_16c, &abs_path).unwrap();
                },
            },
            apply::CommitExchangeHooks {
                after_commit_swap: || {},
                after_installed_check: || {},
                before_rollback: || {},
                before_rollback_swap: || {},
                after_rollback_swap: || {
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&abs_path)
                        .unwrap();
                    io::Write::write_all(&mut f, concurrent_c.as_bytes()).unwrap();
                },
            },
            |from, to| {
                swaps_16c += 1;
                apply::atomic_exchange_paths(from, to)
            },
        )
        .unwrap_err();
        assert_eq!(swaps_16c, 2, "must not attempt extra swaps on uncertainty");
        let (div_res_path, div_res_msg) = assert_io_outcome(&divergent_restored_err);
        assert_eq!(div_res_path, None);
        assert!(div_res_msg.contains("recovery unverified"));
        assert!(div_res_msg.contains("content diverged"));
        assert!(!div_res_msg.contains("restored at"));
        assert!(!div_res_msg.contains("preserved at"));
        assert_eq!(project.read_lib(), concurrent_c);
        let untouched_prop_16c = count_suggest_temps();
        assert_eq!(
            untouched_prop_16c.len(),
            1,
            "must preserve temp without removal on divergent-content uncertainty"
        );
        fs::remove_file(untouched_prop_16c[0].path()).unwrap();

        // Negative 16d (Post-Swap-2 real recovery control):
        // Matching `(dev, ino)` AND exact SHA-256 content of the identified displaced original
        // confirms real restoration (`path: Some("src/lib.rs")`, zero temp leftovers).
        {
            use std::os::unix::fs::MetadataExt;

            fs::write(&abs_path, original).unwrap();
            let other_tmp_16d = project.path().join("src/.concurrent-16d.tmp");
            let expected_displaced_id = RefCell::new((0u64, 0u64));
            let real_recovery_err = apply::atomic_replace_with_exchange(
                &swap_target,
                proposed.as_bytes(),
                apply::PrepareSwapHooks {
                    before_temp_bind: |_: &Path| {},
                    after_temp_sync: || {},
                    before_commit: || {
                        fs::write(&other_tmp_16d, concurrent_b).unwrap();
                        let meta = fs::symlink_metadata(&other_tmp_16d).unwrap();
                        *expected_displaced_id.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&other_tmp_16d, &abs_path).unwrap();
                    },
                },
                apply::CommitExchangeHooks {
                    after_commit_swap: || {},
                    after_installed_check: || {},
                    before_rollback: || {},
                    before_rollback_swap: || {},
                    after_rollback_swap: || {},
                },
                apply::atomic_exchange_paths,
            )
            .unwrap_err();
            let (real_rec_path, real_rec_msg) = assert_io_outcome(&real_recovery_err);
            assert_eq!(real_rec_path.as_deref(), Some(Path::new("src/lib.rs")));
            assert!(real_rec_msg.contains("recoverable source restored at src/lib.rs"));
            assert_eq!(project.read_lib(), concurrent_b);
            let restored_meta = fs::symlink_metadata(&abs_path).unwrap();
            assert_eq!(
                (restored_meta.dev(), restored_meta.ino()),
                *expected_displaced_id.borrow()
            );
            assert!(count_suggest_temps().is_empty());
        }

        // Negative 17a (`after_rollback_swap` replaces ONLY `tmp_path` with foreign regular file
        // while the restored `target_abs` remains completely intact):
        // Mere divergence of `tmp_path` from `proposed` has NO proven pre-Swap-2 target origin, so
        // it MUST NOT trigger a 3rd swap (`swaps == 2`), MUST NOT install foreign bytes onto the
        // restored target, MUST NOT remove `tmp_path`, and MUST report unverified recovery (`None`).
        {
            use std::os::unix::fs::MetadataExt;

            fs::write(&abs_path, original).unwrap();
            let other_tmp_17a = project.path().join("src/.concurrent-17a.tmp");
            let foreign_tmp_17a = project.path().join("src/.foreign-only-tmp-17a.tmp");
            let foreign_only_bytes = "pub fn foreign_temp_only() -> i32 {\n    313\n}\n";
            let expected_target_id_17a = RefCell::new((0u64, 0u64));
            let expected_foreign_id_17a = RefCell::new((0u64, 0u64));
            let mut swaps_17a = 0usize;
            let err_17a = apply::atomic_replace_with_exchange(
                &swap_target,
                proposed.as_bytes(),
                apply::PrepareSwapHooks {
                    before_temp_bind: |_: &Path| {},
                    after_temp_sync: || {},
                    before_commit: || {
                        fs::write(&other_tmp_17a, concurrent_b).unwrap();
                        let meta = fs::symlink_metadata(&other_tmp_17a).unwrap();
                        *expected_target_id_17a.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&other_tmp_17a, &abs_path).unwrap();
                    },
                },
                apply::CommitExchangeHooks {
                    after_commit_swap: || {},
                    after_installed_check: || {},
                    before_rollback: || {},
                    before_rollback_swap: || {},
                    after_rollback_swap: || {
                        let temps = count_suggest_temps();
                        assert_eq!(temps.len(), 1);
                        fs::write(&foreign_tmp_17a, foreign_only_bytes).unwrap();
                        let meta = fs::symlink_metadata(&foreign_tmp_17a).unwrap();
                        *expected_foreign_id_17a.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&foreign_tmp_17a, temps[0].path()).unwrap();
                    },
                },
                |from, to| {
                    swaps_17a += 1;
                    apply::atomic_exchange_paths(from, to)
                },
            )
            .unwrap_err();
            assert_eq!(
                swaps_17a, 2,
                "foreign temp replacement without pre-Swap-2 target origin must never run 3rd swap"
            );
            let (p_17a, msg_17a) = assert_io_outcome(&err_17a);
            assert_eq!(p_17a, None);
            assert!(msg_17a.contains("recovery unverified"));
            assert!(!msg_17a.contains("restored at"));
            assert!(!msg_17a.contains("preserved at"));
            assert_eq!(
                project.read_lib(),
                concurrent_b,
                "restored target must never be overwritten by foreign temp content"
            );
            let target_meta_17a = fs::symlink_metadata(&abs_path).unwrap();
            assert_eq!(
                (target_meta_17a.dev(), target_meta_17a.ino()),
                *expected_target_id_17a.borrow()
            );
            let preserved_17a = count_suggest_temps();
            assert_eq!(preserved_17a.len(), 1);
            assert_eq!(
                fs::read_to_string(preserved_17a[0].path()).unwrap(),
                foreign_only_bytes
            );
            let tmp_meta_17a = fs::symlink_metadata(preserved_17a[0].path()).unwrap();
            assert_eq!(
                (tmp_meta_17a.dev(), tmp_meta_17a.ino()),
                *expected_foreign_id_17a.borrow()
            );
            fs::remove_file(preserved_17a[0].path()).unwrap();

            // Negative 17b (`after_rollback_swap` removes ONLY `tmp_path` while restored
            // `target_abs` remains intact): stops without 3rd swap, keeps restored target bytes
            // and `(dev, ino)` identity intact, and reports `Io { path: None }`.
            fs::write(&abs_path, original).unwrap();
            let other_tmp_17b = project.path().join("src/.concurrent-17b.tmp");
            let expected_target_id_17b = RefCell::new((0u64, 0u64));
            let mut swaps_17b = 0usize;
            let err_17b = apply::atomic_replace_with_exchange(
                &swap_target,
                proposed.as_bytes(),
                apply::PrepareSwapHooks {
                    before_temp_bind: |_: &Path| {},
                    after_temp_sync: || {},
                    before_commit: || {
                        fs::write(&other_tmp_17b, concurrent_b).unwrap();
                        let meta = fs::symlink_metadata(&other_tmp_17b).unwrap();
                        *expected_target_id_17b.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&other_tmp_17b, &abs_path).unwrap();
                    },
                },
                apply::CommitExchangeHooks {
                    after_commit_swap: || {},
                    after_installed_check: || {},
                    before_rollback: || {},
                    before_rollback_swap: || {},
                    after_rollback_swap: || {
                        let temps = count_suggest_temps();
                        assert_eq!(temps.len(), 1);
                        fs::remove_file(temps[0].path()).unwrap();
                    },
                },
                |from, to| {
                    swaps_17b += 1;
                    apply::atomic_exchange_paths(from, to)
                },
            )
            .unwrap_err();
            assert_eq!(swaps_17b, 2);
            let (p_17b, msg_17b) = assert_io_outcome(&err_17b);
            assert_eq!(p_17b, None);
            assert!(msg_17b.contains("recovery unverified"));
            assert!(!msg_17b.contains("restored at"));
            assert!(!msg_17b.contains("preserved at"));
            assert_eq!(project.read_lib(), concurrent_b);
            let target_meta_17b = fs::symlink_metadata(&abs_path).unwrap();
            assert_eq!(
                (target_meta_17b.dev(), target_meta_17b.ino()),
                *expected_target_id_17b.borrow()
            );
            assert!(count_suggest_temps().is_empty());

            // Negative 17c (`after_rollback_swap` modifies ONLY `tmp_path` content in-place on the
            // same proposal inode while restored `target_abs` remains intact): stops without 3rd
            // swap or removal, preserves both files and identities, and reports `Io { path: None }`.
            fs::write(&abs_path, original).unwrap();
            let other_tmp_17c = project.path().join("src/.concurrent-17c.tmp");
            let expected_target_id_17c = RefCell::new((0u64, 0u64));
            let expected_prop_id_17c = RefCell::new((0u64, 0u64));
            let mut swaps_17c = 0usize;
            let err_17c = apply::atomic_replace_with_exchange(
                &swap_target,
                proposed.as_bytes(),
                apply::PrepareSwapHooks {
                    before_temp_bind: |_: &Path| {},
                    after_temp_sync: || {},
                    before_commit: || {
                        fs::write(&other_tmp_17c, concurrent_b).unwrap();
                        let meta = fs::symlink_metadata(&other_tmp_17c).unwrap();
                        *expected_target_id_17c.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&other_tmp_17c, &abs_path).unwrap();
                    },
                },
                apply::CommitExchangeHooks {
                    after_commit_swap: || {},
                    after_installed_check: || {},
                    before_rollback: || {},
                    before_rollback_swap: || {},
                    after_rollback_swap: || {
                        let temps = count_suggest_temps();
                        assert_eq!(temps.len(), 1);
                        let meta = fs::symlink_metadata(temps[0].path()).unwrap();
                        *expected_prop_id_17c.borrow_mut() = (meta.dev(), meta.ino());
                        let mut f = fs::OpenOptions::new()
                            .write(true)
                            .truncate(true)
                            .open(temps[0].path())
                            .unwrap();
                        io::Write::write_all(&mut f, same_len_trunc.as_bytes()).unwrap();
                    },
                },
                |from, to| {
                    swaps_17c += 1;
                    apply::atomic_exchange_paths(from, to)
                },
            )
            .unwrap_err();
            assert_eq!(swaps_17c, 2);
            let (p_17c, msg_17c) = assert_io_outcome(&err_17c);
            assert_eq!(p_17c, None);
            assert!(msg_17c.contains("recovery unverified"));
            assert!(!msg_17c.contains("restored at"));
            assert!(!msg_17c.contains("preserved at"));
            assert_eq!(project.read_lib(), concurrent_b);
            let target_meta_17c = fs::symlink_metadata(&abs_path).unwrap();
            assert_eq!(
                (target_meta_17c.dev(), target_meta_17c.ino()),
                *expected_target_id_17c.borrow()
            );
            let preserved_17c = count_suggest_temps();
            assert_eq!(preserved_17c.len(), 1);
            assert_eq!(
                fs::read_to_string(preserved_17c[0].path()).unwrap(),
                same_len_trunc
            );
            let tmp_meta_17c = fs::symlink_metadata(preserved_17c[0].path()).unwrap();
            assert_eq!(
                (tmp_meta_17c.dev(), tmp_meta_17c.ino()),
                *expected_prop_id_17c.borrow()
            );
            fs::remove_file(preserved_17c[0].path()).unwrap();

            // Negative 17d (Pre-Swap-2 target edit `concurrent_d` existed, AND `after_rollback_swap`
            // altered `tmp_path` content so it no longer matches the proven pre-Swap-2 target edit):
            // stops without 3rd swap (`swaps == 2`) or removal, preserving both files and identities,
            // and reports `Io { path: None }`.
            fs::write(&abs_path, original).unwrap();
            let other_tmp_17d_b = project.path().join("src/.concurrent-17d-b.tmp");
            let other_tmp_17d_d = project.path().join("src/.concurrent-17d-d.tmp");
            let expected_target_id_17d = RefCell::new((0u64, 0u64));
            let expected_d_id_17d = RefCell::new((0u64, 0u64));
            let mut swaps_17d = 0usize;
            let err_17d = apply::atomic_replace_with_exchange(
                &swap_target,
                proposed.as_bytes(),
                apply::PrepareSwapHooks {
                    before_temp_bind: |_: &Path| {},
                    after_temp_sync: || {},
                    before_commit: || {
                        fs::write(&other_tmp_17d_b, concurrent_b).unwrap();
                        let meta = fs::symlink_metadata(&other_tmp_17d_b).unwrap();
                        *expected_target_id_17d.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&other_tmp_17d_b, &abs_path).unwrap();
                    },
                },
                apply::CommitExchangeHooks {
                    after_commit_swap: || {},
                    after_installed_check: || {},
                    before_rollback: || {},
                    before_rollback_swap: || {
                        fs::write(&other_tmp_17d_d, concurrent_d).unwrap();
                        let meta = fs::symlink_metadata(&other_tmp_17d_d).unwrap();
                        *expected_d_id_17d.borrow_mut() = (meta.dev(), meta.ino());
                        fs::rename(&other_tmp_17d_d, &abs_path).unwrap();
                    },
                    after_rollback_swap: || {
                        let temps = count_suggest_temps();
                        assert_eq!(temps.len(), 1);
                        let mut f = fs::OpenOptions::new()
                            .write(true)
                            .truncate(true)
                            .open(temps[0].path())
                            .unwrap();
                        io::Write::write_all(&mut f, foreign_only_bytes.as_bytes()).unwrap();
                    },
                },
                |from, to| {
                    swaps_17d += 1;
                    apply::atomic_exchange_paths(from, to)
                },
            )
            .unwrap_err();
            assert_eq!(swaps_17d, 2);
            let (p_17d, msg_17d) = assert_io_outcome(&err_17d);
            assert_eq!(p_17d, None);
            assert!(msg_17d.contains("recovery unverified"));
            assert!(!msg_17d.contains("restored at"));
            assert!(!msg_17d.contains("preserved at"));
            assert_eq!(project.read_lib(), concurrent_b);
            let target_meta_17d = fs::symlink_metadata(&abs_path).unwrap();
            assert_eq!(
                (target_meta_17d.dev(), target_meta_17d.ino()),
                *expected_target_id_17d.borrow()
            );
            let preserved_17d = count_suggest_temps();
            assert_eq!(preserved_17d.len(), 1);
            assert_eq!(
                fs::read_to_string(preserved_17d[0].path()).unwrap(),
                foreign_only_bytes
            );
            let tmp_meta_17d = fs::symlink_metadata(preserved_17d[0].path()).unwrap();
            assert_eq!(
                (tmp_meta_17d.dev(), tmp_meta_17d.ino()),
                *expected_d_id_17d.borrow()
            );
            fs::remove_file(preserved_17d[0].path()).unwrap();
        }

        // Inverse control & repetition after failures:
        // (1) Clean apply succeeds with zero leftover temp files;
        // (2) Immediate retry returns `AlreadyApplied` with a pure 64-char hex digest;
        // (3) Resetting source and repeating the control succeeds identically (zero leaked state).
        fs::write(&abs_path, original).unwrap();
        apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {},
                before_commit: || {},
                before_rollback: || {},
            },
        )
        .unwrap();
        assert_eq!(project.read_lib(), proposed);
        assert!(count_suggest_temps().is_empty());

        let already_applied_err = apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {},
                before_commit: || {},
                before_rollback: || {},
            },
        )
        .unwrap_err();
        let (already_path, already_hex) = assert_already_applied_digest(&already_applied_err);
        assert_eq!(already_path, Path::new("src/lib.rs"));
        assert_eq!(already_hex, sha256::to_hex(&proposed_hash));
        assert_eq!(project.read_lib(), proposed);
        assert!(count_suggest_temps().is_empty());

        fs::write(&abs_path, original).unwrap();
        apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {},
                before_commit: || {},
                before_rollback: || {},
            },
        )
        .unwrap();
        assert_eq!(project.read_lib(), proposed);
        assert!(count_suggest_temps().is_empty());
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        fs::write(&abs_path, original).unwrap();
        // Platforms without verified atomic exchange (including Windows) fail closed without
        // mutating `target_abs` or leaking `.tmp` files.
        let err = apply::atomic_replace_if_unchanged_with_hooks(
            &swap_target,
            proposed.as_bytes(),
            apply::SwapHooks {
                after_temp_sync: || {},
                before_commit: || {},
                before_rollback: || {},
            },
        )
        .unwrap_err();
        assert!(matches!(err, SuggestionError::Io { .. }));
        assert!(
            err.to_string()
                .contains("without verified atomic exchange support")
        );
        assert_eq!(project.read_lib(), original);
        let leftover: Vec<_> = fs::read_dir(project.path().join("src"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".ruvek-suggest-")
            })
            .collect();
        assert!(leftover.is_empty());
    }
}

#[test]
fn captures_and_enforces_release_profile_and_debug_assertions() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let (ls, cs) = line_col(source, start);
    let (le, ce) = line_col(source, end);

    let orig_pkg_id = package_id_for(project.path(), "sample@0.1.0");
    let orig_src_path = json_path_for(&project.path().join("src/lib.rs"));
    let capture_stdout = format!(
        concat!(
            r#"{{"reason":"compiler-message","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"variable does not need to be mutable","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"remove this `mut`","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
            "\n",
            r#"{{"reason":"compiler-artifact","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"profile":{{"opt_level":"3","debug_assertions":false,"test":false}},"features":[]}}"#,
            "\n",
            r#"{{"reason":"build-finished","success":true}}"#,
            "\n"
        ),
        pkg_id = orig_pkg_id,
        src_path = orig_src_path,
        start = start,
        end = end,
        ls = ls,
        le = le,
        cs = cs,
        ce = ce
    );

    let capture_policy = ValidationPolicy::new().with_extra_cargo_arg("--release");
    let catalog = capture_with_runner(
        project.path(),
        &capture_policy,
        &runner(|_, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: capture_stdout.clone(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap();
    let candidate = &catalog.candidates()[0];
    let profile = candidate
        .target()
        .unwrap()
        .profiles()
        .iter()
        .next()
        .unwrap();
    assert_eq!(profile.debug_assertions(), Some(false));
    assert_eq!(profile.opt_level(), Some("3"));
    let id = candidate.id().clone();

    // Negative 1: conflicting policy scope (`--profile dev`) fails closed before invoking Cargo.
    let called = RefCell::new(false);
    let conflict_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new()
            .with_extra_cargo_arg("--profile")
            .with_extra_cargo_arg("dev"),
        &runner(|_, _, _| {
            *called.borrow_mut() = true;
            Ok(build_finished_ok())
        }),
    )
    .unwrap_err();
    assert!(matches!(
        conflict_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert!(!*called.borrow());

    // Negative 2: validation emitting `dev` (`debug_assertions: true, opt_level: "0"`) fails.
    let wrong_profile_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let stage_pkg_id = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        wrong_profile_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Inverse control: non-conflicting policy flag (`--quiet`) preserves captured `--release`
    // scope and matches `opt_level: "3", debug_assertions: false`.
    let seen_args = RefCell::new(Vec::<String>::new());
    let result = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id),
        &ValidationPolicy::new().with_extra_cargo_arg("--quiet"),
        &runner(|stage_dir, _, args| {
            let stage_pkg_id = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            *seen_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"3\",\"debug_assertions\":false,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    );
    let args = seen_args.borrow();
    assert!(args.iter().any(|arg| arg == "--release"), "args={args:?}");
    assert!(args.iter().any(|arg| arg == "--quiet"), "args={args:?}");
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert!(result.is_ok());
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(result.unwrap_err(), SuggestionError::Io { .. }));
}

#[test]
fn clippy_captured_unused_mut_preserves_origin_features_and_cfg_test() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let (ls, cs) = line_col(source, start);
    let (le, ce) = line_col(source, end);

    let orig_pkg_id = package_id_for(project.path(), "sample@0.1.0");
    let orig_src_path = json_path_for(&project.path().join("src/lib.rs"));
    let capture_stdout = format!(
        concat!(
            r#"{{"reason":"compiler-message","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"variable does not need to be mutable","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"remove this `mut`","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
            "\n",
            r#"{{"reason":"compiler-artifact","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"profile":{{"opt_level":"0","debug_assertions":true,"test":true}},"features":["extra"]}}"#,
            "\n",
            r#"{{"reason":"build-finished","success":true}}"#,
            "\n"
        ),
        pkg_id = orig_pkg_id,
        src_path = orig_src_path,
        start = start,
        end = end,
        ls = ls,
        le = le,
        cs = cs,
        ce = ce
    );

    let capture_policy = ValidationPolicy::new()
        .with_origin(SuggestionOrigin::Clippy)
        .with_extra_cargo_arg("--features")
        .with_extra_cargo_arg("extra")
        .with_extra_cargo_arg("--tests");
    let catalog = capture_with_runner(
        project.path(),
        &capture_policy,
        &runner(|_, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: capture_stdout.clone(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap();
    assert_eq!(catalog.candidates().len(), 1);
    let candidate = &catalog.candidates()[0];
    assert_eq!(
        candidate.origin(),
        SuggestionOrigin::Clippy,
        "unused_mut captured via Clippy must remain bound to Clippy, not inferred as Rustc"
    );
    let target = candidate.target().unwrap();
    assert!(target.requires_cfg_test());
    assert!(target.features().unwrap().contains("extra"));
    let id = candidate.id().clone();

    // Negative 1: wrong features in validation artifact must fail.
    let wrong_features_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let stage_pkg_id = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":true}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        wrong_features_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Negative 2: missing cfg(test) (`profile.test: false`) in validation artifact must fail.
    let wrong_cfg_test_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let stage_pkg_id = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[\"extra\"]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        wrong_cfg_test_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Inverse control: validation runs `cargo clippy ... --features extra --tests` and matches
    // package, target, features, and cfg(test) profile.
    let seen_args = RefCell::new(Vec::<String>::new());
    let result = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, args| {
            let stage_pkg_id = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            *seen_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":true}},\"features\":[\"extra\"]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    );
    let args = seen_args.borrow();
    assert_eq!(args.first().map(String::as_str), Some("clippy"));
    assert!(args.iter().any(|arg| arg == "--features"));
    assert!(args.iter().any(|arg| arg == "extra"));
    assert!(args.iter().any(|arg| arg == "--tests"));
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        result.unwrap();
        assert_eq!(
            project.read_lib(),
            "pub fn demo() -> i32 {\n    let x = 1;\n    x\n}\n"
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(result.unwrap_err(), SuggestionError::Io { .. }));
}

#[test]
fn rejects_stale_json_after_earlier_line_edit_and_same_length_edit_outside_span() {
    let original =
        "fn a() {}\npub fn demo() -> i32 {\n    let mut x = 1;\n    let y = 1;\n    x + y\n}\n";
    let project = TempCrate::new(original);
    let original_snapshot = project.snapshot();
    let start = original.find("mut ").unwrap();
    let end = start + "mut ".len();
    let external_json = diagnostic_for_source(
        original,
        "unused_mut",
        "src/lib.rs",
        start,
        end,
        "",
        "MachineApplicable",
    );

    // Negative 1: earlier-line edit (+2 bytes) shifts byte offsets even with same target line text.
    let shifted =
        "fn aaa() {}\npub fn demo() -> i32 {\n    let mut x = 1;\n    let y = 1;\n    x + y\n}\n";
    fs::write(project.path().join("src/lib.rs"), shifted).unwrap();
    let shifted_snap = project.snapshot();
    let catalog = parse_suggestions(project.path(), &shifted_snap, &external_json).unwrap();
    assert!(catalog.candidates().is_empty());
    assert!(matches!(
        catalog.rejected()[0].reason(),
        SuggestionError::ConflictingRanges { .. }
    ));

    // Negative 2: edit AFTER the span with IDENTICAL byte length (`1` -> `2` on line 4).
    // External JSON bound to `original_snapshot` must reject instead of recomputing from altered disk.
    let same_len_altered =
        "fn a() {}\npub fn demo() -> i32 {\n    let mut x = 1;\n    let y = 2;\n    x + y\n}\n";
    assert_eq!(same_len_altered.len(), original.len());
    fs::write(project.path().join("src/lib.rs"), same_len_altered).unwrap();
    let altered_catalog =
        parse_suggestions(project.path(), &original_snapshot, &external_json).unwrap();
    assert!(
        altered_catalog.candidates().is_empty(),
        "external JSON must reject same-length edit outside span against original snapshot"
    );
    let (rej_path, rej_exp_hex, rej_act_hex) =
        assert_source_changed_digests(altered_catalog.rejected()[0].reason());
    assert_eq!(rej_path, Path::new("src/lib.rs"));
    assert_eq!(
        rej_exp_hex,
        sha256::to_hex(&sha256::digest(original.as_bytes()))
    );
    assert_eq!(
        rej_act_hex,
        sha256::to_hex(&sha256::digest(same_len_altered.as_bytes()))
    );

    // Inverse control: restoring original bytes accepts the external JSON.
    fs::write(project.path().join("src/lib.rs"), original).unwrap();
    let ok_catalog = parse_suggestions(project.path(), &original_snapshot, &external_json).unwrap();
    assert!(ok_catalog.rejected().is_empty());
    assert_eq!(ok_catalog.candidates().len(), 1);
}

#[test]
fn refuses_staging_directory_inside_workspace_root() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let stream = targeted_diagnostic_for_source(
        project.path(),
        source,
        "unused_mut",
        "src/lib.rs",
        (start, end),
        "",
        "MachineApplicable",
    );
    let catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    let id = catalog.candidates()[0].id().clone();

    for bad_stage_parent in [
        project.path().to_path_buf(),
        project.path().join("nested/stages"),
    ] {
        let err = apply_selected_with_runner(
            project.path(),
            &catalog,
            &Selection::exact(id.clone()),
            &ValidationPolicy::new().with_stage_parent_dir(bad_stage_parent.clone()),
            &runner(|_, _, _| Ok(build_finished_ok())),
        )
        .unwrap_err();
        assert!(
            matches!(err, SuggestionError::UnauthorizedSource { .. }),
            "expected UnauthorizedSource for {:?}, got {err:?}",
            bad_stage_parent
        );
    }
    assert!(
        !project.path().join("nested").exists(),
        "staging rejection must not create subdirectories inside workspace root"
    );
    assert_eq!(project.read_lib(), source);
}

#[test]
fn cargo_arg_origin_preserves_default_profile_repeated_scope_and_passthrough_order() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let (ls, cs) = line_col(source, start);
    let (le, ce) = line_col(source, end);

    let orig_pkg_id = package_id_for(project.path(), "sample@0.1.0");
    let orig_src_path = json_path_for(&project.path().join("src/lib.rs"));
    let dev_capture_stdout = format!(
        concat!(
            r#"{{"reason":"compiler-message","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"variable does not need to be mutable","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"remove this `mut`","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
            "\n",
            r#"{{"reason":"compiler-artifact","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"profile":{{"opt_level":"0","debug_assertions":true,"test":false}},"features":[]}}"#,
            "\n",
            r#"{{"reason":"build-finished","success":true}}"#,
            "\n"
        ),
        pkg_id = orig_pkg_id,
        src_path = orig_src_path,
        start = start,
        end = end,
        ls = ls,
        le = le,
        cs = cs,
        ce = ce
    );

    // 1. Default `dev` capture (`extra_cargo_args = []`) must reject validation attempts that
    // alter profile, features, or rustc passthrough (`--release`, `-r`, `--no-default-features`,
    // `-- --cfg alt`) BEFORE invoking Cargo.
    let dev_catalog = capture_with_runner(
        project.path(),
        &ValidationPolicy::new(),
        &runner(|_, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: dev_capture_stdout.clone(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap();
    let dev_id = dev_catalog.candidates()[0].id().clone();

    for conflicting_policy in [
        ValidationPolicy::new().with_extra_cargo_arg("--release"),
        ValidationPolicy::new().with_extra_cargo_arg("-r"),
        ValidationPolicy::new().with_extra_cargo_arg("--no-default-features"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--")
            .with_extra_cargo_arg("--cfg")
            .with_extra_cargo_arg("alt"),
    ] {
        let invoked = RefCell::new(false);
        let err = apply_selected_with_runner(
            project.path(),
            &dev_catalog,
            &Selection::exact(dev_id.clone()),
            &conflicting_policy,
            &runner(|_, _, _| {
                *invoked.borrow_mut() = true;
                Ok(build_finished_ok())
            }),
        )
        .unwrap_err();
        assert!(matches!(err, SuggestionError::ValidationFailed { .. }));
        assert!(
            !*invoked.borrow(),
            "Cargo must not run when validation alters default captured profile/scope"
        );
    }

    // 2. Repeated scope flags (`--features a --features b`) and `--` passthrough must be
    // preserved verbatim during `capture`, when reusing the same policy, and when adding
    // operational flags (`--color never --quiet`) before `--`.
    let release_multi_stdout = format!(
        concat!(
            r#"{{"reason":"compiler-message","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"message":{{"code":{{"code":"unused_mut","explanation":null}},"level":"warning","message":"variable does not need to be mutable","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":null,"suggestion_applicability":null}}],"children":[{{"level":"help","message":"remove this `mut`","spans":[{{"file_name":"src/lib.rs","byte_start":{start},"byte_end":{end},"line_start":{ls},"line_end":{le},"column_start":{cs},"column_end":{ce},"is_primary":true,"suggested_replacement":"","suggestion_applicability":"MachineApplicable"}}]}}]}}}}"#,
            "\n",
            r#"{{"reason":"compiler-artifact","package_id":"{pkg_id}","target":{{"name":"sample","kind":["lib"],"src_path":"{src_path}"}},"profile":{{"opt_level":"3","debug_assertions":false,"test":false}},"features":["a","b"]}}"#,
            "\n",
            r#"{{"reason":"build-finished","success":true}}"#,
            "\n"
        ),
        pkg_id = orig_pkg_id,
        src_path = orig_src_path,
        start = start,
        end = end,
        ls = ls,
        le = le,
        cs = cs,
        ce = ce
    );

    let capture_policy = ValidationPolicy::new()
        .with_extra_cargo_arg("--release")
        .with_extra_cargo_arg("--features")
        .with_extra_cargo_arg("a")
        .with_extra_cargo_arg("--features")
        .with_extra_cargo_arg("b")
        .with_extra_cargo_arg("--")
        .with_extra_cargo_arg("-D")
        .with_extra_cargo_arg("unused_mut");
    let seen_capture_args = RefCell::new(Vec::<String>::new());
    let multi_catalog = capture_with_runner(
        project.path(),
        &capture_policy,
        &runner(|_, _, args| {
            *seen_capture_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
            Ok(ToolOutput {
                status: Some(0),
                stdout: release_multi_stdout.clone(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap();
    let cap_args = seen_capture_args.borrow();
    assert_eq!(
        &cap_args[cap_args.len() - 8..],
        &[
            "--release",
            "--features",
            "a",
            "--features",
            "b",
            "--",
            "-D",
            "unused_mut"
        ]
    );
    let multi_id = multi_catalog.candidates()[0].id().clone();

    let stage_release_stdout = |stage_dir: &Path| -> String {
        let stage_pkg_id = package_id_for(stage_dir, "sample@0.1.0");
        let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
        format!(
            "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"3\",\"debug_assertions\":false,\"test\":false}},\"features\":[\"a\",\"b\"]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
        )
    };

    // Reusing the exact same `capture_policy` plus operational flags must not duplicate scope
    // flags and must place operational flags BEFORE `--`.
    let seen_val_args = RefCell::new(Vec::<String>::new());
    let val_policy = ValidationPolicy::new()
        .with_extra_cargo_arg("--color")
        .with_extra_cargo_arg("never")
        .with_extra_cargo_arg("--quiet");
    let val_result = apply_selected_with_runner(
        project.path(),
        &multi_catalog,
        &Selection::exact(multi_id.clone()),
        &val_policy,
        &runner(|stage_dir, _, args| {
            *seen_val_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
            Ok(ToolOutput {
                status: Some(0),
                stdout: stage_release_stdout(stage_dir),
                stderr: String::new(),
            })
        }),
    );
    let v_args = seen_val_args.borrow();
    assert_eq!(
        &v_args[v_args.len() - 12..],
        &[
            "--lib",
            "--release",
            "--features",
            "a",
            "--features",
            "b",
            "--color",
            "never",
            "--quiet",
            "--",
            "-D",
            "unused_mut"
        ]
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        val_result.unwrap();
        fs::write(project.path().join("src/lib.rs"), source).unwrap();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(
        val_result.unwrap_err(),
        SuggestionError::Io { .. }
    ));

    // Reusing `capture_policy` verbatim on `apply_selected_with_runner` produces identical scope
    // without duplication.
    let seen_same_policy_args = RefCell::new(Vec::<String>::new());
    let same_result = apply_selected_with_runner(
        project.path(),
        &multi_catalog,
        &Selection::exact(multi_id),
        &capture_policy,
        &runner(|stage_dir, _, args| {
            *seen_same_policy_args.borrow_mut() =
                args.iter().map(|arg| (*arg).to_owned()).collect();
            Ok(ToolOutput {
                status: Some(0),
                stdout: stage_release_stdout(stage_dir),
                stderr: String::new(),
            })
        }),
    );
    let sp_args = seen_same_policy_args.borrow();
    assert_eq!(
        &sp_args[sp_args.len() - 9..],
        &[
            "--lib",
            "--release",
            "--features",
            "a",
            "--features",
            "b",
            "--",
            "-D",
            "unused_mut"
        ]
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        same_result.unwrap();
        fs::write(project.path().join("src/lib.rs"), source).unwrap();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(
        same_result.unwrap_err(),
        SuggestionError::Io { .. }
    ));

    // 3. External JSON stream (`parse_suggestions`) accepts caller-supplied repeated scope flags
    // verbatim without dropping the second `--features`.
    let snap = project.snapshot();
    let ext_catalog = parse_suggestions(project.path(), &snap, &release_multi_stdout).unwrap();
    let ext_id = ext_catalog.candidates()[0].id().clone();
    let seen_ext_args = RefCell::new(Vec::<String>::new());
    let ext_result = apply_selected_with_runner(
        project.path(),
        &ext_catalog,
        &Selection::exact(ext_id),
        &capture_policy,
        &runner(|stage_dir, _, args| {
            *seen_ext_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
            Ok(ToolOutput {
                status: Some(0),
                stdout: stage_release_stdout(stage_dir),
                stderr: String::new(),
            })
        }),
    );
    let e_args = seen_ext_args.borrow();
    assert_eq!(
        &e_args[e_args.len() - 9..],
        &[
            "--lib",
            "--release",
            "--features",
            "a",
            "--features",
            "b",
            "--",
            "-D",
            "unused_mut"
        ]
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert!(ext_result.is_ok());
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(
        ext_result.unwrap_err(),
        SuggestionError::Io { .. }
    ));
}

#[test]
fn restricts_capture_and_validation_to_readonly_args_and_contained_manifests() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let outside = TempCrate::new(source);
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let stream = targeted_diagnostic_for_source(
        project.path(),
        source,
        "unused_mut",
        "src/lib.rs",
        (start, end),
        "",
        "MachineApplicable",
    );
    let ext_catalog = parse_suggestions(project.path(), &snap, &stream).unwrap();
    let ext_id = ext_catalog.candidates()[0].id().clone();

    let outside_manifest = outside.path().join("Cargo.toml");
    let live_abs_manifest = project.path().join("Cargo.toml");

    let mut forbidden_policies = vec![
        ValidationPolicy::new().with_extra_cargo_arg("--fix"),
        ValidationPolicy::new()
            .with_origin(SuggestionOrigin::Clippy)
            .with_extra_cargo_arg("--fix"),
        ValidationPolicy::new().with_extra_cargo_arg("--allow-dirty"),
        ValidationPolicy::new().with_extra_cargo_arg("--allow-staged"),
        ValidationPolicy::new().with_extra_cargo_arg("--broken-code"),
        ValidationPolicy::new().with_extra_cargo_arg("--edition-idioms"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--")
            .with_extra_cargo_arg("--fix"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--")
            .with_extra_cargo_arg("-o")
            .with_extra_cargo_arg("out.rmeta"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--out-dir")
            .with_extra_cargo_arg("artifacts"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--target-dir")
            .with_extra_cargo_arg("override-target"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--lockfile-path")
            .with_extra_cargo_arg("Cargo.lock"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--config")
            .with_extra_cargo_arg("build.jobs=4"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("-C")
            .with_extra_cargo_arg(outside.path().to_string_lossy().into_owned()),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--manifest-path")
            .with_extra_cargo_arg(outside_manifest.to_string_lossy().into_owned()),
        ValidationPolicy::new()
            .with_extra_cargo_arg(format!("--manifest-path={}", outside_manifest.display())),
        // Even an absolute path to the live workspace's own `Cargo.toml` must be refused because
        // replaying it during staged validation would compile the live crate outside `stage_dir`.
        ValidationPolicy::new()
            .with_extra_cargo_arg("--manifest-path")
            .with_extra_cargo_arg(live_abs_manifest.to_string_lossy().into_owned()),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--manifest-path")
            .with_extra_cargo_arg("../outside/Cargo.toml"),
        ValidationPolicy::new()
            .with_extra_cargo_arg("--features")
            .with_extra_cargo_arg("--fix"),
    ];

    forbidden_policies.push(
        ValidationPolicy::new()
            .with_extra_cargo_arg("--manifest-path")
            .with_extra_cargo_arg("missing/Cargo.toml"),
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(outside.path(), project.path().join("linked_sub")).unwrap();
        forbidden_policies.push(
            ValidationPolicy::new()
                .with_extra_cargo_arg("--manifest-path")
                .with_extra_cargo_arg("linked_sub/Cargo.toml"),
        );
    }

    for bad_policy in &forbidden_policies {
        let capture_called = RefCell::new(false);
        let cap_err = capture_with_runner(
            project.path(),
            bad_policy,
            &runner(|_, _, _| {
                *capture_called.borrow_mut() = true;
                Ok(build_finished_ok())
            }),
        )
        .unwrap_err();
        assert!(
            matches!(cap_err, SuggestionError::ValidationFailed { .. }),
            "expected ValidationFailed on capture for {bad_policy:?}, got {cap_err:?}"
        );
        assert!(
            !*capture_called.borrow(),
            "Cargo must never be spawned during capture for {bad_policy:?}"
        );

        let val_called = RefCell::new(false);
        let val_err = apply_selected_with_runner(
            project.path(),
            &ext_catalog,
            &Selection::exact(ext_id.clone()),
            bad_policy,
            &runner(|stage_dir, _, _| {
                *val_called.borrow_mut() = true;
                Ok(staged_artifact_ok(stage_dir))
            }),
        )
        .unwrap_err();
        assert!(
            matches!(val_err, SuggestionError::ValidationFailed { .. }),
            "expected ValidationFailed on validation for {bad_policy:?}, got {val_err:?}"
        );
        assert!(
            !*val_called.borrow(),
            "Cargo must never be spawned during validation for {bad_policy:?}"
        );
    }
    assert_eq!(project.read_lib(), source);

    // Inverse control: a relative, non-symlink `Cargo.toml` contained inside the workspace and
    // disposable validation copy is permitted.
    let pkg_id = package_id_for(project.path(), "sample@0.1.0");
    let orig_src = json_path_for(&project.path().join("src/lib.rs"));
    let (ls, cs) = line_col(source, start);
    let (le, ce) = line_col(source, end);
    let ok_capture_stdout = format!(
        "{{\"reason\":\"compiler-message\",\"package_id\":\"{pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{orig_src}\"}},\"message\":{{\"code\":{{\"code\":\"unused_mut\",\"explanation\":null}},\"level\":\"warning\",\"message\":\"unused mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":null,\"suggestion_applicability\":null}}],\"children\":[{{\"level\":\"help\",\"message\":\"remove mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":\"\",\"suggestion_applicability\":\"MachineApplicable\"}}]}}]}}}}\n{{\"reason\":\"compiler-artifact\",\"package_id\":\"{pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{orig_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
    );
    let contained_policy = ValidationPolicy::new()
        .with_extra_cargo_arg("--manifest-path")
        .with_extra_cargo_arg("Cargo.toml")
        .with_extra_cargo_arg("--locked");
    let ok_cat = capture_with_runner(
        project.path(),
        &contained_policy,
        &runner(|_, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: ok_capture_stdout.clone(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap();
    assert_eq!(ok_cat.candidates().len(), 1);
    let ok_id = ok_cat.candidates()[0].id().clone();
    let seen_stage_args = RefCell::new(Vec::<String>::new());
    let ok_apply = apply_selected_with_runner(
        project.path(),
        &ok_cat,
        &Selection::exact(ok_id),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, args| {
            *seen_stage_args.borrow_mut() = args.iter().map(|arg| (*arg).to_owned()).collect();
            let stage_pkg = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    );
    let stage_args = seen_stage_args.borrow();
    assert!(
        stage_args
            .windows(2)
            .any(|w| w == ["--manifest-path", "Cargo.toml"])
    );
    assert!(stage_args.iter().any(|arg| arg == "--locked"));
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert!(ok_apply.is_ok());
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(ok_apply.unwrap_err(), SuggestionError::Io { .. }));
}

#[test]
fn verifies_compiler_artifact_originates_inside_workspace_and_staging_copy() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    let outside = TempCrate::new(source);
    fs::create_dir_all(project.path().join("crates/member_a/src")).unwrap();
    fs::create_dir_all(project.path().join("crates/member_b/src")).unwrap();
    fs::write(
        project.path().join("crates/member_a/Cargo.toml"),
        "[package]\nname = \"member_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        project.path().join("crates/member_b/Cargo.toml"),
        "[package]\nname = \"member_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(project.path().join("crates/member_a/src/lib.rs"), source).unwrap();
    fs::write(project.path().join("crates/member_b/src/lib.rs"), source).unwrap();

    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let (ls, cs) = line_col(source, start);
    let (le, ce) = line_col(source, end);

    // 1. Diagnostics claiming a non-path (`registry+...`) or out-of-workspace `package_id` are
    // refused during parsing.
    let outside_pkg_id = package_id_for(outside.path(), "sample@0.1.0");
    for foreign_pkg in [
        "registry+https://github.com/rust-lang/crates.io-index#sample@0.1.0",
        outside_pkg_id.as_str(),
    ] {
        let foreign_msg = format!(
            "{{\"reason\":\"compiler-message\",\"package_id\":\"{foreign_pkg}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"]}},\"message\":{{\"code\":{{\"code\":\"unused_mut\",\"explanation\":null}},\"level\":\"warning\",\"message\":\"unused mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":null,\"suggestion_applicability\":null}}],\"children\":[{{\"level\":\"help\",\"message\":\"remove mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":\"\",\"suggestion_applicability\":\"MachineApplicable\"}}]}}]}}}}\n"
        );
        let cat = parse_suggestions(project.path(), &snap, &foreign_msg).unwrap();
        assert!(cat.candidates().is_empty(), "foreign_pkg={foreign_pkg}");
        assert!(matches!(
            cat.rejected()[0].reason(),
            SuggestionError::UnauthorizedSource { .. }
        ));
    }

    // 2. Capture from `crates/member_a#0.1.0` (modern Cargo `#0.1.0` shorthand without `name@`).
    let member_a_pkg = package_id_for(&project.path().join("crates/member_a"), "0.1.0");
    let member_a_src = json_path_for(&project.path().join("crates/member_a/src/lib.rs"));
    let member_a_stream = format!(
        "{{\"reason\":\"compiler-message\",\"package_id\":\"{member_a_pkg}\",\"target\":{{\"name\":\"shared_lib\",\"kind\":[\"lib\"],\"src_path\":\"{member_a_src}\"}},\"message\":{{\"code\":{{\"code\":\"unused_mut\",\"explanation\":null}},\"level\":\"warning\",\"message\":\"unused mut\",\"spans\":[{{\"file_name\":\"crates/member_a/src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":null,\"suggestion_applicability\":null}}],\"children\":[{{\"level\":\"help\",\"message\":\"remove mut\",\"spans\":[{{\"file_name\":\"crates/member_a/src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":\"\",\"suggestion_applicability\":\"MachineApplicable\"}}]}}]}}}}\n{{\"reason\":\"compiler-artifact\",\"package_id\":\"{member_a_pkg}\",\"target\":{{\"name\":\"shared_lib\",\"kind\":[\"lib\"],\"src_path\":\"{member_a_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
    );
    let catalog = parse_suggestions(project.path(), &snap, &member_a_stream).unwrap();
    assert_eq!(catalog.candidates().len(), 1);
    let id = catalog.candidates()[0].id().clone();

    // Negative A: validation emits artifact for the LIVE workspace (`project.path()`) instead of
    // `stage_dir` -> must fail closed!
    let live_artifact_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|_stage_dir, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{member_a_pkg}\",\"target\":{{\"name\":\"shared_lib\",\"kind\":[\"lib\"]}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        live_artifact_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Negative B: validation emits artifact for sibling workspace member `crates/member_b#0.1.0`
    // (same `#0.1.0` suffix, same target name `shared_lib`, different relative package path!) ->
    // must fail closed!
    let wrong_member_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let member_b_stage = package_id_for(&stage_dir.join("crates/member_b"), "0.1.0");
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{member_b_stage}\",\"target\":{{\"name\":\"shared_lib\",\"kind\":[\"lib\"]}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        wrong_member_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Negative C: validation emits a registry artifact with matching name/version -> fails closed!
    let registry_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|_stage_dir, _, _| {
            Ok(ToolOutput {
                status: Some(0),
                stdout: "{\"reason\":\"compiler-artifact\",\"package_id\":\"registry+https://github.com/rust-lang/crates.io-index#member_a@0.1.0\",\"target\":{\"name\":\"shared_lib\",\"kind\":[\"lib\"]},\"profile\":{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false},\"features\":[]}\n{\"reason\":\"build-finished\",\"success\":true}\n".to_owned(),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        registry_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Negative D: `package_id` claims `stage_dir`, while `manifest_path` or `target.src_path`
    // points outside `stage_dir` -> fails closed!
    let live_manifest_str = project
        .path()
        .join("crates/member_a/Cargo.toml")
        .to_string_lossy()
        .replace('\\', "/");
    let mismatched_manifest_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let member_a_stage = package_id_for(&stage_dir.join("crates/member_a"), "0.1.0");
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{member_a_stage}\",\"manifest_path\":\"{live_manifest_str}\",\"target\":{{\"name\":\"shared_lib\",\"kind\":[\"lib\"]}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        mismatched_manifest_err,
        SuggestionError::ValidationFailed { .. }
    ));

    // Inverse control: validation emits artifact originating at `stage_dir/crates/member_a#0.1.0`.
    let valid_res = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let member_a_stage = package_id_for(&stage_dir.join("crates/member_a"), "0.1.0");
            let member_a_stage_src = json_path_for(&stage_dir.join("crates/member_a/src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{member_a_stage}\",\"target\":{{\"name\":\"shared_lib\",\"kind\":[\"lib\"],\"src_path\":\"{member_a_stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        valid_res.unwrap();
        assert_eq!(
            fs::read_to_string(project.path().join("crates/member_a/src/lib.rs")).unwrap(),
            "pub fn demo() -> i32 {\n    let x = 1;\n    x\n}\n"
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(valid_res.unwrap_err(), SuggestionError::Io { .. }));
}

#[test]
fn refuses_undetermined_or_changed_target_src_path_and_post_cargo_staging_tamper() {
    let source = "pub fn demo() -> i32 {\n    let mut x = 1;\n    x\n}\n";
    let project = TempCrate::new(source);
    fs::write(
        project.path().join("src/other.rs"),
        "pub fn demo() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    let snap = project.snapshot();
    let start = source.find("mut ").unwrap();
    let end = start + "mut ".len();
    let (ls, cs) = line_col(source, start);
    let (le, ce) = line_col(source, end);
    let pkg_id = package_id_for(project.path(), "sample@0.1.0");

    // 1. Undetermined target (`target` missing altogether) must fail closed before spawning Cargo.
    let untargeted_stream = diagnostic_for_source(
        source,
        "unused_mut",
        "src/lib.rs",
        start,
        end,
        "",
        "MachineApplicable",
    );
    let untargeted_cat = parse_suggestions(project.path(), &snap, &untargeted_stream).unwrap();
    let untargeted_id = untargeted_cat.candidates()[0].id().clone();
    let spawned = RefCell::new(false);
    let untargeted_err = apply_selected_with_runner(
        project.path(),
        &untargeted_cat,
        &Selection::exact(untargeted_id),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            *spawned.borrow_mut() = true;
            Ok(staged_artifact_ok(stage_dir))
        }),
    )
    .unwrap_err();
    assert!(matches!(
        untargeted_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert!(!*spawned.borrow());

    // 2. Undetermined `target.src_path` on capture diagnostic must fail closed before spawning Cargo.
    let no_src_stream = format!(
        "{{\"reason\":\"compiler-message\",\"package_id\":\"{pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"]}},\"message\":{{\"code\":{{\"code\":\"unused_mut\",\"explanation\":null}},\"level\":\"warning\",\"message\":\"unused mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":null,\"suggestion_applicability\":null}}],\"children\":[{{\"level\":\"help\",\"message\":\"remove mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":\"\",\"suggestion_applicability\":\"MachineApplicable\"}}]}}]}}}}\n"
    );
    let no_src_cat = parse_suggestions(project.path(), &snap, &no_src_stream).unwrap();
    let no_src_id = no_src_cat.candidates()[0].id().clone();
    let spawned_no_src = RefCell::new(false);
    let no_src_err = apply_selected_with_runner(
        project.path(),
        &no_src_cat,
        &Selection::exact(no_src_id),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            *spawned_no_src.borrow_mut() = true;
            Ok(staged_artifact_ok(stage_dir))
        }),
    )
    .unwrap_err();
    assert!(matches!(
        no_src_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert!(!*spawned_no_src.borrow());

    // 3. Valid capture bound to `src/lib.rs`, followed by:
    //    (a) validation artifact missing `target.src_path` (undetermined validation target),
    //    (b) `Cargo.toml` `[lib] path = "src/other.rs"` switching compilation to `src/other.rs`
    //        in the same package, and
    //    (c) mid-Cargo mutation of `stage_dir/src/lib.rs` caught by post-Cargo byte comparison.
    let orig_src = json_path_for(&project.path().join("src/lib.rs"));
    let valid_stream = format!(
        "{{\"reason\":\"compiler-message\",\"package_id\":\"{pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{orig_src}\"}},\"message\":{{\"code\":{{\"code\":\"unused_mut\",\"explanation\":null}},\"level\":\"warning\",\"message\":\"unused mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":null,\"suggestion_applicability\":null}}],\"children\":[{{\"level\":\"help\",\"message\":\"remove mut\",\"spans\":[{{\"file_name\":\"src/lib.rs\",\"byte_start\":{start},\"byte_end\":{end},\"line_start\":{ls},\"line_end\":{le},\"column_start\":{cs},\"column_end\":{ce},\"is_primary\":true,\"suggested_replacement\":\"\",\"suggestion_applicability\":\"MachineApplicable\"}}]}}]}}}}\n{{\"reason\":\"compiler-artifact\",\"package_id\":\"{pkg_id}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{orig_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
    );
    let catalog = parse_suggestions(project.path(), &snap, &valid_stream).unwrap();
    let candidate = &catalog.candidates()[0];
    let id = candidate.id().clone();
    let diff_preview = preview(project.path(), candidate).unwrap();

    // (a) Validation artifact omitting `target.src_path` fails closed.
    let missing_val_src_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let stage_pkg = package_id_for(stage_dir, "sample@0.1.0");
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"]}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        missing_val_src_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert_eq!(project.read_lib(), source);

    // (b) `Cargo.toml` altered to `[lib] path = "src/other.rs"` so Cargo validates `src/other.rs`
    // in the same package instead of `src/lib.rs` -> fails closed!
    fs::write(
        project.path().join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\npath = \"src/other.rs\"\n",
    )
    .unwrap();
    let switched_lib_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            let stage_pkg = package_id_for(stage_dir, "sample@0.1.0");
            let other_src = json_path_for(&stage_dir.join("src/other.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{other_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        switched_lib_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert_eq!(project.read_lib(), source);

    // Restore `Cargo.toml` `[lib] path = "src/lib.rs"`.
    fs::write(
        project.path().join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\npath = \"src/lib.rs\"\n",
    )
    .unwrap();

    // (c) Staged file bytes mutated during Cargo validation (same-length truncation inside
    // `stage_dir/src/lib.rs`) must be caught by post-Cargo staging byte comparison and refused!
    let stage_tamper_err = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id.clone()),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            fs::write(
                stage_dir.join("src/lib.rs"),
                "pub fn demo() -> i32 {\n    let x = 9;\n    x\n}\n",
            )
            .unwrap();
            let stage_pkg = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    )
    .unwrap_err();
    assert!(matches!(
        stage_tamper_err,
        SuggestionError::ValidationFailed { .. }
    ));
    assert_eq!(project.read_lib(), source);

    // Inverse control: matching `target.src_path` (`src/lib.rs`) and intact staged bytes succeed
    // and prove the exact validated proposal bytes are installed on disk.
    let seen_staged_bytes = RefCell::new(Vec::<u8>::new());
    let ok_res = apply_selected_with_runner(
        project.path(),
        &catalog,
        &Selection::exact(id),
        &ValidationPolicy::new(),
        &runner(|stage_dir, _, _| {
            *seen_staged_bytes.borrow_mut() = fs::read(stage_dir.join("src/lib.rs")).unwrap();
            let stage_pkg = package_id_for(stage_dir, "sample@0.1.0");
            let stage_src = json_path_for(&stage_dir.join("src/lib.rs"));
            Ok(ToolOutput {
                status: Some(0),
                stdout: format!(
                    "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{stage_pkg}\",\"target\":{{\"name\":\"sample\",\"kind\":[\"lib\"],\"src_path\":\"{stage_src}\"}},\"profile\":{{\"opt_level\":\"0\",\"debug_assertions\":true,\"test\":false}},\"features\":[]}}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"
                ),
                stderr: String::new(),
            })
        }),
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let outcome = ok_res.unwrap();
        let installed_bytes = fs::read(project.path().join("src/lib.rs")).unwrap();
        assert_eq!(installed_bytes, *seen_staged_bytes.borrow());
        assert_eq!(
            outcome.applied_sha256_hex(),
            diff_preview.proposed_sha256_hex()
        );
        assert_eq!(
            sha256::to_hex(&sha256::digest(&installed_bytes)),
            diff_preview.proposed_sha256_hex()
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        assert_eq!(
            sha256::to_hex(&sha256::digest(&seen_staged_bytes.borrow())),
            diff_preview.proposed_sha256_hex()
        );
        assert!(matches!(ok_res.unwrap_err(), SuggestionError::Io { .. }));
        assert_eq!(project.read_lib(), source);
    }
}
