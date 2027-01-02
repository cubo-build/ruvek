// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "check")]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ruvek::check::{
    CheckDiagnostic, CheckErrorKind, CheckOutcome, CheckReport, check, check_roots,
};

const INCOMPLETE: &str = "incomplete [test-conditional-assertion]";

const BYPASS: &str = r#"
#[test]
fn subject() {
    if std::env::var_os("RUN_EXTRA_ASSERTION").is_some() {
        assert_eq!(2 + 2, 4);
    }
}
"#;

const CLEAN: &str = "fn clean() {}\n";

struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-roots-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create fixture: {error}"),
            }
        }
    }

    fn write(&self, relative: &str, content: impl AsRef<[u8]>) {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn mkdir(&self, relative: &str) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn check_cmd() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ruvek"));
    command.arg("check");
    command
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

fn summary_stderr(report: &CheckReport, root: &Path) -> String {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    report.write_summary(root, &mut out, &mut errors).unwrap();
    assert!(out.is_empty());
    String::from_utf8(errors).unwrap()
}

fn render_pair(report: &CheckReport) -> (String, String) {
    let mut text = Vec::new();
    let mut json = Vec::new();
    report.write_text(&mut text).unwrap();
    report.write_json(&mut json).unwrap();
    (
        String::from_utf8(text).unwrap(),
        String::from_utf8(json).unwrap(),
    )
}

#[derive(Debug, PartialEq, Eq)]
struct DiagnosticKey {
    path: PathBuf,
    position: Option<(usize, usize)>,
    is_violation: bool,
}

fn diagnostic_keys(diagnostics: &[CheckDiagnostic]) -> Vec<DiagnosticKey> {
    diagnostics
        .iter()
        .map(|item| DiagnosticKey {
            path: item.location().path().to_owned(),
            position: item.location().position(),
            is_violation: item.is_violation(),
        })
        .collect()
}

fn non_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(stripped) = path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        return PathBuf::from(stripped);
    }
    path.to_path_buf()
}

#[test]
fn overlapping_and_alias_roots_deduplicate_and_preserve_order() {
    let fixture = Fixture::new("overlap");
    fixture.write("top.rs", BYPASS);
    fixture.write("sub/nested.rs", BYPASS);
    fixture.write("sub/clean.rs", CLEAN);

    let root = &fixture.0;
    let normal_root = non_verbatim(root);
    let sub = root.join("sub");
    let alias_cur = normal_root.join("sub").join(".");
    let alias_parent = normal_root.join("sub").join("..").join("sub");

    let parent_first = check_roots([root, &sub, &alias_cur, &alias_parent]);
    let child_first = check_roots([&alias_parent, &sub, root]);

    assert_eq!(parent_first.outcome(), CheckOutcome::Violation);
    assert_eq!(parent_first.coverage().examined(), 3);
    assert_eq!(child_first.outcome(), CheckOutcome::Violation);
    assert_eq!(child_first.coverage().examined(), 3);

    let expected = vec![
        DiagnosticKey {
            path: Path::new("sub").join("nested.rs"),
            position: Some((3, 4)),
            is_violation: true,
        },
        DiagnosticKey {
            path: PathBuf::from("top.rs"),
            position: Some((3, 4)),
            is_violation: true,
        },
    ];
    assert_eq!(diagnostic_keys(parent_first.diagnostics()), expected);
    assert_eq!(diagnostic_keys(child_first.diagnostics()), expected);
}

#[test]
fn disjoint_roots_preserve_relative_display_names_in_reproducible_order() {
    let fixture = Fixture::new("disjoint");
    fixture.write("alpha/lib.rs", BYPASS);
    fixture.write("beta/lib.rs", BYPASS);

    let alpha = fixture.0.join("alpha");
    let beta = fixture.0.join("beta");

    let forward = check_roots([&alpha, &beta]);
    let reversed = check_roots([&beta, &alpha]);

    assert_eq!(forward.outcome(), CheckOutcome::Violation);
    assert_eq!(forward.coverage().examined(), 2);
    assert_eq!(
        diagnostic_keys(forward.diagnostics()),
        diagnostic_keys(reversed.diagnostics())
    );
    let paths: Vec<PathBuf> = forward
        .diagnostics()
        .iter()
        .map(|item| item.location().path().to_owned())
        .collect();
    assert_eq!(
        paths,
        [
            Path::new("alpha").join("lib.rs"),
            Path::new("beta").join("lib.rs"),
        ]
    );
}

#[test]
fn gitignored_and_excluded_requested_roots_identify_path_and_exit_two() {
    let fixture = Fixture::new("ignored-root");
    fixture.write(".gitignore", "/ignored/\n");
    fixture.write("ignored/nested/clean.rs", CLEAN);
    fixture.write("target/clean.rs", CLEAN);
    fixture.write("fixtures/clean.rs", CLEAN);
    fixture.write("src/clean.rs", CLEAN);

    let ignored_nested = fixture.0.join("ignored").join("nested");
    let report = check(&ignored_nested);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert_eq!(report.coverage().examined(), 0);
    assert_eq!(report.coverage().discovery_errors(), 1);
    assert_eq!(report.diagnostics().len(), 1);
    assert_eq!(report.diagnostics()[0].location().path(), Path::new("."));
    assert_eq!(
        report.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Discovery)
    );
    assert!(
        report.diagnostics()[0]
            .message()
            .contains("ignored by .gitignore")
    );
    assert!(
        summary_stderr(&report, &ignored_nested).contains(&ignored_nested.display().to_string())
    );

    let multi_report = check_roots([&ignored_nested]);
    assert_eq!(multi_report.outcome(), CheckOutcome::Incomplete);
    assert_eq!(multi_report.coverage().discovery_errors(), 1);
    assert_eq!(
        multi_report.diagnostics()[0].location().path(),
        ignored_nested.as_path()
    );

    for rel in ["ignored", "ignored/nested", "target", "fixtures"] {
        let expected_rel: PathBuf = Path::new(rel).components().collect();
        let output = check_cmd()
            .current_dir(&fixture.0)
            .arg(rel)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{rel}: {output:?}");
        assert!(stderr(&output).contains(INCOMPLETE), "{rel}: {output:?}");
        assert!(
            stderr(&output).contains(&expected_rel.display().to_string()),
            "{rel}: {output:?}"
        );
        assert!(
            stderr(&output).contains("Provide a readable directory"),
            "{rel}: {output:?}"
        );
        assert!(
            !stderr(&output).contains("no Rust source files were selected"),
            "{rel}: {output:?}"
        );

        let json_output = check_cmd()
            .current_dir(&fixture.0)
            .args(["--json", rel])
            .output()
            .unwrap();
        assert_eq!(json_output.status.code(), Some(2), "{rel}: {json_output:?}");
        assert!(
            stdout(&json_output).contains(r#""error_category":"discovery""#),
            "{rel}: {json_output:?}"
        );
    }

    // Repeat the control after failures to verify no state leaked.
    let control = check_cmd()
        .current_dir(&fixture.0)
        .arg("src")
        .output()
        .unwrap();
    assert_eq!(control.status.code(), Some(0), "{control:?}");
}

#[test]
fn nested_gitignores_prune_excluded_files_and_keep_negated_matches() {
    let fixture = Fixture::new("nested-gitignore");
    fixture.write(
        ".gitignore",
        "# comment\n/root.rs\n*.gen.rs\nblocked/\n!blocked/keep.rs\n**/cache[0-9].rs\n",
    );
    fixture.write("root.rs", "fn broken(\n");
    fixture.write("sub/root.rs", CLEAN);
    fixture.write("sub/.gitignore", "!keep.gen.rs\n/drop.rs\n");
    fixture.write("sub/keep.gen.rs", CLEAN);
    fixture.write("sub/skip.gen.rs", "fn broken(\n");
    fixture.write("sub/drop.rs", "fn broken(\n");
    fixture.write("sub/nested/drop.rs", CLEAN);
    fixture.write("blocked/keep.rs", "fn broken(\n");
    fixture.write("sub/deep/cache4.rs", "fn broken(\n");
    fixture.write("sub/deep/cachea.rs", CLEAN);

    let report = check(&fixture.0);
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    assert_eq!(report.coverage().examined(), 4);
    assert!(report.diagnostics().is_empty());
}

#[test]
fn relative_root_escaping_workspace_boundary_exits_two() {
    let parent = Fixture::new("escape-parent");
    let workspace = parent.mkdir("workspace");
    parent.write("workspace/lib.rs", CLEAN);
    parent.write("outside/secret.rs", BYPASS);

    let output = check_cmd()
        .current_dir(&workspace)
        .arg("../outside")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(stderr(&output).contains(INCOMPLETE), "{output:?}");
    assert!(
        stderr(&output).contains("escapes the workspace boundary"),
        "{output:?}"
    );

    // Repeat the control after failure to verify no state leaked.
    let control = check_cmd().current_dir(&workspace).output().unwrap();
    assert_eq!(control.status.code(), Some(0), "{control:?}");
}

#[test]
fn distinguishes_valid_empty_directory_from_failed_traversal() {
    let fixture = Fixture::new("empty-vs-failed");
    let empty_dir = fixture.mkdir("empty");
    let valid_dir = fixture.mkdir("valid");
    fixture.write("valid/lib.rs", CLEAN);
    let missing_dir = fixture.0.join("missing");

    let empty_report = check(&empty_dir);
    assert_eq!(empty_report.outcome(), CheckOutcome::Incomplete);
    assert_eq!(empty_report.coverage().selected(), 0);
    assert_eq!(empty_report.coverage().discovery_errors(), 0);
    assert_eq!(empty_report.diagnostics().len(), 1);
    assert_eq!(
        empty_report.diagnostics()[0].location().path(),
        Path::new(".")
    );
    assert_eq!(
        empty_report.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Empty)
    );
    assert_eq!(
        empty_report.diagnostics()[0].message(),
        "no Rust source files were selected"
    );
    assert_eq!(
        empty_report.diagnostics()[0].action(),
        "Choose a directory containing Rust source and retry."
    );
    assert!(summary_stderr(&empty_report, &empty_dir).contains(&empty_dir.display().to_string()));

    let missing_report = check(&missing_dir);
    assert_eq!(missing_report.outcome(), CheckOutcome::Incomplete);
    assert_eq!(missing_report.coverage().discovery_errors(), 1);
    assert_eq!(missing_report.diagnostics().len(), 1);
    assert_eq!(
        missing_report.diagnostics()[0].location().path(),
        Path::new(".")
    );
    assert_eq!(
        missing_report.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Discovery)
    );
    assert_eq!(
        missing_report.diagnostics()[0].action(),
        "Provide a readable directory and retry."
    );
    assert!(
        summary_stderr(&missing_report, &missing_dir).contains(&missing_dir.display().to_string())
    );

    // Multi-root accounts for the empty requested root even when another root has files.
    let mixed = check_roots([&valid_dir, &empty_dir]);
    assert_eq!(mixed.outcome(), CheckOutcome::Incomplete);
    assert_eq!(mixed.coverage().examined(), 1);
    assert_eq!(mixed.coverage().discovery_errors(), 0);
    assert_eq!(mixed.diagnostics().len(), 1);
    assert_eq!(
        mixed.diagnostics()[0].location().path(),
        empty_dir.as_path()
    );
    assert_eq!(
        mixed.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Empty)
    );
    assert_eq!(
        mixed.diagnostics()[0].message(),
        "no Rust source files were selected"
    );

    let mixed_missing = check_roots([&valid_dir, &missing_dir]);
    assert_eq!(mixed_missing.outcome(), CheckOutcome::Incomplete);
    assert_eq!(mixed_missing.coverage().examined(), 1);
    assert_eq!(mixed_missing.coverage().discovery_errors(), 1);
    assert_eq!(mixed_missing.diagnostics().len(), 1);
    assert_eq!(
        mixed_missing.diagnostics()[0].location().path(),
        missing_dir.as_path()
    );
    assert_eq!(
        mixed_missing.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Discovery)
    );
}

#[cfg(unix)]
#[test]
fn symlink_loops_escapes_and_aliases_never_loop_escape_or_duplicate() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new("symlinks");
    let outside = Fixture::new("symlinks-outside");
    fixture.write("src/lib.rs", BYPASS);
    outside.write("secret.rs", BYPASS);
    outside.write(".gitignore", "*.rs\n");

    symlink(outside.0.as_path(), fixture.0.join("escape")).unwrap();
    symlink(outside.0.join("secret.rs"), fixture.0.join("src/linked.rs")).unwrap();
    symlink(outside.0.join(".gitignore"), fixture.0.join(".gitignore")).unwrap();
    symlink(fixture.0.as_path(), fixture.0.join("src/cycle")).unwrap();
    symlink(fixture.0.join("src"), fixture.0.join("src/self_loop")).unwrap();
    symlink(fixture.0.join("src"), fixture.0.join("alias_dir")).unwrap();
    symlink(
        fixture.0.join("src/lib.rs"),
        fixture.0.join("alias_file.rs"),
    )
    .unwrap();
    symlink(fixture.0.join("gone"), fixture.0.join("dangling")).unwrap();

    // Traversal skips all symlinks, does not follow symlinked .gitignore, and reports src/lib.rs once.
    let report = check(&fixture.0);
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    assert_eq!(report.coverage().examined(), 1);
    assert_eq!(
        diagnostic_keys(report.diagnostics()),
        vec![DiagnosticKey {
            path: Path::new("src").join("lib.rs"),
            position: Some((3, 4)),
            is_violation: true,
        }]
    );

    // Direct symlink loop requested as a root fails closed with exit 2.
    let loop_dir = Fixture::new("symlink-loop-root");
    let loop_a = loop_dir.0.join("a");
    let loop_b = loop_dir.0.join("b");
    symlink(&loop_b, &loop_a).unwrap();
    symlink(&loop_a, &loop_b).unwrap();

    let loop_output = check_cmd().arg(&loop_a).output().unwrap();
    assert_eq!(loop_output.status.code(), Some(2), "{loop_output:?}");
    assert!(stderr(&loop_output).contains(INCOMPLETE), "{loop_output:?}");
    assert!(
        stderr(&loop_output).contains("expected a directory without symbolic links"),
        "{loop_output:?}"
    );
}

#[cfg(unix)]
#[test]
fn unreadable_root_and_subdirectory_are_distinguished_from_empty_coverage() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new("unreadable");
    let locked_root = fixture.mkdir("locked_root");
    fixture.write("locked_root/lib.rs", CLEAN);
    let parent = fixture.mkdir("parent");
    let locked_sub = fixture.mkdir("parent/locked_sub");
    fixture.write("parent/locked_sub/lib.rs", CLEAN);

    let root_original = fs::metadata(&locked_root).unwrap().permissions();
    let sub_original = fs::metadata(&locked_sub).unwrap().permissions();
    fs::set_permissions(&locked_root, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();

    let root_denied = fs::read_dir(&locked_root).is_err();
    let sub_denied = fs::read_dir(&locked_sub).is_err();

    let root_report = check(&locked_root);
    let multi_root_report = check_roots([&locked_root]);
    let sub_report = check(&parent);
    let parent_then_sub = check_roots([&parent, &locked_sub]);
    let sub_then_parent = check_roots([&locked_sub, &parent]);

    fs::set_permissions(&locked_root, root_original).unwrap();
    fs::set_permissions(&locked_sub, sub_original).unwrap();

    // A privileged test runner may bypass mode 000 permission bits.
    if root_denied {
        assert_eq!(root_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(root_report.coverage().discovery_errors(), 1);
        assert_eq!(root_report.diagnostics().len(), 1);
        assert_eq!(
            root_report.diagnostics()[0].location().path(),
            Path::new(".")
        );
        assert_eq!(
            root_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );
        assert_eq!(
            root_report.diagnostics()[0].action(),
            "Provide a readable directory and retry."
        );
        assert!(
            summary_stderr(&root_report, &locked_root).contains(&locked_root.display().to_string())
        );
        assert_eq!(
            multi_root_report.diagnostics()[0].location().path(),
            locked_root.as_path()
        );
    }
    if sub_denied {
        assert_eq!(sub_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(sub_report.coverage().discovery_errors(), 1);
        assert_eq!(sub_report.diagnostics().len(), 1);
        assert_eq!(
            sub_report.diagnostics()[0].location().path(),
            Path::new("locked_sub")
        );
        assert_eq!(
            sub_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );
        assert_eq!(
            sub_report.diagnostics()[0].action(),
            "Provide a readable directory and retry."
        );
        assert_eq!(parent_then_sub.outcome(), CheckOutcome::Incomplete);
        assert_eq!(parent_then_sub.diagnostics().len(), 1);
        assert_eq!(
            parent_then_sub.diagnostics()[0].location().path(),
            locked_sub.as_path()
        );
        assert_eq!(parent_then_sub.diagnostics(), sub_then_parent.diagnostics());
        assert_eq!(render_pair(&parent_then_sub), render_pair(&sub_then_parent));
    }
}

#[cfg(windows)]
#[test]
fn windows_symlink_loop_is_skipped_without_failing_valid_scan() {
    use std::os::windows::fs::symlink_dir;

    let fixture = Fixture::new("win-loop");
    fixture.write("src/lib.rs", CLEAN);
    let link = fixture.0.join("src").join("cycle");
    match symlink_dir(&fixture.0, &link) {
        Ok(()) => {}
        // Windows can require Developer Mode or explicit symlink privileges.
        Err(error) if error.raw_os_error() == Some(1314) => return,
        Err(error) => panic!("could not create directory symlink: {error}"),
    }

    let report = check(&fixture.0);
    let _ = fs::remove_dir(&link);
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    assert_eq!(report.coverage().examined(), 1);
    assert!(report.diagnostics().is_empty());
}

#[test]
fn nested_git_repository_boundary_matches_across_root_orders() {
    let fixture = Fixture::new("nested-git-boundary");
    fixture.write("top.rs", CLEAN);
    fixture.write(".gitignore", "*.gen.rs\n");
    fixture.write("other/legit.gen.rs", "fn broken(\n");
    let sub = fixture.mkdir("sub");
    fixture.mkdir("sub/.git");
    fixture.write("sub/bad.gen.rs", BYPASS);

    let root = &fixture.0;
    let parent_first = check_roots([root, &sub]);
    let child_first = check_roots([&sub, root]);
    let expected = vec![DiagnosticKey {
        path: Path::new("sub").join("bad.gen.rs"),
        position: Some((3, 4)),
        is_violation: true,
    }];

    for report in [&parent_first, &child_first] {
        assert_eq!(report.scope(), ".");
        assert_eq!(report.outcome(), CheckOutcome::Violation);
        assert_eq!(report.coverage().selected(), 2);
        assert_eq!(report.coverage().examined(), 2);
        assert_eq!(report.coverage().discovery_errors(), 0);
        assert_eq!(report.coverage().read_errors(), 0);
        assert_eq!(report.coverage().parse_errors(), 0);
        assert_eq!(diagnostic_keys(report.diagnostics()), expected);
    }

    let parent_only = check(root);
    assert_eq!(parent_only.scope(), ".");
    assert_eq!(parent_only.outcome(), CheckOutcome::Violation);
    assert_eq!(parent_only.coverage().selected(), 2);
    assert_eq!(parent_only.coverage().examined(), 2);
    assert_eq!(diagnostic_keys(parent_only.diagnostics()), expected);

    let sub_only = check(&sub);
    assert_eq!(sub_only.scope(), ".");
    assert_eq!(sub_only.outcome(), CheckOutcome::Violation);
    assert_eq!(sub_only.coverage().selected(), 1);
    assert_eq!(sub_only.coverage().examined(), 1);
    assert_eq!(
        diagnostic_keys(sub_only.diagnostics()),
        vec![DiagnosticKey {
            path: PathBuf::from("bad.gen.rs"),
            position: Some((3, 4)),
            is_violation: true,
        }]
    );

    let empty_sub = fixture.mkdir("empty_sub");
    fixture.mkdir("empty_sub/.git");
    let empty_forward = check_roots([root, &empty_sub]);
    let empty_reverse = check_roots([&empty_sub, root]);
    assert_eq!(
        diagnostic_keys(empty_forward.diagnostics()),
        diagnostic_keys(empty_reverse.diagnostics())
    );
    for report in [&empty_forward, &empty_reverse] {
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(report.coverage().examined(), 2);
        assert_eq!(
            diagnostic_keys(report.diagnostics()),
            vec![
                DiagnosticKey {
                    path: empty_sub.clone(),
                    position: None,
                    is_violation: false,
                },
                DiagnosticKey {
                    path: Path::new("sub").join("bad.gen.rs"),
                    position: Some((3, 4)),
                    is_violation: true,
                },
            ]
        );
    }
}

#[cfg(unix)]
#[test]
fn unreadable_ancestor_gitignore_fails_closed_instead_of_passing_silently() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new("unreadable-ancestor-gitignore");
    fixture.write(".gitignore", "/sub/\n");
    let sub = fixture.mkdir("sub");
    fixture.write("sub/lib.rs", CLEAN);

    let gitignore = fixture.0.join(".gitignore");
    let original = fs::metadata(&gitignore).unwrap().permissions();
    fs::set_permissions(&gitignore, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read(&gitignore).is_err();

    let single = check(&sub);
    let multi = check_roots([&sub]);
    let cli = check_cmd()
        .current_dir(&fixture.0)
        .arg("sub")
        .output()
        .unwrap();

    fs::set_permissions(&gitignore, original).unwrap();

    if denied {
        assert_eq!(single.outcome(), CheckOutcome::Incomplete);
        assert_eq!(single.coverage().discovery_errors(), 1);
        assert_eq!(single.coverage().examined(), 0);
        assert_eq!(
            single.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );
        assert_eq!(multi.outcome(), CheckOutcome::Incomplete);
        assert_eq!(multi.diagnostics()[0].location().path(), sub.as_path());
        assert_eq!(cli.status.code(), Some(2), "{cli:?}");
    }

    // Absent ancestor .gitignore is distinguished from an unreadable one.
    fs::remove_file(&gitignore).unwrap();
    let absent = check(&sub);
    assert_eq!(absent.outcome(), CheckOutcome::Passed);
    assert_eq!(absent.coverage().examined(), 1);
    let control = check_cmd()
        .current_dir(&fixture.0)
        .arg("sub")
        .output()
        .unwrap();
    assert_eq!(control.status.code(), Some(0), "{control:?}");
}

#[cfg(unix)]
#[test]
fn fifo_rust_source_reports_read_error_without_blocking_or_empty_diagnostic() {
    let fixture = Fixture::new("fifo-source");
    let fifo_dir = fixture.mkdir("fifo");
    let empty_dir = fixture.mkdir("empty");
    let fifo_path = fifo_dir.join("x.rs");

    let status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
    assert!(status.success(), "mkfifo failed: {status}");

    let single = check(&fifo_dir);
    assert_eq!(single.outcome(), CheckOutcome::Incomplete);
    assert_eq!(single.coverage().selected(), 1);
    assert_eq!(single.coverage().read_errors(), 1);
    assert_eq!(single.coverage().examined(), 0);
    assert_eq!(single.coverage().discovery_errors(), 0);
    assert_eq!(single.diagnostics().len(), 1);
    assert_eq!(
        single.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Read)
    );
    assert_eq!(single.diagnostics()[0].location().path(), Path::new("x.rs"));
    assert_eq!(single.diagnostics()[0].message(), "expected a regular file");

    let mixed = check_roots([&fifo_dir, &empty_dir]);
    assert_eq!(mixed.outcome(), CheckOutcome::Incomplete);
    assert_eq!(mixed.coverage().selected(), 1);
    assert_eq!(mixed.coverage().read_errors(), 1);
    assert_eq!(mixed.diagnostics().len(), 2);
    assert!(mixed.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Read)
            && item.location().path() == Path::new("fifo").join("x.rs")
    }));
    assert!(mixed.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Empty)
            && item.location().path() == empty_dir.as_path()
    }));

    let cli = check_cmd().arg(&fifo_dir).output().unwrap();
    assert_eq!(cli.status.code(), Some(2), "{cli:?}");
    assert!(stderr(&cli).contains("expected a regular file"), "{cli:?}");
    assert!(
        !stderr(&cli).contains("no Rust source files were selected"),
        "{cli:?}"
    );
}

#[test]
fn pruned_nested_git_child_keeps_empty_parent_incomplete_and_passes_with_control() {
    let fixture = Fixture::new("pruned-nested-git-e2e");
    let parent = fixture.mkdir("parent");
    fixture.write("parent/.gitignore", "/sub/\n");
    let sub = fixture.mkdir("parent/sub");
    fixture.mkdir("parent/sub/.git");
    fixture.write("parent/sub/lib.rs", CLEAN);
    let sibling = fixture.mkdir("sibling");
    fixture.write("sibling/sib.rs", CLEAN);

    let solo_parent = check(&parent);
    assert_eq!(solo_parent.outcome(), CheckOutcome::Incomplete);
    assert_eq!(solo_parent.coverage().examined(), 0);
    assert_eq!(
        solo_parent.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Empty)
    );

    let solo_sub = check(&sub);
    assert_eq!(solo_sub.outcome(), CheckOutcome::Passed);
    assert_eq!(solo_sub.coverage().examined(), 1);

    let solo_sibling = check(&sibling);
    assert_eq!(solo_sibling.outcome(), CheckOutcome::Passed);
    assert_eq!(solo_sibling.coverage().examined(), 1);

    let pair_forward = check_roots([&parent, &sub]);
    let pair_reverse = check_roots([&sub, &parent]);
    assert_eq!(pair_forward.diagnostics(), pair_reverse.diagnostics());
    assert_eq!(render_pair(&pair_forward), render_pair(&pair_reverse));
    for report in [&pair_forward, &pair_reverse] {
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(report.coverage().selected(), 1);
        assert_eq!(report.coverage().examined(), 1);
        assert_eq!(report.diagnostics().len(), 1);
        assert_eq!(
            report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Empty)
        );
        assert_eq!(report.diagnostics()[0].location().path(), parent.as_path());
    }

    let normal_parent = non_verbatim(&parent);
    let parent_alias = normal_parent.join("..").join("parent");
    let sub_alias = normal_parent.join("sub").join("..").join("sub");

    let all_forward = check_roots([&parent, &parent_alias, &sub, &sub_alias, &sibling]);
    let all_reverse = check_roots([&sibling, &sub_alias, &sub, &parent_alias, &parent]);
    assert_eq!(all_forward.diagnostics(), all_reverse.diagnostics());
    assert_eq!(render_pair(&all_forward), render_pair(&all_reverse));
    for report in [&all_forward, &all_reverse] {
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(report.coverage().selected(), 2);
        assert_eq!(report.coverage().examined(), 2);
        assert_eq!(report.diagnostics().len(), 1);
        assert_eq!(
            report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Empty)
        );
        assert_eq!(report.diagnostics()[0].location().path(), parent.as_path());
    }

    // Control: adding top.rs gives parent reachable coverage of its own.
    fixture.write("parent/top.rs", CLEAN);
    let control_parent = check(&parent);
    assert_eq!(control_parent.outcome(), CheckOutcome::Passed);
    assert_eq!(control_parent.coverage().examined(), 1);

    let control_forward = check_roots([&parent, &parent_alias, &sub, &sub_alias, &sibling]);
    let control_reverse = check_roots([&sibling, &sub_alias, &sub, &parent_alias, &parent]);
    assert_eq!(render_pair(&control_forward), render_pair(&control_reverse));
    for report in [&control_forward, &control_reverse] {
        assert_eq!(report.outcome(), CheckOutcome::Passed);
        assert_eq!(report.coverage().selected(), 3);
        assert_eq!(report.coverage().examined(), 3);
        assert!(report.diagnostics().is_empty());
    }
}
