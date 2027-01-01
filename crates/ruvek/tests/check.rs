// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HEADLINE: &str = "violation [test-conditional-assertion]";
const INCOMPLETE: &str = "incomplete [test-conditional-assertion]";
const PASSED: &str = "passed [test-conditional-assertion] — examined 1 Rust source file(s)\n";
const ACTION: &str = "  action: Verify an outcome on every successful path.";

const BYPASS: &str = r#"
#[test]
fn subject() {
    if std::env::var_os("RUN_EXTRA_ASSERTION").is_some() {
        assert_eq!(2 + 2, 4);
    }
}
"#;

struct Project(PathBuf);

impl Project {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-check-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create project: {error}"),
            }
        }
    }

    fn write(&self, path: &str, source: impl AsRef<[u8]>) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }

    fn check(&self) -> Output {
        command().current_dir(&self.0).output().unwrap()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn command() -> Command {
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

#[test]
fn reports_and_orders_paths_with_a_successful_assertion_bypass() {
    let project = Project::new();
    project.write("z.rs", BYPASS);
    project.write("a.rs", BYPASS);
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        format!(
            "{HEADLINE} a.rs:3:4 — test can pass without running an assertion\n{ACTION}\n\
             {HEADLINE} z.rs:3:4 — test can pass without running an assertion\n{ACTION}\n"
        )
    );
    assert_eq!(output.stderr, project.check().stderr);
}

#[test]
fn reports_supported_conditional_shapes() {
    let project = Project::new();
    project.write(
        "forms.rs",
        r#"
fn ready() -> bool { std::env::var_os("READY").is_some() }
fn read() -> Result<usize, std::num::ParseIntError> { "2".parse() }

#[test]
fn if_let() {
    if let Ok(value) = read() { assert_eq!(value, 2); }
}

#[test]
fn explicit_return() {
    if ready() { assert_eq!(2 + 2, 4); } else { return; }
}

#[test]
fn result_ok() -> Result<(), &'static str> {
    if ready() { assert_eq!(2 + 2, 4); } else { return Ok(()); }
    Ok(())
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(stderr(&output).matches(HEADLINE).count(), 3);
}

#[test]
fn accepts_valid_tests_and_conservative_controls() {
    let project = Project::new();
    project.write(
        "controls.rs",
        r#"
fn ready() -> bool { std::env::var_os("READY").is_some() }
struct Builder;
impl Builder { fn with(self, _: impl FnOnce()) {} }

#[test]
fn exhaustive() {
    if ready() { assert_eq!(2 + 2, 4); } else { assert_eq!(3 + 3, 6); }
}

#[test]
fn diverging_else() {
    if ready() { assert_eq!(2 + 2, 4); } else { panic!(); }
}

#[test]
fn result_err() -> Result<(), &'static str> {
    if ready() { assert_eq!(2 + 2, 4); } else { return Err("missing"); }
    Ok(())
}

#[test]
fn result_tail_err() -> Result<(), &'static str> {
    if ready() { assert_eq!(2 + 2, 4); Ok(()) } else { Err("missing") }
}

#[test]
fn unconditional_assertion() {
    if ready() { assert_eq!(2 + 2, 4); }
    assert!(3 < 4);
}

#[test]
fn known_true() {
    if true { assert_eq!(2 + 2, 4); }
}

#[test]
fn known_false() {
    let enabled = false;
    if enabled { assert_ne!(3, 4); }
}

#[test]
fn with_deferred_builder_callback() {
    Builder.with(|| { if ready() { assert_eq!(2 + 2, 4); } });
}

#[test]
fn guaranteed_nonempty_iteration() {
    for value in [2, 2] { assert_eq!(value, 2); }
}

#[test]
fn invoked_closure() {
    (|| assert_eq!(2 + 2, 4))();
}

#[test]
fn deferred_future() {
    let _unused = async { if ready() { assert_eq!(2 + 2, 4); } };
}

#[test]
fn correlated_conditions() {
    if ready() { assert_eq!(2 + 2, 4); }
    if ready() { return; }
    assert_eq!(3 + 3, 6);
}

#[test]
#[should_panic]
fn expected_panic() {
    if ready() { assert_ne!(2 + 2, 4); }
}

fn ordinary_function() {
    if ready() { assert_eq!(2 + 2, 4); }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(stdout(&output), PASSED);
    assert!(stderr(&output).is_empty());
}

#[test]
fn scopes_if_let_bindings_to_the_matching_branch() {
    let project = Project::new();
    project.write(
        "bindings.rs",
        r#"
fn read() -> Option<bool> { std::env::var_os("READY").map(|_| true) }
fn fallback() -> bool { true }

#[test]
fn unknown_binding_shadows_outer_false() {
    let flag = false;
    if let Some(flag) = read() {
        if flag { assert!(flag); }
    } else {
        assert!(fallback());
    }
}

#[test]
fn true_binding_shadows_outer_false() {
    let flag = false;
    if let Some(flag @ true) = read() {
        if flag { assert!(flag); }
    } else {
        assert!(fallback());
    }
}

#[test]
fn unsupported_pattern_is_conservative() {
    let flag = false;
    if let Some(flag @ (true | false)) = read() {
        if flag { assert!(flag); }
    } else {
        assert!(fallback());
    }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(stdout(&output), PASSED);
}

#[test]
fn reports_proven_bypasses_with_scoped_bindings_and_setup() {
    let project = Project::new();
    project.write(
        "bypasses.rs",
        r#"
fn read() -> Option<bool> { std::env::var_os("READY").map(|_| false) }
fn ready() -> bool { read().is_some() }

#[test]
fn false_binding_shadows_outer_true() {
    let flag = true;
    if let Some(flag @ false) = read() {
        if flag { assert!(flag); }
    } else {
        assert!(flag);
    }
}

#[test]
fn else_uses_outer_binding() {
    let flag = false;
    if let Some(flag @ true) = read() {
        if flag { assert!(flag); }
    } else if flag {
        assert!(flag);
    }
}

#[test]
fn outer_binding_is_restored_after_if_let() {
    let flag = false;
    if let Some(flag @ true) = read() {
        if flag { assert!(flag); }
    }
    if flag { assert!(flag); }
}

#[test]
fn early_return_before_unconditional_assertion() {
    if ready() { return; }
    assert_eq!(2 + 2, 4);
}

#[test]
fn call_initializer_before_a_bypass() {
    let flag = ready();
    if flag { assert!(flag); }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(stderr(&output).matches(HEADLINE).count(), 5, "{output:?}");
}

#[test]
fn fails_when_required_analysis_is_incomplete() {
    let project = Project::new();

    let missing = command().arg(project.0.join("missing")).output().unwrap();
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    assert!(stderr(&missing).contains(INCOMPLETE));
    assert!(stderr(&missing).contains("Provide a readable directory"));

    project.write("fixtures/example.rs", BYPASS);
    let empty = project.check();
    assert_eq!(empty.status.code(), Some(2), "{empty:?}");
    assert!(stderr(&empty).contains("no Rust source files were selected"));

    project.write("broken.rs", "fn broken(\n");
    project.write("valid.rs", BYPASS);
    project.write("unreadable.rs", [0xff]);
    let partial = project.check();
    assert_eq!(partial.status.code(), Some(2), "{partial:?}");
    assert!(stdout(&partial).is_empty());
    assert!(stderr(&partial).contains(&format!("{INCOMPLETE} broken.rs:")));
    assert!(stderr(&partial).contains("Fix the Rust syntax"));
    assert!(stderr(&partial).contains(&format!("{INCOMPLETE} unreadable.rs")));
    assert!(stderr(&partial).contains("readable UTF-8 Rust source"));
    assert!(stderr(&partial).contains(&format!("{HEADLINE} valid.rs:3")));
    let diagnostics: Vec<_> = stderr(&partial)
        .lines()
        .filter(|line| !line.starts_with(' '))
        .collect();
    assert_eq!(diagnostics.len(), 3);
    assert!(diagnostics[0].starts_with(&format!("{INCOMPLETE} broken.rs:")));
    assert!(diagnostics[1].starts_with(&format!("{INCOMPLETE} unreadable.rs")));
    assert!(diagnostics[2].starts_with(&format!("{HEADLINE} valid.rs:3")));
    assert_eq!(partial.stderr, project.check().stderr);

    let file = command().arg(project.0.join("valid.rs")).output().unwrap();
    assert_eq!(file.status.code(), Some(2), "{file:?}");
    assert!(stdout(&file).is_empty());
}

#[cfg(unix)]
#[test]
fn unreadable_source_makes_a_scan_incomplete() {
    use std::os::unix::fs::PermissionsExt;

    let project = Project::new();
    project.write("locked.rs", BYPASS);
    project.write("clean.rs", "fn clean() {}");
    let path = project.0.join("locked.rs");
    let original = fs::metadata(&path).unwrap().permissions();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let can_read = fs::read(&path).is_ok();
    let output = project.check();
    fs::set_permissions(&path, original).unwrap();
    // A privileged test runner may bypass the permission bits.
    if !can_read {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(stdout(&output).is_empty());
        assert!(stderr(&output).contains(&format!("{INCOMPLETE} locked.rs")));
    }
}

#[test]
fn scans_an_explicit_nested_path_with_spaces() {
    let project = Project::new();
    project.write("source folder/nested/example.rs", BYPASS);
    let output = command()
        .current_dir(&project.0)
        .arg("source folder")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let path = Path::new("nested").join("example.rs");
    assert!(stderr(&output).contains(&format!("{HEADLINE} {}:3", path.display())));
}

#[test]
fn help_describes_scope_and_exit_codes() {
    let output = command().arg("--help").output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    for text in [
        "if let",
        "symbolic links",
        "0  Scan completed",
        "1  Scan completed",
        "2  Scan incomplete",
    ] {
        assert!(stdout(&output).contains(text), "{output:?}");
    }
}

#[test]
fn skips_generated_and_fixture_directories() {
    let project = Project::new();
    project.write("lib.rs", "fn example() {}\n");
    for path in ["target", ".git", "tests/fixtures", "testdata", "test-data"] {
        project.write(&format!("{path}/broken.rs"), "fn broken(\n");
    }
    let output = command().arg(&project.0).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(stdout(&output), PASSED);
}

#[cfg(unix)]
#[test]
fn does_not_follow_file_or_directory_symlinks() {
    use std::os::unix::fs::symlink;

    let project = Project::new();
    let outside = Project::new();
    project.write("lib.rs", "fn example() {}\n");
    outside.write("outside.rs", BYPASS);
    symlink(outside.0.join("outside.rs"), project.0.join("link.rs")).unwrap();
    symlink(outside.0.join("missing.rs"), project.0.join("dangling.rs")).unwrap();
    symlink(&outside.0, project.0.join("outside")).unwrap();
    let output = project.check();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(stdout(&output), PASSED);
    let explicit = command().arg(project.0.join("outside")).output().unwrap();
    assert_eq!(explicit.status.code(), Some(2), "{explicit:?}");
    let nested = command()
        .arg(project.0.join("outside").join(".."))
        .output()
        .unwrap();
    assert_eq!(nested.status.code(), Some(2), "{nested:?}");
    let links_only = Project::new();
    symlink(outside.0.join("outside.rs"), links_only.0.join("link.rs")).unwrap();
    let empty = links_only.check();
    assert_eq!(empty.status.code(), Some(2), "{empty:?}");
    assert!(stderr(&empty).contains("no Rust source files were selected"));
}

#[cfg(windows)]
#[test]
fn skips_windows_directory_symlinks_when_available() {
    use std::os::windows::fs::symlink_dir;

    let project = Project::new();
    let outside = Project::new();
    project.write("clean.rs", "fn clean() {}");
    outside.write("outside.rs", BYPASS);
    let link = project.0.join("linked source");
    match symlink_dir(&outside.0, &link) {
        Ok(()) => {}
        // Windows can require Developer Mode or explicit symlink privileges.
        Err(error) if error.raw_os_error() == Some(1314) => return,
        Err(error) => panic!("could not create directory symlink: {error}"),
    }
    let scan = project.check();
    let explicit = command().arg(&link).output().unwrap();
    fs::remove_dir(link).unwrap();
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    assert_eq!(stdout(&scan), PASSED);
    assert_eq!(explicit.status.code(), Some(2), "{explicit:?}");
}

#[test]
fn reports_conditional_status_assertion() {
    let project = Project::new();
    project.write(
        "status.rs",
        r#"
#[test]
fn status() {
    let value = std::env::var_os("VALUE");
    if value.is_some() { assert!(value.is_some()); }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stderr(&output).contains(&format!("{HEADLINE} status.rs:3")));
}

#[test]
fn reports_if_let_bypass_on_a_local_call_result() {
    let project = Project::new();
    project.write(
        "call_result.rs",
        r#"
fn read() -> Option<usize> { std::env::var_os("VALUE").map(|_| 2) }

#[test]
fn local_scrutinee() {
    let value = read();
    if let Some(x) = value { assert_eq!(x, 2); }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stderr(&output).contains(&format!("{HEADLINE} call_result.rs:5")));
}

#[test]
fn conserves_constructor_and_assertion_controls_after_a_violation() {
    let project = Project::new();
    let control = r#"
fn read() -> Option<usize> { std::env::var_os("VALUE").map(|_| 2) }

#[test]
fn constructor_is_not_an_opaque_call() {
    let value = Some(2);
    if let Some(x) = value { assert_eq!(x, 2); }
}

#[test]
fn constructor_shadow_replaces_call_origin() {
    let _value = read();
    {
        let _value = Some(2);
        if let Some(x) = _value { assert!(x <= 2); }
    }
}

#[test]
fn both_arms_assert() {
    let value = read();
    if let Some(x) = value { assert_eq!(x, 2); } else { assert!(value.is_none()); }
}

#[test]
fn assertion_after_conditional_is_unconditional() {
    let value = read();
    if value.is_some() { assert!(value.is_some()); }
    assert!(value.is_none() || value == Some(2));
}

#[test]
fn initializer_panic_is_not_success() {
    let flag = if read().is_some() { panic!(); } else { true };
    assert!(flag);
}
"#;
    project.write("control.rs", control);
    let before = project.check();
    assert_eq!(before.status.code(), Some(0), "{before:?}");
    project.write("control.rs", BYPASS);
    assert_eq!(project.check().status.code(), Some(1));
    project.write("control.rs", control);
    let output = project.check();
    assert_eq!(output.status, before.status, "{output:?}");
    assert_eq!(output.stdout, before.stdout);
    assert_eq!(output.stderr, before.stderr);
    assert_eq!(stdout(&output), PASSED);
}

#[test]
fn reports_early_success_inside_initializer() {
    let project = Project::new();
    project.write(
        "initializer.rs",
        r#"
#[test]
fn unit() {
    let flag = if std::env::var_os("VALUE").is_some() { return; } else { true };
    assert!(flag);
}

#[test]
fn result() -> Result<(), &'static str> {
    let flag = if std::env::var_os("VALUE").is_some() { return Ok(()); } else { true };
    assert!(flag);
    Ok(())
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(stderr(&output).matches(HEADLINE).count(), 2, "{output:?}");
}

#[test]
fn reports_early_success_from_an_initializer_with_an_implicit_else() {
    let project = Project::new();
    project.write(
        "implicit_else.rs",
        r#"
fn ready() -> bool { std::env::var_os("READY").is_some() }

#[test]
fn unit() {
    let _unit = if ready() { return; };
    assert!(true);
}

#[test]
fn result() -> Result<(), &'static str> {
    let _unit = if ready() { return Ok(()); };
    assert!(true);
    Ok(())
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(stderr(&output).matches(HEADLINE).count(), 2, "{output:?}");
}

#[test]
fn accepts_known_block_initializer_values() {
    let project = Project::new();
    project.write(
        "known_values.rs",
        r#"
fn ready() -> bool { std::env::var_os("READY").is_some() }

#[test]
fn true_literal() {
    let flag = { true };
    if flag { assert!(flag); }
}

#[test]
fn false_literal() {
    let flag = { false };
    if flag { assert!(flag); }
}

#[test]
fn block_tail_uses_inner_binding() {
    let outer = false;
    let flag = { let outer = true; outer };
    if flag { assert!(flag); }
}

#[test]
fn agreeing_tails_preserve_value() {
    let flag = if ready() { true } else { true };
    if flag { assert!(flag); }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(stdout(&output), PASSED);
    assert!(stderr(&output).is_empty());
}

#[test]
fn reports_bypasses_with_false_tails_and_restored_scope() {
    let project = Project::new();
    project.write(
        "false_and_scope.rs",
        r#"
fn ready() -> bool { std::env::var_os("READY").is_some() }

#[test]
fn false_tail() {
    let flag = { false };
    if ready() { assert!(true); }
    if flag { assert!(flag); }
}

#[test]
fn nested_scope() {
    let flag = false;
    let inner = { let flag = true; flag };
    if ready() { assert!(inner); }
    if flag { assert!(flag); }
}

#[test]
fn returning_arm_does_not_supply_an_initializer_value() {
    let flag = if ready() { true } else { return; };
    if flag { assert!(flag); }
}
"#,
    );
    let output = project.check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(stderr(&output).matches(HEADLINE).count(), 3, "{output:?}");
}

#[test]
fn checks_the_ruvek_workspace() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = command().current_dir(workspace).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stdout(&output).starts_with("passed [test-conditional-assertion] — examined "));
    assert!(stderr(&output).is_empty());
}

fn postgres(project: &Project, paths: &[&str]) -> Output {
    command()
        .arg("--postgres-migration")
        .args(paths)
        .current_dir(&project.0)
        .output()
        .unwrap()
}

#[test]
fn postgres_checks_only_explicitly_selected_migrations() {
    let project = Project::new();
    project.write("rust.rs", "fn malformed(");
    project.write("sqlite.sql", b"\xff");
    project.write(
        "other.sql",
        "BEGIN; CREATE INDEX CONCURRENTLY ignored ON t (id);",
    );
    project.write(
        "selected migration.sql",
        "BEGIN; CREATE INDEX ordinary ON t (id); COMMIT; \
         CREATE INDEX CONCURRENTLY outside ON t (id);",
    );
    let output = postgres(&project, &["selected migration.sql"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stderr(&output).is_empty());
    assert!(stdout(&output).contains("examined 1 PostgreSQL migration file(s)"));
    assert_eq!(project.check().status.code(), Some(2));
    project.write("rust.rs", "fn valid() {}");
    assert_eq!(project.check().status.code(), Some(0));
}

#[test]
fn postgres_reports_create_locations_in_deterministic_order() {
    let project = Project::new();
    project.write(
        "z.sql",
        "BEGIN;\n  CREATE INDEX CONCURRENTLY x ON t (id); ROLLBACK;",
    );
    project.write(
        "a.sql",
        "START /* PostgreSQL */ TRANSACTION;\n\
         /* café /* nested */ */ cReAtE /* safe */ UNIQUE INDEX CONCURRENTLY a ON t (id);\n\
         SELECT $$ROLLBACK; CREATE INDEX CONCURRENTLY decoy ON t (id);$$;\n\
         CREATE INDEX CONCURRENTLY b ON t (id); COMMIT;",
    );
    let output = postgres(&project, &["z.sql", "a.sql"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let locations: Vec<_> = stderr(&output)
        .lines()
        .filter_map(|line| {
            line.strip_prefix("violation [postgres-concurrent-index-in-transaction] ")
        })
        .map(|line| line.split_once(" — ").unwrap().0)
        .collect();
    assert_eq!(locations, ["a.sql:2:25", "a.sql:4:1", "z.sql:2:3"]);
    assert_eq!(
        output.stderr,
        postgres(&project, &["a.sql", "z.sql", "a.sql"]).stderr
    );
}

#[test]
fn postgres_incomplete_input_takes_priority_over_findings() {
    let project = Project::new();
    project.write(
        "a.sql",
        "BEGIN; CREATE INDEX CONCURRENTLY x ON t (id); COMMIT;",
    );
    project.write("b.sql", "BEGIN; SELECT 1;");
    project.write("c.sql", "SELECT $body$COMMIT;");
    let output = postgres(&project, &["missing.sql", "c.sql", "b.sql", "a.sql"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let diagnostics = stderr(&output);
    assert!(diagnostics.contains("violation [postgres-concurrent-index-in-transaction] a.sql:1:8"));
    assert!(diagnostics.contains("b.sql:1:1 — explicit transaction has no closing boundary"));
    assert!(diagnostics.contains("c.sql:1:1 — unterminated dollar quote"));
    assert!(
        diagnostics.contains("incomplete [postgres-concurrent-index-in-transaction] missing.sql")
    );
    let missing_declaration = postgres(&project, &[]);
    assert_eq!(
        missing_declaration.status.code(),
        Some(2),
        "{missing_declaration:?}"
    );
    assert!(
        stderr(&missing_declaration).contains("at least one PostgreSQL migration file is required")
    );
    project.write("control.sql", "CREATE INDEX CONCURRENTLY x ON t (id);");
    assert_eq!(postgres(&project, &["control.sql"]).status.code(), Some(0));
}
