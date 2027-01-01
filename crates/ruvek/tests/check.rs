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
            "{HEADLINE} a.rs:3 — test can pass without running an assertion\n{ACTION}\n\
             {HEADLINE} z.rs:3 — test can pass without running an assertion\n{ACTION}\n"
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
fn early_return_before_unconditional_assertion() {
    if ready() { return; }
    assert_eq!(2 + 2, 4);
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
fn status_only() {
    if ready() { assert!(std::env::var_os("VALUE").is_some()); }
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
}

#[test]
fn checks_the_ruvek_workspace() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = command().current_dir(workspace).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stdout(&output).starts_with("passed [test-conditional-assertion] — examined "));
    assert!(stderr(&output).is_empty());
}
