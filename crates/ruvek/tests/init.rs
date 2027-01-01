// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::sdk::init::cli::run_args;
use ruvek::sdk::init::{
    ApplyOutcome, CONFIG_FILE_NAME, Confirmation, InitError, InitRequest, InvocationOverrides,
    Module, Preset, ValueSource, load_project, plan_init, resolve_effective,
};

struct Project(PathBuf);

impl Project {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-init-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
            }
        }
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn read(&self, relative: &str) -> String {
        fs::read_to_string(self.0.join(relative)).unwrap()
    }

    fn run_cli(&self, args: &[&str]) -> (u8, String, String) {
        let mut full: Vec<OsString> = vec![self.0.as_os_str().to_os_string()];
        full.extend(args.iter().copied().map(OsString::from));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_args(full, &mut stdout, &mut stderr);
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn control_initializes_existing_crate_and_repeat_produces_empty_diff() {
    let project = Project::new("control");
    project.write(
        "Cargo.toml",
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );

    let request = InitRequest::new()
        .with_preset(Preset::Recommended)
        .unwrap()
        .enable_module(Module::Check)
        .unwrap();

    // Preview does not persist.
    let preview = plan_init(&project.0, &request).unwrap();
    assert!(!preview.is_empty());
    assert!(!project.0.join(CONFIG_FILE_NAME).exists());

    // Confirmation persists once.
    assert!(matches!(
        preview.apply(Confirmation::Confirmed).unwrap(),
        ApplyOutcome::Written { .. }
    ));
    let written = project.read(CONFIG_FILE_NAME);
    assert_eq!(
        written,
        "version = 1\npreset = \"recommended\"\n\n[modules]\ncheck = true\n"
    );

    // Repeating the request produces an empty diff and leaves the file untouched.
    let repeat = plan_init(&project.0, &request).unwrap();
    assert!(repeat.is_empty());
    assert!(repeat.diff().is_empty());
    assert_eq!(
        repeat.apply(Confirmation::Confirmed).unwrap(),
        ApplyOutcome::Unchanged
    );

    // CLI repeat also reports no changes.
    let (code, stdout, stderr) = project.run_cli(&["--preset", "recommended", "--module", "check"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("already up to date"), "stdout: {stdout}");
}

#[test]
fn negative_cases_fail_before_writing_and_control_still_passes_afterwards() {
    let project = Project::new("negative");
    let config_path = project.0.join(CONFIG_FILE_NAME);

    // 1. Invalid version fails before writing.
    project.write(CONFIG_FILE_NAME, "version = 99\npreset = \"recommended\"\n");
    let (code, _stdout, stderr) = project.run_cli(&["--module", "check", "--confirm"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("unsupported configuration version"),
        "{stderr}"
    );
    assert_eq!(
        project.read(CONFIG_FILE_NAME),
        "version = 99\npreset = \"recommended\"\n"
    );

    // 2. Missing version fails before writing.
    project.write(CONFIG_FILE_NAME, "preset = \"recommended\"\n");
    assert!(matches!(
        plan_init(&project.0, &InitRequest::new()),
        Err(InitError::InvalidVersion {
            found: None,
            expected: 1
        })
    ));

    // 3. Unknown settings fail before writing.
    project.write(CONFIG_FILE_NAME, "version = 1\nunknown_option = true\n");
    let (code, _stdout, stderr) = project.run_cli(&["--module", "check", "--confirm"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("unknown setting `unknown_option`"),
        "{stderr}"
    );
    assert_eq!(
        project.read(CONFIG_FILE_NAME),
        "version = 1\nunknown_option = true\n"
    );

    // 4. Contradictory overrides fail before writing.
    fs::remove_file(&config_path).unwrap();
    let (code, _stdout, stderr) = project.run_cli(&[
        "--module",
        "check",
        "--disable-module",
        "check",
        "--confirm",
    ]);
    assert_eq!(code, 2);
    assert!(stderr.contains("conflicting override"), "{stderr}");
    assert!(!config_path.exists());

    let (code, _stdout, stderr) = project.run_cli(&[
        "--override-enable",
        "bench",
        "--override-disable",
        "bench",
        "--confirm",
    ]);
    assert_eq!(code, 2);
    assert!(stderr.contains("conflicting override"), "{stderr}");
    assert!(!config_path.exists());

    // 5. Repeat control after failures to confirm zero leaked state.
    let (code, _stdout, stderr) =
        project.run_cli(&["--preset", "recommended", "--module", "check", "--confirm"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(
        project.read(CONFIG_FILE_NAME),
        "version = 1\npreset = \"recommended\"\n\n[modules]\ncheck = true\n"
    );
}

#[test]
fn preserves_disabled_modules_and_matches_cli_and_sdk_after_override_expires() {
    let project = Project::new("regression");
    project.write(
        CONFIG_FILE_NAME,
        "# Existing settings\nversion = 1\npreset = \"strict\"\n\n[modules]\nbench = false\n",
    );

    // Enable `check` persistently while overriding `preset` and `bench` for this invocation only.
    let (code, stdout, stderr) = project.run_cli(&[
        "--module",
        "check",
        "--override-preset",
        "pedantic",
        "--override-enable",
        "bench",
        "--confirm",
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("preset = pedantic (override)"), "{stdout}");
    assert!(
        stdout.contains("modules.bench = true (override)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("modules.sandbox = true (preset)"),
        "{stdout}"
    );

    // Persisted file keeps comments, `preset = "strict"`, and `bench = false`; never persists overrides.
    let persisted = project.read(CONFIG_FILE_NAME);
    assert!(persisted.contains("# Existing settings"), "{persisted}");
    assert!(persisted.contains("preset = \"strict\""), "{persisted}");
    assert!(persisted.contains("bench = false"), "{persisted}");
    assert!(persisted.contains("check = true"), "{persisted}");
    assert!(!persisted.contains("pedantic"), "{persisted}");

    // After the invocation-only override expires, CLI and SDK resolve identical effective configs.
    let (code, cli_after, stderr) = project.run_cli(&[]);
    assert_eq!(code, 0, "stderr: {stderr}");

    let loaded = load_project(&project.0).unwrap();
    let sdk_effective = resolve_effective(Some(loaded.config()), &InvocationOverrides::new());
    assert_eq!(sdk_effective.preset(), Preset::Strict);
    assert_eq!(sdk_effective.preset_source(), ValueSource::Project);
    assert!(sdk_effective.is_module_enabled(Module::Check));
    assert!(!sdk_effective.is_module_enabled(Module::Bench));
    assert_eq!(
        sdk_effective.module_source(Module::Bench),
        ValueSource::Project
    );
    assert!(!sdk_effective.is_module_enabled(Module::Sandbox));
    assert_eq!(
        sdk_effective.module_source(Module::Sandbox),
        ValueSource::BuiltinDefault
    );

    let mut sdk_rendered = Vec::new();
    sdk_effective.write_text(&mut sdk_rendered).unwrap();
    let sdk_text = String::from_utf8(sdk_rendered).unwrap();
    assert!(
        cli_after.ends_with(&sdk_text),
        "CLI effective config differed from SDK:\nCLI:\n{cli_after}\nSDK:\n{sdk_text}"
    );
}

#[test]
fn rejects_malformed_root_paths_before_modifying_project() {
    let project = Project::new("malformed-root");
    project.write("Cargo.toml", "[package]\nname = \"sample\"\n");
    let request = InitRequest::new().enable_module(Module::Check).unwrap();

    // Empty root path fails immediately.
    assert!(matches!(
        plan_init("", &request),
        Err(InitError::InvalidRoot { .. })
    ));

    // Missing directory fails before preview or write.
    let missing = project.0.join("does-not-exist");
    assert!(matches!(
        plan_init(&missing, &request),
        Err(InitError::Read { .. })
    ));
    assert!(!missing.exists());

    // Regular file passed as root fails before preview or write.
    let file_as_root = project.0.join("Cargo.toml");
    assert!(matches!(
        plan_init(&file_as_root, &request),
        Err(InitError::NotDirectory(_))
    ));

    // Directory at `ruvek.toml` path fails closed on both Unix and Windows.
    fs::create_dir(project.0.join(CONFIG_FILE_NAME)).unwrap();
    assert!(matches!(
        plan_init(&project.0, &request),
        Err(InitError::NotRegularFile(_))
    ));
}

#[test]
fn preserves_crlf_line_endings_and_repeats_with_empty_diff() {
    let project = Project::new("crlf");
    project.write(
        CONFIG_FILE_NAME,
        "# Windows CRLF config\r\nversion = 1\r\npreset = \"strict\"\r\n\r\n[modules]\r\nbench = false\r\n",
    );

    let request = InitRequest::new().enable_module(Module::Check).unwrap();
    let plan = plan_init(&project.0, &request).unwrap();
    assert!(plan.proposed_text().contains("\r\n"));
    assert!(matches!(
        plan.apply(Confirmation::Confirmed).unwrap(),
        ApplyOutcome::Written { .. }
    ));

    let persisted = project.read(CONFIG_FILE_NAME);
    assert!(persisted.contains("# Windows CRLF config\r\n"));
    assert!(persisted.contains("bench = false\r\n"));
    assert!(persisted.contains("check = true\r\n"));

    let repeat = plan_init(&project.0, &request).unwrap();
    assert!(repeat.is_empty());
    assert!(repeat.diff().is_empty());
}

#[test]
fn sdk_consumer_workflow_requires_no_cli_or_optional_features() {
    let project = Project::new("sdk-consumer");
    let request = InitRequest::new()
        .with_preset(Preset::Strict)
        .unwrap()
        .enable_module(Module::Check)
        .unwrap()
        .disable_module(Module::Bench)
        .unwrap();

    let preview = plan_init(&project.0, &request).unwrap();
    assert!(!project.0.join(CONFIG_FILE_NAME).exists());
    assert!(matches!(
        preview.apply(Confirmation::PreviewOnly),
        Err(InitError::ConfirmationRequired)
    ));
    assert!(!project.0.join(CONFIG_FILE_NAME).exists());

    assert!(matches!(
        preview.apply(Confirmation::Confirmed).unwrap(),
        ApplyOutcome::Written { .. }
    ));

    let loaded = load_project(&project.0).unwrap();
    assert!(loaded.exists());
    let overrides = InvocationOverrides::new()
        .with_module(Module::Bench, true)
        .unwrap();
    let temporary = resolve_effective(Some(loaded.config()), &overrides);
    assert!(temporary.is_module_enabled(Module::Bench));
    assert_eq!(
        temporary.module_source(Module::Bench),
        ValueSource::InvocationOverride
    );

    let baseline = resolve_effective(Some(loaded.config()), &InvocationOverrides::new());
    assert!(!baseline.is_module_enabled(Module::Bench));
    assert_eq!(baseline.module_source(Module::Bench), ValueSource::Project);
}

#[cfg(unix)]
#[test]
fn rejects_dangling_symlink_as_config_file() {
    use std::os::unix::fs::symlink;

    let project = Project::new("symlink");
    symlink(
        project.0.join("missing.toml"),
        project.0.join(CONFIG_FILE_NAME),
    )
    .unwrap();

    assert!(matches!(
        load_project(&project.0),
        Err(InitError::NotRegularFile(_))
    ));
}

#[cfg(feature = "check")]
#[test]
fn binary_init_subcommand_previews_without_writing() {
    let project = Project::new("bin");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["init", "--preset", "recommended", "--module", "check"])
        .arg(&project.0)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!project.0.join(CONFIG_FILE_NAME).exists());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("+version = 1"), "{stdout}");
    assert!(stdout.contains("+check = true"), "{stdout}");
}
