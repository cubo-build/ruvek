use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const MANIFEST: &str =
    "[package]\nname = 'example'\nversion = '0.1.0'\nedition = '2024'\n\n[features]\nextra = []\n";
const SOURCE: &str = "#[cfg(test)]\n#[test]\nfn selected() { assert_eq!(2 + 2, 4); }\n";
const FLAGS: [&str; 4] = ["--offline", "--jobs", "1", "--quiet"];

struct Fixture {
    root: PathBuf,
    project: PathBuf,
    system_home: PathBuf,
    environment: Environment,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let path = temp.join(format!(
                "ruvek cargo {} {}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create fixture: {error}"),
            }
        };
        let project = root.join("standalone crate");
        let system_home = root.join("system home");
        let mut fixture = Self {
            root,
            project,
            system_home,
            environment: env::vars_os().collect(),
        };
        fixture.environment.retain(|(name, _)| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            !name.starts_with("CARGO_")
                && !name.starts_with("RUSTC")
                && name != ACTIVE
                && name != "RUSTFLAGS"
        });
        let cargo_home = fixture.root.join("cargo home");
        fixture.set("CARGO_HOME", cargo_home);
        fixture.set("CARGO_INCREMENTAL", "0");
        fixture.write("src/lib.rs", SOURCE);
        fixture.write("Cargo.toml", MANIFEST);
        fixture
    }

    fn set(&mut self, key: &str, value: impl Into<OsString>) {
        self.environment.retain(|(name, _)| name != key);
        self.environment.push((key.into(), value.into()));
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.project.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn plan(&self, path: &Path, mode: Mode, args: &[&str]) -> Result<Plan, Error> {
        Request::new(path, mode)
            .args(args.iter().copied())
            .resolve(self.environment.clone(), Some(self.system_home.clone()))
    }

    fn git(&self, args: &[&str]) {
        success(Command::new("git").current_dir(&self.project).args(args));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn success(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn run(plan: &Plan) -> Outcome {
    let result = plan.execute().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

#[test]
fn modes_and_spaced_arguments_match_direct_cargo() {
    let fixture = Fixture::new();
    let args = [
        "--manifest-path",
        "Cargo.toml",
        "--target-dir=build outputs",
        "-Fextra",
        "--no-default-features",
        "--offline",
        "--jobs",
        "1",
        "selected",
        "--",
        "--exact",
    ];
    let plan = fixture.plan(&fixture.project, Mode::Test, &args).unwrap();
    assert_eq!(plan.workspace().canonicalize().unwrap(), fixture.project);
    assert_eq!(plan.manifest(), fixture.project.join("Cargo.toml"));
    assert_eq!(plan.toolchain(), "stable");
    assert_eq!(
        plan.target_directory(),
        fixture.project.join("build outputs")
    );
    assert_eq!(plan.profile(), "test");
    assert_eq!(
        plan.features(),
        &Features {
            requested: vec!["extra".into()],
            all: false,
            default: false
        }
    );
    assert_eq!(plan.arguments()[1..], args.map(OsString::from));
    let result = run(&plan);
    let direct = success(
        cargo_command(&plan.launcher, &fixture.project, &fixture.environment)
            .arg("test")
            .args(args),
    );
    for stdout in [&result.stdout, &direct.stdout] {
        assert!(String::from_utf8_lossy(stdout).contains("test selected ... ok"));
    }

    for mode in [Mode::Check, Mode::Build] {
        let plan = fixture.plan(&fixture.project, mode, &FLAGS).unwrap();
        assert_eq!(plan.mode(), mode);
        assert_eq!(plan.arguments()[0], mode.command());
        assert_eq!(plan.profile(), "dev");
        run(&plan);
        success(
            cargo_command(&plan.launcher, &fixture.project, &fixture.environment)
                .arg(mode.command())
                .args(FLAGS),
        );
    }
}

#[test]
fn distinct_worktrees_get_distinct_build_dirs() {
    let fixture = Fixture::new();
    fixture.git(&["init", "--quiet"]);
    fixture.git(&["add", "Cargo.toml", "src/lib.rs"]);
    fixture.git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--quiet",
        "-m",
        "Add Cargo fixture",
    ]);
    fixture.git(&[
        "worktree",
        "add",
        "--quiet",
        "--detach",
        "../linked crate",
        "HEAD",
    ]);
    let linked = fixture.root.join("linked crate");
    assert!(linked.join(".git").is_file());
    let main = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    let other = fixture.plan(&linked, Mode::Check, &FLAGS).unwrap();
    assert_ne!(main.target_directory(), other.target_directory());
    for plan in [&main, &other] {
        let output = success(
            cargo_command(&plan.launcher, plan.directory(), &fixture.environment).args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--offline",
            ]),
        );
        let output = json::parse(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
        assert_eq!(
            Path::new(output.field("target_directory").unwrap().as_str().unwrap()),
            plan.target_directory()
        );
        assert_eq!(plan.directory(), plan.workspace().canonicalize().unwrap());
        run(plan);
        assert!(plan.target_directory().join("debug").is_dir());
    }
}

#[test]
fn explicit_cargo_directories_are_preserved() {
    let mut fixture = Fixture::new();
    fixture.write(".cargo/config.toml", "[build]\nprofile = 'dev'\n");
    for (index, destination) in ["flag path", "env path", "configured path"]
        .into_iter()
        .enumerate()
    {
        let path = fixture.project.join(destination);
        let config = format!("build.target-dir='{destination}'");
        let mut args = FLAGS.to_vec();
        match index {
            0 => args.extend(["--target-dir", destination]),
            1 => fixture.set("CARGO_TARGET_DIR", &path),
            _ => {
                fixture
                    .environment
                    .retain(|(key, _)| key != "CARGO_TARGET_DIR");
                args.extend(["--config", &config]);
            }
        }
        let plan = fixture.plan(&fixture.project, Mode::Check, &args).unwrap();
        run(&plan);
        assert_eq!(
            plan.target_directory().canonicalize().unwrap(),
            path.canonicalize().unwrap()
        );
        assert!(path.join("debug").is_dir());
    }
}

#[cfg(unix)]
#[test]
fn compiler_wrapper_is_preserved_with_a_checkout_local_target() {
    use std::os::unix::fs::PermissionsExt;

    let mut fixture = Fixture::new();
    let wrapper = fixture.root.join("compiler wrapper");
    let log = fixture.root.join("wrapper output");
    fs::write(
        &wrapper,
        "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$WRAPPER_LOG\"\nexec \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    fixture.set("RUSTC_WRAPPER", &wrapper);
    fixture.set("WRAPPER_LOG", &log);
    let plan = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    run(&plan);
    assert!(fs::read_to_string(log).unwrap().contains("rustc"));
    assert!(fixture.project.join("target/debug").is_dir());
}

#[test]
fn conflicting_target_and_nested_wrapper_stop_before_cargo_launch() {
    let mut fixture = Fixture::new();
    fixture.write(
        ".cargo/config.toml",
        "[build]\ntarget-dir = 'configured output'\n",
    );
    let error = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--target-dir", "other output"],
        )
        .err()
        .unwrap();
    assert!(matches!(error, Error::ConflictingTarget(_)), "{error}");
    let good = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    run(&good);

    let launcher = env::current_exe().unwrap();
    let wrapper = fixture.root.join(launcher.file_name().unwrap());
    fs::write(&wrapper, "this wrapper should never run").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fixture.set("RUSTC_WRAPPER", &wrapper);
    fixture.set("RUSTC_WORKSPACE_WRAPPER", &wrapper);
    let error = fixture
        .plan(&fixture.project, Mode::Check, &FLAGS)
        .err()
        .unwrap();
    assert!(matches!(error, Error::WrapperRecursion(_)), "{error}");

    fixture
        .environment
        .retain(|(name, _)| name != "RUSTC_WRAPPER" && name != "RUSTC_WORKSPACE_WRAPPER");
    fixture.set(ACTIVE, "1");
    let error = fixture
        .plan(&fixture.project, Mode::Check, &FLAGS)
        .err()
        .unwrap();
    assert!(matches!(error, Error::WrapperRecursion(_)), "{error}");
    fixture.environment.retain(|(name, _)| name != ACTIVE);
    run(&fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap());
}

#[test]
fn recognizes_compiler_keys_in_dotted_inline_and_table_config() {
    let fixture = Fixture::new();
    let launcher = env::current_exe().unwrap();
    let launcher = launcher.to_str().unwrap();
    for text in [
        format!("build.rustc-wrapper = '{launcher}'"),
        format!("build = {{ rustc-wrapper = '{launcher}' }}"),
        format!("[build]\nrustc-workspace-wrapper = '{launcher}'"),
    ] {
        fixture.write(".cargo/config.toml", &text);
        let error = fixture
            .plan(&fixture.project, Mode::Check, &FLAGS)
            .err()
            .unwrap();
        assert!(matches!(error, Error::WrapperRecursion(_)), "{error}");
    }
    fixture.write(
        ".cargo/config.toml",
        "[alias]\ntarget = 'check'\n[build]\njobs = 1\n",
    );
    run(&fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap());
}

#[test]
fn harness_arguments_and_attached_non_utf8_values_keep_their_boundaries() {
    let args = [
        "-qF=first,second",
        "--",
        "--config",
        "build.target-dir='ignored'",
    ]
    .map(OsString::from);
    let options = CargoOptions::new(&args).inspect().unwrap();
    assert_eq!(options.features, ["first", "second"]);
    assert!(options.config.is_empty());
    assert!(options.metadata_args.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let args = [OsString::from_vec(b"--target-dir=path \xff".to_vec())];
        let options = CargoOptions::new(&args).inspect().unwrap();
        assert_eq!(options.targets[0].as_bytes(), b"path \xff");
    }
}

#[test]
fn discovers_targets_with_cargo_config_precedence_and_relative_bases() {
    let mut fixture = Fixture::new();
    // Cargo uses the extensionless file when both exist.
    fixture.write(
        ".cargo/config",
        "[build]\ntarget-dir = 'legacy output'\nother.target-dir = 'unrelated'\n",
    );
    fixture.write(
        ".cargo/config.toml",
        "[build]\ntarget-dir = 'ignored output'\n",
    );
    fixture.write("extra=config.toml", "[build]\ntarget-dir = 'file output'\n");
    let home = fixture.root.join("custom home");
    fs::create_dir(&home).unwrap();
    fs::write(
        home.join("config.toml"),
        "[build]\ntarget-dir = 'home output'\n",
    )
    .unwrap();
    fixture.set("CARGO_HOME", &home);

    // Normal hierarchy picks the nearest file and never considers the shadowed values.
    let planned = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--target-dir", "legacy output"],
        )
        .unwrap();
    assert_eq!(
        planned.target_directory(),
        fixture.project.join("legacy output")
    );
    assert_cargo_target(&fixture, &planned, &[]);
    fs::remove_file(fixture.project.join(".cargo/config")).unwrap();
    fs::remove_file(fixture.project.join(".cargo/config.toml")).unwrap();

    let planned = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--target-dir", "../home output"],
        )
        .unwrap();
    assert_eq!(planned.target_directory(), fixture.root.join("home output"));
    assert_cargo_target(&fixture, &planned, &[]);
    assert!(matches!(
        fixture.plan(
            &fixture.project,
            Mode::Check,
            &["--target-dir", "../custom home/home output"],
        ),
        Err(Error::ConflictingTarget(_))
    ));
    fs::remove_file(home.join("config.toml")).unwrap();

    let override_args = ["--config", "extra=config.toml"];
    let planned = fixture
        .plan(&fixture.project, Mode::Check, &override_args)
        .unwrap();
    assert!(planned.target_directory().is_absolute());
    assert_eq!(
        directories::path_identity(planned.target_directory()),
        directories::path_identity(&fixture.root.join("file output")),
    );
    assert_cargo_target(&fixture, &planned, &override_args);
    assert!(matches!(
        fixture.plan(
            &fixture.project,
            Mode::Check,
            &[
                "--config",
                "extra=config.toml",
                "--target-dir",
                "file output"
            ],
        ),
        Err(Error::ConflictingTarget(_))
    ));
    let agreed = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &[
                "--config",
                "extra=config.toml",
                "--target-dir",
                "../file output",
            ],
        )
        .unwrap();
    assert_eq!(agreed.target_directory(), fixture.root.join("file output"));
}

fn assert_cargo_target(fixture: &Fixture, plan: &Plan, args: &[&str]) {
    let command = cargo_command(&plan.launcher, &fixture.project, &fixture.environment);
    let args: Vec<_> = std::iter::once(OsStr::new("--offline"))
        .chain(args.iter().map(OsStr::new))
        .collect();
    let direct = Workspace::discover(command, &args).unwrap();
    assert_eq!(
        directories::path_identity(plan.target_directory()),
        directories::path_identity(&direct.target_dir),
    );
}

#[test]
fn rejects_conflicting_targets_across_explicit_sources() {
    let mut fixture = Fixture::new();
    fixture.write(".cargo/config.toml", "build.target-dir = 'configured'\n");
    fixture.set("CARGO_TARGET_DIR", "from env");
    let error = fixture
        .plan(&fixture.project, Mode::Check, &[])
        .err()
        .unwrap();
    assert!(matches!(error, Error::ConflictingTarget(_)), "{error}");
    fixture
        .environment
        .retain(|(key, _)| key != "CARGO_TARGET_DIR");
    let error = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--config", "build.target-dir='other'"],
        )
        .err()
        .unwrap();
    assert!(matches!(error, Error::ConflictingTarget(_)), "{error}");
    fs::remove_file(fixture.project.join(".cargo/config.toml")).unwrap();
    let error = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &[
                "--config",
                "build.target-dir='first'",
                "--config",
                "build.target-dir='second'",
            ],
        )
        .err()
        .unwrap();
    assert!(matches!(error, Error::ConflictingTarget(_)), "{error}");
    fixture.set("CARGO_TARGET_DIR", "same");
    fixture.set("CARGO_BUILD_TARGET_DIR", "different");
    let error = fixture
        .plan(&fixture.project, Mode::Check, &["--target-dir", "same"])
        .err()
        .unwrap();
    assert!(matches!(error, Error::ConflictingTarget(_)), "{error}");
    fixture.set("CARGO_BUILD_TARGET_DIR", "same");
    let plan = fixture
        .plan(&fixture.project, Mode::Check, &["--target-dir", "./same"])
        .unwrap();
    assert_eq!(plan.target_directory(), fixture.project.join("same"));
    fixture.set("CARGO_TARGET_DIR", "");
    assert!(matches!(
        fixture.plan(&fixture.project, Mode::Check, &[]),
        Err(Error::Configuration(_))
    ));
}

#[test]
fn rejects_reserved_environment_keys_and_rechecks_config_before_launch() {
    let mut fixture = Fixture::new();
    for text in [
        "env = { FOO = { value = 'safe', force = true }, RUSTC_BOOTSTRAP = '1' }",
        "env = { FOO = 'safe', RUVEK_CARGO_ACTIVE = { value = '', force = true } }",
        "[env.RUSTC_BOOTSTRAP]\nvalue = '1'",
        "include = ['other.toml']",
    ] {
        fixture.write(".cargo/config.toml", text);
        assert!(
            matches!(
                fixture.plan(&fixture.project, Mode::Check, &[]),
                Err(Error::Configuration(_))
            ),
            "{text}"
        );
    }
    fixture.write(".cargo/config.toml", "[env]\nLABEL = 'RUSTC_BOOTSTRAP'\n");
    let plan = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    fixture.write(".cargo/config.toml", "[build]\nprofile = 'release'\n");
    assert!(matches!(plan.execute(), Err(Error::Configuration(_))));
    for variable in ["RUSTC_BOOTSTRAP", "RUSTC"] {
        fixture.set(variable, "override");
        assert!(matches!(
            fixture.plan(&fixture.project, Mode::Check, &[]),
            Err(Error::Configuration(_))
        ));
        fixture.environment.retain(|(key, _)| key != variable);
    }
}

#[test]
fn rejects_incompatible_arguments() {
    let fixture = Fixture::new();
    for args in [
        &["-Z", "unstable-options"][..],
        &["-C", "."],
        &["--release", "--profile", "dev"],
        &["--target-dir", "same", "--target-dir", "same"],
    ] {
        assert!(
            matches!(
                fixture.plan(&fixture.project, Mode::Check, args),
                Err(Error::InvalidArgument(_))
            ),
            "{args:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_handles_missing_target_case_and_wrapper_aliases() {
    let mut fixture = Fixture::new();
    fixture.set("CARGO_TARGET_DIR", "buildout");
    let plan = fixture
        .plan(&fixture.project, Mode::Check, &["--target-dir", "BuildOut"])
        .unwrap();
    assert_eq!(plan.target_directory(), fixture.project.join("BuildOut"));
    assert!(!plan.target_directory().exists());
    fixture.set("CARGO_TARGET_DIR", plan.workspace().join("buildout"));
    let win32 = fixture
        .plan(&fixture.project, Mode::Check, &["--target-dir", "BuildOut"])
        .unwrap();
    assert_eq!(win32.target_directory(), fixture.project.join("BuildOut"));
    fixture.set("CARGO_TARGET_DIR", plan.workspace().join("other"));
    assert!(matches!(
        fixture.plan(&fixture.project, Mode::Check, &["--target-dir", "BuildOut"]),
        Err(Error::ConflictingTarget(_))
    ));
    fixture.set("CARGO_TARGET_DIR", "buildout");

    let wrapper = fixture.project.join("wrapper.v1.exe");
    let alias = fixture.project.join("alias.exe");
    fs::write(&wrapper, "fixture").unwrap();
    fs::hard_link(&wrapper, &alias).unwrap();
    fixture.set("RUSTC_WRAPPER", "./wrapper.v1");
    fixture.set("RUSTC_WORKSPACE_WRAPPER", &alias);
    assert!(matches!(
        fixture.plan(&fixture.project, Mode::Check, &FLAGS),
        Err(Error::WrapperRecursion(_))
    ));

    let wrapper = fixture.project.join("wrapper.cmd");
    fs::write(
        &wrapper,
        "@echo off\r\necho wrapper >> \"%WRAPPER_LOG%\"\r\n%*\r\n",
    )
    .unwrap();
    let log = fixture.project.join("wrapper log");
    fixture.set("RUSTC_WRAPPER", &wrapper);
    fixture.set("RUSTC_WORKSPACE_WRAPPER", "");
    fixture.set("WRAPPER_LOG", &log);
    run(&fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap());
    assert!(log.is_file());
}

#[test]
fn accepts_cargo_metadata_nested_beyond_the_old_limit() {
    let fixture = Fixture::new();
    let dotted = ["key"; 24].join(".");
    fixture.write(
        "Cargo.toml",
        &format!("{MANIFEST}\n[package.metadata.{dotted}]\nvalue = true\n"),
    );
    fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
}

#[test]
fn discovers_system_home_fallback_when_home_and_cargo_home_are_absent() {
    let mut fixture = Fixture::new();
    assert!(!fixture.project.starts_with(&fixture.system_home));
    let home_cargo = fixture.system_home.join(".cargo");
    fs::create_dir_all(&home_cargo).unwrap();
    fs::write(
        home_cargo.join("config.toml"),
        "[build]\ntarget-dir = 'system target'\n",
    )
    .unwrap();
    fixture.environment.retain(|(name, _)| {
        !name.eq_ignore_ascii_case(OsStr::new("CARGO_HOME"))
            && !name.eq_ignore_ascii_case(OsStr::new("HOME"))
            && !name.eq_ignore_ascii_case(OsStr::new("USERPROFILE"))
    });

    let conflict = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--target-dir", "explicit target"],
        )
        .err()
        .unwrap();
    assert!(
        matches!(conflict, Error::ConflictingTarget(_)),
        "{conflict}"
    );

    let settings = Settings::read(
        &fixture.project,
        &fixture.environment,
        Some(&fixture.system_home),
        &[],
    )
    .unwrap();
    let agreed_flag = [OsStr::new("../system home/system target")];
    let choices = settings
        .target_overrides(&fixture.project, &fixture.environment, &agreed_flag)
        .unwrap();
    assert_eq!(choices.len(), 2);
    check_target_overrides(&choices).unwrap();

    for empty in ["CARGO_HOME", "HOME", "USERPROFILE"] {
        fixture.set(empty, "");
    }
    let empty_conflict = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--target-dir", "explicit target"],
        )
        .err()
        .unwrap();
    assert!(
        matches!(empty_conflict, Error::ConflictingTarget(_)),
        "{empty_conflict}"
    );
}

#[cfg(unix)]
fn link_directory(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(unix)]
fn remove_directory_link(link: &Path) {
    fs::remove_file(link).unwrap();
}

#[cfg(windows)]
fn link_directory(target: &Path, link: &Path) {
    use std::os::windows::process::CommandExt;

    match std::os::windows::fs::symlink_dir(target, link) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(1314) => {
            let mut command = Command::new("cmd");
            command
                .current_dir(link.parent().unwrap())
                .args(["/d", "/c"])
                .raw_arg("mklink /J \"%RUVEK_LINK%\" \"%RUVEK_TARGET%\"")
                .env("RUVEK_LINK", link.file_name().unwrap())
                .env("RUVEK_TARGET", target);
            success(&mut command);
        }
        Err(error) => panic!("create directory symlink: {error}"),
    }
}

#[cfg(windows)]
fn remove_directory_link(link: &Path) {
    fs::remove_dir(link).unwrap();
}

#[cfg(any(unix, windows))]
#[test]
fn revalidates_target_link_identity_and_conflicts_before_launch() {
    let mut fixture = Fixture::new();
    let target_a = fixture.root.join("target a");
    let target_b = fixture.root.join("target b");
    fs::create_dir(&target_a).unwrap();
    fs::create_dir(&target_b).unwrap();
    let relative_a = Path::new("..").join("target a");
    let relative_b = Path::new("..").join("target b");
    let link = fixture.project.join("target link");
    link_directory(&relative_a, &link);

    let baseline = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    let normal_a = baseline.workspace().parent().unwrap().join("target a");
    fixture.set("CARGO_TARGET_DIR", &normal_a);

    let args = [
        "--target-dir",
        "target link",
        "--offline",
        "--jobs",
        "1",
        "--quiet",
    ];
    let positive = fixture.plan(&fixture.project, Mode::Check, &args).unwrap();
    assert_eq!(positive.target_directory(), target_a);
    run(&positive);
    assert!(target_a.join("debug").is_dir());
    assert!(!target_b.join("debug").exists());

    let redirected_conflict = fixture.plan(&fixture.project, Mode::Check, &args).unwrap();
    assert_eq!(redirected_conflict.target_directory(), target_a);
    remove_directory_link(&link);
    link_directory(&relative_b, &link);
    let error = redirected_conflict.execute().err().unwrap();
    assert!(matches!(error, Error::ConflictingTarget(_)), "{error}");
    assert!(!target_b.join("debug").exists());

    fixture
        .environment
        .retain(|(name, _)| !name.eq_ignore_ascii_case(OsStr::new("CARGO_TARGET_DIR")));
    remove_directory_link(&link);
    link_directory(&relative_a, &link);
    let stale = fixture.plan(&fixture.project, Mode::Check, &args).unwrap();
    assert_eq!(stale.target_directory(), target_a);
    remove_directory_link(&link);
    link_directory(&relative_b, &link);
    let error = stale.execute().err().unwrap();
    assert!(matches!(error, Error::Configuration(_)), "{error}");
    assert!(!target_b.join("debug").exists());
    #[cfg(unix)]
    {
        let dangling = fixture.project.join("dangling link");
        link_directory(&Path::new("..").join("uncreated target"), &dangling);
        assert_eq!(
            directories::path_identity(&dangling),
            fixture.root.join("uncreated target")
        );
    }
}

#[test]
fn normalizes_opening_crlf_in_multiline_target_dir_config() {
    let fixture = Fixture::new();
    fixture.write(
        ".cargo/config.toml",
        "[build]\r\ntarget-dir = \"\"\"\r\nmultiline output\"\"\"\r\n",
    );
    let args = ["--config", "build.target-dir = '''\nmultiline output'''"];
    let planned = fixture.plan(&fixture.project, Mode::Check, &args).unwrap();
    assert_eq!(
        directories::path_identity(planned.target_directory()),
        directories::path_identity(&fixture.project.join("multiline output")),
    );
    assert_cargo_target(&fixture, &planned, &args);

    let crlf_conflict = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &[
                "--config",
                "build.target-dir = \"\"\"\r\nother output\"\"\"",
            ],
        )
        .err()
        .unwrap();
    assert!(
        matches!(crlf_conflict, Error::ConflictingTarget(_)),
        "{crlf_conflict}"
    );
}

#[test]
fn supervised_plan_reports_complete_terminal_record() {
    use crate::build::process::{DescendantState, TerminationProof, TerminationReason};

    let fixture = Fixture::new();
    let plan = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    let outcome = plan
        .execute_supervised(&ProcessPolicy::new(), &CancellationToken::new())
        .unwrap();

    assert!(outcome.status.success());
    let record = outcome.terminal_record();
    assert!(record.is_complete_success());
    assert_eq!(record.reason(), TerminationReason::Exited);
    assert_eq!(record.exit_code(), Some(0));
    assert!(!record.stdout_truncated());
    assert!(!record.stderr_truncated());
    assert_eq!(record.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(record.proof(), TerminationProof::Complete);
    assert!(!outcome.transitions().is_empty());
}

#[test]
fn supervised_plan_propagates_precancellation_as_supervision_error() {
    use crate::build::process::TerminationReason;

    let fixture = Fixture::new();
    let plan = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();

    let error = plan
        .execute_supervised(&ProcessPolicy::new(), &cancel)
        .unwrap_err();
    match error {
        Error::Supervision(outcome) => {
            assert_eq!(outcome.reason(), TerminationReason::Cancelled);
            assert!(!outcome.is_success());
        }
        other => panic!("expected supervision cancellation error, got {other}"),
    }
}

#[test]
fn supervised_plan_rejects_uncontained_and_truncated_runs() {
    use crate::build::process::{
        ContainmentMode, IncompleteReason, TerminationProof, TerminationReason,
    };

    let fixture = Fixture::new();
    let uncontained_plan = fixture.plan(&fixture.project, Mode::Check, &FLAGS).unwrap();
    let uncontained_error = uncontained_plan
        .execute_supervised(
            &ProcessPolicy::new().with_containment(ContainmentMode::Uncontained),
            &CancellationToken::new(),
        )
        .unwrap_err();
    match uncontained_error {
        Error::Supervision(outcome) => {
            assert_eq!(
                outcome.proof(),
                TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                }
            );
            assert!(!outcome.is_success());
        }
        other => panic!("expected incomplete containment error, got {other}"),
    }

    let json_plan = fixture
        .plan(
            &fixture.project,
            Mode::Check,
            &["--offline", "--jobs", "1", "--message-format", "json"],
        )
        .unwrap();
    let truncated_error = json_plan
        .execute_supervised(
            &ProcessPolicy::new().with_max_stdout_bytes(8),
            &CancellationToken::new(),
        )
        .unwrap_err();
    match truncated_error {
        Error::Supervision(outcome) => {
            assert_eq!(outcome.reason(), TerminationReason::OutputLimitExceeded);
            assert!(outcome.stdout().truncated());
            assert!(!outcome.is_success());
        }
        other => panic!("expected output-limit supervision error, got {other}"),
    }
}
