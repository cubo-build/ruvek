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
        let mut fixture = Self {
            root,
            project,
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
            .resolve(self.environment.clone())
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
