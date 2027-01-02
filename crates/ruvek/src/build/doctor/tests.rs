use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::build::cargo::{Mode, Plan, Request};

use super::{
    Compatibility, Field, Options, PathKind, ProbeKind, Report, Side, UnknownReason, compare,
    compare_with,
};

const MANIFEST: &str = "[package]\nname = 'doctor-fixture'\nversion = '0.1.0'\nedition = '2024'\n\n[features]\nextra = []\n";
const SOURCE: &str = "pub fn value() -> u32 { 42 }\n";

struct WorktreeFixture {
    root: PathBuf,
    main_wt: PathBuf,
    linked_wt: PathBuf,
    system_home: PathBuf,
    base_env: Vec<(OsString, OsString)>,
}

impl WorktreeFixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let path = temp.join(format!(
                "ruvek-doctor-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create doctor fixture: {error}"),
            }
        };
        let main_wt = root.join("worktree-a");
        let linked_wt = root.join("worktree-b");
        let system_home = root.join("system-home");
        fs::create_dir_all(main_wt.join("src")).unwrap();
        fs::create_dir_all(&system_home).unwrap();
        fs::write(main_wt.join("Cargo.toml"), MANIFEST).unwrap();
        fs::write(main_wt.join("src/lib.rs"), SOURCE).unwrap();

        git(&main_wt, &["init", "-q"]);
        git(&main_wt, &["add", "Cargo.toml", "src/lib.rs"]);
        git(
            &main_wt,
            &[
                "-c",
                "user.email=doctor@example.invalid",
                "-c",
                "user.name=Doctor Fixture",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "initial",
            ],
        );
        git(
            &main_wt,
            &["worktree", "add", "-q", "-b", "linked", "../worktree-b"],
        );
        assert!(linked_wt.join(".git").is_file());

        let mut base_env: Vec<(OsString, OsString)> = env::vars_os().collect();
        base_env.retain(|(name, _)| {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            !upper.starts_with("CARGO_")
                && !upper.starts_with("RUSTC")
                && upper != "RUVEK_CARGO_ACTIVE"
                && upper != "RUSTFLAGS"
        });
        let cargo_home = root.join("cargo-home");
        fs::create_dir_all(&cargo_home).unwrap();
        set_env(&mut base_env, "CARGO_HOME", cargo_home);
        set_env(&mut base_env, "CARGO_INCREMENTAL", "0");

        Self {
            root,
            main_wt,
            linked_wt,
            system_home,
            base_env,
        }
    }

    fn try_plan(
        &self,
        dir: &Path,
        mode: Mode,
        args: &[&str],
        extra_env: &[(&str, OsString)],
    ) -> Result<Plan, crate::build::cargo::Error> {
        let mut env = self.base_env.clone();
        for (key, value) in extra_env {
            set_env(&mut env, key, value.clone());
        }
        Request::new(dir, mode)
            .args(args.iter().copied())
            .resolve(env, Some(self.system_home.clone()))
    }

    fn plan(&self, dir: &Path, mode: Mode, args: &[&str], extra_env: &[(&str, OsString)]) -> Plan {
        self.try_plan(dir, mode, args, extra_env).unwrap()
    }

    fn assert_redacted(&self, report: &Report) {
        let rendered = report.to_string();
        let root_str = self.root.to_string_lossy();
        let plain_root = root_str.strip_prefix(r"\\?\");
        let check_absent = |text: &str| {
            assert!(
                !text.contains(root_str.as_ref()),
                "report leaked absolute fixture root:\n{rendered}"
            );
            if let Some(plain) = plain_root {
                assert!(
                    !text.contains(plain),
                    "report leaked non-verbatim fixture root:\n{rendered}"
                );
            }
        };
        check_absent(&rendered);
        for path in report.normalized_paths() {
            check_absent(path.left());
            check_absent(path.right());
            check_absent(path.reason());
        }
        for mismatch in report.incompatible() {
            check_absent(mismatch.left());
            check_absent(mismatch.right());
            check_absent(mismatch.reason());
        }
        for unknown in report.unknown() {
            check_absent(unknown.detail());
        }
    }
}

impl Drop for WorktreeFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn set_env(env: &mut Vec<(OsString, OsString)>, key: &str, value: impl Into<OsString>) {
    env.retain(|(name, _)| name != key);
    env.push((key.into(), value.into()));
}

fn git(dir: &Path, args: &[&str]) -> Output {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn equivalent_worktrees_explain_intentionally_normalized_paths() {
    let fixture = WorktreeFixture::new();
    let left = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let right = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);

    let report = compare(&left, &right);
    fixture.assert_redacted(&report);
    assert!(report.incompatible().is_empty());
    #[cfg(unix)]
    {
        assert_eq!(report.compatibility(), Compatibility::Compatible);
        assert!(report.is_compatible());
        assert!(report.unknown().is_empty());
    }
    #[cfg(not(unix))]
    {
        assert_eq!(report.compatibility(), Compatibility::Unknown);
        assert!(!report.is_compatible());
        assert!(report.unknown().iter().any(|u| {
            u.side() == Side::Left
                && u.probe() == ProbeKind::Disk
                && u.reason() == UnknownReason::ProbeFailed
        }));
        assert!(report.unknown().iter().any(|u| {
            u.side() == Side::Right
                && u.probe() == ProbeKind::Disk
                && u.reason() == UnknownReason::ProbeFailed
        }));
    }

    let kinds: Vec<PathKind> = report
        .normalized_paths()
        .iter()
        .map(super::NormalizedPath::kind)
        .collect();
    assert!(kinds.contains(&PathKind::WorkspaceRoot));
    assert!(kinds.contains(&PathKind::WorkingDirectory));
    assert!(kinds.contains(&PathKind::Manifest));
    assert!(kinds.contains(&PathKind::TargetRoot));
}

#[test]
fn changing_flag_or_target_triple_identifies_miss_reason_and_redacts_values() {
    let fixture = WorktreeFixture::new();
    let base = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);

    let secret_flag = format!("-L{}/private-secret-lib", fixture.root.display());
    let flagged = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&secret_flag))],
    );
    let flag_report = compare(&base, &flagged);
    fixture.assert_redacted(&flag_report);
    assert_eq!(flag_report.compatibility(), Compatibility::Incompatible);
    assert!(!flag_report.is_compatible());
    #[cfg(unix)]
    assert!(flag_report.unknown().is_empty());
    #[cfg(not(unix))]
    assert!(
        flag_report
            .unknown()
            .iter()
            .all(|u| u.probe() == ProbeKind::Disk && u.reason() == UnknownReason::ProbeFailed)
    );
    assert!(
        flag_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(!flag_report.to_string().contains("private-secret-lib"));

    let cross = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let triple_report = compare(&base, &cross);
    fixture.assert_redacted(&triple_report);
    assert_eq!(triple_report.compatibility(), Compatibility::Incompatible);
    assert!(
        triple_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::TargetTriple && m.right() == "x86_64-unknown-linux-gnu")
    );
}

#[test]
fn profile_target_root_and_disk_differences_are_reported() {
    let fixture = WorktreeFixture::new();
    let left = fixture.plan(&fixture.main_wt, Mode::Build, &["--offline"], &[]);
    let release = fixture.plan(
        &fixture.linked_wt,
        Mode::Build,
        &["--offline", "--release"],
        &[],
    );
    let profile_report = compare(&left, &release);
    fixture.assert_redacted(&profile_report);
    assert_eq!(profile_report.compatibility(), Compatibility::Incompatible);
    assert!(
        profile_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Profile && m.left() == "dev" && m.right() == "release")
    );

    let custom_target = fixture.root.join("external-target");
    let external = fixture.plan(
        &fixture.linked_wt,
        Mode::Build,
        &["--offline", "--target-dir", custom_target.to_str().unwrap()],
        &[],
    );
    let target_report = compare(&left, &external);
    fixture.assert_redacted(&target_report);
    assert!(
        target_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::TargetRoot)
    );

    let strict_disk = Options::new().with_min_free_bytes(u64::MAX);
    let right_same = fixture.plan(&fixture.linked_wt, Mode::Build, &["--offline"], &[]);
    let disk_report = compare_with(&left, &right_same, &strict_disk);
    #[cfg(unix)]
    {
        assert_eq!(disk_report.compatibility(), Compatibility::Incompatible);
        assert!(
            disk_report
                .incompatible()
                .iter()
                .any(|m| m.field() == Field::Disk)
        );
    }
    #[cfg(not(unix))]
    {
        assert_eq!(disk_report.compatibility(), Compatibility::Unknown);
        assert!(!disk_report.is_compatible());
        let has_disk_unknown = disk_report
            .unknown()
            .iter()
            .any(|u| u.probe() == ProbeKind::Disk && u.reason() == UnknownReason::ProbeFailed);
        assert!(has_disk_unknown);
    }
}

#[cfg(unix)]
#[test]
fn configured_wrapper_is_compared_without_ever_executing_it() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = WorktreeFixture::new();
    let marker = fixture.root.join("wrapper-executed");
    let wrapper = fixture.root.join("fake-wrapper");
    fs::write(
        &wrapper,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let left = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let right = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline"],
        &[("RUSTC_WRAPPER", wrapper.as_os_str().to_os_string())],
    );

    let report = compare(&left, &right);
    fixture.assert_redacted(&report);
    assert!(
        !marker.exists(),
        "doctor must never execute project wrappers"
    );
    assert_eq!(report.compatibility(), Compatibility::Incompatible);
    assert!(
        report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Wrappers)
    );
}

#[cfg(unix)]
#[test]
fn hanging_probe_and_unreadable_dir_return_partial_evidence_and_control_recovers() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let fixture = WorktreeFixture::new();

    // 1. Hanging df probe on the right side.
    let fake_bin = fixture.root.join("hanging-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_df = fake_bin.join("df");
    fs::write(&fake_df, "#!/bin/sh\nsleep 10\n").unwrap();
    fs::set_permissions(&fake_df, fs::Permissions::from_mode(0o755)).unwrap();

    let current_path = env::var_os("PATH").unwrap_or_default();
    let mut hanging_path = OsString::from(fake_bin.as_os_str());
    hanging_path.push(":");
    hanging_path.push(&current_path);

    let left = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let hanging_right = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline"],
        &[("PATH", hanging_path)],
    );

    let start = Instant::now();
    let hanging_report = compare_with(
        &left,
        &hanging_right,
        &Options::new().with_probe_timeout(Duration::from_millis(150)),
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "hanging probe exceeded bounded timeout: {:?}",
        start.elapsed()
    );
    fixture.assert_redacted(&hanging_report);
    assert_eq!(hanging_report.compatibility(), Compatibility::Unknown);
    assert!(!hanging_report.is_compatible());
    assert!(hanging_report.incompatible().is_empty());
    assert!(!hanging_report.normalized_paths().is_empty());
    assert!(hanging_report.unknown().iter().any(|u| {
        u.side() == Side::Right
            && u.probe() == ProbeKind::Disk
            && u.reason() == UnknownReason::TimedOut
    }));

    // 2. Unreadable target directory on the right side (both external and
    // workspace-local). Verify unreadability independently while locked,
    // before restoring permissions.
    let locked_target = fixture.root.join("locked-target");
    fs::create_dir_all(&locked_target).unwrap();
    let unreadable_right = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target-dir", locked_target.to_str().unwrap()],
        &[],
    );
    fs::set_permissions(&locked_target, fs::Permissions::from_mode(0o000)).unwrap();
    let can_read_external_locked = fs::read_dir(&locked_target).is_ok();
    let unreadable_report = compare(&left, &unreadable_right);
    let _ = fs::set_permissions(&locked_target, fs::Permissions::from_mode(0o755));

    fixture.assert_redacted(&unreadable_report);
    assert!(!unreadable_report.is_compatible());
    assert!(
        unreadable_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::TargetRoot)
    );
    if !can_read_external_locked {
        assert!(unreadable_report.unknown().iter().any(|u| {
            u.side() == Side::Right
                && u.probe() == ProbeKind::Disk
                && u.reason() == UnknownReason::UnreadableDirectory
        }));
    }

    let local_target = fixture.linked_wt.join("target");
    fs::create_dir_all(&local_target).unwrap();
    let local_unreadable_right = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    fs::set_permissions(&local_target, fs::Permissions::from_mode(0o000)).unwrap();
    let can_read_local_locked = fs::read_dir(&local_target).is_ok();
    let local_unreadable_report = compare(&left, &local_unreadable_right);
    let _ = fs::set_permissions(&local_target, fs::Permissions::from_mode(0o755));

    fixture.assert_redacted(&local_unreadable_report);
    if !can_read_local_locked {
        assert_eq!(
            local_unreadable_report.compatibility(),
            Compatibility::Unknown
        );
        assert!(!local_unreadable_report.is_compatible());
        assert!(local_unreadable_report.incompatible().is_empty());
        assert!(local_unreadable_report.unknown().iter().any(|u| {
            u.side() == Side::Right
                && u.probe() == ProbeKind::Disk
                && u.reason() == UnknownReason::UnreadableDirectory
        }));
    }

    // 3. Repeat positive control after failures to detect any leaked state.
    let clean_right = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    let control_after = compare(&left, &clean_right);
    fixture.assert_redacted(&control_after);
    assert_eq!(control_after.compatibility(), Compatibility::Compatible);
    assert!(control_after.is_compatible());
    assert!(control_after.incompatible().is_empty());
    assert!(control_after.unknown().is_empty());
}

#[test]
fn multiple_targets_per_target_multiline_rustflags_and_unparseable_config() {
    let fixture = WorktreeFixture::new();
    let single_target = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let multi_target = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--target",
            "aarch64-apple-darwin",
            "--target",
            "x86_64-unknown-linux-gnu",
        ],
        &[],
    );
    let multi_report = compare(&single_target, &multi_target);
    fixture.assert_redacted(&multi_report);
    assert_eq!(multi_report.compatibility(), Compatibility::Incompatible);
    assert!(
        multi_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::TargetTriple)
    );

    // Multiline [build] and [target.<triple>] rustflags in .cargo/config.toml.
    // Without `--target`, `[target.x86_64-unknown-linux-gnu]` is only active
    // when the host itself is `x86_64-unknown-linux-gnu`; on Windows and
    // non-x86_64-Linux Unix hosts it is an inactive Linux target.
    let cargo_dir = fixture.linked_wt.join(".cargo");
    fs::create_dir_all(&cargo_dir).unwrap();
    fs::write(
        cargo_dir.join("config.toml"),
        "[target.x86_64-unknown-linux-gnu]\nrustflags = [\n  \"-C\",\n  \"debuginfo=1\",\n]\n",
    )
    .unwrap();
    let left_base = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let right_per_target = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    let per_target_report = compare(&left_base, &right_per_target);
    fixture.assert_redacted(&per_target_report);
    assert!(!per_target_report.to_string().contains("debuginfo=1"));
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    {
        assert_eq!(
            per_target_report.compatibility(),
            Compatibility::Incompatible
        );
        assert!(
            per_target_report
                .incompatible()
                .iter()
                .any(|m| m.field() == Field::Flags)
        );
    }
    #[cfg(all(
        unix,
        not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))
    ))]
    {
        assert!(per_target_report.incompatible().is_empty());
        assert_eq!(per_target_report.compatibility(), Compatibility::Compatible);
        assert!(per_target_report.unknown().is_empty());
    }
    #[cfg(not(unix))]
    {
        assert!(per_target_report.incompatible().is_empty());
        assert_eq!(per_target_report.compatibility(), Compatibility::Unknown);
        assert!(
            per_target_report
                .unknown()
                .iter()
                .all(|u| u.probe() == ProbeKind::Disk && u.reason() == UnknownReason::ProbeFailed)
        );
    }

    // Activating `--target x86_64-unknown-linux-gnu` makes those per-target
    // flags applicable on every host platform.
    let left_active_linux = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let right_active_linux = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let active_per_target_report = compare(&left_active_linux, &right_active_linux);
    fixture.assert_redacted(&active_per_target_report);
    assert_eq!(
        active_per_target_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        active_per_target_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(!active_per_target_report.to_string().contains("debuginfo=1"));

    // Unparseable/unsupported config value must fail closed with UnknownProbe
    // and never assert Compatibility::Compatible.
    let right_bad_cfg = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    fs::write(cargo_dir.join("config.toml"), "[build]\nrustflags = 42\n").unwrap();
    let bad_cfg_report = compare(&left_base, &right_bad_cfg);
    fixture.assert_redacted(&bad_cfg_report);
    assert_eq!(bad_cfg_report.compatibility(), Compatibility::Unknown);
    assert!(!bad_cfg_report.is_compatible());
    assert!(bad_cfg_report.unknown().iter().any(|u| {
        u.side() == Side::Right
            && u.probe() == ProbeKind::Config
            && u.reason() == UnknownReason::UnparseableOutput
    }));

    // Remove broken config and repeat positive control to confirm no leaked state.
    fs::remove_dir_all(&cargo_dir).unwrap();
    let right_recovered = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    let recovered_report = compare(&left_base, &right_recovered);
    fixture.assert_redacted(&recovered_report);
    assert!(recovered_report.incompatible().is_empty());
    #[cfg(unix)]
    {
        assert_eq!(recovered_report.compatibility(), Compatibility::Compatible);
        assert!(recovered_report.unknown().is_empty());
    }
    #[cfg(not(unix))]
    {
        assert_eq!(recovered_report.compatibility(), Compatibility::Unknown);
        assert!(
            recovered_report
                .unknown()
                .iter()
                .all(|u| u.probe() == ProbeKind::Disk && u.reason() == UnknownReason::ProbeFailed)
        );
    }
}

#[test]
fn private_profile_and_features_are_redacted_while_preserving_mismatch() {
    let fixture = WorktreeFixture::new();
    let left = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);

    let custom_profile = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--profile", "private-customer-profile"],
        &[],
    );
    let profile_report = compare(&left, &custom_profile);
    fixture.assert_redacted(&profile_report);
    assert_eq!(profile_report.compatibility(), Compatibility::Incompatible);
    assert!(
        profile_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Profile)
    );
    assert!(
        !profile_report
            .to_string()
            .contains("private-customer-profile")
    );

    let custom_features = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--features", "secret-internal-flag"],
        &[],
    );
    let features_report = compare(&left, &custom_features);
    fixture.assert_redacted(&features_report);
    assert_eq!(features_report.compatibility(), Compatibility::Incompatible);
    assert!(
        features_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Features)
    );
    assert!(!features_report.to_string().contains("secret-internal-flag"));
}

#[track_caller]
fn assert_no_incompatible_fields(report: &Report) {
    assert!(
        report.incompatible().is_empty(),
        "expected zero incompatible fields, got:\n{report}"
    );
    #[cfg(unix)]
    {
        assert_eq!(report.compatibility(), Compatibility::Compatible);
        assert!(report.unknown().is_empty());
    }
    #[cfg(not(unix))]
    {
        assert_eq!(report.compatibility(), Compatibility::Unknown);
        assert!(
            report
                .unknown()
                .iter()
                .all(|u| u.probe() == ProbeKind::Disk && u.reason() == UnknownReason::ProbeFailed)
        );
    }
}

#[test]
fn quoted_rustflags_and_uninterpreted_config_never_vanish_as_compatible() {
    let fixture = WorktreeFixture::new();
    let left_cargo = fixture.main_wt.join(".cargo");
    let right_cargo = fixture.linked_wt.join(".cargo");
    fs::create_dir_all(&left_cargo).unwrap();
    fs::create_dir_all(&right_cargo).unwrap();

    // 1. `[build]` with quoted `"rustflags"` must be detected as Incompatible, never Compatible.
    fs::write(
        right_cargo.join("config.toml"),
        "[build]\n\"rustflags\" = [\"-C\", \"debuginfo=1\"]\n",
    )
    .unwrap();
    let left = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let right = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    let quoted_report = compare(&left, &right);
    fixture.assert_redacted(&quoted_report);
    assert_eq!(quoted_report.compatibility(), Compatibility::Incompatible);
    assert!(!quoted_report.is_compatible());
    assert!(
        quoted_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(!quoted_report.to_string().contains("debuginfo=1"));

    // 2. Inverse control: bare `rustflags` on Left vs quoted `["build"]` + `'rustflags'` on Right match.
    fs::write(
        left_cargo.join("config.toml"),
        "[build]\nrustflags = [\"-C\", \"debuginfo=1\"]\n",
    )
    .unwrap();
    fs::write(
        right_cargo.join("config.toml"),
        "[\"build\"]\n'rustflags' = [\"-C\", \"debuginfo=1\"]\n",
    )
    .unwrap();
    let left_same = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let right_same = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    let same_report = compare(&left_same, &right_same);
    fixture.assert_redacted(&same_report);
    assert_no_incompatible_fields(&same_report);

    // 3. Uninterpreted `[env] "RUSTFLAGS" = ...` fails closed as Unknown, never Compatible.
    fs::remove_dir_all(&left_cargo).unwrap();
    fs::write(
        right_cargo.join("config.toml"),
        "[env]\n\"RUSTFLAGS\" = \"-C debuginfo=1\"\n",
    )
    .unwrap();
    let left_clean = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let right_env = fixture.plan(&fixture.linked_wt, Mode::Check, &["--offline"], &[]);
    let env_report = compare(&left_clean, &right_env);
    fixture.assert_redacted(&env_report);
    assert_eq!(env_report.compatibility(), Compatibility::Unknown);
    assert!(!env_report.is_compatible());
    assert!(env_report.unknown().iter().any(|u| {
        u.side() == Side::Right
            && u.probe() == ProbeKind::Config
            && u.reason() == UnknownReason::UnparseableOutput
    }));
    assert!(!env_report.to_string().contains("debuginfo=1"));

    // 4. Unrecognized custom `cfg(...)` predicate fails closed as Unknown when active,
    //    and recovers when shadowed by `RUSTFLAGS` (inverse control).
    fs::write(
        right_cargo.join("config.toml"),
        "[target.'cfg(tokio_unstable)']\n\"rustflags\" = [\"-C\", \"debuginfo=1\"]\n",
    )
    .unwrap();
    let left_linux = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let right_unknown_cfg = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let unknown_cfg_report = compare(&left_linux, &right_unknown_cfg);
    fixture.assert_redacted(&unknown_cfg_report);
    assert_eq!(unknown_cfg_report.compatibility(), Compatibility::Unknown);
    assert!(!unknown_cfg_report.is_compatible());
    assert!(unknown_cfg_report.unknown().iter().any(|u| {
        u.side() == Side::Right
            && u.probe() == ProbeKind::Config
            && u.reason() == UnknownReason::UnparseableOutput
    }));

    let override_env = [("RUSTFLAGS", OsString::from("-C opt-level=2"))];
    let left_shadowed = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &override_env,
    );
    let right_shadowed = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &override_env,
    );
    let shadowed_report = compare(&left_shadowed, &right_shadowed);
    fixture.assert_redacted(&shadowed_report);
    assert_no_incompatible_fields(&shadowed_report);
}

#[test]
fn external_sibling_sdk_flags_under_worktrees_a_and_b_respect_components_and_redact() {
    let fixture = WorktreeFixture::new();
    let wt_a = fixture.root.join("a");
    let wt_b = fixture.root.join("b");
    git(
        &fixture.main_wt,
        &["worktree", "add", "-q", "-b", "wt-a", "../a"],
    );
    git(
        &fixture.main_wt,
        &["worktree", "add", "-q", "-b", "wt-b", "../b"],
    );

    let flag_a_sdk = format!("-L{}/a-sdk", fixture.root.display());
    let flag_b_sdk = format!("-L{}/b-sdk", fixture.root.display());

    // Distinct external sibling paths `-L<root>/a-sdk` and `-L<root>/b-sdk`
    // under workspaces `<root>/a` and `<root>/b` must be Incompatible and redacted.
    let left_ext = fixture.plan(
        &wt_a,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_sdk))],
    );
    let right_ext = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_sdk))],
    );
    let ext_report = compare(&left_ext, &right_ext);
    fixture.assert_redacted(&ext_report);
    assert_eq!(ext_report.compatibility(), Compatibility::Incompatible);
    assert!(
        ext_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    let rendered = ext_report.to_string();
    assert!(!rendered.contains("a-sdk"));
    assert!(!rendered.contains("b-sdk"));

    // Inverse control 1: both worktrees pointing to the same external `-L<root>/a-sdk` match.
    let right_same_ext = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_sdk))],
    );
    let same_ext_report = compare(&left_ext, &right_same_ext);
    fixture.assert_redacted(&same_ext_report);
    assert_no_incompatible_fields(&same_ext_report);
    assert!(!same_ext_report.to_string().contains("a-sdk"));

    // Inverse control 2: workspace-internal child paths `-L<root>/a/sdk` and `-L<root>/b/sdk`
    // normalize and match across native, extended-verbatim, drive-case, and mixed-separator forms.
    let flag_a_child = format!("-L{}/sdk", wt_a.display());
    let flag_b_child = format!("-L{}/sdk", wt_b.display());
    let left_child = fixture.plan(
        &wt_a,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_child))],
    );
    let right_child = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_child))],
    );
    let child_report = compare(&left_child, &right_child);
    fixture.assert_redacted(&child_report);
    assert_no_incompatible_fields(&child_report);

    // Cross-representation internal equivalence: native `Path::join` on `wt_a` vs
    // non-verbatim, flipped-drive-case, forward-slash representation on `wt_b`.
    let alt_wt_b = alternate_platform_path_form(&wt_b);
    let flag_a_nested = format!("-L{}", wt_a.join("sdk").join("v1").display());
    let flag_b_nested_same = format!("-L{alt_wt_b}/sdk/v1");
    let left_nested = fixture.plan(
        &wt_a,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_nested))],
    );
    let right_nested_same = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_nested_same))],
    );
    let nested_same_report = compare(&left_nested, &right_nested_same);
    fixture.assert_redacted(&nested_same_report);
    assert_no_incompatible_fields(&nested_same_report);

    // Inverse control 3: differing internal subpaths (`sdk/v1` vs `sdk/v2`) must be Incompatible
    // and redact private subpath segments.
    let flag_b_nested_diff = format!("-L{alt_wt_b}/sdk/v2-private");
    let right_nested_diff = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_nested_diff))],
    );
    let nested_diff_report = compare(&left_nested, &right_nested_diff);
    fixture.assert_redacted(&nested_diff_report);
    assert_eq!(
        nested_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        nested_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(!nested_diff_report.to_string().contains("v2-private"));

    // Inverse control 4: sibling external paths `a-sdk` vs `b-sdk` in alternate
    // non-verbatim / flipped-drive / forward-slash form still report Incompatible and redact.
    let alt_root = alternate_platform_path_form(&fixture.root);
    let flag_b_alt_sdk = format!("-L{alt_root}/b-sdk");
    let right_alt_ext = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_alt_sdk))],
    );
    let alt_ext_report = compare(&left_ext, &right_alt_ext);
    fixture.assert_redacted(&alt_ext_report);
    assert_eq!(alt_ext_report.compatibility(), Compatibility::Incompatible);
    assert!(
        alt_ext_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    let alt_rendered = alt_ext_report.to_string();
    assert!(!alt_rendered.contains("a-sdk"));
    assert!(!alt_rendered.contains("b-sdk"));
    assert!(!alt_rendered.contains(&alt_root));

    // Comma-containing external sibling paths `-L<root>/a,sdk` and `-L<root>/b,sdk`
    // must not treat `,` as a path boundary and must redact private values.
    let flag_a_comma = format!("-L{}/a,sdk", fixture.root.display());
    let flag_b_comma = format!("-L{alt_root}/b,sdk");
    let left_comma_ext = fixture.plan(
        &wt_a,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_comma))],
    );
    let right_comma_ext = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_comma))],
    );
    let comma_ext_report = compare(&left_comma_ext, &right_comma_ext);
    fixture.assert_redacted(&comma_ext_report);
    assert_eq!(
        comma_ext_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        comma_ext_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    let comma_rendered = comma_ext_report.to_string();
    assert!(!comma_rendered.contains("a,sdk"));
    assert!(!comma_rendered.contains("b,sdk"));
    assert!(!comma_rendered.contains(&alt_root));

    // Inverse controls for comma-containing paths: identical external `a,sdk`
    // and workspace-internal `sdk,v1` across native/Windows representations match.
    let right_same_comma_ext = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_comma))],
    );
    let same_comma_report = compare(&left_comma_ext, &right_same_comma_ext);
    fixture.assert_redacted(&same_comma_report);
    assert_no_incompatible_fields(&same_comma_report);

    let flag_a_comma_child = format!("-L{}", wt_a.join("sdk,v1").join("lib").display());
    let flag_b_comma_child = format!("-L{alt_wt_b}/sdk,v1/lib");
    let left_comma_child = fixture.plan(
        &wt_a,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_a_comma_child))],
    );
    let right_comma_child = fixture.plan(
        &wt_b,
        Mode::Check,
        &["--offline"],
        &[("RUSTFLAGS", OsString::from(&flag_b_comma_child))],
    );
    let comma_child_report = compare(&left_comma_child, &right_comma_child);
    fixture.assert_redacted(&comma_child_report);
    assert_no_incompatible_fields(&comma_child_report);
}

fn alternate_platform_path_form(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
        {
            format!(r"\\{}", &rest[4..])
        } else {
            rest.to_owned()
        }
    } else {
        raw.into_owned()
    };
    let mut slashed = stripped.replace('\\', "/");
    let bytes = slashed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut owned = slashed.into_bytes();
        owned[0] = if owned[0].is_ascii_uppercase() {
            owned[0].to_ascii_lowercase()
        } else {
            owned[0].to_ascii_uppercase()
        };
        slashed = String::from_utf8(owned).expect("ASCII drive letter");
    }
    slashed
}

#[test]
fn rustflags_precedence_and_target_applicability_with_inverse_controls() {
    let fixture = WorktreeFixture::new();
    let left_cargo = fixture.main_wt.join(".cargo");
    let right_cargo = fixture.linked_wt.join(".cargo");
    fs::create_dir_all(&left_cargo).unwrap();
    fs::create_dir_all(&right_cargo).unwrap();

    // 1. Inactive per-target and `cfg(windows)` flags are ignored when targeting Linux.
    fs::write(
        right_cargo.join("config.toml"),
        "[target.wasm32-unknown-unknown]\nrustflags = [\"-C\", \"opt-level=s\"]\n\n\
         [target.'cfg(windows)']\nrustflags = [\"-C\", \"target-feature=+crt-static\"]\n",
    )
    .unwrap();
    let inactive_env = [(
        "CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS",
        OsString::from("-C debuginfo=2"),
    )];
    let left_linux = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let right_linux_with_inactive = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &inactive_env,
    );
    let inactive_report = compare(&left_linux, &right_linux_with_inactive);
    fixture.assert_redacted(&inactive_report);
    assert_no_incompatible_fields(&inactive_report);

    // Inverse controls: targeting wasm32 or Windows activates the respective per-target / cfg flags.
    let left_wasm = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "wasm32-unknown-unknown"],
        &[],
    );
    let right_wasm = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "wasm32-unknown-unknown"],
        &inactive_env,
    );
    let wasm_report = compare(&left_wasm, &right_wasm);
    fixture.assert_redacted(&wasm_report);
    assert_eq!(wasm_report.compatibility(), Compatibility::Incompatible);
    assert!(
        wasm_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    let left_win = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-pc-windows-msvc"],
        &[],
    );
    let right_win = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-pc-windows-msvc"],
        &[],
    );
    let win_cfg_report = compare(&left_win, &right_win);
    fixture.assert_redacted(&win_cfg_report);
    assert_eq!(win_cfg_report.compatibility(), Compatibility::Incompatible);
    assert!(
        win_cfg_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    // 2. Active `[target.<triple>].rustflags` overrides `[build].rustflags` for that target,
    //    while multi-target builds still expose `[build].rustflags` on non-matching targets.
    fs::write(
        left_cargo.join("config.toml"),
        "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"opt-level=2\"]\n",
    )
    .unwrap();
    fs::write(
        right_cargo.join("config.toml"),
        "[build]\nrustflags = [\"-C\", \"debuginfo=1\"]\n\n\
         [target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"opt-level=2\"]\n",
    )
    .unwrap();
    let left_t3 = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let right_t3 = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--target", "x86_64-unknown-linux-gnu"],
        &[],
    );
    let tier3_shadow_report = compare(&left_t3, &right_t3);
    fixture.assert_redacted(&tier3_shadow_report);
    assert_no_incompatible_fields(&tier3_shadow_report);

    let multi_args = [
        "--offline",
        "--target",
        "x86_64-unknown-linux-gnu",
        "--target",
        "wasm32-unknown-unknown",
    ];
    let left_multi = fixture.plan(&fixture.main_wt, Mode::Check, &multi_args, &[]);
    let right_multi = fixture.plan(&fixture.linked_wt, Mode::Check, &multi_args, &[]);
    let multi_fallback_report = compare(&left_multi, &right_multi);
    fixture.assert_redacted(&multi_fallback_report);
    assert_eq!(
        multi_fallback_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        multi_fallback_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    // 3. `RUSTFLAGS` overrides `[target.<triple>].rustflags` and `[build].rustflags`,
    //    and `CARGO_ENCODED_RUSTFLAGS` overrides `RUSTFLAGS`.
    let rf_env = [("RUSTFLAGS", OsString::from("-C opt-level=1"))];
    let left_rf = fixture.plan(&fixture.main_wt, Mode::Check, &multi_args, &rf_env);
    let right_rf = fixture.plan(&fixture.linked_wt, Mode::Check, &multi_args, &rf_env);
    let rf_override_report = compare(&left_rf, &right_rf);
    fixture.assert_redacted(&rf_override_report);
    assert_no_incompatible_fields(&rf_override_report);

    let encoded_diff_env = [
        ("RUSTFLAGS", OsString::from("-C opt-level=1")),
        (
            "CARGO_ENCODED_RUSTFLAGS",
            OsString::from("-C\x1fopt-level=3"),
        ),
    ];
    let right_encoded_diff = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &multi_args,
        &encoded_diff_env,
    );
    let encoded_diff_report = compare(&left_rf, &right_encoded_diff);
    fixture.assert_redacted(&encoded_diff_report);
    assert_eq!(
        encoded_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        encoded_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    let encoded_same_env = [
        ("RUSTFLAGS", OsString::from("-C opt-level=3")),
        (
            "CARGO_ENCODED_RUSTFLAGS",
            OsString::from("-C\x1fopt-level=1"),
        ),
    ];
    let right_encoded_same = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &multi_args,
        &encoded_same_env,
    );
    let encoded_same_report = compare(&left_rf, &right_encoded_same);
    fixture.assert_redacted(&encoded_same_report);
    assert_no_incompatible_fields(&encoded_same_report);
}

#[test]
fn repeated_cli_config_arrays_preserve_order_and_over255_inline_values_never_leak_labels() {
    let fixture = WorktreeFixture::new();

    // 1. Repeated `--config` arrays concatenate in order: changing a single flag
    //    in the first `--config` must not be masked by an identical second `--config`.
    let left_repeated = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.rustflags=["-C","opt-level=1"]"#,
            "--config",
            r#"build.rustflags=["-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let right_repeated_diff = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.rustflags=["-C","opt-level=2"]"#,
            "--config",
            r#"build.rustflags=["-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let repeated_diff_report = compare(&left_repeated, &right_repeated_diff);
    fixture.assert_redacted(&repeated_diff_report);
    assert_eq!(
        repeated_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        repeated_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(!repeated_diff_report.to_string().contains("opt-level"));

    // Inverse control A: repeated `--config` arrays match a single combined array in the same order.
    let right_combined_same = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.rustflags=["-C","opt-level=1","-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let combined_same_report = compare(&left_repeated, &right_combined_same);
    fixture.assert_redacted(&combined_same_report);
    assert_no_incompatible_fields(&combined_same_report);

    // Inverse control B: reversing repeated `--config` order changes effective flag order.
    let right_reversed = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.rustflags=["-C","debuginfo=1"]"#,
            "--config",
            r#"build.rustflags=["-C","opt-level=1"]"#,
        ],
        &[],
    );
    let reversed_report = compare(&left_repeated, &right_reversed);
    fixture.assert_redacted(&reversed_report);
    assert_eq!(reversed_report.compatibility(), Compatibility::Incompatible);
    assert!(
        reversed_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    // Repeated `--config` arrays on `build.target` and `target.<triple>.rustflags` concatenate in order.
    let left_targets_cfg = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.target=["x86_64-unknown-linux-gnu"]"#,
            "--config",
            r#"build.target=["wasm32-unknown-unknown"]"#,
            "--config",
            r#"target.x86_64-unknown-linux-gnu.rustflags=["-C","opt-level=1"]"#,
            "--config",
            r#"target.x86_64-unknown-linux-gnu.rustflags=["-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let right_targets_cfg_same = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.target=["x86_64-unknown-linux-gnu","wasm32-unknown-unknown"]"#,
            "--config",
            r#"target.x86_64-unknown-linux-gnu.rustflags=["-C","opt-level=1","-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let targets_cfg_same_report = compare(&left_targets_cfg, &right_targets_cfg_same);
    fixture.assert_redacted(&targets_cfg_same_report);
    assert_no_incompatible_fields(&targets_cfg_same_report);

    // Changing a single flag in the first per-target `--config` list or reversing
    // the repeated `build.target` lists is detected in real plan comparisons.
    let right_targets_cfg_flag_diff = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.target=["x86_64-unknown-linux-gnu"]"#,
            "--config",
            r#"build.target=["wasm32-unknown-unknown"]"#,
            "--config",
            r#"target.x86_64-unknown-linux-gnu.rustflags=["-C","opt-level=2"]"#,
            "--config",
            r#"target.x86_64-unknown-linux-gnu.rustflags=["-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let targets_cfg_flag_diff_report = compare(&left_targets_cfg, &right_targets_cfg_flag_diff);
    fixture.assert_redacted(&targets_cfg_flag_diff_report);
    assert_eq!(
        targets_cfg_flag_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        targets_cfg_flag_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(
        !targets_cfg_flag_diff_report
            .to_string()
            .contains("opt-level")
    );

    let right_targets_order_diff = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.target=["wasm32-unknown-unknown"]"#,
            "--config",
            r#"build.target=["x86_64-unknown-linux-gnu"]"#,
            "--config",
            r#"target.x86_64-unknown-linux-gnu.rustflags=["-C","opt-level=1","-C","debuginfo=1"]"#,
        ],
        &[],
    );
    let targets_order_diff_report = compare(&left_targets_cfg, &right_targets_order_diff);
    fixture.assert_redacted(&targets_order_diff_report);
    assert_eq!(
        targets_order_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        targets_order_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::TargetTriple)
    );

    // Mixing incompatible string and array types across repeated `--config` is
    // rejected by Cargo metadata discovery before a `Plan` is created (verified
    // without `unwrap`; the reader-level `Unknown` proof is isolated in `inspect::tests`).
    let left_clean = fixture.plan(&fixture.main_wt, Mode::Check, &["--offline"], &[]);
    let mixed_plan_attempt = fixture.try_plan(
        &fixture.linked_wt,
        Mode::Check,
        &[
            "--offline",
            "--config",
            r#"build.rustflags="-C opt-level=1""#,
            "--config",
            r#"build.rustflags=["-C","debuginfo=1"]"#,
        ],
        &[],
    );
    match mixed_plan_attempt {
        Ok(_) => panic!("Cargo must reject mixing string and array in repeated --config"),
        Err(crate::build::cargo::Error::Discovery { command, .. }) => {
            assert_eq!(command, "metadata");
        }
        Err(other) => panic!("expected Cargo metadata discovery rejection, got: {other}"),
    }

    // 2. Synthetic >255-byte inline `--config` overrides hitting `NameTooLong` (`InvalidFilename`)
    //    must parse when valid, differentiate single-flag changes, and never use inline values
    //    as error labels when unparseable or uninterpreted.
    let synthetic_a = "synthetic_private_flag_a_".to_owned() + &"a".repeat(275);
    let synthetic_b = "synthetic_private_flag_b_".to_owned() + &"b".repeat(275);
    assert!(synthetic_a.len() > 255);
    assert!(synthetic_b.len() > 255);

    let inline_long_a = format!(r#"build.rustflags=["-C","remark={synthetic_a}"]"#);
    let inline_long_b = format!(r#"build.rustflags=["-C","remark={synthetic_b}"]"#);
    #[cfg(unix)]
    assert_ne!(
        fs::metadata(fixture.main_wt.join(&inline_long_a))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );

    let left_long = fixture.plan(
        &fixture.main_wt,
        Mode::Check,
        &["--offline", "--config", &inline_long_a],
        &[],
    );
    let right_long_diff = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--config", &inline_long_b],
        &[],
    );
    let long_diff_report = compare(&left_long, &right_long_diff);
    fixture.assert_redacted(&long_diff_report);
    assert_eq!(
        long_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        long_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    let rendered_long_diff = long_diff_report.to_string();
    assert!(!rendered_long_diff.contains("synthetic_private_flag"));
    assert!(!rendered_long_diff.contains(&synthetic_a));
    assert!(!rendered_long_diff.contains(&synthetic_b));

    // Inverse control: matching >255-byte inline `--config` across both worktrees reports 0 incompatible fields.
    let right_long_same = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--config", &inline_long_a],
        &[],
    );
    let long_same_report = compare(&left_long, &right_long_same);
    fixture.assert_redacted(&long_same_report);
    assert_no_incompatible_fields(&long_same_report);
    assert!(
        !long_same_report
            .to_string()
            .contains("synthetic_private_flag")
    );

    // Uninterpreted >255-byte inline `--config` (`env.RUSTFLAGS=...`) hits `NameTooLong` and
    // fails closed as Unknown with `<cli-config#...>` and zero leaked inline characters.
    let synthetic_env = "synthetic_env_inline_secret_".to_owned() + &"e".repeat(275);
    let inline_long_env = format!(r#"env.RUSTFLAGS="-Cremark={synthetic_env}""#);
    #[cfg(unix)]
    assert_ne!(
        fs::metadata(fixture.linked_wt.join(&inline_long_env))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    let right_long_env = fixture.plan(
        &fixture.linked_wt,
        Mode::Check,
        &["--offline", "--config", &inline_long_env],
        &[],
    );
    let long_env_report = compare(&left_clean, &right_long_env);
    fixture.assert_redacted(&long_env_report);
    assert_eq!(long_env_report.compatibility(), Compatibility::Unknown);
    assert!(!long_env_report.is_compatible());
    assert!(long_env_report.unknown().iter().any(|u| {
        u.side() == Side::Right
            && u.probe() == ProbeKind::Config
            && u.reason() == UnknownReason::UnparseableOutput
            && u.detail().contains("<cli-config#")
    }));
    let rendered_long_env = long_env_report.to_string();
    assert!(!rendered_long_env.contains("synthetic_env_inline_secret"));
    assert!(!rendered_long_env.contains(&synthetic_env));
    assert!(!rendered_long_env.contains("env.RUSTFLAGS"));
    for unknown in long_env_report
        .unknown()
        .iter()
        .filter(|u| u.probe() == ProbeKind::Config)
    {
        assert!(!unknown.detail().contains("synthetic_env_inline_secret"));
        assert!(!unknown.detail().contains("env.RUSTFLAGS"));
        assert!(!unknown.detail().contains("<workspace>/"));
    }
}

#[test]
fn config_file_hierarchy_concatenates_cargo_home_ancestor_and_local_in_cargo_order() {
    let fixture = WorktreeFixture::new();
    let anc_a = fixture.root.join("hier-a");
    let anc_b = fixture.root.join("hier-b");
    fs::create_dir_all(anc_a.join(".cargo")).unwrap();
    fs::create_dir_all(anc_b.join(".cargo")).unwrap();

    let wt_a = anc_a.join("ws");
    let wt_b = anc_b.join("ws");
    git(
        &fixture.main_wt,
        &["worktree", "add", "-q", "-b", "hier-wt-a", "../hier-a/ws"],
    );
    git(
        &fixture.main_wt,
        &["worktree", "add", "-q", "-b", "hier-wt-b", "../hier-b/ws"],
    );
    fs::create_dir_all(wt_a.join(".cargo")).unwrap();
    fs::create_dir_all(wt_b.join(".cargo")).unwrap();

    let home_a = fixture.root.join("synthetic-home-a");
    let home_b = fixture.root.join("synthetic-home-b");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    let env_a = [("CARGO_HOME", home_a.as_os_str().to_os_string())];
    let env_b = [("CARGO_HOME", home_b.as_os_str().to_os_string())];

    // 1. Ancestor `[-Copt-level=1]` + local `[-Copt-level=2]` equals combined `[-Copt-level=1, -Copt-level=2]`
    //    and diverges from both `[2, 1]` and the opposite hierarchy (ancestor `[2]` + local `[1]`).
    fs::write(
        anc_a.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=1\"]\n",
    )
    .unwrap();
    fs::write(
        wt_a.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=2\"]\n",
    )
    .unwrap();
    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=1\", \"-Copt-level=2\"]\n",
    )
    .unwrap();

    let left_hier = fixture.plan(&wt_a, Mode::Check, &["--offline"], &env_a);
    let right_combined_12 = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let same_12_report = compare(&left_hier, &right_combined_12);
    fixture.assert_redacted(&same_12_report);
    assert_no_incompatible_fields(&same_12_report);

    // Diverges from reversed combined list `[-Copt-level=2, -Copt-level=1]`.
    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=2\", \"-Copt-level=1\"]\n",
    )
    .unwrap();
    let right_combined_21 = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let rev_21_report = compare(&left_hier, &right_combined_21);
    fixture.assert_redacted(&rev_21_report);
    assert_eq!(rev_21_report.compatibility(), Compatibility::Incompatible);
    assert!(
        rev_21_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );
    assert!(!rev_21_report.to_string().contains("opt-level"));

    // Diverges from opposite file hierarchy (ancestor `[-Copt-level=2]` + local `[-Copt-level=1]`).
    fs::write(
        anc_b.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=2\"]\n",
    )
    .unwrap();
    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=1\"]\n",
    )
    .unwrap();
    let right_opposite_hier = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let opposite_hier_report = compare(&left_hier, &right_opposite_hier);
    fixture.assert_redacted(&opposite_hier_report);
    assert_eq!(
        opposite_hier_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        opposite_hier_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    // 2. Synthetic `CARGO_HOME` + ancestor + local concatenates as `[home, ancestor, local]`
    //    and diverges if `CARGO_HOME` is placed after local.
    fs::remove_file(anc_b.join(".cargo/config.toml")).unwrap();
    fs::write(
        home_a.join("config.toml"),
        "[build]\nrustflags = [\"-Ccodegen-units=1\"]\n",
    )
    .unwrap();
    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Ccodegen-units=1\", \"-Copt-level=1\", \"-Copt-level=2\"]\n",
    )
    .unwrap();
    let left_with_home = fixture.plan(&wt_a, Mode::Check, &["--offline"], &env_a);
    let right_home_12 = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let home_same_report = compare(&left_with_home, &right_home_12);
    fixture.assert_redacted(&home_same_report);
    assert_no_incompatible_fields(&home_same_report);

    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Copt-level=1\", \"-Copt-level=2\", \"-Ccodegen-units=1\"]\n",
    )
    .unwrap();
    let right_home_last = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let home_last_report = compare(&left_with_home, &right_home_last);
    fixture.assert_redacted(&home_last_report);
    assert_eq!(
        home_last_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        home_last_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    // 3. Scalar `rustflags` across `CARGO_HOME`, ancestor, and local preserve local-wins precedence.
    fs::write(
        home_a.join("config.toml"),
        "[build]\nrustflags = \"-Ccodegen-units=1\"\n",
    )
    .unwrap();
    fs::write(
        anc_a.join(".cargo/config.toml"),
        "[build]\nrustflags = \"-Copt-level=1\"\n",
    )
    .unwrap();
    fs::write(
        wt_a.join(".cargo/config.toml"),
        "[build]\nrustflags = \"-Copt-level=2\"\n",
    )
    .unwrap();
    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = \"-Copt-level=2\"\n",
    )
    .unwrap();
    let left_scalar = fixture.plan(&wt_a, Mode::Check, &["--offline"], &env_a);
    let right_scalar_same = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let scalar_same_report = compare(&left_scalar, &right_scalar_same);
    fixture.assert_redacted(&scalar_same_report);
    assert_no_incompatible_fields(&scalar_same_report);

    fs::write(
        wt_b.join(".cargo/config.toml"),
        "[build]\nrustflags = \"-Copt-level=1\"\n",
    )
    .unwrap();
    let right_scalar_diff = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let scalar_diff_report = compare(&left_scalar, &right_scalar_diff);
    fixture.assert_redacted(&scalar_diff_report);
    assert_eq!(
        scalar_diff_report.compatibility(),
        Compatibility::Incompatible
    );
    assert!(
        scalar_diff_report
            .incompatible()
            .iter()
            .any(|m| m.field() == Field::Flags)
    );

    // 4. Local wrapper overrides ancestor and `CARGO_HOME` wrappers without ever executing them.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let marker = fixture.root.join("hier-wrapper-executed");
        let outer_wrapper = fixture.root.join("outer-wrapper");
        let local_wrapper = fixture.root.join("local-wrapper");
        for script in [&outer_wrapper, &local_wrapper] {
            fs::write(
                script,
                format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
            )
            .unwrap();
            fs::set_permissions(script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            home_a.join("config.toml"),
            format!("[build]\nrustc-wrapper = '{}'\n", outer_wrapper.display()),
        )
        .unwrap();
        fs::write(
            anc_a.join(".cargo/config.toml"),
            format!("[build]\nrustc-wrapper = '{}'\n", outer_wrapper.display()),
        )
        .unwrap();
        fs::write(
            wt_a.join(".cargo/config.toml"),
            format!("[build]\nrustc-wrapper = '{}'\n", local_wrapper.display()),
        )
        .unwrap();
        fs::write(
            wt_b.join(".cargo/config.toml"),
            format!("[build]\nrustc-wrapper = '{}'\n", local_wrapper.display()),
        )
        .unwrap();

        let left_wrap = fixture.plan(&wt_a, Mode::Check, &["--offline"], &env_a);
        let right_wrap_same = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
        let wrap_same_report = compare(&left_wrap, &right_wrap_same);
        assert!(
            !marker.exists(),
            "doctor must never execute project wrappers"
        );
        fixture.assert_redacted(&wrap_same_report);
        assert_no_incompatible_fields(&wrap_same_report);

        fs::write(
            wt_b.join(".cargo/config.toml"),
            format!("[build]\nrustc-wrapper = '{}'\n", outer_wrapper.display()),
        )
        .unwrap();
        let right_wrap_diff = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
        let wrap_diff_report = compare(&left_wrap, &right_wrap_diff);
        assert!(
            !marker.exists(),
            "doctor must never execute project wrappers"
        );
        fixture.assert_redacted(&wrap_diff_report);
        assert_eq!(
            wrap_diff_report.compatibility(),
            Compatibility::Incompatible
        );
        assert!(
            wrap_diff_report
                .incompatible()
                .iter()
                .any(|m| m.field() == Field::Wrappers)
        );
    }

    // 5. Clean up temporary hierarchy configs and repeat the positive control.
    let _ = fs::remove_file(home_a.join("config.toml"));
    let _ = fs::remove_file(home_b.join("config.toml"));
    let _ = fs::remove_dir_all(anc_a.join(".cargo"));
    let _ = fs::remove_dir_all(anc_b.join(".cargo"));
    let _ = fs::remove_dir_all(wt_a.join(".cargo"));
    let _ = fs::remove_dir_all(wt_b.join(".cargo"));

    let control_left = fixture.plan(&wt_a, Mode::Check, &["--offline"], &env_a);
    let control_right = fixture.plan(&wt_b, Mode::Check, &["--offline"], &env_b);
    let control_report = compare(&control_left, &control_right);
    fixture.assert_redacted(&control_report);
    assert_no_incompatible_fields(&control_report);
}
