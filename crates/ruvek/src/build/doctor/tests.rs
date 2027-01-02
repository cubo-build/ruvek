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
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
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

    fn plan(&self, dir: &Path, mode: Mode, args: &[&str], extra_env: &[(&str, OsString)]) -> Plan {
        let mut env = self.base_env.clone();
        for (key, value) in extra_env {
            set_env(&mut env, key, value.clone());
        }
        Request::new(dir, mode)
            .args(args.iter().copied())
            .resolve(env, Some(self.system_home.clone()))
            .unwrap()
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

    let kinds: Vec<PathKind> = report.normalized_paths().iter().map(|p| p.kind()).collect();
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
    assert!(!per_target_report.to_string().contains("debuginfo=1"));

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
