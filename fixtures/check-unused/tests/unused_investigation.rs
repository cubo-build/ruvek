//! Reproducible investigation tests for `cubo-build/ruvek#65`:
//! Evaluate unused dependency evidence across Cargo features.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek_unused_fixture::identity::{DepKind, UnusedVerdict};
use ruvek_unused_fixture::machete::{MacheteMode, cargo_machete_version, run_cargo_machete};
use ruvek_unused_fixture::metadata::{
    WorkspaceResolution, relative_manifest_path, resolve_workspace,
};
use ruvek_unused_fixture::oracle::{
    OracleReport, evaluate_by_copy_removal, resolve_copy_manifest_path, snapshot_tree,
};
use ruvek_unused_fixture::synthetic::SyntheticWorkspace;

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("ruvek-unused-{label}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_result<'a>(
    report: &'a OracleReport,
    member: &str,
    manifest_key: &str,
) -> &'a ruvek_unused_fixture::oracle::DependencyBuildResult {
    report
        .results
        .iter()
        .find(|r| r.dependency.member_name == member && r.dependency.manifest_key == manifest_key)
        .unwrap_or_else(|| panic!("missing result for {member}::{manifest_key}"))
}

#[test]
fn control_feature_only_example_and_lib_deps_remain_necessary() {
    let tmp = TempDirGuard::new("ctrl-features");
    let synth = SyntheticWorkspace::build(tmp.path()).expect("build synthetic workspace");
    let WorkspaceResolution::Resolved(resolved) =
        resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve workspace")
    else {
        panic!("expected resolved workspace");
    };

    let oracle = evaluate_by_copy_removal(
        &resolved,
        &tmp.path().join("oracle-scratch"),
        Some(&synth.cargo_home),
    )
    .expect("run oracle");
    assert!(
        oracle.original_unchanged,
        "original synthetic workspace must remain byte-for-byte unchanged"
    );

    // Control (AC #1): `demo-kit` is absent from default `src/lib.rs`, but required by
    // `examples/demo_cli.rs` when feature `demo` is enabled.
    let demo_kit = find_result(&oracle, "app", "demo-kit");
    assert!(demo_kit.dependency.optional);
    assert_eq!(demo_kit.dependency.enabling_features, vec!["demo"]);
    match &demo_kit.verdict {
        UnusedVerdict::Necessary { broken_checks } => {
            assert!(
                broken_checks
                    .iter()
                    .any(|c| c.contains("examples(feature:demo)")),
                "expected example feature check to break when demo-kit is removed, got: {broken_checks:?}"
            );
            assert!(
                !broken_checks.iter().any(|c| c == "app:lib(default)"),
                "default lib check should NOT break when example-only dep is removed: {broken_checks:?}"
            );
        }
        other => panic!("expected demo-kit to be Necessary, got {other:?}"),
    }

    // Control: `extra-fmt` is optional behind feature `pretty` in `src/lib.rs`.
    let extra_fmt = find_result(&oracle, "app", "extra-fmt");
    match &extra_fmt.verdict {
        UnusedVerdict::Necessary { broken_checks } => {
            assert!(
                broken_checks
                    .iter()
                    .any(|c| c.contains("lib(feature:pretty)")),
                "expected lib(feature:pretty) to break when extra-fmt is removed, got: {broken_checks:?}"
            );
        }
        other => panic!("expected extra-fmt to be Necessary, got {other:?}"),
    }

    // Control: renamed (`aliased`), dev (`test-kit`), and build (`build-kit`) deps remain necessary.
    let aliased = find_result(&oracle, "app", "aliased");
    assert!(aliased.dependency.is_renamed());
    assert_eq!(aliased.dependency.package_name, "real-codec");
    assert!(matches!(aliased.verdict, UnusedVerdict::Necessary { .. }));

    let test_kit = find_result(&oracle, "app", "test-kit");
    assert_eq!(test_kit.dependency.kind, DepKind::Dev);
    assert!(matches!(test_kit.verdict, UnusedVerdict::Necessary { .. }));

    let build_kit = find_result(&oracle, "app", "build-kit");
    assert_eq!(build_kit.dependency.kind, DepKind::Build);
    assert!(matches!(build_kit.verdict, UnusedVerdict::Necessary { .. }));
}

#[test]
fn negative_genuinely_unused_direct_dep_identified_without_mutating_original() {
    let tmp = TempDirGuard::new("neg-unused");
    let synth = SyntheticWorkspace::build(tmp.path()).expect("build synthetic workspace");
    let before = snapshot_tree(&synth.root).expect("snapshot before");

    let WorkspaceResolution::Resolved(resolved) =
        resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve workspace")
    else {
        panic!("expected resolved workspace");
    };

    let oracle = evaluate_by_copy_removal(
        &resolved,
        &tmp.path().join("oracle-scratch"),
        Some(&synth.cargo_home),
    )
    .expect("run oracle");

    // Negative case (AC #2): `idle-crate` is genuinely unused across all targets & features.
    let idle = find_result(&oracle, "app", "idle-crate");
    match &idle.verdict {
        UnusedVerdict::Unused { checks_passed } => {
            assert!(*checks_passed > 0, "must have run and passed host checks");
        }
        other => panic!("expected idle-crate to be Unused, got {other:?}"),
    }

    let after = snapshot_tree(&synth.root).expect("snapshot after");
    assert!(oracle.original_unchanged);
    assert_eq!(
        before, after,
        "original workspace must not be mutated when identifying unused dependencies"
    );
    let app_toml =
        std::fs::read_to_string(synth.root.join("crates/app/Cargo.toml")).expect("read Cargo.toml");
    assert!(
        app_toml.contains("idle-crate = \"=1.0.0\""),
        "idle-crate entry must remain untouched in original manifest"
    );
}

#[test]
fn regression_duplicate_major_versions_and_unavailable_target_fail_closed() {
    let tmp = TempDirGuard::new("reg-dup-target");
    let synth = SyntheticWorkspace::build(tmp.path()).expect("build synthetic workspace");

    let WorkspaceResolution::Resolved(resolved) =
        resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve workspace")
    else {
        panic!("expected resolved workspace");
    };

    let oracle = evaluate_by_copy_removal(
        &resolved,
        &tmp.path().join("oracle-scratch"),
        Some(&synth.cargo_home),
    )
    .expect("run oracle");

    // Regression (AC #3 part 1): duplicate major versions of `shared-proto` (1.0.0 vs 2.0.0)
    // must be distinguished by resolved package identity (name + version + checksum).
    let proto_v1 = find_result(&oracle, "app", "proto-v1");
    let proto_v2 = find_result(&oracle, "app", "proto-v2");
    let worker_proto = find_result(&oracle, "worker", "shared-proto");

    let id_v1 = proto_v1
        .dependency
        .resolved
        .as_ref()
        .expect("proto-v1 resolved identity");
    let id_v2 = proto_v2
        .dependency
        .resolved
        .as_ref()
        .expect("proto-v2 resolved identity");
    let id_worker = worker_proto
        .dependency
        .resolved
        .as_ref()
        .expect("worker shared-proto resolved identity");

    assert_eq!(id_v1.name, "shared-proto");
    assert_eq!(id_v1.version, "1.0.0");
    assert_eq!(id_v2.name, "shared-proto");
    assert_eq!(id_v2.version, "2.0.0");
    assert_eq!(id_worker.name, "shared-proto");
    assert_eq!(id_worker.version, "2.0.0");
    assert_ne!(
        id_v1.checksum, id_v2.checksum,
        "distinct major versions must bind distinct lockfile checksums"
    );
    assert_eq!(id_v2.checksum, id_worker.checksum);

    assert!(
        matches!(proto_v1.verdict, UnusedVerdict::Necessary { .. }),
        "app::proto-v1 (shared-proto@1.0.0) is used and must be Necessary"
    );
    assert!(
        matches!(proto_v2.verdict, UnusedVerdict::Unused { .. }),
        "app::proto-v2 (shared-proto@2.0.0) is unused in app and must be Unused"
    );
    assert!(
        matches!(worker_proto.verdict, UnusedVerdict::Necessary { .. }),
        "worker::shared-proto (shared-proto@2.0.0) is used in worker and must be Necessary"
    );

    // Regression (AC #3 part 2): unavailable target (`cfg(target_os = "windows")` on macOS/Linux)
    // passes all host builds when removed, yet MUST fail closed as `IncompleteCoverage` —
    // incomplete coverage cannot justify deletion!
    if std::env::consts::OS != "windows" {
        let win_only = find_result(&oracle, "app", "win-only");
        assert_eq!(
            win_only.dependency.target_cfg.as_deref(),
            Some("cfg(target_os = \"windows\")")
        );
        match &win_only.verdict {
            UnusedVerdict::IncompleteCoverage {
                reason,
                host_checks_passed,
            } => {
                assert!(
                    reason.contains("windows"),
                    "reason must identify skipped target: {reason}"
                );
                assert!(
                    *host_checks_passed > 0,
                    "host checks passed without error, proving why fail-closed gating is required"
                );
            }
            other => panic!(
                "unavailable-target dep MUST be IncompleteCoverage (not Unused), got {other:?}"
            ),
        }
    }
}

#[test]
fn regression_missing_and_malformed_lockfile_fail_closed_with_post_failure_control() {
    let tmp = TempDirGuard::new("reg-lockfile");
    let synth = SyntheticWorkspace::build(tmp.path()).expect("build synthetic workspace");
    let lock_path = synth.root.join("Cargo.lock");
    let saved_lock = std::fs::read(&lock_path).expect("read original Cargo.lock");

    // 1. Missing Cargo.lock -> must fail closed WITHOUT creating Cargo.lock (ADR 0002 lesson).
    std::fs::remove_file(&lock_path).expect("remove Cargo.lock");
    let missing_res = resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve");
    assert!(
        matches!(missing_res, WorkspaceResolution::Incomplete { .. }),
        "missing Cargo.lock must fail closed as Incomplete"
    );
    assert!(
        !lock_path.exists(),
        "failing closed on missing Cargo.lock must NOT mutate workspace by creating Cargo.lock"
    );

    // 2. Malformed Cargo.lock -> must fail closed.
    std::fs::write(&lock_path, "not valid lockfile [[[[\n").expect("write malformed Cargo.lock");
    let malformed_res = resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve");
    assert!(
        matches!(malformed_res, WorkspaceResolution::Incomplete { .. }),
        "malformed Cargo.lock must fail closed as Incomplete"
    );

    // 3. Post-failure control: restore valid Cargo.lock and confirm clean resolution succeeds.
    std::fs::write(&lock_path, saved_lock).expect("restore Cargo.lock");
    let restored = resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve");
    match restored {
        WorkspaceResolution::Resolved(ws) => {
            assert_eq!(ws.members.len(), 2);
            assert_eq!(ws.direct_dependencies.len(), 11);
        }
        other => panic!("post-failure control must resolve cleanly, got {other:?}"),
    }
}

#[test]
fn paired_comparison_cargo_machete_vs_feature_target_builds() {
    let tmp = TempDirGuard::new("paired-cmp");
    let synth = SyntheticWorkspace::build(tmp.path()).expect("build synthetic workspace");
    let before = snapshot_tree(&synth.root).expect("snapshot before");

    let WorkspaceResolution::Resolved(resolved) =
        resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve workspace")
    else {
        panic!("expected resolved workspace");
    };

    // Control: independent feature-by-target offline builds in exclusive copies.
    let oracle = evaluate_by_copy_removal(
        &resolved,
        &tmp.path().join("oracle-scratch"),
        Some(&synth.cargo_home),
    )
    .expect("run oracle");

    // Candidate modes: `cargo-machete` default and `--with-metadata` on the exact same workspace.
    let machete_ver = cargo_machete_version();
    let machete_fast = machete_ver
        .as_ref()
        .map(|_| {
            run_cargo_machete(
                &synth.root,
                MacheteMode::DefaultFast,
                Some(&synth.cargo_home),
            )
        })
        .transpose()
        .expect("run cargo-machete default");
    let machete_meta = machete_ver
        .as_ref()
        .map(|_| {
            run_cargo_machete(
                &synth.root,
                MacheteMode::WithMetadata,
                Some(&synth.cargo_home),
            )
        })
        .transpose()
        .expect("run cargo-machete --with-metadata");

    let after = snapshot_tree(&synth.root).expect("snapshot after");
    assert_eq!(
        before, after,
        "neither oracle nor cargo-machete may mutate the original synthetic workspace"
    );

    println!("\n=== PAIRED COMPARISON SUMMARY (cubo-build/ruvek#65) ===");
    println!(
        "Platform: {}/{} | cargo-machete: {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        machete_ver.as_deref().unwrap_or("NOT INSTALLED")
    );
    println!(
        "Resolution: lockfile={}us, metadata={}us | Oracle: baseline={} checks ({}us), total={}us",
        resolved.lockfile_micros,
        resolved.metadata_micros,
        oracle.baseline_checks_run,
        oracle.baseline_micros,
        oracle.total_micros
    );
    if let Some(ref fast) = machete_fast {
        println!(
            "Candidate A ({}): exit={:?}, flagged={}, duration={}us",
            fast.mode.label(),
            fast.exit_code,
            fast.total_flagged(),
            fast.duration_micros
        );
        println!("  raw JSON: {}", fast.raw_stdout.trim());
    }
    if let Some(ref meta) = machete_meta {
        println!(
            "Candidate B ({}): exit={:?}, flagged={}, duration={}us",
            meta.mode.label(),
            meta.exit_code,
            meta.total_flagged(),
            meta.duration_micros
        );
        println!("  raw JSON: {}", meta.raw_stdout.trim());
    }

    println!(
        "\n| Member | Key | Resolved | Kind | Opt | Target | Oracle | Checks | Oracle_us | Machete(fast) | Machete(meta) |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- | --- |");
    for res in &oracle.results {
        let d = &res.dependency;
        let resolved_str = d
            .resolved
            .as_ref()
            .map(|r| format!("{}@{}", r.name, r.version))
            .unwrap_or_else(|| "unresolved".to_owned());
        let target_str = d.target_cfg.as_deref().unwrap_or("-");
        let fast_flag = machete_fast.as_ref().map_or("n/a", |m| {
            if m.is_flagged(&d.member_manifest_rel, &d.manifest_key) {
                "Flagged"
            } else {
                "Kept"
            }
        });
        let meta_flag = machete_meta.as_ref().map_or("n/a", |m| {
            if m.is_flagged(&d.member_manifest_rel, &d.manifest_key) {
                "Flagged"
            } else {
                "Kept"
            }
        });
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            d.member_name,
            d.manifest_key,
            resolved_str,
            d.kind.as_str(),
            if d.optional { "yes" } else { "no" },
            target_str,
            res.verdict.label(),
            res.checks_run,
            res.duration_micros,
            fast_flag,
            meta_flag
        );
    }
    println!("=== END PAIRED COMPARISON ===\n");

    // Verify all 11 direct dependencies across both members were evaluated.
    assert_eq!(oracle.results.len(), 11);

    // When `cargo-machete` is installed locally, assert that its JSON output parsed cleanly
    // and verify the observed divergences against the feature-by-target oracle.
    if let Some(ref fast) = machete_fast {
        assert_eq!(fast.exit_code, Some(1));
        assert!(
            fast.is_flagged(Path::new("crates/app/Cargo.toml"), "idle-crate"),
            "cargo-machete default should flag idle-crate"
        );
        assert!(
            fast.is_flagged(Path::new("crates/app/Cargo.toml"), "proto-v2"),
            "cargo-machete default should flag unused proto-v2"
        );
    }
    if let Some(ref meta) = machete_meta {
        assert_eq!(meta.exit_code, Some(1));
        assert!(
            meta.is_flagged(Path::new("crates/app/Cargo.toml"), "idle-crate"),
            "cargo-machete --with-metadata should flag idle-crate"
        );
    }
}

#[test]
fn regression_manifest_escape_and_external_member_rejected_before_write() {
    let tmp = TempDirGuard::new("reg-manifest-escape");
    let synth = SyntheticWorkspace::build(tmp.path()).expect("build synthetic workspace");
    let before = snapshot_tree(&synth.root).expect("snapshot before");

    // Create a purely synthetic sentinel manifest outside the workspace root.
    let outside_dir = tmp.path().join("outside-sentinel");
    std::fs::create_dir_all(&outside_dir).expect("create outside sentinel dir");
    let outside_manifest = outside_dir.join("Cargo.toml");
    let sentinel_body = "[package]\nname = \"sentinel\"\nversion = \"0.1.0\"\n\n[dependencies]\nidle-crate = \"=1.0.0\"\n";
    std::fs::write(&outside_manifest, sentinel_body).expect("write sentinel manifest");

    let WorkspaceResolution::Resolved(resolved) =
        resolve_workspace(&synth.root, Some(&synth.cargo_home)).expect("resolve workspace")
    else {
        panic!("expected resolved workspace");
    };

    // 1. Absolute manifest path (simulating fallback to original/external path) MUST be rejected before write.
    let mut abs_resolved = resolved.clone();
    abs_resolved.direct_dependencies.truncate(1);
    abs_resolved.direct_dependencies[0].member_manifest_rel = outside_manifest.clone();
    let abs_err = evaluate_by_copy_removal(
        &abs_resolved,
        &tmp.path().join("oracle-abs"),
        Some(&synth.cargo_home),
    )
    .expect_err("absolute manifest path must be rejected before write");
    assert_eq!(abs_err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        std::fs::read_to_string(&outside_manifest).expect("read sentinel"),
        sentinel_body,
        "external sentinel must remain untouched after absolute path rejection"
    );

    // 2. Parent-escaping relative path (`../../outside-sentinel/Cargo.toml`) MUST be rejected before write.
    let mut dotdot_resolved = resolved.clone();
    dotdot_resolved.direct_dependencies.truncate(1);
    dotdot_resolved.direct_dependencies[0].member_manifest_rel =
        PathBuf::from("../../outside-sentinel/Cargo.toml");
    let dotdot_err = evaluate_by_copy_removal(
        &dotdot_resolved,
        &tmp.path().join("oracle-dotdot"),
        Some(&synth.cargo_home),
    )
    .expect_err("escaping relative manifest path must be rejected before write");
    assert_eq!(dotdot_err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        std::fs::read_to_string(&outside_manifest).expect("read sentinel"),
        sentinel_body,
        "external sentinel must remain untouched after parent-escape rejection"
    );

    // 3. Symlinked manifest inside an exclusive copy pointing outside MUST be rejected before write.
    #[cfg(unix)]
    {
        let symlink_copy = tmp.path().join("symlink-copy");
        std::fs::create_dir_all(&symlink_copy).expect("create symlink copy dir");
        std::os::unix::fs::symlink(&outside_manifest, symlink_copy.join("Cargo.toml"))
            .expect("create synthetic symlink");
        let sym_err = resolve_copy_manifest_path(&symlink_copy, Path::new("Cargo.toml"))
            .expect_err("symlinked manifest inside copy must be rejected");
        assert_eq!(sym_err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::read_to_string(&outside_manifest).expect("read sentinel"),
            sentinel_body,
            "external sentinel must remain untouched after symlink rejection"
        );
    }

    // 4. `metadata::relative_manifest_path` and `metadata::resolve_workspace` MUST reject
    // any manifest outside the workspace root (including via a symlinked member directory)
    // instead of falling back to the original/absolute path.
    let canonical_root = std::fs::canonicalize(&synth.root).expect("canonicalize synth root");
    let rel_err = relative_manifest_path(&canonical_root, &outside_manifest)
        .expect_err("external manifest must be rejected instead of falling back to absolute path");
    assert_eq!(rel_err.kind(), std::io::ErrorKind::InvalidData);

    #[cfg(unix)]
    {
        let ext_root = tmp.path().join("ext-ws-test");
        let ws_dir = ext_root.join("ws");
        let ext_member = ext_root.join("outside-member");
        std::fs::create_dir_all(ws_dir.join("crates/inside/src")).expect("create inside member");
        std::fs::create_dir_all(ext_member.join("src")).expect("create outside member");
        std::os::unix::fs::symlink(&ext_member, ws_dir.join("crates/linked-outside"))
            .expect("create synthetic member symlink");
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/inside\", \"crates/linked-outside\"]\nresolver = \"3\"\n",
        )
        .expect("write ws Cargo.toml");
        std::fs::write(
            ws_dir.join("crates/inside/Cargo.toml"),
            "[package]\nname = \"inside\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write inside Cargo.toml");
        std::fs::write(ws_dir.join("crates/inside/src/lib.rs"), "pub fn ok() {}\n")
            .expect("write inside lib.rs");
        std::fs::write(
            ext_member.join("Cargo.toml"),
            "[package]\nname = \"outside-member\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write outside Cargo.toml");
        std::fs::write(ext_member.join("src/lib.rs"), "pub fn ext() {}\n")
            .expect("write outside lib.rs");
        let gen_lock = std::process::Command::new("cargo")
            .current_dir(&ws_dir)
            .args(["generate-lockfile", "--offline"])
            .env("CARGO_HOME", &synth.cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .output()
            .expect("generate lockfile for symlinked external member test");
        assert!(
            gen_lock.status.success(),
            "generate-lockfile failed: {}",
            String::from_utf8_lossy(&gen_lock.stderr)
        );
        let ext_err = resolve_workspace(&ws_dir, Some(&synth.cargo_home))
            .expect_err("symlinked workspace member outside workspace root must be rejected");
        assert_eq!(ext_err.kind(), std::io::ErrorKind::InvalidData);
    }

    // 5. Post-failure control: original workspace is untouched and valid relative path still resolves cleanly.
    let after = snapshot_tree(&synth.root).expect("snapshot after");
    assert_eq!(
        before, after,
        "original synthetic workspace must remain untouched"
    );
    let valid_copy = tmp.path().join("valid-copy");
    std::fs::create_dir_all(valid_copy.join("crates/app")).expect("create valid copy dir");
    std::fs::write(
        valid_copy.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\n",
    )
    .expect("write valid copy manifest");
    let resolved_path = resolve_copy_manifest_path(&valid_copy, Path::new("crates/app/Cargo.toml"))
        .expect("valid relative manifest inside exclusive copy must succeed");
    assert!(resolved_path.ends_with("crates/app/Cargo.toml"));
}
