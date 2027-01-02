// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::project::manifests::{
    LockState, ManifestIssueKind, ManifestOutcome, ReuseError, reconcile, reconcile_at_revision,
};

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = base.join(format!(
                "ruvek-manifests-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create temp workspace: {error}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, relative: &str, content: &str) -> PathBuf {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_control_workspace(label: &str) -> TempWorkspace {
    let ws = TempWorkspace::new(label);
    ws.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "3"
members = ["crates/*", "tools/cli"]
exclude = ["crates/ignored-crate", "scratch"]

[workspace.package]
version = "0.4.2"
edition = "2024"
license = "Apache-2.0"
description = "Inherited workspace package description"
authors = ["Workspace Maintainers"]

[workspace.dependencies]
helper-lib = { path = "crates/helper" }
"#,
    );

    ws.write(
        "crates/helper/Cargo.toml",
        r#"[package]
name = "helper-lib"
version.workspace = true
edition.workspace = true
"#,
    );
    ws.write("crates/helper/src/lib.rs", "pub fn help() {}\n");

    // Escaped package name + dotted keys + workspace inheritance + dep: hidden optional dep
    ws.write(
        "crates/alpha/Cargo.toml",
        r#"package.name = "pkg\u002dalpha"
package.version.workspace = true
package.edition = { workspace = true }
package.license.workspace = true
package.description.workspace = true
package.authors.workspace = true

dependencies.helper-lib.workspace = true
dependencies.helper-lib.optional = true

features.default = []
features."extra-mode" = ["dep:helper-lib"]
"#,
    );
    ws.write("crates/alpha/src/lib.rs", "pub fn alpha() {}\n");

    // Second escaped package name + implicit optional dependency feature
    ws.write(
        "crates/beta/Cargo.toml",
        r#"[package]
"name" = "pkg\u005fbeta"
version = { workspace = true }
edition.workspace = true

[dependencies]
helper-lib = { workspace = true, optional = true }

[features]
fast = []
"#,
    );
    ws.write("crates/beta/src/lib.rs", "pub fn beta() {}\n");

    // Explicit literal member outside crates/*
    ws.write(
        "tools/cli/Cargo.toml",
        r#"[package]
name = "workspace-cli"
version = "1.2.3"
edition = "2024"
"#,
    );
    ws.write("tools/cli/src/main.rs", "fn main() {}\n");

    // Excluded crate with deliberately invalid TOML: must be skipped, not parsed.
    ws.write("crates/ignored-crate/Cargo.toml", "[package\ntruncated");
    ws.write("scratch/nested/Cargo.toml", "[package\ntruncated");

    // Non-directory file under crates/: must be ignored cleanly by glob.
    ws.write("crates/README.md", "Not a crate.\n");

    ws
}

#[test]
fn control_agrees_with_independent_cargo_metadata_oracle() {
    let ws = build_control_workspace("oracle");
    let inventory = reconcile(ws.path());

    assert_eq!(inventory.outcome(), ManifestOutcome::Complete);
    assert!(inventory.is_complete());
    assert!(inventory.issues().is_empty());
    assert!(inventory.missing_members().is_empty());
    assert_eq!(
        inventory.excluded_members(),
        &[PathBuf::from("crates/ignored-crate")]
    );

    // 1 root + 4 member manifests, each read and parsed once.
    assert_eq!(inventory.coverage().read_count(), 5);
    assert_eq!(inventory.coverage().parsed_manifests(), 5);

    let alpha = inventory.member_by_name("pkg-alpha").unwrap();
    assert_eq!(alpha.manifest_path(), Path::new("crates/alpha/Cargo.toml"));
    assert_eq!(alpha.version(), Some("0.4.2"));
    assert_eq!(alpha.edition(), "2024");
    assert_eq!(alpha.license(), Some("Apache-2.0"));
    assert_eq!(
        alpha.description(),
        Some("Inherited workspace package description")
    );
    assert_eq!(alpha.authors(), &["Workspace Maintainers"]);
    assert!(alpha.inherited_fields().contains("version"));
    assert!(alpha.inherited_fields().contains("edition"));
    assert!(alpha.inherited_fields().contains("license"));
    assert!(alpha.inherited_fields().contains("description"));
    assert!(alpha.inherited_fields().contains("authors"));
    // Declared features stay separate from implicit optional deps.
    assert_eq!(
        alpha.declared_features().explicit().get("extra-mode"),
        Some(&vec!["dep:helper-lib".to_owned()])
    );
    assert!(
        alpha
            .declared_features()
            .optional_dependencies()
            .contains("helper-lib")
    );
    assert!(alpha.declared_features().implicit_features().is_empty());

    let beta = inventory.member_by_name("pkg_beta").unwrap();
    assert!(
        beta.declared_features()
            .implicit_features()
            .contains("helper-lib")
    );
    assert!(
        beta.declared_features()
            .effective_names()
            .contains("helper-lib")
    );
    assert!(beta.declared_features().effective_names().contains("fast"));

    // Run independent `cargo metadata --no-deps --format-version 1 --offline` on the same fixture.
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version=1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(ws.path().join("Cargo.toml"))
        .output()
        .expect("cargo metadata failed to spawn");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("cargo metadata stdout must be UTF-8");
    let oracle_packages = parse_cargo_metadata_packages(&stdout, ws.path());
    assert_eq!(oracle_packages.len(), inventory.members().len());

    for member in inventory.members() {
        let oracle = oracle_packages
            .get(member.declared_name())
            .unwrap_or_else(|| {
                panic!(
                    "member '{}' missing from cargo metadata oracle",
                    member.declared_name()
                )
            });
        assert_eq!(member.manifest_path(), oracle.relative_manifest.as_path());
        assert_eq!(member.version(), Some(oracle.version.as_str()));
        assert_eq!(member.edition(), oracle.edition.as_str());
        assert_eq!(member.license(), oracle.license.as_deref());
        assert_eq!(member.description(), oracle.description.as_deref());
        assert_eq!(member.authors(), oracle.authors.as_slice());
        assert_eq!(
            member.declared_features().effective_names(),
            oracle.features
        );
    }
}

#[test]
fn overlapping_globs_and_root_package_parse_each_manifest_once() {
    let ws = TempWorkspace::new("single-parse");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "root-pkg"
version = "0.1.0"
edition = "2024"

[workspace]
members = [".", "crates/*", "crates/one"]
"#,
    );
    ws.write(
        "crates/one/Cargo.toml",
        r#"[package]
name = "crate-one"
version = "0.1.0"
edition = "2024"
"#,
    );

    let inventory = reconcile(ws.path());
    assert_eq!(inventory.outcome(), ManifestOutcome::Complete);
    assert_eq!(inventory.members().len(), 2);
    assert_eq!(inventory.coverage().read_count(), 2);
    assert_eq!(inventory.coverage().parsed_manifests(), 2);
}

#[test]
fn negative_truncated_manifest_returns_incomplete_without_inferring_name_and_control_recovers() {
    let broken = TempWorkspace::new("truncated");
    broken.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    broken.write(
        "crates/good/Cargo.toml",
        r#"[package]
name = "good-pkg"
version = "0.1.0"
edition = "2024"
"#,
    );
    broken.write(
        "crates/truncated-dir/Cargo.toml",
        "[package]\nname = \"unterminated",
    );

    let failed = reconcile(broken.path());
    assert_eq!(failed.outcome(), ManifestOutcome::Incomplete);
    assert!(failed.member_by_name("truncated-dir").is_none());
    assert!(
        failed
            .member_by_manifest(Path::new("crates/truncated-dir/Cargo.toml"))
            .is_none()
    );
    assert!(failed.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Parse
            && issue.path() == Path::new("crates/truncated-dir/Cargo.toml")
    }));

    // Repeat the valid control immediately after failure to verify zero leaked state.
    let control = build_control_workspace("post-failure-control");
    let clean = reconcile(control.path());
    assert_eq!(clean.outcome(), ManifestOutcome::Complete);
    assert!(clean.issues().is_empty());
    assert_eq!(clean.members().len(), 4);
}

#[test]
fn negative_missing_package_name_never_infers_from_directory() {
    let ws = TempWorkspace::new("missing-name");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/nameless"]
"#,
    );
    ws.write(
        "crates/nameless/Cargo.toml",
        r#"[package]
version = "0.1.0"
edition = "2024"
"#,
    );

    let inventory = reconcile(ws.path());
    assert_eq!(inventory.outcome(), ManifestOutcome::Incomplete);
    assert!(inventory.members().is_empty());
    assert!(inventory.member_by_name("nameless").is_none());
    assert!(inventory.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::InvalidManifest
            && issue.path() == Path::new("crates/nameless/Cargo.toml")
    }));
}

#[test]
fn negative_missing_literal_member_and_missing_inheritance_fail_closed() {
    let ws = TempWorkspace::new("missing-member-and-inherit");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/present", "crates/ghost"]

[workspace.package]
edition = "2024"
"#,
    );
    ws.write(
        "crates/present/Cargo.toml",
        r#"[package]
name = "present-pkg"
version.workspace = true
edition.workspace = true
"#,
    );

    let inventory = reconcile(ws.path());
    assert_eq!(inventory.outcome(), ManifestOutcome::Incomplete);
    assert_eq!(
        inventory.missing_members(),
        &[PathBuf::from("crates/ghost/Cargo.toml")]
    );
    assert!(inventory.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::MissingMember
            && issue.path() == Path::new("crates/ghost/Cargo.toml")
    }));
    assert!(inventory.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Inheritance
            && issue.path() == Path::new("crates/present/Cargo.toml")
    }));
}

#[test]
fn negative_glob_matched_directory_without_manifest_reports_missing_member() {
    let ws = TempWorkspace::new("glob-missing-manifest");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    ws.write(
        "crates/valid/Cargo.toml",
        r#"[package]
name = "valid-pkg"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws.write("crates/empty-dir/README.md", "no Cargo.toml here\n");

    let inventory = reconcile(ws.path());
    assert_eq!(inventory.outcome(), ManifestOutcome::Incomplete);
    assert_eq!(
        inventory.missing_members(),
        &[PathBuf::from("crates/empty-dir/Cargo.toml")]
    );
    assert!(inventory.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::MissingMember
            && issue.path() == Path::new("crates/empty-dir/Cargo.toml")
    }));
}

#[cfg(unix)]
#[test]
fn negative_unreadable_manifest_returns_incomplete_with_relative_path() {
    use std::os::unix::fs::PermissionsExt;

    let ws = TempWorkspace::new("unreadable");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/secret"]
"#,
    );
    let secret_manifest = ws.write(
        "crates/secret/Cargo.toml",
        "[package]\nname = \"secret\"\nversion = \"0.1.0\"\n",
    );

    struct RestorePerms(PathBuf);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    fs::set_permissions(&secret_manifest, fs::Permissions::from_mode(0o000)).unwrap();
    let _guard = RestorePerms(secret_manifest.clone());

    // Only assert read failure if the OS actually denies read (e.g. non-root user).
    if fs::read(&secret_manifest).is_err() {
        let inventory = reconcile(ws.path());
        assert_eq!(inventory.outcome(), ManifestOutcome::Incomplete);
        assert!(inventory.member_by_name("secret").is_none());
        assert!(inventory.issues().iter().any(|issue| {
            issue.kind() == ManifestIssueKind::Read
                && issue.path() == Path::new("crates/secret/Cargo.toml")
        }));
    }
}

#[test]
fn negative_escaping_member_path_is_rejected() {
    let ws = TempWorkspace::new("escape");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["../outside"]
"#,
    );

    let inventory = reconcile(ws.path());
    assert_eq!(inventory.outcome(), ManifestOutcome::Incomplete);
    assert!(
        inventory
            .issues()
            .iter()
            .any(|issue| issue.kind() == ManifestIssueKind::Boundary)
    );
}

#[test]
fn regression_rename_and_new_glob_member_invalidate_identity_lock_and_features() {
    let ws = TempWorkspace::new("revision-invalidation");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "3"
members = ["crates/*"]
"#,
    );
    ws.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"

[features]
v1 = []
"#,
    );
    ws.write("crates/alpha/src/lib.rs", "pub fn alpha() {}\n");
    ws.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"alpha\"\nversion = \"0.1.0\"\n",
    );

    let rev1 = reconcile_at_revision(ws.path(), "snap-1");
    assert_eq!(rev1.outcome(), ManifestOutcome::Complete);
    assert_eq!(rev1.revision().label(), Some("snap-1"));
    assert!(rev1.lock_state().is_present());

    let old_alpha = rev1.member_by_name("alpha").unwrap();
    let old_identity = old_alpha.identity();
    let old_lock_receipt = rev1.lock_receipt();
    let old_projection = rev1
        .feature_projection(Path::new("crates/alpha/Cargo.toml"))
        .unwrap();

    // Reuse succeeds on the exact same snapshot.
    assert!(rev1.validate_identity(&old_identity).is_ok());
    assert!(rev1.validate_lock_receipt(&old_lock_receipt).is_ok());
    assert!(rev1.validate_feature_projection(&old_projection).is_ok());

    // Mutate snapshot: rename package, alter features, add a new glob member, update Cargo.lock.
    ws.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha-renamed"
version = "0.1.0"
edition = "2024"

[features]
v2 = []
"#,
    );
    ws.write(
        "crates/gamma/Cargo.toml",
        r#"[package]
name = "gamma"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws.write("crates/gamma/src/lib.rs", "pub fn gamma() {}\n");
    ws.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"alpha-renamed\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"gamma\"\nversion = \"0.1.0\"\n",
    );

    let rev2 = reconcile_at_revision(ws.path(), "snap-2");
    assert_eq!(rev2.outcome(), ManifestOutcome::Complete);
    assert_ne!(rev1.revision(), rev2.revision());
    assert_ne!(rev1.revision().fingerprint(), rev2.revision().fingerprint());
    assert_ne!(rev1.lock_state(), rev2.lock_state());
    assert!(rev2.member_by_name("alpha").is_none());
    assert!(rev2.member_by_name("alpha-renamed").is_some());
    assert!(rev2.member_by_name("gamma").is_some());

    // Old identity, lock receipt, and feature projection MUST NOT be reusable.
    assert!(matches!(
        rev2.validate_identity(&old_identity),
        Err(ReuseError::RevisionMismatch { .. })
    ));
    assert!(matches!(
        rev2.validate_lock_receipt(&old_lock_receipt),
        Err(ReuseError::RevisionMismatch { .. })
    ));
    assert!(matches!(
        rev2.validate_feature_projection(&old_projection),
        Err(ReuseError::RevisionMismatch { .. })
    ));

    // Also verify content-addressed invalidation without explicit revision labels.
    let unlabeled_after = reconcile(ws.path());
    assert_ne!(
        unlabeled_after.revision().fingerprint(),
        rev1.revision().fingerprint()
    );
    assert!(matches!(
        unlabeled_after.validate_identity(&old_identity),
        Err(ReuseError::RevisionMismatch { .. })
    ));

    // Break a manifest and verify Incomplete inventory blocks all reuse.
    ws.write("crates/gamma/Cargo.toml", "[package\ntruncated");
    let broken = reconcile(ws.path());
    assert_eq!(broken.outcome(), ManifestOutcome::Incomplete);
    assert_eq!(
        broken.validate_identity(&old_identity),
        Err(ReuseError::IncompleteInventory)
    );
    assert_eq!(
        broken.validate_lock_receipt(&old_lock_receipt),
        Err(ReuseError::IncompleteInventory)
    );
    assert_eq!(
        broken.validate_feature_projection(&old_projection),
        Err(ReuseError::IncompleteInventory)
    );
}

#[test]
fn regression_lock_receipt_rejects_reuse_without_lock_change_when_absent_or_identical() {
    // Case 1: Cargo.lock absent in both snapshots.
    let ws_absent = TempWorkspace::new("lock-receipt-absent");
    ws_absent.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    ws_absent.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
"#,
    );

    let before = reconcile(ws_absent.path());
    assert_eq!(before.outcome(), ManifestOutcome::Complete);
    assert_eq!(before.lock_state(), &LockState::Absent);
    let receipt = before.lock_receipt();
    assert!(before.validate_lock_receipt(&receipt).is_ok());

    ws_absent.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha-v2"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws_absent.write(
        "crates/beta/Cargo.toml",
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2024"
"#,
    );

    let after = reconcile(ws_absent.path());
    assert_eq!(after.outcome(), ManifestOutcome::Complete);
    assert_eq!(after.lock_state(), &LockState::Absent);
    assert!(matches!(
        after.validate_lock_receipt(&receipt),
        Err(ReuseError::RevisionMismatch { .. })
    ));

    // Case 2: Cargo.lock present and byte-identical in both snapshots.
    let ws_same = TempWorkspace::new("lock-receipt-identical");
    ws_same.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    ws_same.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws_same.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"alpha\"\nversion = \"0.1.0\"\n",
    );

    let before_same = reconcile(ws_same.path());
    assert_eq!(before_same.outcome(), ManifestOutcome::Complete);
    let receipt_same = before_same.lock_receipt();
    assert!(before_same.validate_lock_receipt(&receipt_same).is_ok());

    ws_same.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha-renamed"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws_same.write(
        "crates/gamma/Cargo.toml",
        r#"[package]
name = "gamma"
version = "0.1.0"
edition = "2024"
"#,
    );

    let after_same = reconcile(ws_same.path());
    assert_eq!(after_same.outcome(), ManifestOutcome::Complete);
    assert_eq!(before_same.lock_state(), after_same.lock_state());
    assert!(matches!(
        after_same.validate_lock_receipt(&receipt_same),
        Err(ReuseError::RevisionMismatch { .. })
    ));
}

#[test]
fn regression_glob_does_not_skip_nested_target_directory() {
    // Subcase A: crates/target without Cargo.toml must fail closed as Incomplete.
    let ws_missing = TempWorkspace::new("glob-nested-target-missing");
    ws_missing.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    ws_missing.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
"#,
    );
    let before = reconcile(ws_missing.path());
    assert_eq!(before.outcome(), ManifestOutcome::Complete);

    ws_missing.write("crates/target/README.md", "not a manifest\n");
    let after_missing = reconcile(ws_missing.path());
    assert_eq!(after_missing.outcome(), ManifestOutcome::Incomplete);
    assert_ne!(before.revision(), after_missing.revision());
    assert_eq!(
        after_missing.missing_members(),
        &[PathBuf::from("crates/target/Cargo.toml")]
    );
    assert!(after_missing.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::MissingMember
            && issue.path() == Path::new("crates/target/Cargo.toml")
    }));

    // Subcase B: crates/target with Cargo.toml must be discovered as a member and change revision.
    ws_missing.write(
        "crates/target/Cargo.toml",
        r#"[package]
name = "target-crate"
version = "0.1.0"
edition = "2024"
"#,
    );
    let after_present = reconcile(ws_missing.path());
    assert_eq!(after_present.outcome(), ManifestOutcome::Complete);
    assert_ne!(before.revision(), after_present.revision());
    assert!(after_present.member_by_name("target-crate").is_some());
}

#[test]
fn regression_truncated_scalar_in_valid_package_returns_incomplete_with_path() {
    for bad_scalar in ["1e", "1e+", "1.", "0x", "1_", "1__2", "2026-", "123abc"] {
        let ws = TempWorkspace::new("truncated-scalar");
        ws.write(
            "Cargo.toml",
            r#"[workspace]
members = ["crates/trunc"]
"#,
        );
        ws.write(
            "crates/trunc/Cargo.toml",
            &format!(
                "package.name = \"ok\"\npackage.version = \"0.1.0\"\npackage.edition = \"2024\"\npackage.metadata.n = {bad_scalar}\n"
            ),
        );

        let inventory = reconcile(ws.path());
        assert_eq!(
            inventory.outcome(),
            ManifestOutcome::Incomplete,
            "expected truncated/malformed scalar '{bad_scalar}' to fail closed"
        );
        assert!(
            inventory.issues().iter().any(|issue| {
                issue.kind() == ManifestIssueKind::Parse
                    && issue.path() == Path::new("crates/trunc/Cargo.toml")
            }),
            "expected Parse issue with relative path for scalar '{bad_scalar}'"
        );
    }

    // Positive control: valid TOML scalars in metadata still parse cleanly.
    let valid_ws = TempWorkspace::new("valid-scalars");
    valid_ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/good"]
"#,
    );
    valid_ws.write(
        "crates/good/Cargo.toml",
        r#"[package]
name = "good"
version = "0.1.0"
edition = "2024"

[package.metadata]
dec = 42
hex = 0xff_00
oct = 0o755
bin = 0b1010_0101
flt = 3.14e-2
neg = -0.5
date = 2026-01-01
dt = 2026-01-01T12:30:45Z
"#,
    );
    let valid = reconcile(valid_ws.path());
    assert_eq!(valid.outcome(), ManifestOutcome::Complete);
    assert!(valid.member_by_name("good").is_some());
}

#[cfg(unix)]
#[test]
fn regression_glob_symlink_candidate_reports_boundary_and_respects_exclude() {
    use std::os::unix::fs::symlink;

    let ws = TempWorkspace::new("glob-symlink-candidate");
    let outside = TempWorkspace::new("glob-symlink-outside");
    outside.write(
        "Cargo.toml",
        r#"[package]
name = "outside-pkg"
version = "0.1.0"
edition = "2024"
"#,
    );

    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    ws.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
"#,
    );

    let before = reconcile(ws.path());
    assert_eq!(before.outcome(), ManifestOutcome::Complete);
    assert_eq!(before.members().len(), 1);

    // Inclusion case: unexcluded symlink matching `crates/*` must fail closed as Boundary
    // without following the symlink and must change the snapshot revision.
    symlink(outside.path(), ws.path().join("crates/linked")).unwrap();

    let included = reconcile(ws.path());
    assert_eq!(included.outcome(), ManifestOutcome::Incomplete);
    assert!(included.member_by_name("outside-pkg").is_none());
    assert_ne!(before.revision(), included.revision());
    assert!(included.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Boundary && issue.path() == Path::new("crates/linked")
    }));

    // Exclusion case: explicitly excluded symlink matching `crates/*` is skipped cleanly
    // without following it and still produces a distinct revision.
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates/linked"]
"#,
    );

    let excluded = reconcile(ws.path());
    assert_eq!(excluded.outcome(), ManifestOutcome::Complete);
    assert!(excluded.member_by_name("outside-pkg").is_none());
    assert_eq!(
        excluded.excluded_members(),
        &[PathBuf::from("crates/linked")]
    );
    assert_ne!(before.revision(), excluded.revision());
    assert_ne!(included.revision(), excluded.revision());
}

#[cfg(unix)]
#[test]
fn regression_glob_prefix_symlink_reports_boundary_respects_excludes_and_ignores_non_matching() {
    use std::os::unix::fs::symlink;

    let outside_crates = TempWorkspace::new("glob-prefix-outside");
    outside_crates.write(
        "beta/Cargo.toml",
        r#"[package]
name = "beta-behind-link"
version = "0.1.0"
edition = "2024"
"#,
    );

    // 1. Baseline without `crates` symlink vs included prefix symlink `crates -> outside_crates`.
    let ws = TempWorkspace::new("glob-prefix-symlink");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );

    let before_link = reconcile(ws.path());
    assert_eq!(before_link.outcome(), ManifestOutcome::Complete);
    assert!(before_link.members().is_empty());
    assert!(before_link.issues().is_empty());

    symlink(outside_crates.path(), ws.path().join("crates")).unwrap();

    let included = reconcile(ws.path());
    assert_eq!(included.outcome(), ManifestOutcome::Incomplete);
    assert!(included.members().is_empty());
    assert!(included.member_by_name("beta-behind-link").is_none());
    assert!(included.excluded_members().is_empty());
    assert_eq!(included.coverage().read_count(), 1);
    assert_ne!(before_link.revision(), included.revision());
    assert!(included.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Boundary && issue.path() == Path::new("crates")
    }));

    // Mutating the target behind the symlink must not alter the revision or read count,
    // proving discovery never follows the symbolic link target.
    outside_crates.write(
        "beta/Cargo.toml",
        r#"[package]
name = "beta-behind-link-mutated"
version = "9.9.9"
edition = "2024"
"#,
    );
    let after_target_edit = reconcile(ws.path());
    assert_eq!(after_target_edit.outcome(), ManifestOutcome::Incomplete);
    assert_eq!(included.revision(), after_target_edit.revision());
    assert_eq!(after_target_edit.coverage().read_count(), 1);

    // Partial child exclusion (`exclude = ["crates/other"]`) must NOT mask the blocked prefix
    // because unexcluded siblings such as `crates/beta` remain viable under `crates/*`.
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates/other"]
"#,
    );
    let partially_excluded = reconcile(ws.path());
    assert_eq!(partially_excluded.outcome(), ManifestOutcome::Incomplete);
    assert!(partially_excluded.excluded_members().is_empty());
    assert!(partially_excluded.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Boundary && issue.path() == Path::new("crates")
    }));

    // 2. Excluded prefix symlink (`exclude = ["crates"]` and `exclude = ["crates/*"]`).
    let ws_excl = TempWorkspace::new("glob-prefix-excluded");
    ws_excl.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates"]
"#,
    );
    let excl_before_link = reconcile(ws_excl.path());
    assert_eq!(excl_before_link.outcome(), ManifestOutcome::Complete);
    assert!(excl_before_link.excluded_members().is_empty());

    symlink(outside_crates.path(), ws_excl.path().join("crates")).unwrap();

    let excl_literal = reconcile(ws_excl.path());
    assert_eq!(excl_literal.outcome(), ManifestOutcome::Complete);
    assert!(excl_literal.issues().is_empty());
    assert!(excl_literal.members().is_empty());
    assert_eq!(excl_literal.coverage().read_count(), 1);
    assert_eq!(excl_literal.excluded_members(), &[PathBuf::from("crates")]);
    assert_ne!(excl_before_link.revision(), excl_literal.revision());
    assert_ne!(included.revision(), excl_literal.revision());

    ws_excl.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates/*"]
"#,
    );
    let excl_glob = reconcile(ws_excl.path());
    assert_eq!(excl_glob.outcome(), ManifestOutcome::Complete);
    assert!(excl_glob.issues().is_empty());
    assert_eq!(excl_glob.coverage().read_count(), 1);
    assert_eq!(excl_glob.excluded_members(), &[PathBuf::from("crates")]);

    // 3. Non-matching symlink prefixes ("nao correspondente") must be ignored without error
    // and without following their targets while preserving real members.
    let ws_nonmatch = TempWorkspace::new("glob-prefix-nonmatching");
    ws_nonmatch.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/*"]
"#,
    );
    ws_nonmatch.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
"#,
    );
    fs::create_dir_all(ws_nonmatch.path().join("tools")).unwrap();
    symlink(outside_crates.path(), ws_nonmatch.path().join("docs")).unwrap();
    symlink(
        outside_crates.path(),
        ws_nonmatch.path().join("tools/linked"),
    )
    .unwrap();

    let nonmatch = reconcile(ws_nonmatch.path());
    assert_eq!(nonmatch.outcome(), ManifestOutcome::Complete);
    assert!(nonmatch.issues().is_empty());
    assert!(nonmatch.excluded_members().is_empty());
    assert_eq!(nonmatch.members().len(), 1);
    assert!(nonmatch.member_by_name("alpha").is_some());
    assert!(
        nonmatch
            .member_by_name("beta-behind-link-mutated")
            .is_none()
    );
    assert_eq!(nonmatch.coverage().read_count(), 2);

    // 4. Nested and recursive glob prefixes (`packages/*/crates/*` and `plugins/**/sub`).
    let ws_nested = TempWorkspace::new("glob-prefix-nested");
    ws_nested.write(
        "Cargo.toml",
        r#"[workspace]
members = ["packages/*/crates/*", "plugins/**/sub"]
"#,
    );
    fs::create_dir_all(ws_nested.path().join("packages")).unwrap();
    fs::create_dir_all(ws_nested.path().join("plugins")).unwrap();
    symlink(
        outside_crates.path(),
        ws_nested.path().join("packages/core"),
    )
    .unwrap();
    symlink(outside_crates.path(), ws_nested.path().join("plugins/ext")).unwrap();

    let nested_included = reconcile(ws_nested.path());
    assert_eq!(nested_included.outcome(), ManifestOutcome::Incomplete);
    assert!(nested_included.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Boundary && issue.path() == Path::new("packages/core")
    }));
    assert!(nested_included.issues().iter().any(|issue| {
        issue.kind() == ManifestIssueKind::Boundary && issue.path() == Path::new("plugins/ext")
    }));

    ws_nested.write(
        "Cargo.toml",
        r#"[workspace]
members = ["packages/*/crates/*", "plugins/**/sub"]
exclude = ["packages/core", "plugins/ext/**"]
"#,
    );
    let nested_excluded = reconcile(ws_nested.path());
    assert_eq!(nested_excluded.outcome(), ManifestOutcome::Complete);
    assert!(nested_excluded.issues().is_empty());
    assert_eq!(
        nested_excluded.excluded_members(),
        &[PathBuf::from("packages/core"), PathBuf::from("plugins/ext")]
    );
}

#[test]
fn regression_duplicate_sign_scalars_are_rejected_while_valid_signed_scalars_pass() {
    for bad in [
        "--1.0", "++1.0", "+-1.0", "-+1.0", "--1e2", "++1e2", "1e++2", "1e--2", "1e+-2", "--1",
        "++1",
    ] {
        let ws = TempWorkspace::new("dup-sign-scalar");
        ws.write(
            "Cargo.toml",
            r#"[workspace]
members = ["crates/signs"]
"#,
        );
        ws.write(
            "crates/signs/Cargo.toml",
            &format!(
                "package.name = \"signs\"\npackage.version = \"0.1.0\"\npackage.edition = \"2024\"\npackage.metadata.n = {bad}\n"
            ),
        );

        let inventory = reconcile(ws.path());
        assert_eq!(
            inventory.outcome(),
            ManifestOutcome::Incomplete,
            "expected duplicate-sign scalar '{bad}' to fail closed"
        );
        assert!(
            inventory.issues().iter().any(|issue| {
                issue.kind() == ManifestIssueKind::Parse
                    && issue.path() == Path::new("crates/signs/Cargo.toml")
            }),
            "expected Parse issue for duplicate-sign scalar '{bad}'"
        );
    }

    let valid_ws = TempWorkspace::new("valid-signed-scalars");
    valid_ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/signs"]
"#,
    );
    valid_ws.write(
        "crates/signs/Cargo.toml",
        r#"[package]
name = "signs"
version = "0.1.0"
edition = "2024"

[package.metadata]
neg_float = -1.0
pos_float = +1.0
neg_half = -0.5
pos_half = +0.5
neg_zero = -0
pos_zero = +0
exp_neg = 1e-2
exp_pos = 1e+2
neg_int = -42
pos_int = +42
"#,
    );
    let valid = reconcile(valid_ws.path());
    assert_eq!(valid.outcome(), ManifestOutcome::Complete);
    assert!(valid.member_by_name("signs").is_some());
}

// --- Minimal JSON extractor for the independent `cargo metadata` oracle ---

struct OraclePackage {
    relative_manifest: PathBuf,
    version: String,
    edition: String,
    license: Option<String>,
    description: Option<String>,
    authors: Vec<String>,
    features: BTreeSet<String>,
}

fn parse_cargo_metadata_packages(
    json_text: &str,
    workspace_root: &Path,
) -> BTreeMap<String, OraclePackage> {
    let canonical_root = workspace_root.canonicalize().unwrap();
    let doc = Json::parse(json_text).expect("valid cargo metadata JSON");
    let packages = doc
        .field("packages")
        .and_then(Json::as_array)
        .expect("packages array");

    let mut out = BTreeMap::new();
    for pkg in packages {
        let name = pkg.field("name").and_then(Json::as_str).unwrap().to_owned();
        let version = pkg
            .field("version")
            .and_then(Json::as_str)
            .unwrap()
            .to_owned();
        let edition = pkg
            .field("edition")
            .and_then(Json::as_str)
            .unwrap()
            .to_owned();
        let license = pkg
            .field("license")
            .and_then(Json::as_str)
            .map(str::to_owned);
        let description = pkg
            .field("description")
            .and_then(Json::as_str)
            .map(str::to_owned);
        let authors =
            pkg.field("authors")
                .and_then(Json::as_array)
                .map_or_else(Vec::new, |items| {
                    items
                        .iter()
                        .filter_map(Json::as_str)
                        .map(str::to_owned)
                        .collect()
                });
        let manifest_path =
            PathBuf::from(pkg.field("manifest_path").and_then(Json::as_str).unwrap())
                .canonicalize()
                .unwrap();
        let relative_manifest = manifest_path
            .strip_prefix(&canonical_root)
            .unwrap()
            .to_path_buf();
        let features = pkg
            .field("features")
            .and_then(Json::as_object)
            .map_or_else(BTreeSet::new, |entries| {
                entries.iter().map(|(k, _)| k.clone()).collect()
            });

        out.insert(
            name,
            OraclePackage {
                relative_manifest,
                version,
                edition,
                license,
                description,
                authors,
                features,
            },
        );
    }
    out
}

#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Number,
    Str(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl Json {
    fn parse(input: &str) -> Option<Self> {
        let mut p = JsonParser {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        };
        let value = p.value()?;
        p.ws();
        (p.pos == p.bytes.len()).then_some(value)
    }

    fn field(&self, key: &str) -> Option<&Self> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.ws();
        match *self.bytes.get(self.pos)? {
            b'n' => {
                self.pos += 4;
                Some(Json::Null)
            }
            b't' => {
                self.pos += 4;
                Some(Json::Bool)
            }
            b'f' => {
                self.pos += 5;
                Some(Json::Bool)
            }
            b'"' => self.string().map(Json::Str),
            b'[' => {
                self.pos += 1;
                self.ws();
                let mut items = Vec::new();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Some(Json::Array(items));
                }
                loop {
                    items.push(self.value()?);
                    self.ws();
                    match *self.bytes.get(self.pos)? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(Json::Array(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                self.ws();
                let mut entries = Vec::new();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Some(Json::Object(entries));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    if *self.bytes.get(self.pos)? != b':' {
                        return None;
                    }
                    self.pos += 1;
                    let value = self.value()?;
                    entries.push((key, value));
                    self.ws();
                    match *self.bytes.get(self.pos)? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(Json::Object(entries));
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                while matches!(
                    self.bytes.get(self.pos),
                    Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                ) {
                    self.pos += 1;
                }
                Some(Json::Number)
            }
            _ => None,
        }
    }

    fn string(&mut self) -> Option<String> {
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.input.get(self.pos..self.pos + 4)?;
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            self.pos += 4;
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                _ => {
                    let start = self.pos;
                    self.pos += 1;
                    while self
                        .bytes
                        .get(self.pos)
                        .is_some_and(|byte| !matches!(byte, b'"' | b'\\'))
                    {
                        self.pos += 1;
                    }
                    out.push_str(self.input.get(start..self.pos)?);
                }
            }
        }
        None
    }
}
