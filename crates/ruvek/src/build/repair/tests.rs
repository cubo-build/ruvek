// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::atomic::WriteFault;
use super::toml_edit::MAX_NESTING_DEPTH;
use super::{
    ApplyOutcome, Confirmation, DiffKind, Error, RepairRequest, RestoreOutcome, TargetDirRepair,
};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

/// Disposable synthetic workspace + isolated `CARGO_HOME` root.
/// Never reads or modifies real user configuration or global environment.
struct SyntheticEnv {
    root: PathBuf,
    workspace: PathBuf,
    cargo_home: PathBuf,
}

impl SyntheticEnv {
    fn new(label: &str) -> Self {
        let base = env::temp_dir().canonicalize().expect("canonical temp dir");
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!(
            "ruvek-repair-test-{label}-{}-{id}",
            std::process::id()
        ));
        let workspace = root.join("workspace");
        let cargo_home = root.join("cargo-home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&cargo_home).expect("create cargo_home");
        Self {
            root,
            workspace,
            cargo_home,
        }
    }

    fn write_local_config(&self, name: &str, content: &[u8]) -> PathBuf {
        let dir = self.workspace.join(".cargo");
        fs::create_dir_all(&dir).expect("create .cargo");
        let path = dir.join(name);
        fs::write(&path, content).expect("write local config");
        path
    }

    fn write_global_config(&self, content: &[u8]) -> PathBuf {
        let path = self.cargo_home.join("config.toml");
        fs::write(&path, content).expect("write global config");
        path
    }

    fn request(&self, action: TargetDirRepair) -> RepairRequest {
        RepairRequest::new(&self.workspace, action)
            .with_environment(Vec::<(&str, &str)>::new())
            .with_cargo_home(&self.cargo_home)
            .with_ancestor_stop(&self.root)
    }
}

impl Drop for SyntheticEnv {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dot_cargo = self.workspace.join(".cargo");
            if dot_cargo.exists() {
                let _ = fs::set_permissions(&dot_cargo, fs::Permissions::from_mode(0o700));
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn preview_leaves_files_untouched_and_apply_twice_is_idempotent() {
    let fx = SyntheticEnv::new("control");
    let original = concat!(
        "# Local workspace Cargo config\n",
        "[build]\n",
        "jobs = 2\n",
        "target-dir = \"custom-target\"\n",
        "\n",
        "[net]\n",
        "offline = true\n",
        "\n",
        "[env]\n",
        "DEMO_FLAG = \"1\"\n",
    );
    let config_path = fx.write_local_config("config.toml", original.as_bytes());
    let global_bytes = b"[net]\nretry = 2\n";
    let global_path = fx.write_global_config(global_bytes);

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert_eq!(plan.config_path(), config_path);
    assert!(!plan.is_empty());
    assert_eq!(plan.rollback_bytes(), original.as_bytes());

    // Preview must leave files untouched.
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
    assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);

    // Default confirmation is Preview and refuses mutation.
    assert_eq!(Confirmation::default(), Confirmation::Preview);
    assert!(matches!(
        plan.apply(Confirmation::default()),
        Err(Error::ConfirmationRequired)
    ));
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());

    // Minimal diff touches only the target-dir line.
    let removed: Vec<&str> = plan
        .diff()
        .lines()
        .iter()
        .filter(|l| l.kind() == DiffKind::Removed)
        .map(super::diff::DiffLine::text)
        .collect();
    let added: Vec<&str> = plan
        .diff()
        .lines()
        .iter()
        .filter(|l| l.kind() == DiffKind::Added)
        .map(super::diff::DiffLine::text)
        .collect();
    assert_eq!(removed, ["target-dir = \"custom-target\""]);
    assert!(added.is_empty());

    let mut preview_buf = Vec::new();
    plan.write_preview(&mut preview_buf).unwrap();
    let preview_text = String::from_utf8(preview_buf).unwrap();
    assert!(preview_text.contains("-target-dir = \"custom-target\""));
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());

    // Explicit apply updates atomically and preserves unrelated settings.
    let outcome = plan.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        outcome,
        ApplyOutcome::Applied {
            path: config_path.clone(),
            rollback_bytes: original.as_bytes().to_vec(),
        }
    );
    let expected_after = concat!(
        "# Local workspace Cargo config\n",
        "[build]\n",
        "jobs = 2\n",
        "\n",
        "[net]\n",
        "offline = true\n",
        "\n",
        "[env]\n",
        "DEMO_FLAG = \"1\"\n",
    );
    assert_eq!(fs::read_to_string(&config_path).unwrap(), expected_after);
    assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
    assert_eq!(fs::read(&global_path).unwrap(), global_bytes);

    // Second preview and apply yield an empty diff and Unchanged outcome.
    let second = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(second.is_empty());
    assert!(second.diff().is_empty());
    assert_eq!(
        second.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Unchanged
    );

    // Rollback restores exact original bytes.
    assert_eq!(
        plan.restore_rollback(Confirmation::Apply).unwrap(),
        RestoreOutcome::Restored {
            path: config_path.clone()
        }
    );
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
}

#[test]
fn set_target_dir_preserves_bom_crlf_comments_and_is_idempotent() {
    let fx = SyntheticEnv::new("set-crlf");
    let original = "\u{feff}[build]\r\ntarget-dir = \"old\" # keep comment\r\njobs = 1\r\n";
    let config_path = fx.write_local_config("config.toml", original.as_bytes());

    let plan = fx
        .request(TargetDirRepair::Set("target/isolated".to_owned()))
        .preview()
        .unwrap();
    assert!(!plan.is_empty());
    assert!(matches!(
        plan.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Applied { .. }
    ));

    let expected =
        "\u{feff}[build]\r\ntarget-dir = \"target/isolated\" # keep comment\r\njobs = 1\r\n";
    assert_eq!(fs::read_to_string(&config_path).unwrap(), expected);

    let second = fx
        .request(TargetDirRepair::Set("target/isolated".to_owned()))
        .preview()
        .unwrap();
    assert!(second.is_empty());
    assert!(second.diff().is_empty());
}

#[test]
fn inline_table_and_dotted_key_repairs_preserve_unrelated_entries() {
    let fx = SyntheticEnv::new("inline-and-dotted");
    let inline = "build = { jobs = 4, target-dir = \"alt\" }\n[term]\ncolor = \"never\"\n";
    let path = fx.write_local_config("config.toml", inline.as_bytes());

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    plan.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "build = { jobs = 4 }\n[term]\ncolor = \"never\"\n"
    );

    let dotted = "build.target-dir = \"alt\"\n[net]\noffline = true\n";
    fs::write(&path, dotted).unwrap();
    let plan2 = fx
        .request(TargetDirRepair::Set("target/shared".to_owned()))
        .preview()
        .unwrap();
    plan2.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "build.target-dir = \"target/shared\"\n[net]\noffline = true\n"
    );
}

#[test]
fn concurrent_edit_between_preview_and_apply_refuses_application() {
    let fx = SyntheticEnv::new("concurrent");
    let original = "[build]\ntarget-dir = \"alt\"\n";
    let path = fx.write_local_config("config.toml", original.as_bytes());

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();

    // Simulate a concurrent local edit after preview.
    let concurrent = "[build]\ntarget-dir = \"alt\"\njobs = 8\n";
    fs::write(&path, concurrent).unwrap();

    let err = plan.apply(Confirmation::Apply).unwrap_err();
    assert!(matches!(err, Error::ConcurrentModification { .. }));
    assert_eq!(fs::read_to_string(&path).unwrap(), concurrent);
    assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
}

#[test]
fn ambiguous_inherited_settings_refuse_and_never_edit_global_config() {
    // 1. Environment variable overrides refuse planning.
    for var in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
        let fx = SyntheticEnv::new("env-conflict");
        let original = "[build]\ntarget-dir = \"alt\"\n";
        let local = fx.write_local_config("config.toml", original.as_bytes());

        let req = RepairRequest::new(&fx.workspace, TargetDirRepair::Remove)
            .with_environment([(var, "env-target")])
            .with_cargo_home(&fx.cargo_home)
            .with_ancestor_stop(&fx.root);
        let err = req.preview().unwrap_err();
        assert!(matches!(err, Error::AmbiguousInherited { .. }));
        assert_eq!(fs::read_to_string(&local).unwrap(), original);
    }

    // 2. Ancestor `.cargo/config.toml` setting `build.target-dir` refuses planning.
    {
        let fx = SyntheticEnv::new("ancestor-conflict");
        let ancestor_dir = fx.root.join(".cargo");
        fs::create_dir_all(&ancestor_dir).unwrap();
        let ancestor_cfg = ancestor_dir.join("config.toml");
        let ancestor_bytes = b"[build]\ntarget-dir = \"parent-target\"\n";
        fs::write(&ancestor_cfg, ancestor_bytes).unwrap();
        let local_bytes = b"[build]\ntarget-dir = \"local-target\"\n";
        let local = fx.write_local_config("config.toml", local_bytes);

        let err = fx.request(TargetDirRepair::Remove).preview().unwrap_err();
        assert!(matches!(err, Error::AmbiguousInherited { .. }));
        assert_eq!(fs::read(&ancestor_cfg).unwrap(), ancestor_bytes);
        assert_eq!(fs::read(&local).unwrap(), local_bytes);
    }

    // 3. Global CARGO_HOME setting `build.target-dir` refuses and never edits global config.
    {
        let fx = SyntheticEnv::new("global-conflict");
        let global_bytes = b"[build]\ntarget-dir = \"global-target\"\n";
        let global = fx.write_global_config(global_bytes);
        let local_bytes = b"[build]\ntarget-dir = \"local-target\"\n";
        let local = fx.write_local_config("config.toml", local_bytes);

        let err = fx.request(TargetDirRepair::Remove).preview().unwrap_err();
        assert!(matches!(err, Error::AmbiguousInherited { .. }));
        assert_eq!(fs::read(&global).unwrap(), global_bytes);
        assert_eq!(fs::read(&local).unwrap(), local_bytes);
    }

    // 4. Ambiguous local config: both `config` and `config.toml`, `include`, duplicate keys.
    {
        let fx = SyntheticEnv::new("local-ambiguous");
        fx.write_local_config("config", b"[build]\ntarget-dir = \"a\"\n");
        fx.write_local_config("config.toml", b"[build]\ntarget-dir = \"b\"\n");
        let err = fx.request(TargetDirRepair::Remove).preview().unwrap_err();
        assert!(matches!(err, Error::AmbiguousLocalConfig { .. }));
    }
    {
        let fx = SyntheticEnv::new("local-include");
        fx.write_local_config(
            "config.toml",
            b"include = [\"extra.toml\"]\n[build]\ntarget-dir = \"a\"\n",
        );
        let err = fx.request(TargetDirRepair::Remove).preview().unwrap_err();
        assert!(matches!(err, Error::AmbiguousLocalConfig { .. }));
    }
    {
        let fx = SyntheticEnv::new("local-duplicate");
        fx.write_local_config(
            "config.toml",
            b"[build]\ntarget-dir = \"a\"\ntarget-dir = \"b\"\n",
        );
        let err = fx.request(TargetDirRepair::Remove).preview().unwrap_err();
        assert!(matches!(err, Error::AmbiguousLocalConfig { .. }));
    }
}

#[test]
fn injected_write_failures_preserve_bytes_permissions_and_repeat_control_cleanly() {
    let fx = SyntheticEnv::new("write-fault");
    let original = b"[build]\njobs = 3\ntarget-dir = \"stale-target\"\n";
    let config_path = fx.write_local_config("config.toml", original);
    let global_bytes = b"[net]\noffline = true\n";
    let global_path = fx.write_global_config(global_bytes);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let original_perms = fs::metadata(&config_path).unwrap().permissions();

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();

    for fault in [
        WriteFault::CreateTemp,
        WriteFault::SetPermissions,
        WriteFault::WriteTempPartial,
        WriteFault::SyncTemp,
        WriteFault::Rename,
    ] {
        let err = plan
            .apply_with_fault(Confirmation::Apply, Some(fault))
            .unwrap_err();
        assert!(
            matches!(err, Error::Write { .. }),
            "expected write error for {fault:?}, got {err:?}"
        );
        assert_eq!(
            fs::read(&config_path).unwrap(),
            original,
            "original bytes must remain intact after {fault:?}"
        );
        assert_eq!(
            fs::metadata(&config_path).unwrap().permissions(),
            original_perms,
            "permissions must remain intact after {fault:?}"
        );
        assert_eq!(
            dir_entries(&fx.workspace.join(".cargo")),
            ["config.toml"],
            "no temp files may leak after {fault:?}"
        );
        assert_eq!(
            fs::read(&global_path).unwrap(),
            global_bytes,
            "global config must never be modified"
        );
    }

    // Repeat the control after injected failures to prove zero leaked state.
    let retry_plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(!retry_plan.is_empty());
    assert!(matches!(
        retry_plan.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Applied { .. }
    ));
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "[build]\njobs = 3\n"
    );
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
    assert_eq!(fs::read(&global_path).unwrap(), global_bytes);

    let post = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(post.is_empty());
    assert!(post.diff().is_empty());
}

#[cfg(unix)]
#[test]
fn symlink_config_is_refused_without_modifying_target() {
    use std::os::unix::fs::symlink;

    let fx = SyntheticEnv::new("symlink");
    let external = fx.root.join("outside.toml");
    let external_bytes = b"[build]\ntarget-dir = \"outside\"\n";
    fs::write(&external, external_bytes).unwrap();

    let dot_cargo = fx.workspace.join(".cargo");
    fs::create_dir_all(&dot_cargo).unwrap();
    symlink(&external, dot_cargo.join("config.toml")).unwrap();

    let err = fx.request(TargetDirRepair::Remove).preview().unwrap_err();
    assert!(matches!(err, Error::UnsafePath { .. }));
    assert_eq!(fs::read(&external).unwrap(), external_bytes);
}

#[cfg(unix)]
#[test]
fn readonly_dot_cargo_dir_preserves_original_and_recovers_on_retry() {
    use std::os::unix::fs::PermissionsExt;

    let fx = SyntheticEnv::new("readonly-dir");
    let original = b"[build]\ntarget-dir = \"alt\"\njobs = 2\n";
    let config_path = fx.write_local_config("config.toml", original);
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    let original_perms = fs::metadata(&config_path).unwrap().permissions();

    let dot_cargo = fx.workspace.join(".cargo");
    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();

    fs::set_permissions(&dot_cargo, fs::Permissions::from_mode(0o500)).unwrap();
    // Skip only if current user bypasses directory mode bits (e.g., root).
    let probe = dot_cargo.join(".write-probe");
    if fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok()
    {
        let _ = fs::remove_file(&probe);
        fs::set_permissions(&dot_cargo, fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }

    let err = plan.apply(Confirmation::Apply).unwrap_err();
    assert!(matches!(err, Error::Write { .. }));
    assert_eq!(fs::read(&config_path).unwrap(), original);
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    assert_eq!(dir_entries(&dot_cargo), ["config.toml"]);

    // Restore directory permissions and repeat the control cleanly.
    fs::set_permissions(&dot_cargo, fs::Permissions::from_mode(0o700)).unwrap();
    let retry = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(!retry.is_empty());
    retry.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "[build]\njobs = 2\n"
    );
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    assert_eq!(dir_entries(&dot_cargo), ["config.toml"]);

    let after = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(after.is_empty());
}

#[test]
fn local_config_overlapping_cargo_home_is_refused() {
    let fx = SyntheticEnv::new("cargo-home-overlap");
    let original = b"[build]\ntarget-dir = \"alt\"\n";
    let local_path = fx.write_local_config("config.toml", original);
    let dot_cargo = fx.workspace.join(".cargo");

    // Direct explicit cargo_home overlapping `<workspace>/.cargo`.
    let req_explicit = RepairRequest::new(&fx.workspace, TargetDirRepair::Remove)
        .with_environment(Vec::<(&str, &str)>::new())
        .with_cargo_home(&dot_cargo)
        .with_ancestor_stop(&fx.root);
    assert!(matches!(
        req_explicit.preview(),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&local_path).unwrap(), original);

    // Environment CARGO_HOME overlapping `<workspace>/.cargo`.
    let req_env = RepairRequest::new(&fx.workspace, TargetDirRepair::Remove)
        .with_environment([("CARGO_HOME", dot_cargo.as_os_str())])
        .with_ancestor_stop(&fx.root);
    assert!(matches!(
        req_env.preview(),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&local_path).unwrap(), original);
}

#[test]
fn revalidation_refuses_parallel_file_inherited_change_and_chmod_before_apply_and_restore() {
    let fx = SyntheticEnv::new("revalidate-apply-restore");
    let original = b"[build]\njobs = 2\ntarget-dir = \"alt\"\n";
    let config_path = fx.write_local_config("config.toml", original);
    let dot_cargo = fx.workspace.join(".cargo");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    }

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();

    // 1. Parallel `.cargo/config` created after preview refuses apply.
    let sibling = dot_cargo.join("config");
    fs::write(&sibling, b"[net]\noffline = true\n").unwrap();
    assert!(matches!(
        plan.apply(Confirmation::Apply),
        Err(Error::AmbiguousLocalConfig { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), original);
    fs::remove_file(&sibling).unwrap();

    // 2. Inherited CARGO_HOME target-dir added after preview refuses apply.
    let global_path = fx.write_global_config(b"[build]\ntarget-dir = \"global-alt\"\n");
    assert!(matches!(
        plan.apply(Confirmation::Apply),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), original);
    fs::remove_file(&global_path).unwrap();

    // 3. Mode change (chmod) after preview refuses apply without reverting chmod.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            plan.apply(Confirmation::Apply),
            Err(Error::ConcurrentModification { .. })
        ));
        assert_eq!(fs::read(&config_path).unwrap(), original);
        assert_eq!(
            fs::metadata(&config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    }

    // Apply succeeds once interfering changes are gone.
    plan.apply(Confirmation::Apply).unwrap();
    let expected_after = b"[build]\njobs = 2\n";
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);

    // 4. Parallel file, inherited change, and chmod also refuse restore_rollback.
    fs::write(&sibling, b"[net]\noffline = true\n").unwrap();
    assert!(matches!(
        plan.restore_rollback(Confirmation::Apply),
        Err(Error::AmbiguousLocalConfig { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);
    fs::remove_file(&sibling).unwrap();

    fs::write(&global_path, b"[build]\ntarget-dir = \"global-alt\"\n").unwrap();
    assert!(matches!(
        plan.restore_rollback(Confirmation::Apply),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);
    fs::remove_file(&global_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            plan.restore_rollback(Confirmation::Apply),
            Err(Error::ConcurrentModification { .. })
        ));
        assert_eq!(fs::read(&config_path).unwrap(), expected_after);
        assert_eq!(
            fs::metadata(&config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    }

    // Restore succeeds cleanly once state matches.
    assert_eq!(
        plan.restore_rollback(Confirmation::Apply).unwrap(),
        RestoreOutcome::Restored {
            path: config_path.clone()
        }
    );
    assert_eq!(fs::read(&config_path).unwrap(), original);
}

#[test]
fn set_target_dir_preserves_dotted_build_keys_without_invalid_table_header() {
    let fx = SyntheticEnv::new("dotted-build-key");
    let original = "build.jobs = 2\n[net]\noffline = true\n";
    let config_path = fx.write_local_config("config.toml", original.as_bytes());

    let plan = fx
        .request(TargetDirRepair::Set("target/custom".to_owned()))
        .preview()
        .unwrap();
    assert!(!plan.is_empty());
    plan.apply(Confirmation::Apply).unwrap();

    let updated = fs::read_to_string(&config_path).unwrap();
    assert_eq!(
        updated,
        "build.jobs = 2\nbuild.target-dir = \"target/custom\"\n[net]\noffline = true\n"
    );
    assert!(!updated.contains("[build]"));

    // Second preview confirms valid TOML and idempotency.
    let second = fx
        .request(TargetDirRepair::Set("target/custom".to_owned()))
        .preview()
        .unwrap();
    assert!(second.is_empty());
    assert!(second.diff().is_empty());

    // Combining dotted `build.*` with `[build]` fails closed.
    fs::write(
        &config_path,
        "build.jobs = 2\n[build]\ntarget-dir = \"a\"\n",
    )
    .unwrap();
    assert!(matches!(
        fx.request(TargetDirRepair::Remove).preview(),
        Err(Error::AmbiguousLocalConfig { .. })
    ));
}

#[test]
fn diff_preview_and_debug_redact_adjacent_values_and_environment() {
    let fx = SyntheticEnv::new("redact-debug-diff");
    let original = concat!(
        "[env]\n",
        "SYNTH_TOKEN_BEFORE = \"fictional-secret-before\"\n",
        "[build]\n",
        "target-dir = \"alt-target\"\n",
        "[registries.synth]\n",
        "token = \"fictional-secret-after\"\n",
    );
    let config_path = fx.write_local_config("config.toml", original.as_bytes());

    let req = RepairRequest::new(&fx.workspace, TargetDirRepair::Remove)
        .with_environment([("SYNTH_ENV_SECRET", "fictional-env-value")])
        .with_cargo_home(&fx.cargo_home)
        .with_ancestor_stop(&fx.root);

    let req_debug = format!("{req:?}");
    assert!(!req_debug.contains("fictional-env-value"));
    assert!(!req_debug.contains("SYNTH_ENV_SECRET"));

    let plan = req.preview().unwrap();
    let diff_text = plan.diff().to_string();
    let diff_debug = format!("{:?}", plan.diff());
    let plan_debug = format!("{plan:?}");
    let mut preview_buf = Vec::new();
    plan.write_preview(&mut preview_buf).unwrap();
    let preview_text = String::from_utf8(preview_buf).unwrap();

    for rendered in [&diff_text, &diff_debug, &plan_debug, &preview_text] {
        assert!(!rendered.contains("fictional-secret-before"));
        assert!(!rendered.contains("fictional-secret-after"));
        assert!(!rendered.contains("fictional-env-value"));
        assert!(!rendered.contains("SYNTH_ENV_SECRET"));
    }
    assert!(preview_text.contains("-target-dir = \"alt-target\""));

    let outcome = plan.apply(Confirmation::Apply).unwrap();
    let outcome_debug = format!("{outcome:?}");
    assert!(!outcome_debug.contains("fictional-secret-before"));
    assert!(!outcome_debug.contains("fictional-secret-after"));

    // Unrelated adjacent values are preserved intact on disk.
    let on_disk = fs::read_to_string(&config_path).unwrap();
    assert!(on_disk.contains("SYNTH_TOKEN_BEFORE = \"fictional-secret-before\""));
    assert!(on_disk.contains("token = \"fictional-secret-after\""));
}

#[cfg(unix)]
#[test]
fn global_config_aliasing_local_file_without_target_dir_is_refused() {
    use std::os::unix::fs::symlink;

    let fx = SyntheticEnv::new("global-alias");
    let original = b"[build]\njobs = 2\n";
    let local_path = fx.write_local_config("config.toml", original);
    let global_path = fx.cargo_home.join("config.toml");

    // 1. Symlink from CARGO_HOME/config.toml to local config (no target-dir present).
    symlink(&local_path, &global_path).unwrap();
    assert!(matches!(
        fx.request(TargetDirRepair::Set("target/custom".to_owned()))
            .preview(),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&local_path).unwrap(), original);
    fs::remove_file(&global_path).unwrap();

    // 2. Hardlink from CARGO_HOME/config.toml to local config (no target-dir present).
    fs::hard_link(&local_path, &global_path).unwrap();
    assert!(matches!(
        fx.request(TargetDirRepair::Set("target/custom".to_owned()))
            .preview(),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&local_path).unwrap(), original);
}

#[test]
fn dynamic_env_rereads_cargo_home_and_target_dir_before_apply_and_restore() {
    use std::ffi::OsString;
    use std::sync::{Arc, Mutex};

    let fx = SyntheticEnv::new("dynamic-env");
    let original = b"[build]\njobs = 2\ntarget-dir = \"alt\"\n";
    let config_path = fx.write_local_config("config.toml", original);
    let conflict_home = fx.root.join("conflict-cargo-home");
    fs::create_dir_all(&conflict_home).unwrap();
    fs::write(
        conflict_home.join("config.toml"),
        b"[build]\ntarget-dir = \"global-alt\"\n",
    )
    .unwrap();

    let clean_env = vec![(
        OsString::from("CARGO_HOME"),
        fx.cargo_home.as_os_str().to_os_string(),
    )];
    let shared = Arc::new(Mutex::new((clean_env.clone(), None::<PathBuf>)));

    let plan = RepairRequest::new(&fx.workspace, TargetDirRepair::Remove)
        .with_dynamic_environment(Arc::clone(&shared))
        .with_ancestor_stop(&fx.root)
        .preview()
        .unwrap();

    // Adding CARGO_TARGET_DIR dynamically refuses apply.
    {
        let mut guard = shared.lock().unwrap();
        guard.0.push((
            OsString::from("CARGO_TARGET_DIR"),
            OsString::from("env-override"),
        ));
    }
    assert!(matches!(
        plan.apply(Confirmation::Apply),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), original);

    // Switching CARGO_HOME dynamically to overlap local `.cargo` refuses apply.
    {
        let mut guard = shared.lock().unwrap();
        guard.0 = vec![(
            OsString::from("CARGO_HOME"),
            fx.workspace.join(".cargo").as_os_str().to_os_string(),
        )];
    }
    assert!(matches!(
        plan.apply(Confirmation::Apply),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), original);

    // Restoring clean dynamic env allows apply to succeed.
    shared.lock().unwrap().0 = clean_env.clone();
    plan.apply(Confirmation::Apply).unwrap();
    let expected_after = b"[build]\njobs = 2\n";
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);

    // Adding CARGO_TARGET_DIR dynamically refuses restore_rollback.
    {
        let mut guard = shared.lock().unwrap();
        guard.0.push((
            OsString::from("CARGO_TARGET_DIR"),
            OsString::from("env-override"),
        ));
    }
    assert!(matches!(
        plan.restore_rollback(Confirmation::Apply),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);

    // Switching CARGO_HOME dynamically to conflicting global config refuses restore_rollback.
    {
        let mut guard = shared.lock().unwrap();
        guard.0 = vec![(
            OsString::from("CARGO_HOME"),
            conflict_home.as_os_str().to_os_string(),
        )];
    }
    assert!(matches!(
        plan.restore_rollback(Confirmation::Apply),
        Err(Error::AmbiguousInherited { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);

    // Restoring clean dynamic env allows restore_rollback to succeed.
    shared.lock().unwrap().0 = clean_env;
    assert_eq!(
        plan.restore_rollback(Confirmation::Apply).unwrap(),
        RestoreOutcome::Restored {
            path: config_path.clone()
        }
    );
    assert_eq!(fs::read(&config_path).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn restore_rollback_checks_unix_file_identity_after_apply() {
    use std::os::unix::fs::PermissionsExt;

    let fx = SyntheticEnv::new("restore-inode");
    let original = b"[build]\njobs = 2\ntarget-dir = \"alt\"\n";
    let config_path = fx.write_local_config("config.toml", original);
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    plan.apply(Confirmation::Apply).unwrap();
    let expected_after = fs::read(&config_path).unwrap();

    // Replace with a distinct inode carrying the exact same bytes and permissions.
    let replacement = fx.workspace.join(".cargo/replacement.tmp");
    fs::write(&replacement, &expected_after).unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o640)).unwrap();
    fs::rename(&replacement, &config_path).unwrap();

    assert!(matches!(
        plan.restore_rollback(Confirmation::Apply),
        Err(Error::ConcurrentModification { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), expected_after);
}

#[test]
fn diff_preview_and_debug_redact_same_line_comments_and_inline_siblings() {
    let fx = SyntheticEnv::new("redact-same-line");

    // 1. Same-line comment on `target-dir = "..."`.
    let commented = "[build]\ntarget-dir = \"alt-target\" # fictional-inline-comment\n";
    let config_path = fx.write_local_config("config.toml", commented.as_bytes());

    let set_plan = fx
        .request(TargetDirRepair::Set("target/clean".to_owned()))
        .preview()
        .unwrap();
    let mut preview_buf = Vec::new();
    set_plan.write_preview(&mut preview_buf).unwrap();
    let preview_text = String::from_utf8(preview_buf).unwrap();
    for rendered in [
        set_plan.diff().to_string(),
        format!("{:?}", set_plan.diff()),
        format!("{set_plan:?}"),
        preview_text,
    ] {
        assert!(!rendered.contains("fictional-inline-comment"));
    }
    set_plan.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "[build]\ntarget-dir = \"target/clean\" # fictional-inline-comment\n"
    );

    // 2. Inline table sibling fields and same-line comment.
    let inline = "build = { rustc-wrapper = \"fictional-sibling-wrapper\", target-dir = \"alt-target\", jobs = 4 } # fictional-table-comment\n";
    fs::write(&config_path, inline).unwrap();

    let remove_plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    let mut preview_buf2 = Vec::new();
    remove_plan.write_preview(&mut preview_buf2).unwrap();
    let preview_text2 = String::from_utf8(preview_buf2).unwrap();
    for rendered in [
        remove_plan.diff().to_string(),
        format!("{:?}", remove_plan.diff()),
        format!("{remove_plan:?}"),
        preview_text2,
    ] {
        assert!(!rendered.contains("fictional-sibling-wrapper"));
        assert!(!rendered.contains("jobs = 4"));
        assert!(!rendered.contains("fictional-table-comment"));
    }

    remove_plan.apply(Confirmation::Apply).unwrap();
    let on_disk = fs::read_to_string(&config_path).unwrap();
    assert_eq!(
        on_disk,
        "build = { rustc-wrapper = \"fictional-sibling-wrapper\", jobs = 4 } # fictional-table-comment\n"
    );
}

#[test]
fn set_on_inline_table_with_trailing_comma_reuses_separator_and_is_reversible() {
    let fx = SyntheticEnv::new("inline-trailing-comma");
    let original = "build = { jobs = 2, }\n[net]\noffline = true\n";
    let config_path = fx.write_local_config("config.toml", original.as_bytes());

    let plan = fx
        .request(TargetDirRepair::Set("target/custom".to_owned()))
        .preview()
        .unwrap();
    assert!(!plan.is_empty());
    plan.apply(Confirmation::Apply).unwrap();

    let updated = fs::read_to_string(&config_path).unwrap();
    assert_eq!(
        updated,
        "build = { jobs = 2, target-dir = \"target/custom\", }\n[net]\noffline = true\n"
    );
    assert!(!updated.contains(",,"));

    // Idempotent on second preview.
    let second = fx
        .request(TargetDirRepair::Set("target/custom".to_owned()))
        .preview()
        .unwrap();
    assert!(second.is_empty());
    assert!(second.diff().is_empty());

    // Reversible byte-for-byte via rollback.
    plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());

    // Malformed double-comma inline table fails closed before writing.
    let malformed = b"build = { jobs = 2, , }\n";
    fs::write(&config_path, malformed).unwrap();
    assert!(matches!(
        fx.request(TargetDirRepair::Set("target/custom".to_owned()))
            .preview(),
        Err(Error::AmbiguousLocalConfig { .. })
    ));
    assert_eq!(fs::read(&config_path).unwrap(), malformed);
}

#[test]
fn remove_preserves_bom_and_end_of_line_comment_for_dotted_and_isolated_inline_without_preview_leak()
 {
    // 1. BOM + dotted key + end-of-line comment on line 1 (LF).
    {
        let fx = SyntheticEnv::new("bom-dotted-comment");
        let original = "\u{feff}build.target-dir = \"alt-target\" # fictional-dotted-note\n[net]\noffline = true\n";
        let config_path = fx.write_local_config("config.toml", original.as_bytes());

        let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
        let mut preview_buf = Vec::new();
        plan.write_preview(&mut preview_buf).unwrap();
        let preview_text = String::from_utf8(preview_buf).unwrap();
        for rendered in [
            plan.diff().to_string(),
            format!("{:?}", plan.diff()),
            format!("{plan:?}"),
            preview_text,
        ] {
            assert!(!rendered.contains("fictional-dotted-note"));
        }

        plan.apply(Confirmation::Apply).unwrap();
        let expected_after = "\u{feff}# fictional-dotted-note\n[net]\noffline = true\n";
        assert_eq!(fs::read(&config_path).unwrap(), expected_after.as_bytes());

        // Idempotent second preview.
        let second = fx.request(TargetDirRepair::Remove).preview().unwrap();
        assert!(second.is_empty());
        assert!(second.diff().is_empty());

        // Byte-for-byte rollback.
        plan.restore_rollback(Confirmation::Apply).unwrap();
        assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
    }

    // 2. BOM + isolated inline table + end-of-line comment on line 1 (CRLF).
    {
        let fx = SyntheticEnv::new("bom-inline-comment");
        let original = "\u{feff}build = { target-dir = \"alt-target\" } # fictional-inline-note\r\n[net]\r\noffline = true\r\n";
        let config_path = fx.write_local_config("config.toml", original.as_bytes());

        let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
        let mut preview_buf = Vec::new();
        plan.write_preview(&mut preview_buf).unwrap();
        let preview_text = String::from_utf8(preview_buf).unwrap();
        for rendered in [
            plan.diff().to_string(),
            format!("{:?}", plan.diff()),
            format!("{plan:?}"),
            preview_text,
        ] {
            assert!(!rendered.contains("fictional-inline-note"));
        }

        plan.apply(Confirmation::Apply).unwrap();
        let expected_after = "\u{feff}# fictional-inline-note\r\n[net]\r\noffline = true\r\n";
        assert_eq!(fs::read(&config_path).unwrap(), expected_after.as_bytes());

        // Idempotent second preview.
        let second = fx.request(TargetDirRepair::Remove).preview().unwrap();
        assert!(second.is_empty());
        assert!(second.diff().is_empty());

        // Byte-for-byte rollback.
        plan.restore_rollback(Confirmation::Apply).unwrap();
        assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
    }
}

#[test]
fn inline_table_with_unseparated_sibling_assignment_is_refused_without_modifying_bytes_or_leaking()
{
    let malformed_cases: &[(&str, &[u8])] = &[
        (
            "extra-target-dir-assignment",
            b"build = { jobs = 2 target-dir = \"old\" }\n[net]\noffline = true\n",
        ),
        (
            "extra-sibling-after-secret-string",
            b"build = { rustc-wrapper = \"fictional-p1-secret\" jobs = 2, target-dir = \"old\" }\n",
        ),
        (
            "extra-assignment-after-array-sibling",
            b"build = { rustflags = [\"-C\"] target-dir = \"old\" }\n",
        ),
        (
            "extra-assignment-after-nested-inline-table",
            b"build = { env = { A = \"1\" } target-dir = \"old\" }\n",
        ),
        (
            "extra-assignment-without-target-dir",
            b"build = { jobs = 2 incremental = true }\n",
        ),
        (
            "extra-assignment-outside-closing-brace",
            b"build = { jobs = 2 } target-dir = { sub = \"old\" }\n",
        ),
    ];

    for (label, malformed) in malformed_cases {
        for action in [
            TargetDirRepair::Set("target/new".to_owned()),
            TargetDirRepair::Remove,
        ] {
            let fx = SyntheticEnv::new(label);
            let config_path = fx.write_local_config("config.toml", malformed);
            let global_bytes = b"[net]\noffline = true\n";
            let global_path = fx.write_global_config(global_bytes);
            let original_perms = fs::metadata(&config_path).unwrap().permissions();

            let err = fx.request(action).preview().unwrap_err();
            assert!(
                matches!(err, Error::AmbiguousLocalConfig { .. }),
                "expected AmbiguousLocalConfig for {label}, got {err:?}"
            );
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("fictional-p1-secret"));
                assert!(!rendered.contains("\"old\""));
            }
            assert_eq!(fs::read(&config_path).unwrap(), *malformed);
            assert_eq!(
                fs::metadata(&config_path).unwrap().permissions(),
                original_perms
            );
            assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
            assert_eq!(fs::read(&global_path).unwrap(), global_bytes);
        }
    }

    // Valid comma-separated sibling fields remain editable, redacted, idempotent, and reversible.
    let fx = SyntheticEnv::new("valid-sibling-scalars-and-arrays");
    let original = concat!(
        "build = { jobs = 2, incremental = true, rustflags = [\"-C\", \"opt-level=2\"], rustc-wrapper = \"fictional-valid-wrapper#v1\" }\n",
        "[net]\n",
        "offline = true\n",
    );
    let config_path = fx.write_local_config("config.toml", original.as_bytes());

    let plan = fx
        .request(TargetDirRepair::Set("target/new".to_owned()))
        .preview()
        .unwrap();
    let mut preview_buf = Vec::new();
    plan.write_preview(&mut preview_buf).unwrap();
    let preview_text = String::from_utf8(preview_buf).unwrap();
    for rendered in [
        plan.diff().to_string(),
        format!("{:?}", plan.diff()),
        format!("{plan:?}"),
        preview_text,
    ] {
        assert!(!rendered.contains("fictional-valid-wrapper#v1"));
        assert!(!rendered.contains("opt-level=2"));
    }

    plan.apply(Confirmation::Apply).unwrap();
    let expected_after = concat!(
        "build = { jobs = 2, incremental = true, rustflags = [\"-C\", \"opt-level=2\"], rustc-wrapper = \"fictional-valid-wrapper#v1\", target-dir = \"target/new\" }\n",
        "[net]\n",
        "offline = true\n",
    );
    assert_eq!(fs::read(&config_path).unwrap(), expected_after.as_bytes());

    let second = fx
        .request(TargetDirRepair::Set("target/new".to_owned()))
        .preview()
        .unwrap();
    assert!(second.is_empty());
    assert_eq!(
        second.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Unchanged
    );

    plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
}

#[test]
fn multiline_or_internally_commented_inline_build_table_is_refused_before_remove_and_set_without_modifying_bytes()
 {
    let refused_cases: &[(&str, &[u8])] = &[
        (
            "internal-comment-multi-field",
            b"build = {\n    jobs = 2, # fictional-internal-note\n    target-dir = \"old\"\n}\n",
        ),
        (
            "internal-comment-only-field-leading",
            b"build = {\n    # fictional-internal-note\n    target-dir = \"old\"\n}\n",
        ),
        (
            "internal-comment-only-field-trailing",
            b"build = { target-dir = \"old\" # fictional-internal-note\n}\n",
        ),
        (
            "multiline-no-comment-multi-field",
            b"build = {\n    jobs = 2,\n    target-dir = \"old\"\n}\n",
        ),
        (
            "multiline-no-comment-only-field",
            b"build = {\n    target-dir = \"old\"\n}\n",
        ),
        (
            "multiline-commented-without-target-dir",
            b"build = {\n    # fictional-internal-note\n    jobs = 2\n}\n",
        ),
    ];

    for (label, original) in refused_cases {
        for action in [
            TargetDirRepair::Remove,
            TargetDirRepair::Set("target/new".to_owned()),
            TargetDirRepair::Set("old".to_owned()),
        ] {
            let fx = SyntheticEnv::new(label);
            let config_path = fx.write_local_config("config.toml", original);
            let global_bytes = b"[net]\noffline = true\n";
            let global_path = fx.write_global_config(global_bytes);
            let original_perms = fs::metadata(&config_path).unwrap().permissions();

            let err = fx.request(action).preview().unwrap_err();
            assert!(
                matches!(err, Error::AmbiguousLocalConfig { .. }),
                "expected AmbiguousLocalConfig for {label}, got {err:?}"
            );
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("fictional-internal-note"));
                assert!(!rendered.contains("\"old\""));
            }
            assert_eq!(fs::read(&config_path).unwrap(), *original);
            assert_eq!(
                fs::metadata(&config_path).unwrap().permissions(),
                original_perms
            );
            assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
            assert_eq!(fs::read(&global_path).unwrap(), global_bytes);
        }
    }

    // Single-line inline table with `#` inside a quoted sibling string and an outer EOL comment
    // still removes cleanly, redacts both, is idempotent, and rolls back byte-for-byte.
    let fx = SyntheticEnv::new("single-line-hash-in-string-and-outer-comment");
    let original = "build = { rustc-wrapper = \"fictional-wrapper#tag\", target-dir = \"old\" } # fictional-outer-note\n";
    let config_path = fx.write_local_config("config.toml", original.as_bytes());

    let plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    let mut preview_buf = Vec::new();
    plan.write_preview(&mut preview_buf).unwrap();
    let preview_text = String::from_utf8(preview_buf).unwrap();
    for rendered in [
        plan.diff().to_string(),
        format!("{:?}", plan.diff()),
        format!("{plan:?}"),
        preview_text,
    ] {
        assert!(!rendered.contains("fictional-wrapper#tag"));
        assert!(!rendered.contains("fictional-outer-note"));
    }

    plan.apply(Confirmation::Apply).unwrap();
    let expected_after =
        "build = { rustc-wrapper = \"fictional-wrapper#tag\" } # fictional-outer-note\n";
    assert_eq!(fs::read(&config_path).unwrap(), expected_after.as_bytes());

    let second = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(second.is_empty());
    assert_eq!(
        second.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Unchanged
    );

    plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
}

fn nested_arrays(levels: usize, leaf: &str) -> String {
    let mut out = String::with_capacity(levels * 2 + leaf.len());
    for _ in 0..levels {
        out.push('[');
    }
    out.push_str(leaf);
    for _ in 0..levels {
        out.push(']');
    }
    out
}

fn nested_inline_tables(levels: usize, leaf: &str) -> String {
    let mut out = String::with_capacity(levels * 10 + leaf.len());
    for _ in 0..levels {
        out.push_str("{ k = ");
    }
    out.push_str(leaf);
    for _ in 0..levels {
        out.push_str(" }");
    }
    out
}

#[test]
fn non_ascii_invalid_bare_scalars_refuse_without_panic_modifying_bytes_or_leaking() {
    let invalid_cases: &[(&str, &str)] = &[
        ("utf8-5char-6byte-bare", "build = { jobs = abcdé }\n"),
        (
            "utf8-5char-with-target-dir",
            "build = { jobs = abcdé, target-dir = \"fictional-p1-target\" }\n",
        ),
        (
            "utf8-8byte-mid-char-at-5",
            "build = { jobs = 12:3é56, target-dir = \"fictional-p1-target\" }\n",
        ),
        (
            "utf8-mid-char-at-8",
            "build = { jobs = 12:34:5é, target-dir = \"fictional-p1-target\" }\n",
        ),
        (
            "utf8-mid-char-at-10",
            "build = { jobs = 2027-01-0éT00:00, target-dir = \"fictional-p1-target\" }\n",
        ),
        (
            "utf8-19byte-fractional-mid-char-at-10",
            "build = { jobs = 2027-01-0éT00:00:0.5, target-dir = \"fictional-p1-target\" }\n",
        ),
        (
            "utf8-dotted-bare-rhs",
            "build = { jobs = 1.abcdé, target-dir = \"fictional-p1-target\" }\n",
        ),
        (
            "utf8-section-statement",
            "[build]\njobs = abcdé\ntarget-dir = \"fictional-p1-target\"\n",
        ),
    ];

    for (label, content) in invalid_cases {
        for action in [
            TargetDirRepair::Remove,
            TargetDirRepair::Set("target/new".to_owned()),
        ] {
            let fx = SyntheticEnv::new(label);
            let config_path = fx.write_local_config("config.toml", content.as_bytes());
            let global_bytes = b"[net]\noffline = true\n";
            let global_path = fx.write_global_config(global_bytes);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
            }
            let original_perms = fs::metadata(&config_path).unwrap().permissions();

            let err = fx.request(action).preview().unwrap_err();
            assert!(
                matches!(err, Error::AmbiguousLocalConfig { .. }),
                "expected AmbiguousLocalConfig for {label}, got {err:?}"
            );
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("abcdé"));
                assert!(!rendered.contains("12:3é56"));
                assert!(!rendered.contains("12:34:5é"));
                assert!(!rendered.contains("2027-01-0é"));
                assert!(!rendered.contains("fictional-p1-target"));
            }
            assert_eq!(fs::read(&config_path).unwrap(), content.as_bytes());
            assert_eq!(
                fs::metadata(&config_path).unwrap().permissions(),
                original_perms
            );
            assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
            assert_eq!(fs::read(&global_path).unwrap(), global_bytes);
        }
    }

    // Valid control: quoted UTF-8 non-ASCII strings and valid ASCII datetime/number siblings
    // succeed in Set and Remove with preserved permissions, redaction, idempotency, and rollback.
    let fx = SyntheticEnv::new("valid-utf8-quoted-and-ascii-scalars");
    let original = "build = { jobs = 2, rustc-wrapper = \"fictional-utf8-café\", stamp = 2027-01-02T05:30:00Z, target-dir = \"old-café\" }\n";
    let config_path = fx.write_local_config("config.toml", original.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let original_perms = fs::metadata(&config_path).unwrap().permissions();

    let set_plan = fx
        .request(TargetDirRepair::Set("target/novo-café".to_owned()))
        .preview()
        .unwrap();
    let mut set_preview_buf = Vec::new();
    set_plan.write_preview(&mut set_preview_buf).unwrap();
    for rendered in [
        set_plan.diff().to_string(),
        format!("{:?}", set_plan.diff()),
        format!("{set_plan:?}"),
        String::from_utf8(set_preview_buf).unwrap(),
    ] {
        assert!(!rendered.contains("fictional-utf8-café"));
        assert!(!rendered.contains("2027-01-02T05:30:00Z"));
    }
    set_plan.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "build = { jobs = 2, rustc-wrapper = \"fictional-utf8-café\", stamp = 2027-01-02T05:30:00Z, target-dir = \"target/novo-café\" }\n"
    );
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    assert!(
        fx.request(TargetDirRepair::Set("target/novo-café".to_owned()))
            .preview()
            .unwrap()
            .is_empty()
    );
    set_plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );

    let remove_plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    remove_plan.apply(Confirmation::Apply).unwrap();
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "build = { jobs = 2, rustc-wrapper = \"fictional-utf8-café\", stamp = 2027-01-02T05:30:00Z }\n"
    );
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    assert!(
        fx.request(TargetDirRepair::Remove)
            .preview()
            .unwrap()
            .is_empty()
    );
    remove_plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), original.as_bytes());
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
}

#[test]
fn nested_arrays_and_inline_tables_enforce_depth_limit_in_remove_and_set_with_valid_boundary_control()
 {
    // Inside `build = { ... }` (depth 1), `MAX_NESTING_DEPTH` nested containers reach
    // total depth `MAX_NESTING_DEPTH + 1` and must fail closed without stack overflow.
    let over_limit_cases: Vec<(&str, String)> = vec![
        (
            "over-limit-inline-arrays",
            format!(
                "build = {{ extra = {}, target-dir = \"fictional-old-dir\" }}\n",
                nested_arrays(MAX_NESTING_DEPTH, "\"fictional-depth-secret\"")
            ),
        ),
        (
            "over-limit-inline-tables",
            format!(
                "build = {{ extra = {}, target-dir = \"fictional-old-dir\" }}\n",
                nested_inline_tables(MAX_NESTING_DEPTH, "\"fictional-depth-secret\"")
            ),
        ),
        (
            "over-limit-top-level-array",
            format!(
                "[env]\nDEEP = {}\n[build]\ntarget-dir = \"fictional-old-dir\"\n",
                nested_arrays(MAX_NESTING_DEPTH + 1, "\"fictional-depth-secret\"")
            ),
        ),
        (
            "over-limit-top-level-inline-table",
            format!(
                "[env]\nDEEP = {}\n[build]\ntarget-dir = \"fictional-old-dir\"\n",
                nested_inline_tables(MAX_NESTING_DEPTH + 1, "\"fictional-depth-secret\"")
            ),
        ),
        (
            "pathological-2048-deep-arrays",
            format!(
                "build = {{ extra = {}, target-dir = \"fictional-old-dir\" }}\n",
                nested_arrays(2048, "\"fictional-depth-secret\"")
            ),
        ),
        (
            "pathological-2048-deep-tables",
            format!(
                "[env]\nDEEP = {}\n[build]\ntarget-dir = \"fictional-old-dir\"\n",
                nested_inline_tables(2048, "\"fictional-depth-secret\"")
            ),
        ),
    ];

    for (label, content) in &over_limit_cases {
        for action in [
            TargetDirRepair::Remove,
            TargetDirRepair::Set("target/new".to_owned()),
        ] {
            let fx = SyntheticEnv::new(label);
            let config_path = fx.write_local_config("config.toml", content.as_bytes());
            let global_bytes = b"[net]\noffline = true\n";
            let global_path = fx.write_global_config(global_bytes);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
            }
            let original_perms = fs::metadata(&config_path).unwrap().permissions();

            let err = fx.request(action).preview().unwrap_err();
            assert!(
                matches!(err, Error::AmbiguousLocalConfig { .. }),
                "expected AmbiguousLocalConfig for {label}, got {err:?}"
            );
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("fictional-depth-secret"));
                assert!(!rendered.contains("fictional-old-dir"));
            }
            assert_eq!(fs::read(&config_path).unwrap(), content.as_bytes());
            assert_eq!(
                fs::metadata(&config_path).unwrap().permissions(),
                original_perms
            );
            assert_eq!(dir_entries(&fx.workspace.join(".cargo")), ["config.toml"]);
            assert_eq!(fs::read(&global_path).unwrap(), global_bytes);
        }
    }

    // Valid exact-boundary control: total depth == MAX_NESTING_DEPTH (`build = { ... }` at depth 1
    // plus `MAX_NESTING_DEPTH - 1` nested containers, and `[env]` with `MAX_NESTING_DEPTH` nested
    // inline tables) succeeds in both Set and Remove with redaction, permissions, and rollback.
    let inner_at_limit = nested_arrays(MAX_NESTING_DEPTH - 1, "\"fictional-boundary-secret\"");
    let env_at_limit = nested_inline_tables(MAX_NESTING_DEPTH, "\"fictional-boundary-secret\"");
    let boundary_doc = format!(
        "build = {{ extra = {inner_at_limit}, target-dir = \"old-dir\" }}\n[env]\nBOUNDARY = {env_at_limit}\n"
    );

    let fx = SyntheticEnv::new("valid-exact-max-nesting-depth");
    let config_path = fx.write_local_config("config.toml", boundary_doc.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let original_perms = fs::metadata(&config_path).unwrap().permissions();

    // 1. Set at exact MAX_NESTING_DEPTH boundary.
    let set_plan = fx
        .request(TargetDirRepair::Set("target/new-dir".to_owned()))
        .preview()
        .unwrap();
    let mut set_preview = Vec::new();
    set_plan.write_preview(&mut set_preview).unwrap();
    for rendered in [
        set_plan.diff().to_string(),
        format!("{:?}", set_plan.diff()),
        format!("{set_plan:?}"),
        String::from_utf8(set_preview).unwrap(),
    ] {
        assert!(!rendered.contains("fictional-boundary-secret"));
    }
    set_plan.apply(Confirmation::Apply).unwrap();
    let expected_set = format!(
        "build = {{ extra = {inner_at_limit}, target-dir = \"target/new-dir\" }}\n[env]\nBOUNDARY = {env_at_limit}\n"
    );
    assert_eq!(fs::read_to_string(&config_path).unwrap(), expected_set);
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    let set_second = fx
        .request(TargetDirRepair::Set("target/new-dir".to_owned()))
        .preview()
        .unwrap();
    assert!(set_second.is_empty());
    assert_eq!(
        set_second.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Unchanged
    );
    set_plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), boundary_doc.as_bytes());
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );

    // 2. Remove at exact MAX_NESTING_DEPTH boundary.
    let remove_plan = fx.request(TargetDirRepair::Remove).preview().unwrap();
    let mut remove_preview = Vec::new();
    remove_plan.write_preview(&mut remove_preview).unwrap();
    for rendered in [
        remove_plan.diff().to_string(),
        format!("{:?}", remove_plan.diff()),
        format!("{remove_plan:?}"),
        String::from_utf8(remove_preview).unwrap(),
    ] {
        assert!(!rendered.contains("fictional-boundary-secret"));
    }
    remove_plan.apply(Confirmation::Apply).unwrap();
    let expected_removed =
        format!("build = {{ extra = {inner_at_limit} }}\n[env]\nBOUNDARY = {env_at_limit}\n");
    assert_eq!(fs::read_to_string(&config_path).unwrap(), expected_removed);
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
    let remove_second = fx.request(TargetDirRepair::Remove).preview().unwrap();
    assert!(remove_second.is_empty());
    assert_eq!(
        remove_second.apply(Confirmation::Apply).unwrap(),
        ApplyOutcome::Unchanged
    );
    remove_plan.restore_rollback(Confirmation::Apply).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), boundary_doc.as_bytes());
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions(),
        original_perms
    );
}
