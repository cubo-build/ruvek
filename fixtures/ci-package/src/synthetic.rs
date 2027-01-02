//! Deterministic offline vendored synthetic Cargo workspace generator for
//! package inventory completeness experiments.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::inventory::{
    InventoryBundlePaths, ProvenanceStatus, generate_inventories, write_bundle,
};
use crate::metadata::{ResolveOptions, resolve_workspace};

pub const HOST_DARWIN_TARGET: &str = "aarch64-apple-darwin";
pub const LINUX_X86_TARGET: &str = "x86_64-unknown-linux-gnu";
pub const DEFAULT_REVISION: &str = "rev-0001-synthetic";

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub struct TempDirGuard {
    pub root: PathBuf,
}

impl TempDirGuard {
    pub fn new(prefix: &str) -> io::Result<Self> {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    /// Creates an exclusive directory under `base` using atomic `fs::create_dir`,
    /// retrying with another name on collision and never removing any pre-existing directory.
    pub fn new_in(base: &Path, prefix: &str) -> io::Result<Self> {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self::allocate_exclusive_in(base, prefix, pid, nanos, || {
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        })
    }

    /// Deterministic entry point into the exact same exclusive allocator used by
    /// `TempDirGuard::new_in`, allowing collision-avoidance tests to exercise the real
    /// naming and retry logic without duplicating it.
    pub fn new_in_with_seed(
        base: &Path,
        prefix: &str,
        pid: u32,
        nanos: u128,
        start_id: u64,
    ) -> io::Result<Self> {
        let mut next = start_id;
        Self::allocate_exclusive_in(base, prefix, pid, nanos, || {
            let current = next;
            next = next.wrapping_add(1);
            current
        })
    }

    fn allocate_exclusive_in(
        base: &Path,
        prefix: &str,
        pid: u32,
        nanos: u128,
        mut next_id: impl FnMut() -> u64,
    ) -> io::Result<Self> {
        for attempt in 0..1024u64 {
            let id = next_id();
            let candidate = if attempt == 0 {
                base.join(format!("ruvek-ci-pkg-{prefix}-{pid}-{nanos}-{id}"))
            } else {
                base.join(format!(
                    "ruvek-ci-pkg-{prefix}-{pid}-{nanos}-{id}-r{attempt}"
                ))
            };
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { root: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("unable to allocate exclusive temp dir for prefix `{prefix}`"),
        ))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub struct SyntheticPackage {
    pub _guard: TempDirGuard,
    pub workspace_root: PathBuf,
    pub cargo_home: PathBuf,
    pub inventory_dir: PathBuf,
}

impl SyntheticPackage {
    /// Creates a completely offline synthetic Cargo package with:
    /// - `mid-lib 0.1.0` (MIT) -> transitive `leaf-core 0.2.0` (Apache-2.0 + `NOTICE`)
    /// - optional feature `extra-tls` -> `tls-addon 0.3.0` (Apache-2.0 OR MIT)
    /// - target-specific `mac-bridge 0.1.0` (macos) and `linux-bridge 0.1.0` (linux)
    /// - build-dependency `codegen-helper 0.1.0` (MIT)
    /// - dev-dependency `test-harness 0.1.0` (BSD-3-Clause) -> transitive `dev-leaf 0.1.0` (MIT)
    pub fn create(prefix: &str, include_external_path_dep: bool) -> io::Result<Self> {
        let guard = TempDirGuard::new(prefix)?;
        let workspace_root = guard.root.join("pkg-app");
        let cargo_home = guard.root.join("cargo-home");
        let vendor_dir = workspace_root.join("vendor");
        let inventory_dir = guard.root.join("inventories");

        fs::create_dir_all(workspace_root.join(".cargo"))?;
        fs::create_dir_all(workspace_root.join("src"))?;
        fs::create_dir_all(&cargo_home)?;
        fs::create_dir_all(&vendor_dir)?;
        fs::create_dir_all(&inventory_dir)?;

        write_vendored_crate(
            &vendor_dir,
            "leaf-core",
            "0.2.0",
            "Apache-2.0",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "",
            &[
                (
                    "LICENSE-APACHE",
                    "Apache License, Version 2.0 (synthetic fixture)\n",
                ),
                (
                    "NOTICE",
                    "leaf-core 0.2.0\nCopyright (c) Synthetic Contributors\nRequired attribution notice.\n",
                ),
            ],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "mid-lib",
            "0.1.0",
            "MIT",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "leaf-core = \"=0.2.0\"\n",
            &[("LICENSE-MIT", "MIT License (synthetic fixture mid-lib)\n")],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "tls-addon",
            "0.3.0",
            "Apache-2.0 OR MIT",
            "3333333333333333333333333333333333333333333333333333333333333333",
            "",
            &[
                ("LICENSE-MIT", "MIT License (synthetic fixture tls-addon)\n"),
                (
                    "LICENSE-APACHE",
                    "Apache License 2.0 (synthetic fixture tls-addon)\n",
                ),
            ],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "mac-bridge",
            "0.1.0",
            "MIT",
            "4444444444444444444444444444444444444444444444444444444444444444",
            "",
            &[(
                "LICENSE-MIT",
                "MIT License (synthetic fixture mac-bridge)\n",
            )],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "linux-bridge",
            "0.1.0",
            "Apache-2.0",
            "5555555555555555555555555555555555555555555555555555555555555555",
            "",
            &[(
                "LICENSE-APACHE",
                "Apache License 2.0 (synthetic fixture linux-bridge)\n",
            )],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "codegen-helper",
            "0.1.0",
            "MIT",
            "6666666666666666666666666666666666666666666666666666666666666666",
            "",
            &[(
                "LICENSE-MIT",
                "MIT License (synthetic fixture codegen-helper)\n",
            )],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "dev-leaf",
            "0.1.0",
            "MIT",
            "7777777777777777777777777777777777777777777777777777777777777777",
            "",
            &[("LICENSE-MIT", "MIT License (synthetic fixture dev-leaf)\n")],
        )?;
        write_vendored_crate(
            &vendor_dir,
            "test-harness",
            "0.1.0",
            "BSD-3-Clause",
            "8888888888888888888888888888888888888888888888888888888888888888",
            "dev-leaf = \"=0.1.0\"\n",
            &[(
                "LICENSE-BSD",
                "BSD-3-Clause License (synthetic fixture test-harness)\n",
            )],
        )?;

        let mut extra_dep_line = String::new();
        if include_external_path_dep {
            let ext_dir = guard.root.join("external-path-dep");
            fs::create_dir_all(ext_dir.join("src"))?;
            fs::write(
                ext_dir.join("Cargo.toml"),
                "[workspace]\n\n[package]\nname = \"local-unchecksummed\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n",
            )?;
            fs::write(ext_dir.join("src/lib.rs"), "pub fn ping() -> u32 { 1 }\n")?;
            fs::write(
                ext_dir.join("LICENSE-MIT"),
                "MIT License (synthetic external path dep)\n",
            )?;
            extra_dep_line =
                "local-unchecksummed = { path = \"../external-path-dep\" }\n".to_owned();
        }

        fs::write(
            workspace_root.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
        )?;

        let manifest = format!(
            "[workspace]\n\n[package]\nname = \"pkg-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0 OR MIT\"\n\n[features]\ndefault = []\nextra-tls = [\"dep:tls-addon\"]\n\n[dependencies]\nmid-lib = \"=0.1.0\"\ntls-addon = {{ version = \"=0.3.0\", optional = true }}\n{extra_dep_line}\n[target.'cfg(target_os = \"macos\")'.dependencies]\nmac-bridge = \"=0.1.0\"\n\n[target.'cfg(target_os = \"linux\")'.dependencies]\nlinux-bridge = \"=0.1.0\"\n\n[build-dependencies]\ncodegen-helper = \"=0.1.0\"\n\n[dev-dependencies]\ntest-harness = \"=0.1.0\"\n"
        );
        fs::write(workspace_root.join("Cargo.toml"), manifest)?;
        fs::write(
            workspace_root.join("src/lib.rs"),
            "pub fn app_ready() -> bool { true }\n",
        )?;
        fs::write(workspace_root.join("build.rs"), "fn main() {}\n")?;

        // Generate the initial Cargo.lock offline using the local vendored directory source.
        let status = Command::new("cargo")
            .current_dir(&workspace_root)
            .env("CARGO_HOME", &cargo_home)
            .args(["generate-lockfile", "--offline"])
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "cargo generate-lockfile --offline failed: {status}"
            )));
        }

        Ok(Self {
            _guard: guard,
            workspace_root,
            cargo_home,
            inventory_dir,
        })
    }

    pub fn resolve_options(&self, target_triple: &str, features: &[&str]) -> ResolveOptions {
        ResolveOptions {
            revision: DEFAULT_REVISION.to_owned(),
            target_triple: target_triple.to_owned(),
            features: features.iter().map(|s| (*s).to_owned()).collect(),
            no_default_features: false,
            all_features: false,
            cargo_home: Some(self.cargo_home.clone()),
        }
    }

    pub fn build_clean_bundle(
        &self,
        label: &str,
        options: &ResolveOptions,
        provenance: ProvenanceStatus,
    ) -> io::Result<InventoryBundlePaths> {
        let graph = resolve_workspace(&self.workspace_root, options)?;
        let (comps, notices) = generate_inventories(&graph, provenance);
        write_bundle(&self.inventory_dir.join(label), &comps, &notices)
    }

    pub fn disposable_copy_dir(&self, label: &str) -> PathBuf {
        self.inventory_dir.join(format!("copy-{label}"))
    }
}

fn write_vendored_crate(
    vendor_dir: &Path,
    name: &str,
    version: &str,
    license: &str,
    checksum: &str,
    deps_toml: &str,
    notices: &[(&str, &str)],
) -> io::Result<()> {
    let crate_dir = vendor_dir.join(format!("{name}-{version}"));
    fs::create_dir_all(crate_dir.join("src"))?;

    let mut manifest = format!(
        "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\nlicense = \"{license}\"\n"
    );
    if !deps_toml.is_empty() {
        manifest.push_str("\n[dependencies]\n");
        manifest.push_str(deps_toml);
    }
    fs::write(crate_dir.join("Cargo.toml"), manifest)?;
    fs::write(crate_dir.join("src/lib.rs"), "pub fn marker() {}\n")?;
    for (filename, content) in notices {
        fs::write(crate_dir.join(filename), content)?;
    }
    fs::write(
        crate_dir.join(".cargo-checksum.json"),
        format!("{{\"files\":{{}},\"package\":\"{checksum}\"}}"),
    )?;
    Ok(())
}
