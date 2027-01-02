//! Deterministic offline synthetic Cargo workspace builder for `cubo-build/ruvek#65`.
//!
//! Creates a vendored directory-source workspace with:
//! - normal direct dependency (`core-util`)
//! - renamed dependency (`aliased = { package = "real-codec", ... }`)
//! - optional feature-only dependency used ONLY by an example (`demo-kit` under feature `demo`)
//! - optional feature-only dependency used by lib feature (`extra-fmt` under feature `pretty`)
//! - development dependency used ONLY by integration test (`test-kit`)
//! - build dependency used ONLY by `build.rs` (`build-kit`)
//! - genuinely unused direct dependency (`idle-crate`)
//! - duplicate major versions (`shared-proto 1.0.0` used as `proto_v1`, `shared-proto 2.0.0`
//!   unused as `proto_v2` in `app` AND used in `worker`)
//! - unavailable-target dependency (`win-only` under `[target.'cfg(target_os = "windows")'.dependencies]`)

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct SyntheticWorkspace {
    pub root: PathBuf,
    pub cargo_home: PathBuf,
}

impl SyntheticWorkspace {
    pub fn build(base_dir: &Path) -> io::Result<Self> {
        let root = base_dir.join("workspace");
        let cargo_home = base_dir.join("cargo-home");
        let vendor = root.join("vendor");
        std::fs::create_dir_all(&cargo_home)?;
        std::fs::create_dir_all(&vendor)?;

        // Vendored synthetic crates with valid `.cargo-checksum.json`.
        write_vendor_crate(
            &vendor,
            "core-util",
            "1.0.0",
            "pub fn base_value() -> u32 { 7 }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "real-codec",
            "1.0.0",
            "pub fn encode(v: u32) -> u32 { v.wrapping_mul(3) }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "demo-kit",
            "1.0.0",
            "pub fn banner() -> &'static str { \"demo-ok\" }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "extra-fmt",
            "1.0.0",
            "pub fn format_num(v: u32) -> String { format!(\"#{v}\") }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "test-kit",
            "1.0.0",
            "pub fn assert_positive(v: u32) { assert!(v > 0); }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "build-kit",
            "1.0.0",
            "pub fn emit_flag() { println!(\"cargo::rustc-cfg=synthetic_build_ok\"); }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "idle-crate",
            "1.0.0",
            "pub fn never_called() -> u32 { 0 }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "shared-proto",
            "1.0.0",
            "pub fn v1_tag() -> u32 { 1 }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "shared-proto",
            "2.0.0",
            "pub fn v2_tag() -> u32 { 2 }\n",
        )?;
        write_vendor_crate(
            &vendor,
            "win-only",
            "1.0.0",
            "pub fn win_handle() -> u32 { 42 }\n",
        )?;

        // Offline directory source replacement for crates-io.
        write_file(
            &root.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
        )?;

        // Root workspace Cargo.toml
        write_file(
            &root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\", \"crates/worker\"]\nresolver = \"3\"\n",
        )?;

        // Member 1: crates/app
        write_file(
            &root.join("crates/app/Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[features]
default = []
demo = ["dep:demo-kit"]
pretty = ["dep:extra-fmt"]

[dependencies]
core-util = "=1.0.0"
aliased = { package = "real-codec", version = "=1.0.0" }
demo-kit = { version = "=1.0.0", optional = true }
extra-fmt = { version = "=1.0.0", optional = true }
idle-crate = "=1.0.0"
proto-v1 = { package = "shared-proto", version = "=1.0.0" }
proto-v2 = { package = "shared-proto", version = "=2.0.0" }

[dev-dependencies]
test-kit = "=1.0.0"

[build-dependencies]
build-kit = "=1.0.0"

[target.'cfg(target_os = "windows")'.dependencies]
win-only = "=1.0.0"

[[example]]
name = "demo_cli"
required-features = ["demo"]
"#,
        )?;

        write_file(
            &root.join("crates/app/build.rs"),
            "fn main() {\n    println!(\"cargo::rustc-check-cfg=cfg(synthetic_build_ok)\");\n    build_kit::emit_flag();\n}\n",
        )?;

        write_file(
            &root.join("crates/app/src/lib.rs"),
            r#"pub fn compute() -> u32 {
    let base = core_util::base_value();
    let encoded = aliased::encode(base);
    encoded + proto_v1::v1_tag()
}

#[cfg(feature = "pretty")]
pub fn compute_pretty() -> String {
    extra_fmt::format_num(compute())
}

#[cfg(target_os = "windows")]
pub fn platform_id() -> u32 {
    win_only::win_handle()
}
"#,
        )?;

        write_file(
            &root.join("crates/app/examples/demo_cli.rs"),
            "fn main() {\n    let _ = (app::compute(), demo_kit::banner());\n}\n",
        )?;

        write_file(
            &root.join("crates/app/tests/smoke.rs"),
            "#[test]\nfn smoke_compute() {\n    test_kit::assert_positive(app::compute());\n}\n",
        )?;

        // Member 2: crates/worker (uses shared-proto 2.0.0 so both major versions are live in the workspace)
        write_file(
            &root.join("crates/worker/Cargo.toml"),
            r#"[package]
name = "worker"
version = "0.1.0"
edition = "2024"

[dependencies]
shared-proto = "=2.0.0"
"#,
        )?;

        write_file(
            &root.join("crates/worker/src/lib.rs"),
            "pub fn worker_tag() -> u32 {\n    shared_proto::v2_tag()\n}\n",
        )?;

        // Generate real Cargo.lock offline using the vendored directory source.
        let status = Command::new("cargo")
            .current_dir(&root)
            .args(["generate-lockfile", "--offline"])
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .output()?;
        if !status.status.success() {
            return Err(io::Error::other(format!(
                "cargo generate-lockfile --offline failed: {}",
                String::from_utf8_lossy(&status.stderr)
            )));
        }

        Ok(Self { root, cargo_home })
    }
}

fn write_vendor_crate(
    vendor_root: &Path,
    name: &str,
    version: &str,
    lib_rs: &str,
) -> io::Result<()> {
    let dir = vendor_root.join(format!("{name}-{version}"));
    write_file(
        &dir.join("Cargo.toml"),
        &format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\n"),
    )?;
    write_file(&dir.join("src/lib.rs"), lib_rs)?;
    // Deterministic fake package checksum (64 hex chars) accepted by Cargo directory sources.
    let checksum = format!(
        "{:064x}",
        fnv1a_hash(format!("{name}@{version}").as_bytes())
    );
    write_file(
        &dir.join(".cargo-checksum.json"),
        &format!("{{\"files\":{{}},\"package\":\"{checksum}\"}}\n"),
    )?;
    Ok(())
}

fn fnv1a_hash(bytes: &[u8]) -> u128 {
    let mut hash: u128 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn write_file(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)
}
