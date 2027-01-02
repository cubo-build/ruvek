#![cfg(all(feature = "build", feature = "check"))]

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use ruvek::build::cargo::{Mode, Request};

const FIXTURE: &str = "RUVEK_CARGO_PARITY_FIXTURE";

#[test]
fn cli_and_sdk_use_the_same_manifest_and_target() {
    if let Some(directory) = env::var_os(FIXTURE) {
        compare(PathBuf::from(directory));
        return;
    }
    let root = env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("ruvek Cargo parity {}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    fs::create_dir_all(fixture.0.join("member crate/src")).unwrap();
    fs::write(
        fixture.0.join("Cargo.toml"),
        "[workspace]\nmembers = ['member crate']\nresolver = '3'\n",
    )
    .unwrap();
    fs::write(
        fixture.0.join("member crate/Cargo.toml"),
        "[package]\nname = 'cargo_parity'\nversion = '0.1.0'\nedition = '2024'\n[features]\nextra = []\n",
    ).unwrap();
    fs::write(
        fixture.0.join("member crate/src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();
    let mut isolated = Command::new(env::current_exe().unwrap());
    isolated
        .args(["--exact", "cli_and_sdk_use_the_same_manifest_and_target"])
        .env(FIXTURE, &fixture.0)
        .env("CARGO_HOME", fixture.0.join("cargo home"))
        .env("CARGO_INCREMENTAL", "0");
    for (name, _) in env::vars_os() {
        let key = name.to_string_lossy().to_ascii_uppercase();
        if (key.starts_with("CARGO_") && key != "CARGO_HOME" && key != "CARGO_INCREMENTAL")
            || key.starts_with("RUSTC")
            || key == "RUSTFLAGS"
        {
            isolated.env_remove(name);
        }
    }
    success(isolated.output().unwrap());
}

fn compare(root: PathBuf) {
    let args = [
        "--manifest-path",
        "member crate/Cargo.toml",
        "--target-dir",
        "target with spaces",
        "--features",
        "extra",
        "--message-format",
        "json",
        "--offline",
        "--jobs",
        "1",
    ];
    let target = root.join("target with spaces");
    let plan = Request::new(&root, Mode::Build).args(args).plan().unwrap();
    assert_eq!(plan.arguments()[1..], args.map(OsString::from));
    assert_eq!(plan.target_directory(), target);
    assert_eq!(plan.features().requested, ["extra"]);
    let cli = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .current_dir(&root)
        .args(["cargo", "--", "build"])
        .args(args)
        .output()
        .unwrap();
    let cli = success(cli);
    let sdk = plan.execute().unwrap();
    assert!(
        sdk.status.success(),
        "{}",
        String::from_utf8_lossy(&sdk.stderr)
    );
    for stdout in [&cli.stdout, &sdk.stdout] {
        let text = String::from_utf8_lossy(stdout);
        assert!(text.contains("compiler-artifact") && text.contains("cargo_parity"));
        assert!(text.contains("target with spaces"));
    }
    assert!(target.join("debug").is_dir());
    assert!(!root.join("target").exists());
    for mode in ["c", "t"] {
        success(
            Command::new(env!("CARGO_BIN_EXE_ruvek"))
                .current_dir(&root)
                .args(["cargo", mode])
                .args(args)
                .output()
                .unwrap(),
        );
    }
    let error = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .current_dir(&root)
        .args([
            "cargo",
            "check",
            "--target-dir",
            "first",
            "--target-dir",
            "second",
        ])
        .output()
        .unwrap();
    assert_eq!(error.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&error.stderr).contains("disagree"));
}

fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
