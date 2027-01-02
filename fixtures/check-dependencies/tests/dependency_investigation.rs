use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek_dependencies_fixture::capabilities::Capability;
use ruvek_dependencies_fixture::identity::ScanPolicy;
use ruvek_dependencies_fixture::metadata::{DepKind, MetadataOptions};
use ruvek_dependencies_fixture::scanner::{
    CoverageGap, FindingKind, IdentityScanner, NameOnlyScanner, ScanOutcome,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
    cargo_home: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("ruvek-dep-inv-{label}-{pid}-{id}"));
        if base.exists() {
            let _ = fs::remove_dir_all(&base);
        }
        let root = base.join("ws");
        let cargo_home = base.join("cargo-home");
        fs::create_dir_all(&root).expect("create temp workspace dir");
        fs::create_dir_all(&cargo_home).expect("create temp cargo-home dir");
        let ws = Self { root, cargo_home };
        ws.write(
            ".cargo/config.toml",
            r#"[source.crates-io]
replace-with = "local-vendor"

[source.local-vendor]
directory = "vendor"
"#,
        );
        ws
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn opts(&self) -> MetadataOptions {
        MetadataOptions {
            locked_when_present: true,
            cargo_home: Some(self.cargo_home.clone()),
            ..MetadataOptions::default()
        }
    }

    fn opts_with_features(&self, features: &[&str]) -> MetadataOptions {
        MetadataOptions {
            features: features.iter().map(|s| (*s).to_owned()).collect(),
            locked_when_present: true,
            cargo_home: Some(self.cargo_home.clone()),
            ..MetadataOptions::default()
        }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    fn write_sibling(&self, rel: &str, content: &str) {
        let full = self.root.parent().expect("workspace parent dir").join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create sibling parent dirs");
        }
        fs::write(&full, content).expect("write sibling fixture file");
    }

    fn remove(&self, rel: &str) {
        let full = self.root.join(rel);
        if full.exists() {
            fs::remove_file(&full).expect("remove fixture file");
        }
    }

    /// Adds a synthetic vendored registry crate under `vendor/<name>-<version>/` with a real
    /// `.cargo-checksum.json` so Cargo resolves it completely offline with genuine lockfile
    /// `source = "registry+..."` and `checksum = "..."` entries.
    fn add_vendor_crate(
        &self,
        name: &str,
        version: &str,
        checksum: &str,
        extra_manifest: &str,
        lib_rs: &str,
    ) {
        let dir = format!("vendor/{name}-{version}");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\n{extra_manifest}"
        );
        self.write(&format!("{dir}/Cargo.toml"), &manifest);
        self.write(&format!("{dir}/src/lib.rs"), lib_rs);
        self.write(
            &format!("{dir}/.cargo-checksum.json"),
            &format!("{{\"files\":{{}},\"package\":\"{checksum}\"}}\n"),
        );
    }

    fn generate_lockfile(&self) {
        self.remove("Cargo.lock");
        let output = Command::new("cargo")
            .current_dir(&self.root)
            .env("CARGO_HOME", &self.cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env("RUSTUP_AUTO_INSTALL", "0")
            .args(["generate-lockfile", "--offline"])
            .output()
            .expect("spawn cargo generate-lockfile");
        assert!(
            output.status.success(),
            "cargo generate-lockfile failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        if let Some(base) = self.root.parent() {
            let _ = fs::remove_dir_all(base);
        }
    }
}

fn create_two_versions_workspace(label: &str) -> TempWorkspace {
    let ws = TempWorkspace::new(label);
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["app-a", "app-b"]
resolver = "2"
"#,
    );
    ws.write(
        "app-a/Cargo.toml",
        r#"[package]
name = "app-a"
version = "0.1.0"
edition = "2024"

[dependencies]
shared-dep = "=1.0.0"
"#,
    );
    ws.write(
        "app-a/src/lib.rs",
        "pub fn run_a() -> u32 { shared_dep::value() }\n",
    );
    ws.write(
        "app-b/Cargo.toml",
        r#"[package]
name = "app-b"
version = "0.1.0"
edition = "2024"

[dependencies]
shared-dep = "=2.0.0"
"#,
    );
    ws.write(
        "app-b/src/lib.rs",
        "pub fn run_b() -> u32 { shared_dep::value() }\n",
    );
    ws.add_vendor_crate(
        "shared-dep",
        "1.0.0",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "",
        "pub fn value() -> u32 { 42 }\n",
    );
    ws.add_vendor_crate(
        "shared-dep",
        "2.0.0",
        "2222222222222222222222222222222222222222222222222222222222222222",
        "",
        r#"pub fn value() -> u32 {
    let _ = std::process::Command::new("id");
    99
}
"#,
    );
    ws.generate_lockfile();
    ws
}

fn create_transitive_build_workspace(label: &str) -> TempWorkspace {
    let ws = TempWorkspace::new(label);
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["app"]
resolver = "2"
"#,
    );
    ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
mid-lib = "=0.1.0"

[dev-dependencies]
dev-only = "=0.1.0"
"#,
    );
    ws.write("app/src/lib.rs", "pub fn go() { mid_lib::ping(); }\n");
    ws.add_vendor_crate(
        "mid-lib",
        "0.1.0",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "\n[build-dependencies]\nbuild-helper = \"=0.1.0\"\n",
        "pub fn ping() {}\n",
    );
    ws.write("vendor/mid-lib-0.1.0/build.rs", "fn main() {}\n");
    ws.add_vendor_crate(
        "build-helper",
        "0.1.0",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "\n[dependencies]\nforbidden-build-dep = \"=0.1.0\"\n",
        "pub fn help() { forbidden_build_dep::dial(); }\n",
    );
    ws.add_vendor_crate(
        "forbidden-build-dep",
        "0.1.0",
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "",
        r#"pub fn dial() {
    let _ = std::net::TcpStream::connect("127.0.0.1:80");
}
"#,
    );
    ws.add_vendor_crate(
        "dev-only",
        "0.1.0",
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "",
        r#"pub fn spawn_helper() {
    let _ = std::process::Command::new("echo");
}
"#,
    );
    ws.generate_lockfile();
    ws
}

fn create_single_dep_workspace(label: &str, dep_src: &str, checksum: &str) -> TempWorkspace {
    let ws = TempWorkspace::new(label);
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["app"]
resolver = "2"
"#,
    );
    ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
leaf = "=1.0.0"
"#,
    );
    ws.write("app/src/lib.rs", "pub fn run() { leaf::work(); }\n");
    ws.add_vendor_crate(
        "leaf",
        "1.0.0",
        checksum,
        "\n[features]\ndefault = []\ntelemetry = []\n",
        dep_src,
    );
    ws.generate_lockfile();
    ws
}

fn create_optional_feature_workspace(label: &str) -> TempWorkspace {
    let ws = TempWorkspace::new(label);
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["app"]
resolver = "2"
"#,
    );
    ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[features]
default = []
extra-net = ["dep:net-addon"]

[dependencies]
core-lib = "=0.1.0"
net-addon = { version = "=0.1.0", optional = true }
"#,
    );
    ws.write("app/src/lib.rs", "pub fn run() { core_lib::ok(); }\n");
    ws.add_vendor_crate(
        "core-lib",
        "0.1.0",
        "1010101010101010101010101010101010101010101010101010101010101010",
        "",
        "pub fn ok() {}\n",
    );
    ws.add_vendor_crate(
        "net-addon",
        "0.1.0",
        "2020202020202020202020202020202020202020202020202020202020202020",
        "",
        r#"pub fn connect() {
    let _ = std::net::TcpStream::connect("127.0.0.1:443");
}
"#,
    );
    ws.generate_lockfile();
    ws
}

#[test]
fn control_two_versions_produce_separate_records_and_name_only_misses_v2() {
    let ws = create_two_versions_workspace("two-versions");
    let opts = ws.opts();
    let policy = ScanPolicy::default();

    // Control: name-only scanner reuses v1.0.0's clean verdict for v2.0.0 -> false negative.
    let mut control = NameOnlyScanner::new();
    let ctrl_report = control
        .scan(ws.path(), &opts, &policy)
        .expect("control scan");
    assert_eq!(ctrl_report.metrics.packages_evaluated, 2);
    assert_eq!(ctrl_report.metrics.cache_hits, 1);
    assert_eq!(
        ctrl_report.outcome,
        ScanOutcome::Passed,
        "name-only control should exhibit cross-version false reuse"
    );
    assert!(ctrl_report.findings.is_empty());

    // Candidate: identity scanner separates v1.0.0 and v2.0.0 and flags v2.0.0.
    let mut candidate = IdentityScanner::new();
    let cand_report = candidate
        .scan(ws.path(), &opts, &policy)
        .expect("candidate scan");
    assert_eq!(cand_report.outcome, ScanOutcome::Violation);
    assert_eq!(cand_report.evaluated_identities.len(), 2);
    assert_ne!(
        cand_report.evaluated_identities[0],
        cand_report.evaluated_identities[1]
    );
    assert_eq!(cand_report.metrics.cache_hits, 0);
    assert_eq!(cand_report.metrics.cache_misses, 2);
    assert_eq!(cand_report.findings.len(), 1);
    assert_eq!(cand_report.findings[0].identity.name, "shared-dep");
    assert_eq!(cand_report.findings[0].identity.version, "2.0.0");
    assert!(matches!(
        cand_report.findings[0].kind,
        FindingKind::ForbiddenCapability {
            capability: Capability::Process,
            ..
        }
    ));
}

#[test]
fn control_unchanged_warm_cache_agrees_with_cold_traversal() {
    let ws = create_two_versions_workspace("cold-vs-warm");
    let opts = ws.opts();
    let policy = ScanPolicy::default();

    let mut candidate = IdentityScanner::new();
    let cold = candidate
        .scan(ws.path(), &opts, &policy)
        .expect("cold scan");
    let warm = candidate
        .scan(ws.path(), &opts, &policy)
        .expect("warm scan");

    assert_eq!(cold.outcome, warm.outcome);
    assert_eq!(cold.findings, warm.findings);
    assert_eq!(cold.evaluated_identities, warm.evaluated_identities);
    assert_eq!(cold.coverage_gaps, warm.coverage_gaps);

    assert_eq!(cold.metrics.cache_misses, 2);
    assert_eq!(cold.metrics.cache_hits, 0);
    assert!(cold.metrics.files_parsed >= 2);

    assert_eq!(warm.metrics.cache_misses, 0);
    assert_eq!(warm.metrics.cache_hits, 2);
    assert_eq!(warm.metrics.files_parsed, 0);
}

#[test]
fn negative_forbidden_transitive_build_dependency_identifies_full_path() {
    let ws = create_transitive_build_workspace("transitive-build");
    let opts = ws.opts();
    let mut policy = ScanPolicy::default();
    policy
        .forbidden_packages
        .insert("forbidden-build-dep".to_owned());

    let mut candidate = IdentityScanner::new();
    let report = candidate.scan(ws.path(), &opts, &policy).expect("scan");
    assert_eq!(report.outcome, ScanOutcome::Violation);

    // Must find both the forbidden package and its network capability via the build edge.
    let pkg_finding = report
        .findings
        .iter()
        .find(|f| {
            f.identity.name == "forbidden-build-dep" && f.kind == FindingKind::ForbiddenPackage
        })
        .expect("forbidden transitive build package finding");
    assert_eq!(
        pkg_finding.format_path(),
        "app@0.1.0 --[normal]--> mid-lib@0.1.0 --[build]--> build-helper@0.1.0 --[normal]--> forbidden-build-dep@0.1.0"
    );
    assert!(
        pkg_finding
            .dependency_path
            .iter()
            .any(|step| step.via_edge == Some(DepKind::Build))
    );

    let cap_finding = report
        .findings
        .iter()
        .find(|f| {
            f.identity.name == "forbidden-build-dep"
                && matches!(
                    f.kind,
                    FindingKind::ForbiddenCapability {
                        capability: Capability::Network,
                        ..
                    }
                )
        })
        .expect("forbidden network capability on transitive build dep");
    assert_eq!(cap_finding.format_path(), pkg_finding.format_path());

    // Dev dependency is excluded when traverse_dev_dependencies == false.
    assert!(
        !report
            .evaluated_identities
            .iter()
            .any(|id| id.name == "dev-only")
    );

    // Enabling dev traversal discovers dev-only via `--[dev]-->`.
    let mut dev_policy = policy.clone();
    dev_policy.traverse_dev_dependencies = true;
    let dev_report = candidate
        .scan(ws.path(), &opts, &dev_policy)
        .expect("dev scan");
    let dev_finding = dev_report
        .findings
        .iter()
        .find(|f| f.identity.name == "dev-only")
        .expect("dev-only capability finding");
    assert_eq!(
        dev_finding.format_path(),
        "app@0.1.0 --[dev]--> dev-only@0.1.0"
    );
}

#[test]
fn negative_changed_checksum_forces_recomputation_and_post_failure_control_passes() {
    let ws = create_single_dep_workspace(
        "checksum-change",
        "pub fn work() {}\n",
        "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
    );
    let opts = ws.opts();
    let policy = ScanPolicy::default();

    let mut control = NameOnlyScanner::new();
    let mut candidate = IdentityScanner::new();

    // Prime both caches on clean checksum A.
    assert_eq!(
        control.scan(ws.path(), &opts, &policy).unwrap().outcome,
        ScanOutcome::Passed
    );
    assert_eq!(
        candidate.scan(ws.path(), &opts, &policy).unwrap().outcome,
        ScanOutcome::Passed
    );

    // Mutate source AND checksum to B (same package name & version) and refresh Cargo.lock.
    ws.add_vendor_crate(
        "leaf",
        "1.0.0",
        "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
        "\n[features]\ndefault = []\ntelemetry = []\n",
        "pub fn work() { let _ = std::net::TcpStream::connect(\"127.0.0.1:80\"); }\n",
    );
    ws.generate_lockfile();

    // Control hits stale cache and misses the network capability.
    let ctrl_after = control.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_after.metrics.cache_hits, 1);
    assert_eq!(ctrl_after.outcome, ScanOutcome::Passed);

    // Candidate sees checksum mismatch -> cache miss -> recomputes -> detects Violation.
    let cand_after = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(cand_after.metrics.cache_hits, 0);
    assert_eq!(cand_after.metrics.cache_misses, 1);
    assert_eq!(cand_after.metrics.files_parsed, 1);
    assert_eq!(cand_after.outcome, ScanOutcome::Violation);

    // Post-failure control repetition: a fresh clean workspace with checksum C passes cleanly.
    let clean_ws = create_single_dep_workspace(
        "post-failure-control",
        "pub fn work() {}\n",
        "cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333",
    );
    let post_ctrl = candidate
        .scan(clean_ws.path(), &clean_ws.opts(), &policy)
        .unwrap();
    assert_eq!(post_ctrl.outcome, ScanOutcome::Passed);
    assert!(post_ctrl.findings.is_empty());
}

#[test]
fn single_factor_source_and_policy_changes_invalidate_cache() {
    let checksum = "5555555555555555555555555555555555555555555555555555555555555555";
    let ws = create_single_dep_workspace(
        "source-and-policy",
        "pub fn work() { let _ = std::fs::read_to_string(\"a\"); }\n",
        checksum,
    );
    let opts = ws.opts();

    // Policy 1: Filesystem is NOT forbidden -> Passed.
    let policy_a = ScanPolicy::default();
    let mut candidate = IdentityScanner::new();
    let first = candidate.scan(ws.path(), &opts, &policy_a).unwrap();
    assert_eq!(first.outcome, ScanOutcome::Passed);
    assert_eq!(first.metrics.cache_misses, 1);

    // Policy 2: Add Filesystem to forbidden_capabilities -> cache miss -> Violation.
    let mut policy_b = policy_a.clone();
    policy_b
        .forbidden_capabilities
        .insert(Capability::Filesystem);
    let second = candidate.scan(ws.path(), &opts, &policy_b).unwrap();
    assert_eq!(second.metrics.cache_hits, 0);
    assert_eq!(second.metrics.cache_misses, 1);
    assert_eq!(second.outcome, ScanOutcome::Violation);
    assert!(matches!(
        second.findings[0].kind,
        FindingKind::ForbiddenCapability {
            capability: Capability::Filesystem,
            ..
        }
    ));

    // Source change: switch `leaf 1.0.0` from registry source to an external local path source
    // (same name & version, different source URI, no registry checksum).
    ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
leaf = { path = "../../local-leaf" }
"#,
    );
    ws.write_sibling(
        "local-leaf/Cargo.toml",
        r#"[workspace]

[package]
name = "leaf"
version = "1.0.0"
edition = "2024"
"#,
    );
    ws.write_sibling(
        "local-leaf/src/lib.rs",
        "pub fn work() { let _ = std::process::Command::new(\"ls\"); }\n",
    );
    ws.generate_lockfile();

    let third = candidate.scan(ws.path(), &opts, &policy_a).unwrap();
    assert_eq!(third.metrics.cache_hits, 0);
    // Path dep has no lockfile checksum -> bypasses cache, flags Process capability AND MissingChecksum.
    assert_eq!(third.metrics.cache_bypasses, 1);
    assert!(
        third.evaluated_identities[0].source.starts_with("path:")
            && third.evaluated_identities[0].source.ends_with("local-leaf")
    );
    assert_eq!(third.findings.len(), 1);
    assert_eq!(third.outcome, ScanOutcome::Incomplete);
    assert!(third.coverage_gaps.iter().any(|g| matches!(
        g,
        CoverageGap::MissingChecksum { package_name, .. } if package_name == "leaf"
    )));
}

#[test]
fn regression_optional_features_separate_cache_and_enable_dependency() {
    let ws = create_optional_feature_workspace("optional-features");
    let policy = ScanPolicy::default();
    let mut candidate = IdentityScanner::new();

    // Without `extra-net`: only core-lib is resolved -> Passed.
    let no_feat = candidate
        .scan(ws.path(), &ws.opts(), &policy)
        .expect("default features scan");
    assert_eq!(no_feat.outcome, ScanOutcome::Passed);
    assert_eq!(no_feat.evaluated_identities.len(), 1);
    assert_eq!(no_feat.evaluated_identities[0].name, "core-lib");

    // With `extra-net`: net-addon is resolved and flagged -> Violation.
    let with_feat = candidate
        .scan(ws.path(), &ws.opts_with_features(&["extra-net"]), &policy)
        .expect("extra-net scan");
    assert_eq!(with_feat.outcome, ScanOutcome::Violation);
    assert_eq!(with_feat.evaluated_identities.len(), 2);
    assert_eq!(with_feat.findings.len(), 1);
    assert_eq!(with_feat.findings[0].identity.name, "net-addon");
    assert_eq!(
        with_feat.findings[0].format_path(),
        "app@0.1.0 --[normal]--> net-addon@0.1.0"
    );

    // Repeating default features hits warm cache for core-lib and stays Passed.
    let repeat_no_feat = candidate
        .scan(ws.path(), &ws.opts(), &policy)
        .expect("repeat default features");
    assert_eq!(repeat_no_feat.outcome, ScanOutcome::Passed);
    assert_eq!(repeat_no_feat.metrics.cache_hits, 1);
    assert_eq!(repeat_no_feat.metrics.cache_misses, 0);

    // Feature change on the dependency itself changes `enabled_features` in CacheKey.
    let leaf_ws = create_single_dep_workspace(
        "dep-feature-key",
        "pub fn work() {}\n",
        "7777777777777777777777777777777777777777777777777777777777777777",
    );
    let r1 = candidate
        .scan(leaf_ws.path(), &leaf_ws.opts(), &policy)
        .unwrap();
    assert_eq!(
        r1.evaluated_identities[0].enabled_features,
        BTreeSet::from(["default".to_owned()])
    );

    leaf_ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
leaf = { version = "=1.0.0", features = ["telemetry"] }
"#,
    );
    let r2 = candidate
        .scan(leaf_ws.path(), &leaf_ws.opts(), &policy)
        .unwrap();
    assert_eq!(r2.metrics.cache_hits, 0);
    assert_eq!(r2.metrics.cache_misses, 1);
    assert!(
        r2.evaluated_identities[0]
            .enabled_features
            .contains("telemetry")
    );
}

#[test]
fn regression_missing_lockfile_and_missing_checksum_bypass_cache_and_mark_incomplete() {
    let ws = create_single_dep_workspace(
        "missing-lockfile",
        "pub fn work() {}\n",
        "9999999999999999999999999999999999999999999999999999999999999999",
    );
    let opts = ws.opts();
    let policy = ScanPolicy::default();
    let mut candidate = IdentityScanner::new();

    // Prime cache while lockfile & checksum are intact.
    let primed = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(primed.outcome, ScanOutcome::Passed);
    let cache_size_before = candidate.cache_len();
    assert_eq!(cache_size_before, 1);

    // 1) Remove Cargo.lock -> must bypass cache and mark Incomplete(MissingLockfile).
    ws.remove("Cargo.lock");
    let no_lock = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(no_lock.outcome, ScanOutcome::Incomplete);
    assert_eq!(no_lock.metrics.cache_hits, 0);
    assert_eq!(no_lock.metrics.cache_bypasses, 1);
    assert_eq!(candidate.cache_len(), cache_size_before);
    assert!(
        no_lock
            .coverage_gaps
            .contains(&CoverageGap::MissingLockfile)
    );

    // 2) Malformed Cargo.lock -> fails closed with Incomplete(MalformedLockfile), no cache hit.
    ws.write("Cargo.lock", "[[package]]\nname = \"broken\n");
    let bad_lock = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(bad_lock.outcome, ScanOutcome::Incomplete);
    assert_eq!(bad_lock.metrics.cache_hits, 0);
    assert_eq!(candidate.cache_len(), cache_size_before);
    assert!(
        bad_lock
            .coverage_gaps
            .iter()
            .any(|g| matches!(g, CoverageGap::MalformedLockfile(_)))
    );

    // 3) External path dependency (valid Cargo.lock, absent checksum) -> bypasses cache and marks Incomplete(MissingChecksum).
    ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
local-dep = { path = "../../local-dep" }
"#,
    );
    ws.write_sibling(
        "local-dep/Cargo.toml",
        "[workspace]\n\n[package]\nname = \"local-dep\"\nversion = \"1.0.0\"\nedition = \"2024\"\n",
    );
    ws.write_sibling("local-dep/src/lib.rs", "pub fn ok() {}\n");
    ws.generate_lockfile();
    let no_chk = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(no_chk.outcome, ScanOutcome::Incomplete);
    assert_eq!(no_chk.metrics.cache_hits, 0);
    assert_eq!(no_chk.metrics.cache_bypasses, 1);
    assert_eq!(candidate.cache_len(), cache_size_before);
    assert!(no_chk.coverage_gaps.iter().any(|g| matches!(
        g,
        CoverageGap::MissingChecksum {
            package_name,
            ..
        } if package_name == "local-dep"
    )));
}

#[test]
fn regression_unparseable_source_fails_closed_without_poisoning_cache() {
    let ws = create_single_dep_workspace(
        "unparseable-source",
        "pub fn broken( { }\n",
        "8888888888888888888888888888888888888888888888888888888888888888",
    );
    let opts = ws.opts();
    let policy = ScanPolicy::default();
    let mut candidate = IdentityScanner::new();

    let broken = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(broken.outcome, ScanOutcome::Incomplete);
    assert_eq!(candidate.cache_len(), 0);
    assert!(broken.coverage_gaps.iter().any(|g| matches!(
        g,
        CoverageGap::UnreadableSource { package_name, .. } if package_name == "leaf"
    )));

    // Post-failure control: repairing source succeeds cleanly.
    ws.write("vendor/leaf-1.0.0/src/lib.rs", "pub fn fixed() {}\n");
    let repaired = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(repaired.outcome, ScanOutcome::Passed);
    assert_eq!(candidate.cache_len(), 1);
}

#[test]
fn observed_comparison_summary() {
    let policy = ScanPolicy::default();

    let ws_two = create_two_versions_workspace("summary-two");
    let mut ctrl = NameOnlyScanner::new();
    let mut cand = IdentityScanner::new();
    let ctrl_two = ctrl.scan(ws_two.path(), &ws_two.opts(), &policy).unwrap();
    let cand_cold = cand.scan(ws_two.path(), &ws_two.opts(), &policy).unwrap();
    let cand_warm = cand.scan(ws_two.path(), &ws_two.opts(), &policy).unwrap();

    let ws_build = create_transitive_build_workspace("summary-build");
    let mut build_policy = policy.clone();
    build_policy
        .forbidden_packages
        .insert("forbidden-build-dep".to_owned());
    let cand_build = cand
        .scan(ws_build.path(), &ws_build.opts(), &build_policy)
        .unwrap();

    let ws_feat = create_optional_feature_workspace("summary-feat");
    let cand_feat_off = cand.scan(ws_feat.path(), &ws_feat.opts(), &policy).unwrap();
    let cand_feat_on = cand
        .scan(
            ws_feat.path(),
            &ws_feat.opts_with_features(&["extra-net"]),
            &policy,
        )
        .unwrap();

    let ws_nolock = create_single_dep_workspace(
        "summary-nolock",
        "pub fn work() {}\n",
        "1234567812345678123456781234567812345678123456781234567812345678",
    );
    ws_nolock.remove("Cargo.lock");
    let cand_nolock = cand
        .scan(ws_nolock.path(), &ws_nolock.opts(), &policy)
        .unwrap();

    println!(
        "\nOBSERVED_METRICS_TABLE:\n\
         | Case | Scanner | Outcome | Findings | Gaps | Pkgs | Parsed | Hits | Misses | Bypasses | Meta_us | Scan_us | Total_us |\n\
         | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for (name, scanner, r) in [
        ("two-versions", "control(name-only)", &ctrl_two),
        ("two-versions(cold)", "candidate(identity)", &cand_cold),
        ("two-versions(warm)", "candidate(identity)", &cand_warm),
        ("transitive-build", "candidate(identity)", &cand_build),
        (
            "optional-feature(off)",
            "candidate(identity)",
            &cand_feat_off,
        ),
        ("optional-feature(on)", "candidate(identity)", &cand_feat_on),
        ("missing-lockfile", "candidate(identity)", &cand_nolock),
    ] {
        println!(
            "| {name} | {scanner} | {:?} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.outcome,
            r.findings.len(),
            r.coverage_gaps.len(),
            r.metrics.packages_evaluated,
            r.metrics.files_parsed,
            r.metrics.cache_hits,
            r.metrics.cache_misses,
            r.metrics.cache_bypasses,
            r.metrics.metadata_micros,
            r.metrics.scan_micros,
            r.metrics.total_micros,
        );
    }

    assert_eq!(ctrl_two.outcome, ScanOutcome::Passed);
    assert_eq!(cand_cold.outcome, ScanOutcome::Violation);
    assert_eq!(cand_warm.outcome, ScanOutcome::Violation);
    assert_eq!(cand_build.outcome, ScanOutcome::Violation);
    assert_eq!(cand_feat_off.outcome, ScanOutcome::Passed);
    assert_eq!(cand_feat_on.outcome, ScanOutcome::Violation);
    assert_eq!(cand_nolock.outcome, ScanOutcome::Incomplete);
}
