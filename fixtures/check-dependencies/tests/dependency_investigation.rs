use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek_dependencies_fixture::capabilities::Capability;
use ruvek_dependencies_fixture::identity::ScanPolicy;
use ruvek_dependencies_fixture::metadata::{DepKind, MetadataOptions};
use ruvek_dependencies_fixture::scanner::{
    CoverageGap, FindingKind, IdentityScanner, NameOnlyScanner, ScanOutcome, ScanReport,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

const ALT_REGISTRY_INDEX: &str = "https://example.invalid/alt-reg-index";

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
            &format!(
                r#"[registries.alt-reg]
index = "{ALT_REGISTRY_INDEX}"

[source.crates-io]
replace-with = "local-vendor"

[source.local-vendor]
directory = "vendor"

[source.alt-reg]
registry = "{ALT_REGISTRY_INDEX}"
replace-with = "alt-vendor"

[source.alt-vendor]
directory = "alt-vendor"
"#
            ),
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

    fn add_vendor_crate_in(
        &self,
        vendor_root: &str,
        name: &str,
        version: &str,
        checksum: &str,
        extra_manifest: &str,
        lib_rs: &str,
    ) {
        let dir = format!("{vendor_root}/{name}-{version}");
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

    fn add_vendor_crate(
        &self,
        name: &str,
        version: &str,
        checksum: &str,
        extra_manifest: &str,
        lib_rs: &str,
    ) {
        self.add_vendor_crate_in("vendor", name, version, checksum, extra_manifest, lib_rs);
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

    let mut control = NameOnlyScanner::new();
    let ctrl_report = control
        .scan(ws.path(), &opts, &policy)
        .expect("control scan");
    assert_eq!(ctrl_report.metrics.packages_evaluated, 2);
    assert_eq!(ctrl_report.metrics.cache_hits, 1);
    assert_eq!(ctrl_report.outcome, ScanOutcome::Passed);
    assert!(ctrl_report.findings.is_empty());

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

    let mut control = NameOnlyScanner::new();
    let ctrl_cold = control
        .scan(ws.path(), &opts, &policy)
        .expect("control cold");
    let ctrl_warm = control
        .scan(ws.path(), &opts, &policy)
        .expect("control warm");
    assert_eq!(ctrl_cold.outcome, ScanOutcome::Passed);
    assert_eq!(ctrl_warm.outcome, ScanOutcome::Passed);
    assert_eq!(ctrl_warm.metrics.cache_hits, 2);
    assert_eq!(ctrl_warm.metrics.files_parsed, 0);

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
    assert_eq!(warm.metrics.ast_scan_micros, 0);
}

#[test]
fn negative_forbidden_transitive_build_dependency_identifies_full_path_with_paired_control() {
    let ws = create_transitive_build_workspace("transitive-build");
    let opts = ws.opts();
    let mut policy = ScanPolicy::default();
    policy
        .forbidden_packages
        .insert("forbidden-build-dep".to_owned());

    // Paired control on cold transitive build graph.
    let mut control = NameOnlyScanner::new();
    let ctrl_report = control
        .scan(ws.path(), &opts, &policy)
        .expect("control scan");
    assert_eq!(ctrl_report.outcome, ScanOutcome::Violation);
    assert_eq!(ctrl_report.findings.len(), 2);

    // Candidate on identical graph.
    let mut candidate = IdentityScanner::new();
    let report = candidate.scan(ws.path(), &opts, &policy).expect("scan");
    assert_eq!(report.outcome, ScanOutcome::Violation);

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

    // Dev dependency excluded when traverse_dev_dependencies == false.
    assert!(
        !report
            .evaluated_identities
            .iter()
            .any(|id| id.name == "dev-only")
    );

    // Enabling dev traversal discovers dev-only via `--[dev]-->` on both evaluators.
    let mut dev_policy = policy.clone();
    dev_policy.traverse_dev_dependencies = true;
    let ctrl_dev = control
        .scan(ws.path(), &opts, &dev_policy)
        .expect("control dev scan");
    let dev_report = candidate
        .scan(ws.path(), &opts, &dev_policy)
        .expect("candidate dev scan");
    assert_eq!(ctrl_dev.outcome, ScanOutcome::Violation);
    assert_eq!(dev_report.outcome, ScanOutcome::Violation);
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

    assert_eq!(
        control.scan(ws.path(), &opts, &policy).unwrap().outcome,
        ScanOutcome::Passed
    );
    assert_eq!(
        candidate.scan(ws.path(), &opts, &policy).unwrap().outcome,
        ScanOutcome::Passed
    );

    // Vary checksum (and underlying crate content) while keeping name, version, source, features, and policy fixed.
    ws.add_vendor_crate(
        "leaf",
        "1.0.0",
        "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
        "\n[features]\ndefault = []\ntelemetry = []\n",
        "pub fn work() { let _ = std::net::TcpStream::connect(\"127.0.0.1:80\"); }\n",
    );
    ws.generate_lockfile();

    let ctrl_after = control.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_after.metrics.cache_hits, 1);
    assert_eq!(ctrl_after.outcome, ScanOutcome::Passed);

    let cand_after = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(cand_after.metrics.cache_hits, 0);
    assert_eq!(cand_after.metrics.cache_misses, 1);
    assert_eq!(cand_after.metrics.files_parsed, 1);
    assert_eq!(cand_after.outcome, ScanOutcome::Violation);

    // Post-failure control repetition on a fresh clean workspace with checksum C.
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
fn single_factor_policy_change_invalidates_cache_with_paired_control() {
    let checksum = "5555555555555555555555555555555555555555555555555555555555555555";
    let ws = create_single_dep_workspace(
        "policy-only",
        "pub fn work() { let _ = std::fs::read_to_string(\"a\"); }\n",
        checksum,
    );
    let opts = ws.opts();
    let policy_a = ScanPolicy::default();
    let mut policy_b = policy_a.clone();
    policy_b
        .forbidden_capabilities
        .insert(Capability::Filesystem);

    let mut control = NameOnlyScanner::new();
    let mut candidate = IdentityScanner::new();

    // Prime both evaluators under Policy A (Filesystem allowed).
    let ctrl_a = control.scan(ws.path(), &opts, &policy_a).unwrap();
    let cand_a = candidate.scan(ws.path(), &opts, &policy_a).unwrap();
    assert_eq!(ctrl_a.outcome, ScanOutcome::Passed);
    assert_eq!(cand_a.outcome, ScanOutcome::Passed);

    // Vary ONLY policy (Policy B forbids Filesystem): everything else is byte-for-byte identical.
    let ctrl_b = control.scan(ws.path(), &opts, &policy_b).unwrap();
    assert_eq!(ctrl_b.metrics.cache_hits, 1);
    assert_eq!(
        ctrl_b.outcome,
        ScanOutcome::Passed,
        "name-only verdict cache reuses stale passing verdict under stricter policy"
    );

    let cand_b = candidate.scan(ws.path(), &opts, &policy_b).unwrap();
    assert_eq!(cand_b.metrics.cache_hits, 0);
    assert_eq!(cand_b.metrics.cache_misses, 1);
    assert_eq!(cand_b.metrics.cache_bypasses, 0);
    assert_eq!(cand_b.outcome, ScanOutcome::Violation);
    assert!(matches!(
        cand_b.findings[0].kind,
        FindingKind::ForbiddenCapability {
            capability: Capability::Filesystem,
            ..
        }
    ));
}

#[test]
fn single_factor_source_change_between_eligible_identities_with_paired_control() {
    let checksum = "6666666666666666666666666666666666666666666666666666666666666666";
    let identical_src = "pub fn work() {}\n";
    let ws = create_single_dep_workspace("source-only", identical_src, checksum);
    // Add the exact same crate (same name, version, checksum, features, source code) to `alt-vendor`
    // under a distinct registry source URI so BOTH identities are 100% cache-eligible.
    ws.add_vendor_crate_in(
        "alt-vendor",
        "leaf",
        "1.0.0",
        checksum,
        "\n[features]\ndefault = []\ntelemetry = []\n",
        identical_src,
    );

    let opts = ws.opts();
    let policy = ScanPolicy::default();
    let mut control = NameOnlyScanner::new();
    let mut candidate = IdentityScanner::new();

    // Scan from crates-io registry source.
    let ctrl_reg_a = control.scan(ws.path(), &opts, &policy).unwrap();
    let cand_reg_a = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_reg_a.outcome, ScanOutcome::Passed);
    assert_eq!(cand_reg_a.outcome, ScanOutcome::Passed);
    assert_eq!(cand_reg_a.metrics.cache_misses, 1);
    assert_eq!(cand_reg_a.metrics.cache_bypasses, 0);
    assert_eq!(
        cand_reg_a.evaluated_identities[0].source,
        "registry+https://github.com/rust-lang/crates.io-index"
    );

    // Vary ONLY `source`: switch dependency from crates-io to `alt-reg`.
    // Name (`leaf`), version (`1.0.0`), checksum (`6666...`), features (`default`), policy,
    // source code, and cache eligibility are ALL held constant.
    ws.write(
        "app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
leaf = { version = "=1.0.0", registry = "alt-reg" }
"#,
    );
    ws.generate_lockfile();

    let ctrl_reg_b = control.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_reg_b.metrics.cache_hits, 1);
    assert_eq!(ctrl_reg_b.metrics.files_parsed, 0);

    let cand_reg_b = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(cand_reg_b.outcome, ScanOutcome::Passed);
    assert_eq!(cand_reg_b.metrics.cache_hits, 0);
    assert_eq!(cand_reg_b.metrics.cache_misses, 1);
    assert_eq!(cand_reg_b.metrics.cache_bypasses, 0);
    assert_eq!(cand_reg_b.metrics.files_parsed, 1);
    assert_eq!(
        cand_reg_b.evaluated_identities[0].source,
        format!("registry+{ALT_REGISTRY_INDEX}")
    );
    assert_eq!(
        cand_reg_a.evaluated_identities[0].checksum,
        cand_reg_b.evaluated_identities[0].checksum
    );
    assert_eq!(
        cand_reg_a.evaluated_identities[0].enabled_features,
        cand_reg_b.evaluated_identities[0].enabled_features
    );
    assert_eq!(candidate.cache_len(), 2);
}

#[test]
fn regression_optional_features_separate_cache_with_paired_control() {
    let ws = create_optional_feature_workspace("optional-features");
    let policy = ScanPolicy::default();
    let mut control = NameOnlyScanner::new();
    let mut candidate = IdentityScanner::new();

    // Without `extra-net`: only core-lib is resolved -> both pass.
    let ctrl_off = control.scan(ws.path(), &ws.opts(), &policy).unwrap();
    let cand_off = candidate.scan(ws.path(), &ws.opts(), &policy).unwrap();
    assert_eq!(ctrl_off.outcome, ScanOutcome::Passed);
    assert_eq!(cand_off.outcome, ScanOutcome::Passed);
    assert_eq!(cand_off.evaluated_identities.len(), 1);
    assert_eq!(cand_off.evaluated_identities[0].name, "core-lib");

    // With `extra-net`: net-addon is newly resolved and flagged -> both detect Violation.
    let ctrl_on = control
        .scan(ws.path(), &ws.opts_with_features(&["extra-net"]), &policy)
        .unwrap();
    let cand_on = candidate
        .scan(ws.path(), &ws.opts_with_features(&["extra-net"]), &policy)
        .unwrap();
    assert_eq!(ctrl_on.outcome, ScanOutcome::Violation);
    assert_eq!(cand_on.outcome, ScanOutcome::Violation);
    assert_eq!(cand_on.evaluated_identities.len(), 2);
    assert_eq!(cand_on.findings[0].identity.name, "net-addon");
    assert_eq!(
        cand_on.findings[0].format_path(),
        "app@0.1.0 --[normal]--> net-addon@0.1.0"
    );

    // Repeating default features hits warm cache for core-lib and stays Passed.
    let repeat_no_feat = candidate
        .scan(ws.path(), &ws.opts(), &policy)
        .expect("repeat default features");
    assert_eq!(repeat_no_feat.outcome, ScanOutcome::Passed);
    assert_eq!(repeat_no_feat.metrics.cache_hits, 1);
    assert_eq!(repeat_no_feat.metrics.cache_misses, 0);

    // Single-factor feature change on `leaf`: `default` vs `default + telemetry`.
    let leaf_ws = create_single_dep_workspace(
        "dep-feature-key",
        "pub fn work() {}\n",
        "7777777777777777777777777777777777777777777777777777777777777777",
    );
    let _ = control
        .scan(leaf_ws.path(), &leaf_ws.opts(), &policy)
        .unwrap();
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
    // Control hits stale cache (ignores enabled_features); Candidate misses and recomputes.
    let ctrl_feat = control
        .scan(leaf_ws.path(), &leaf_ws.opts(), &policy)
        .unwrap();
    assert_eq!(ctrl_feat.metrics.cache_hits, 1);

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
fn regression_missing_lockfile_and_missing_checksum_bypass_cache_with_paired_control() {
    let ws = create_single_dep_workspace(
        "missing-lockfile",
        "pub fn work() {}\n",
        "9999999999999999999999999999999999999999999999999999999999999999",
    );
    let opts = ws.opts();
    let policy = ScanPolicy::default();
    let mut control = NameOnlyScanner::new();
    let mut candidate = IdentityScanner::new();

    // Prime both caches while lockfile & checksum are intact.
    assert_eq!(
        control.scan(ws.path(), &opts, &policy).unwrap().outcome,
        ScanOutcome::Passed
    );
    let primed = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(primed.outcome, ScanOutcome::Passed);
    let cache_size_before = candidate.cache_len();
    assert_eq!(cache_size_before, 1);

    // 1) Remove Cargo.lock: Control hits stale cache and passes; Candidate bypasses cache -> Incomplete(MissingLockfile).
    // Note: running `cargo metadata --offline` without `--locked` creates a fresh Cargo.lock as a side effect,
    // so we remove Cargo.lock immediately before each evaluator to ensure both observe the exact same missing-lockfile state.
    ws.remove("Cargo.lock");
    let ctrl_no_lock = control.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_no_lock.outcome, ScanOutcome::Passed);
    assert_eq!(ctrl_no_lock.metrics.cache_hits, 1);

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

    // 2) Malformed Cargo.lock: Control fails open (Passed); Candidate fails closed -> Incomplete(MalformedLockfile).
    ws.write("Cargo.lock", "[[package]]\nname = \"broken\n");
    let ctrl_bad_lock = control.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_bad_lock.outcome, ScanOutcome::Passed);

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

    // 3) External path dependency (valid Cargo.lock, absent checksum):
    // Control caches and passes; Candidate bypasses cache -> Incomplete(MissingChecksum).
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

    let ctrl_no_chk = control.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_no_chk.outcome, ScanOutcome::Passed);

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
fn regression_unparseable_source_fails_closed_with_paired_control() {
    let ws = create_single_dep_workspace(
        "unparseable-source",
        "pub fn broken( { }\n",
        "8888888888888888888888888888888888888888888888888888888888888888",
    );
    let opts = ws.opts();
    let policy = ScanPolicy::default();
    let mut control = NameOnlyScanner::new();
    let mut candidate = IdentityScanner::new();

    let ctrl_broken = control.scan(ws.path(), &opts, &policy).unwrap();
    let cand_broken = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_broken.outcome, ScanOutcome::Incomplete);
    assert_eq!(cand_broken.outcome, ScanOutcome::Incomplete);
    assert_eq!(candidate.cache_len(), 0);
    assert!(cand_broken.coverage_gaps.iter().any(|g| matches!(
        g,
        CoverageGap::UnreadableSource { package_name, .. } if package_name == "leaf"
    )));

    // Post-failure control: repairing source succeeds cleanly on both evaluators.
    ws.write("vendor/leaf-1.0.0/src/lib.rs", "pub fn fixed() {}\n");
    let ctrl_repaired = control.scan(ws.path(), &opts, &policy).unwrap();
    let cand_repaired = candidate.scan(ws.path(), &opts, &policy).unwrap();
    assert_eq!(ctrl_repaired.outcome, ScanOutcome::Passed);
    assert_eq!(cand_repaired.outcome, ScanOutcome::Passed);
    assert_eq!(candidate.cache_len(), 1);
}

#[test]
fn observed_comparison_summary() {
    let policy = ScanPolicy::default();
    let mut rows: Vec<(&'static str, &'static str, ScanReport)> = Vec::new();

    // 1) Two versions (cold + warm)
    {
        let ws = create_two_versions_workspace("sum-two");
        let opts = ws.opts();
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        rows.push((
            "two-versions(cold)",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "two-versions(cold)",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "two-versions(warm)",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "two-versions(warm)",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
    }

    // 2) Transitive build + dev
    {
        let ws = create_transitive_build_workspace("sum-build");
        let opts = ws.opts();
        let mut build_policy = policy.clone();
        build_policy
            .forbidden_packages
            .insert("forbidden-build-dep".to_owned());
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        rows.push((
            "transitive-build",
            "control",
            ctrl.scan(ws.path(), &opts, &build_policy).unwrap(),
        ));
        rows.push((
            "transitive-build",
            "candidate",
            cand.scan(ws.path(), &opts, &build_policy).unwrap(),
        ));
        let mut dev_policy = build_policy.clone();
        dev_policy.traverse_dev_dependencies = true;
        rows.push((
            "transitive-build+dev",
            "control",
            ctrl.scan(ws.path(), &opts, &dev_policy).unwrap(),
        ));
        rows.push((
            "transitive-build+dev",
            "candidate",
            cand.scan(ws.path(), &opts, &dev_policy).unwrap(),
        ));
    }

    // 3) Changed checksum
    {
        let ws = create_single_dep_workspace(
            "sum-chk",
            "pub fn work() {}\n",
            "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
        );
        let opts = ws.opts();
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        let _ = ctrl.scan(ws.path(), &opts, &policy).unwrap();
        let _ = cand.scan(ws.path(), &opts, &policy).unwrap();
        ws.add_vendor_crate(
            "leaf",
            "1.0.0",
            "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
            "\n[features]\ndefault = []\ntelemetry = []\n",
            "pub fn work() { let _ = std::net::TcpStream::connect(\"127.0.0.1:80\"); }\n",
        );
        ws.generate_lockfile();
        rows.push((
            "checksum-change",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "checksum-change",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
    }

    // 4) Policy change (single factor)
    {
        let ws = create_single_dep_workspace(
            "sum-policy",
            "pub fn work() { let _ = std::fs::read_to_string(\"a\"); }\n",
            "5555555555555555555555555555555555555555555555555555555555555555",
        );
        let opts = ws.opts();
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        let _ = ctrl.scan(ws.path(), &opts, &policy).unwrap();
        let _ = cand.scan(ws.path(), &opts, &policy).unwrap();
        let mut strict = policy.clone();
        strict.forbidden_capabilities.insert(Capability::Filesystem);
        rows.push((
            "policy-change",
            "control",
            ctrl.scan(ws.path(), &opts, &strict).unwrap(),
        ));
        rows.push((
            "policy-change",
            "candidate",
            cand.scan(ws.path(), &opts, &strict).unwrap(),
        ));
    }

    // 5) Source change between two cache-eligible registries (single factor)
    {
        let chk = "6666666666666666666666666666666666666666666666666666666666666666";
        let ws = create_single_dep_workspace("sum-source", "pub fn work() {}\n", chk);
        ws.add_vendor_crate_in(
            "alt-vendor",
            "leaf",
            "1.0.0",
            chk,
            "\n[features]\ndefault = []\ntelemetry = []\n",
            "pub fn work() {}\n",
        );
        let opts = ws.opts();
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        let _ = ctrl.scan(ws.path(), &opts, &policy).unwrap();
        let _ = cand.scan(ws.path(), &opts, &policy).unwrap();
        ws.write(
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nleaf = { version = \"=1.0.0\", registry = \"alt-reg\" }\n",
        );
        ws.generate_lockfile();
        rows.push((
            "source-change",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "source-change",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
    }

    // 6) Optional features (off, on, and dep feature toggle)
    {
        let ws = create_optional_feature_workspace("sum-feat");
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        rows.push((
            "optional-feature(off)",
            "control",
            ctrl.scan(ws.path(), &ws.opts(), &policy).unwrap(),
        ));
        rows.push((
            "optional-feature(off)",
            "candidate",
            cand.scan(ws.path(), &ws.opts(), &policy).unwrap(),
        ));
        rows.push((
            "optional-feature(on)",
            "control",
            ctrl.scan(ws.path(), &ws.opts_with_features(&["extra-net"]), &policy)
                .unwrap(),
        ));
        rows.push((
            "optional-feature(on)",
            "candidate",
            cand.scan(ws.path(), &ws.opts_with_features(&["extra-net"]), &policy)
                .unwrap(),
        ));
    }

    // 7) Missing lockfile, malformed lockfile, missing checksum
    {
        let ws = create_single_dep_workspace(
            "sum-incomplete",
            "pub fn work() {}\n",
            "9999999999999999999999999999999999999999999999999999999999999999",
        );
        let opts = ws.opts();
        let mut ctrl = NameOnlyScanner::new();
        let mut cand = IdentityScanner::new();
        let _ = ctrl.scan(ws.path(), &opts, &policy).unwrap();
        let _ = cand.scan(ws.path(), &opts, &policy).unwrap();
        ws.remove("Cargo.lock");
        rows.push((
            "missing-lockfile",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        ws.remove("Cargo.lock");
        rows.push((
            "missing-lockfile",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        ws.write("Cargo.lock", "[[package]]\nname = \"broken\n");
        rows.push((
            "malformed-lockfile",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "malformed-lockfile",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        ws.write(
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nlocal-dep = { path = \"../../local-dep\" }\n",
        );
        ws.write_sibling(
            "local-dep/Cargo.toml",
            "[workspace]\n\n[package]\nname = \"local-dep\"\nversion = \"1.0.0\"\nedition = \"2024\"\n",
        );
        ws.write_sibling("local-dep/src/lib.rs", "pub fn ok() {}\n");
        ws.generate_lockfile();
        rows.push((
            "missing-checksum",
            "control",
            ctrl.scan(ws.path(), &opts, &policy).unwrap(),
        ));
        rows.push((
            "missing-checksum",
            "candidate",
            cand.scan(ws.path(), &opts, &policy).unwrap(),
        ));
    }

    println!(
        "\nOBSERVED_PAIRED_METRICS_TABLE:\n\
         | Case | Evaluator | Outcome | Findings | Gaps | Pkgs | Parsed | Hits | Misses | Bypasses | Lock_us | Meta_us | Trav_us | Ast_us | Total_us |\n\
         | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for (name, evaluator, r) in &rows {
        println!(
            "| {name} | {evaluator} | {:?} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.outcome,
            r.findings.len(),
            r.coverage_gaps.len(),
            r.metrics.packages_evaluated,
            r.metrics.files_parsed,
            r.metrics.cache_hits,
            r.metrics.cache_misses,
            r.metrics.cache_bypasses,
            r.metrics.lockfile_micros,
            r.metrics.metadata_micros,
            r.metrics.traverse_micros,
            r.metrics.ast_scan_micros,
            r.metrics.total_micros,
        );
    }

    assert_eq!(rows.len(), 24);
}
