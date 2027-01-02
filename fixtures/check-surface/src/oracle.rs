use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct CrateRevision {
    pub files: BTreeMap<String, String>,
    pub declared_features: Vec<String>,
    pub uses_ext_dep: bool,
}

impl CrateRevision {
    pub fn single_lib(lib_rs: impl Into<String>) -> Self {
        let mut files = BTreeMap::new();
        files.insert("src/lib.rs".to_owned(), lib_rs.into());
        Self {
            files,
            declared_features: Vec::new(),
            uses_ext_dep: false,
        }
    }

    pub fn with_file(mut self, rel_path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(rel_path.into(), content.into());
        self
    }

    pub fn with_declared_features(
        mut self,
        features: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.declared_features = features.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_ext_dep(mut self) -> Self {
        self.uses_ext_dep = true;
        self
    }
}

#[derive(Debug, Clone)]
pub struct ConsumerSpec {
    pub main_rs: String,
    pub enabled_features: Vec<String>,
    pub uses_ext_dep: bool,
}

impl ConsumerSpec {
    pub fn new(main_rs: impl Into<String>) -> Self {
        Self {
            main_rs: main_rs.into(),
            enabled_features: Vec::new(),
            uses_ext_dep: false,
        }
    }

    pub fn with_features(mut self, features: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.enabled_features = features.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_ext_dep(mut self) -> Self {
        self.uses_ext_dep = true;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedDiagnostic {
    pub code: &'static str,
    pub snippet: &'static str,
    pub extra_snippet: Option<&'static str>,
}

impl ExpectedDiagnostic {
    pub const fn new(code: &'static str, snippet: &'static str) -> Self {
        Self {
            code,
            snippet,
            extra_snippet: None,
        }
    }

    pub const fn with_extra(mut self, extra: &'static str) -> Self {
        self.extra_snippet = Some(extra);
        self
    }
}

#[derive(Debug, Clone)]
pub struct OracleOutcome {
    pub compiles: bool,
    pub consumer_compile_failed: bool,
    pub error_codes: Vec<String>,
    pub elapsed_us: u128,
    pub diagnostic_excerpt: String,
    pub stderr: String,
}

impl OracleOutcome {
    pub fn from_output(success: bool, elapsed_us: u128, stderr: String) -> Self {
        let error_codes = extract_rustc_error_codes(&stderr);
        let consumer_compile_failed =
            !success && !error_codes.is_empty() && stderr.contains("could not compile `consumer`");
        let diagnostic_excerpt = stderr
            .lines()
            .find(|line| line.starts_with("error[E"))
            .or_else(|| stderr.lines().find(|line| line.starts_with("error")))
            .unwrap_or("")
            .to_owned();
        Self {
            compiles: success,
            consumer_compile_failed,
            error_codes,
            elapsed_us,
            diagnostic_excerpt,
            stderr,
        }
    }

    pub fn matches_expected_break(&self, expected: &ExpectedDiagnostic) -> bool {
        if self.compiles || !self.consumer_compile_failed {
            return false;
        }
        let has_code = self.error_codes.iter().any(|code| code == expected.code);
        let has_snippet = self.stderr.contains(expected.snippet);
        let has_extra = expected
            .extra_snippet
            .is_none_or(|extra| self.stderr.contains(extra));
        has_code && has_snippet && has_extra
    }
}

fn extract_rustc_error_codes(stderr: &str) -> Vec<String> {
    let mut codes = Vec::new();
    for line in stderr.lines() {
        if let Some(rest) = line.strip_prefix("error[")
            && let Some((code, _)) = rest.split_once("]:")
            && code.starts_with('E')
            && code.len() == 5
            && code[1..].bytes().all(|b| b.is_ascii_digit())
            && !codes.iter().any(|existing| existing == code)
        {
            codes.push(code.to_owned());
        }
    }
    codes
}

#[derive(Debug, Clone)]
pub struct PairOracleReport {
    pub before: OracleOutcome,
    pub after: OracleOutcome,
}

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Result<Self, String> {
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let safe_label: String = label
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let root = std::env::temp_dir().join(format!("ruvek-surface-{pid}-{seq}-{safe_label}"));
        fs::create_dir_all(&root)
            .map_err(|err| format!("create_dir_all {}: {err}", root.display()))?;
        Ok(Self { root })
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn materialize_revision(dir: &Path, revision: &CrateRevision) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| format!("create {}: {err}", dir.display()))?;
    let mut cargo_toml =
        String::from("[package]\nname = \"target-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    if !revision.declared_features.is_empty() {
        cargo_toml.push_str("\n[features]\n");
        for feature in &revision.declared_features {
            cargo_toml.push_str(&format!("{feature} = []\n"));
        }
    }
    if revision.uses_ext_dep {
        cargo_toml.push_str("\n[dependencies]\next-dep = { path = \"../ext-dep\" }\n");
    }
    fs::write(dir.join("Cargo.toml"), cargo_toml)
        .map_err(|err| format!("write target-lib Cargo.toml: {err}"))?;

    for (rel, content) in &revision.files {
        let target = dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create {}: {err}", parent.display()))?;
        }
        fs::write(&target, content).map_err(|err| format!("write {}: {err}", target.display()))?;
    }
    Ok(())
}

pub fn check_pair(
    label: &str,
    before: &CrateRevision,
    after: &CrateRevision,
    consumer: &ConsumerSpec,
) -> Result<PairOracleReport, String> {
    let before_outcome = check_single(&format!("{label}-before"), before, consumer)?;
    let after_outcome = check_single(&format!("{label}-after"), after, consumer)?;
    Ok(PairOracleReport {
        before: before_outcome,
        after: after_outcome,
    })
}

fn check_single(
    label: &str,
    revision: &CrateRevision,
    consumer: &ConsumerSpec,
) -> Result<OracleOutcome, String> {
    let workspace = TempWorkspace::new(label)?;
    let root = workspace.path();

    if revision.uses_ext_dep || consumer.uses_ext_dep {
        let ext_dir = root.join("ext-dep");
        fs::create_dir_all(ext_dir.join("src"))
            .map_err(|err| format!("create ext-dep/src: {err}"))?;
        fs::write(
            ext_dir.join("Cargo.toml"),
            "[package]\nname = \"ext-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .map_err(|err| format!("write ext-dep Cargo.toml: {err}"))?;
        fs::write(
            ext_dir.join("src/lib.rs"),
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct ExternalToken(u32);\nimpl ExternalToken {\n    pub fn new(value: u32) -> Self { Self(value) }\n}\n",
        )
        .map_err(|err| format!("write ext-dep src/lib.rs: {err}"))?;
    }

    materialize_revision(&root.join("target-lib"), revision)?;

    let consumer_dir = root.join("consumer");
    fs::create_dir_all(consumer_dir.join("src"))
        .map_err(|err| format!("create consumer/src: {err}"))?;

    let features_list = consumer
        .enabled_features
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut consumer_toml = format!(
        "[workspace]\n\n[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ntarget-lib = {{ path = \"../target-lib\", default-features = false, features = [{features_list}] }}\n"
    );
    if consumer.uses_ext_dep {
        consumer_toml.push_str("ext-dep = { path = \"../ext-dep\" }\n");
    }
    fs::write(consumer_dir.join("Cargo.toml"), consumer_toml)
        .map_err(|err| format!("write consumer Cargo.toml: {err}"))?;
    fs::write(consumer_dir.join("src/lib.rs"), &consumer.main_rs)
        .map_err(|err| format!("write consumer src/lib.rs: {err}"))?;

    let target_dir = root.join("target");
    let started = Instant::now();
    let output = Command::new("cargo")
        .arg("+stable")
        .arg("check")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(consumer_dir.join("Cargo.toml"))
        .env("CARGO_BUILD_JOBS", "1")
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", &target_dir)
        .output()
        .map_err(|err| format!("spawn cargo +stable check --offline: {err}"))?;
    let elapsed_us = started.elapsed().as_micros();

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok(OracleOutcome::from_output(
        output.status.success(),
        elapsed_us,
        stderr,
    ))
}
