use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::Verdict;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const EXTERNAL_SYNC_LIB: &str = r#"
pub struct Gate<T>(std::sync::Mutex<T>);

pub struct GateGuard<'a, T>(std::sync::MutexGuard<'a, T>);

impl<T> Gate<T> {
    pub fn acquire(&self) -> GateGuard<'_, T> {
        GateGuard(self.0.lock().unwrap())
    }
}

impl<T: Copy> GateGuard<'_, T> {
    pub fn value(&self) -> T {
        *self.0
    }
}

pub struct CustomMutex<T>(std::sync::Mutex<T>);

pub struct CustomMutexGuard<'a, T>(std::sync::MutexGuard<'a, T>);

impl<T> CustomMutex<T> {
    pub fn lock(&self) -> CustomMutexGuard<'_, T> {
        CustomMutexGuard(self.0.lock().unwrap())
    }
}

impl<T: Copy> CustomMutexGuard<'_, T> {
    pub fn value(&self) -> T {
        *self.0
    }
}
"#;

const YIELD_NOW_PRELUDE: &str = r#"
async fn yield_now() {
    struct YieldOnce(bool);
    impl std::future::Future for YieldOnce {
        type Output = ();
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            if self.0 {
                std::task::Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        }
    }
    YieldOnce(false).await;
}
"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClippyRun {
    pub verdict: Verdict,
    pub default_severity: Option<String>,
    pub default_exit_code: i32,
    pub deny_severity: Option<String>,
    pub deny_exit_code: i32,
    pub unrelated_lints: Vec<String>,
    pub elapsed_micros: u128,
}

pub struct ClippyStableOracle {
    sysroot: PathBuf,
    clippy_driver: PathBuf,
    rustc: PathBuf,
    temp_dir: PathBuf,
    external_rlib: PathBuf,
}

impl ClippyStableOracle {
    pub fn new() -> Result<Self, String> {
        let output = Command::new("rustc")
            .args(["+stable", "--print", "sysroot"])
            .output()
            .map_err(|err| format!("failed to locate stable sysroot: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "rustc +stable --print sysroot failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        let clippy_driver = sysroot.join("bin").join("clippy-driver");
        let rustc = sysroot.join("bin").join("rustc");
        if !clippy_driver.is_file() {
            return Err(format!(
                "clippy-driver not found at {}",
                clippy_driver.display()
            ));
        }

        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_dir =
            std::env::temp_dir().join(format!("ruvek-patterns-clippy-{}-{id}", std::process::id()));
        fs::create_dir_all(&temp_dir).map_err(|err| format!("failed to create temp dir: {err}"))?;

        let ext_src = temp_dir.join("external_sync.rs");
        let external_rlib = temp_dir.join("libexternal_sync.rlib");
        fs::write(&ext_src, EXTERNAL_SYNC_LIB)
            .map_err(|err| format!("failed to write external_sync.rs: {err}"))?;

        let compile_ext = Command::new(&rustc)
            .args([
                "--crate-name",
                "external_sync",
                "--crate-type=lib",
                "--edition=2024",
                "--sysroot",
            ])
            .arg(&sysroot)
            .arg(&ext_src)
            .arg("-o")
            .arg(&external_rlib)
            .output()
            .map_err(|err| format!("failed to compile external_sync: {err}"))?;
        if !compile_ext.status.success() {
            return Err(format!(
                "external_sync compilation failed: {}",
                String::from_utf8_lossy(&compile_ext.stderr)
            ));
        }

        Ok(Self {
            sysroot,
            clippy_driver,
            rustc,
            temp_dir,
            external_rlib,
        })
    }

    pub fn version_string(&self) -> String {
        let clippy = Command::new(&self.clippy_driver)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        let rustc = Command::new(&self.rustc)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        format!("{rustc} / {clippy}")
    }

    pub fn evaluate(
        &self,
        scenario_id: &str,
        source: &str,
        needs_external: bool,
    ) -> Result<ClippyRun, String> {
        let start = Instant::now();
        let safe_name: String = scenario_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let src_path = self.temp_dir.join(format!("case_{safe_name}.rs"));
        let full_source = format!("{YIELD_NOW_PRELUDE}\n{source}\n");
        fs::write(&src_path, &full_source)
            .map_err(|err| format!("failed to write scenario file: {err}"))?;

        let default_mode = self.run_clippy(&src_path, &safe_name, needs_external, "-W")?;
        let deny_mode = self.run_clippy(&src_path, &safe_name, needs_external, "-D")?;

        if !default_mode.unrelated_errors.is_empty() {
            return Err(format!(
                "scenario `{scenario_id}` emitted unrelated errors under -W: {:?}",
                default_mode.unrelated_errors
            ));
        }
        if !deny_mode.unrelated_errors.is_empty() {
            return Err(format!(
                "scenario `{scenario_id}` emitted unrelated errors under -D: {:?}",
                deny_mode.unrelated_errors
            ));
        }

        let elapsed_micros = start.elapsed().as_micros();
        let verdict = match (
            default_mode.exit_code,
            default_mode.await_holding_lock_level.as_deref(),
            deny_mode.exit_code,
            deny_mode.await_holding_lock_level.as_deref(),
        ) {
            (0, None, 0, None) => Verdict::Clean,
            (0, Some("warning"), deny_rc, Some("error")) if deny_rc != 0 => Verdict::Detected {
                await_line: 0,
                binding: "clippy::await_holding_lock".to_owned(),
                reason: format!("default=\"warning\"(rc=0), deny=error(rc={deny_rc})"),
            },
            (def_rc, def_sev, deny_rc, deny_sev) => {
                return Err(format!(
                    "incoherent clippy-driver outcome on `{scenario_id}`: -W=(rc={def_rc}, sev={def_sev:?}), -D=(rc={deny_rc}, sev={deny_sev:?})"
                ));
            }
        };

        Ok(ClippyRun {
            verdict,
            default_severity: default_mode.await_holding_lock_level,
            default_exit_code: default_mode.exit_code,
            deny_severity: deny_mode.await_holding_lock_level,
            deny_exit_code: deny_mode.exit_code,
            unrelated_lints: default_mode.unrelated_lints,
            elapsed_micros,
        })
    }

    fn run_clippy(
        &self,
        src_path: &Path,
        crate_name: &str,
        needs_external: bool,
        level_flag: &str,
    ) -> Result<ModeOutput, String> {
        let out_rmeta = self
            .temp_dir
            .join(format!("lib{crate_name}_{level_flag}.rmeta"));
        let mut cmd = Command::new(&self.clippy_driver);
        cmd.args([
            "--crate-name",
            crate_name,
            "--crate-type=lib",
            "--edition=2024",
            "--emit=metadata",
            "--error-format=json",
            "--sysroot",
        ])
        .arg(&self.sysroot)
        .arg(level_flag)
        .arg("clippy::await_holding_lock")
        .arg("-o")
        .arg(&out_rmeta)
        .arg(src_path);

        if needs_external {
            cmd.arg("--extern")
                .arg(format!("external_sync={}", self.external_rlib.display()));
        }

        let output = cmd
            .output()
            .map_err(|err| format!("failed to run clippy-driver: {err}"))?;
        let exit_code = output.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&output.stderr);

        let mut await_holding_lock_level: Option<String> = None;
        let mut unrelated_lints: Vec<String> = Vec::new();
        let mut unrelated_errors: Vec<String> = Vec::new();

        for line in stderr.lines() {
            if !line.starts_with('{') {
                continue;
            }
            let Some(level) = extract_json_string(line, "level") else {
                continue;
            };
            if let Some(code) = extract_json_code(line) {
                if code == "clippy::await_holding_lock" {
                    await_holding_lock_level = Some(level);
                } else if !code.is_empty() {
                    if level == "error" && !unrelated_errors.contains(&code) {
                        unrelated_errors.push(code.clone());
                    }
                    if !unrelated_lints.contains(&code) {
                        unrelated_lints.push(code);
                    }
                }
            } else if level == "error" {
                let message = extract_json_string(line, "message")
                    .unwrap_or_else(|| "unnamed error".to_owned());
                if !message.starts_with("aborting due to") && !unrelated_errors.contains(&message) {
                    unrelated_errors.push(message);
                }
            }
        }

        Ok(ModeOutput {
            exit_code,
            await_holding_lock_level,
            unrelated_lints,
            unrelated_errors,
        })
    }
}

struct ModeOutput {
    exit_code: i32,
    await_holding_lock_level: Option<String>,
    unrelated_lints: Vec<String>,
    unrelated_errors: Vec<String>,
}

impl Drop for ClippyStableOracle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn extract_json_code(line: &str) -> Option<String> {
    let idx = line.find("\"code\":{")?;
    let rest = &line[idx + "\"code\":{".len()..];
    extract_json_string(rest, "code")
}

fn extract_json_string(haystack: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = haystack.find(&needle)? + needle.len();
    let rest = &haystack[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}
