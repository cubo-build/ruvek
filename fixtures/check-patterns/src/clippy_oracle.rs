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

        let (default_exit_code, default_sev, unrelated_default) =
            self.run_clippy(&src_path, &safe_name, needs_external, "-W")?;
        if default_exit_code != 0 {
            return Err(format!(
                "scenario `{scenario_id}` failed to compile under clippy-driver -W (rc={default_exit_code})"
            ));
        }
        let (deny_exit_code, deny_sev, _) =
            self.run_clippy(&src_path, &safe_name, needs_external, "-D")?;

        let elapsed_micros = start.elapsed().as_micros();
        let verdict = if let Some(ref sev) = deny_sev {
            Verdict::Detected {
                await_line: 0,
                binding: "clippy::await_holding_lock".to_owned(),
                reason: format!(
                    "default={:?}(rc={default_exit_code}), deny={sev}(rc={deny_exit_code})",
                    default_sev.as_deref().unwrap_or("none")
                ),
            }
        } else {
            Verdict::Clean
        };

        Ok(ClippyRun {
            verdict,
            default_severity: default_sev,
            default_exit_code,
            deny_severity: deny_sev,
            deny_exit_code,
            unrelated_lints: unrelated_default,
            elapsed_micros,
        })
    }

    fn run_clippy(
        &self,
        src_path: &Path,
        crate_name: &str,
        needs_external: bool,
        level_flag: &str,
    ) -> Result<(i32, Option<String>, Vec<String>), String> {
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
        let mut unrelated: Vec<String> = Vec::new();

        for line in stderr.lines() {
            if !line.starts_with('{') {
                continue;
            }
            if let Some(code) = extract_json_code(line) {
                let level = extract_json_string(line, "level").unwrap_or_default();
                if code == "clippy::await_holding_lock" {
                    await_holding_lock_level = Some(level);
                } else if !code.is_empty() && !unrelated.contains(&code) {
                    unrelated.push(code);
                }
            }
        }

        Ok((exit_code, await_holding_lock_level, unrelated))
    }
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
