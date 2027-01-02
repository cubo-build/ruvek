//! Independent feature-by-target offline build oracle: removes one direct dependency
//! at a time ONLY in exclusive copies of the workspace and proves the original workspace
//! remains byte-for-byte unchanged.

use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::identity::{DirectDependency, UnusedVerdict, unavailable_target_reason};
use crate::metadata::{MemberTargetInfo, ResolvedWorkspace};

#[derive(Clone, Debug)]
pub struct CheckInvocation {
    pub label: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct DependencyBuildResult {
    pub dependency: DirectDependency,
    pub verdict: UnusedVerdict,
    pub checks_run: usize,
    pub duration_micros: u128,
}

#[derive(Clone, Debug)]
pub struct OracleReport {
    pub baseline_checks_run: usize,
    pub baseline_micros: u128,
    pub results: Vec<DependencyBuildResult>,
    pub total_micros: u128,
    pub original_unchanged: bool,
}

/// Evaluates every direct dependency in `resolved` by removing one entry at a time in
/// exclusive copies under `scratch_root` and running independent offline `cargo check`
/// commands across targets and features.
pub fn evaluate_by_copy_removal(
    resolved: &ResolvedWorkspace,
    scratch_root: &Path,
    cargo_home: Option<&Path>,
) -> io::Result<OracleReport> {
    let total_start = Instant::now();
    let before_snapshot = snapshot_tree(&resolved.workspace_root)?;

    let shared_target_dir = scratch_root.join("oracle-target");
    std::fs::create_dir_all(&shared_target_dir)?;

    // 1. Baseline check on an intact exclusive copy (with --locked).
    let baseline_copy = scratch_root.join("copy-baseline");
    copy_workspace_excluding_target(&resolved.workspace_root, &baseline_copy)?;
    let baseline_start = Instant::now();
    let mut baseline_checks_run = 0usize;
    for member in &resolved.members {
        let checks = planned_checks_for_member(member);
        for check in &checks {
            baseline_checks_run += 1;
            let ok = run_cargo_check(
                &baseline_copy,
                &shared_target_dir,
                cargo_home,
                &check.args,
                true,
            )?;
            if !ok {
                return Err(io::Error::other(format!(
                    "baseline check failed for {} ({})",
                    member.name, check.label
                )));
            }
        }
    }
    let baseline_micros = baseline_start.elapsed().as_micros();
    let _ = std::fs::remove_dir_all(&baseline_copy);

    let member_map: BTreeMap<&str, &MemberTargetInfo> = resolved
        .members
        .iter()
        .map(|m| (m.name.as_str(), m))
        .collect();

    // 2. One-at-a-time removal in exclusive copies.
    let mut results = Vec::with_capacity(resolved.direct_dependencies.len());
    for (idx, dep) in resolved.direct_dependencies.iter().enumerate() {
        let dep_start = Instant::now();
        let copy_dir = scratch_root.join(format!("copy-dep-{idx:02}-{}", dep.manifest_key));
        copy_workspace_excluding_target(&resolved.workspace_root, &copy_dir)?;

        let copy_manifest = resolve_copy_manifest_path(&copy_dir, &dep.member_manifest_rel)?;
        let original_toml = std::fs::read_to_string(&copy_manifest)?;
        let mutated_toml = remove_dependency_from_manifest(&original_toml, dep)?;
        std::fs::write(&copy_manifest, mutated_toml)?;

        let member = member_map
            .get(dep.member_name.as_str())
            .ok_or_else(|| io::Error::other(format!("unknown member '{}'", dep.member_name)))?;
        let checks = planned_checks_for_member(member);

        let mut broken_checks = Vec::new();
        let mut passed = 0usize;
        for check in &checks {
            // In the mutated copy we omit `--locked` because removing a dep updates `Cargo.lock`.
            let ok = run_cargo_check(
                &copy_dir,
                &shared_target_dir,
                cargo_home,
                &check.args,
                false,
            )?;
            if ok {
                passed += 1;
            } else {
                broken_checks.push(check.label.clone());
            }
        }

        let _ = std::fs::remove_dir_all(&copy_dir);
        let duration_micros = dep_start.elapsed().as_micros();

        let verdict = if !broken_checks.is_empty() {
            UnusedVerdict::Necessary { broken_checks }
        } else if let Some(reason) = unavailable_target_reason(dep.target_cfg.as_deref()) {
            // Critical fail-closed rule: incomplete coverage cannot justify deletion!
            UnusedVerdict::IncompleteCoverage {
                reason,
                host_checks_passed: passed,
            }
        } else {
            UnusedVerdict::Unused {
                checks_passed: passed,
            }
        };

        results.push(DependencyBuildResult {
            dependency: dep.clone(),
            verdict,
            checks_run: checks.len(),
            duration_micros,
        });
    }

    let _ = std::fs::remove_dir_all(&shared_target_dir);
    let after_snapshot = snapshot_tree(&resolved.workspace_root)?;
    if before_snapshot != after_snapshot {
        return Err(io::Error::other(
            "original workspace was modified during copy-removal evaluation",
        ));
    }

    Ok(OracleReport {
        baseline_checks_run,
        baseline_micros,
        results,
        total_micros: total_start.elapsed().as_micros(),
        original_unchanged: true,
    })
}

/// Validates BEFORE any read/write that `member_manifest_rel` is strictly relative
/// (normal path components only, no absolute/prefix/root/`..` segments), not a symlink,
/// and canonically contained inside `copy_dir`.
pub fn resolve_copy_manifest_path(
    copy_dir: &Path,
    member_manifest_rel: &Path,
) -> io::Result<PathBuf> {
    if member_manifest_rel.as_os_str().is_empty() || member_manifest_rel.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing absolute or empty manifest path '{}'",
                member_manifest_rel.display()
            ),
        ));
    }
    for component in member_manifest_rel.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing non-normalized or escaping manifest path '{}'",
                    member_manifest_rel.display()
                ),
            ));
        }
    }

    let canonical_copy = std::fs::canonicalize(copy_dir)?;
    let candidate = canonical_copy.join(member_manifest_rel);
    let meta = std::fs::symlink_metadata(&candidate)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink or non-file manifest target '{}'",
                candidate.display()
            ),
        ));
    }
    let canonical_candidate = std::fs::canonicalize(&candidate)?;
    if !canonical_candidate.starts_with(&canonical_copy) || canonical_candidate == canonical_copy {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing manifest path '{}' outside exclusive copy '{}'",
                canonical_candidate.display(),
                canonical_copy.display()
            ),
        ));
    }
    Ok(canonical_candidate)
}

fn planned_checks_for_member(member: &MemberTargetInfo) -> Vec<CheckInvocation> {
    let mut checks = Vec::new();

    // Default features across all present target kinds.
    if member.has_lib {
        checks.push(CheckInvocation {
            label: format!("{}:lib(default)", member.name),
            args: vec!["-p".into(), member.name.clone(), "--lib".into()],
        });
    }
    if member.has_bins {
        checks.push(CheckInvocation {
            label: format!("{}:bins(default)", member.name),
            args: vec!["-p".into(), member.name.clone(), "--bins".into()],
        });
    }
    if member.has_tests {
        checks.push(CheckInvocation {
            label: format!("{}:tests(default)", member.name),
            args: vec!["-p".into(), member.name.clone(), "--tests".into()],
        });
    }
    if member.has_examples {
        checks.push(CheckInvocation {
            label: format!("{}:examples(default)", member.name),
            args: vec!["-p".into(), member.name.clone(), "--examples".into()],
        });
    }

    // Per-feature checks across lib, tests, and examples.
    for feat in &member.features {
        if member.has_lib {
            checks.push(CheckInvocation {
                label: format!("{}:lib(feature:{feat})", member.name),
                args: vec![
                    "-p".into(),
                    member.name.clone(),
                    "--lib".into(),
                    "--features".into(),
                    feat.clone(),
                ],
            });
        }
        if member.has_examples {
            checks.push(CheckInvocation {
                label: format!("{}:examples(feature:{feat})", member.name),
                args: vec![
                    "-p".into(),
                    member.name.clone(),
                    "--examples".into(),
                    "--features".into(),
                    feat.clone(),
                ],
            });
        }
    }

    // --all-features across all targets.
    if !member.features.is_empty() {
        checks.push(CheckInvocation {
            label: format!("{}:all-targets(all-features)", member.name),
            args: vec![
                "-p".into(),
                member.name.clone(),
                "--all-targets".into(),
                "--all-features".into(),
            ],
        });
    }

    checks
}

fn run_cargo_check(
    workspace_dir: &Path,
    target_dir: &Path,
    cargo_home: Option<&Path>,
    extra_args: &[String],
    locked: bool,
) -> io::Result<bool> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_dir)
        .arg("check")
        .arg("--offline")
        .args(extra_args)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_JOBS", "1")
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_NET_OFFLINE", "true");
    if locked {
        cmd.arg("--locked");
    }
    if let Some(home) = cargo_home {
        cmd.env("CARGO_HOME", home);
    }
    let output = cmd.output()?;
    Ok(output.status.success())
}

/// Removes a single direct dependency line from its exact TOML section in a copy of `Cargo.toml`,
/// and strips `"dep:<key>"` references from `[features]` if the dependency is optional.
fn remove_dependency_from_manifest(toml_text: &str, dep: &DirectDependency) -> io::Result<String> {
    let expected_section = match &dep.target_cfg {
        Some(cfg) => format!("[target.'{cfg}'.{}]", dep.kind.manifest_section()),
        None => format!("[{}]", dep.kind.manifest_section()),
    };

    let mut out = String::with_capacity(toml_text.len());
    let mut current_section = String::new();
    let mut removed = false;

    for raw_line in toml_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = trimmed.to_owned();
            out.push_str(raw_line);
            out.push('\n');
            continue;
        }

        if current_section == expected_section
            && let Some((lhs, _)) = trimmed.split_once('=')
            && lhs.trim() == dep.manifest_key
        {
            removed = true;
            continue;
        }

        if dep.optional && current_section == "[features]" {
            let cleaned = strip_optional_dep_from_feature_line(raw_line, &dep.manifest_key);
            out.push_str(&cleaned);
            out.push('\n');
            continue;
        }

        out.push_str(raw_line);
        out.push('\n');
    }

    if !removed {
        return Err(io::Error::other(format!(
            "failed to locate '{}' in section '{}' of {}",
            dep.manifest_key,
            expected_section,
            dep.member_manifest_rel.display()
        )));
    }
    Ok(out)
}

fn strip_optional_dep_from_feature_line(line: &str, key: &str) -> String {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return line.to_owned();
    };
    let trimmed_rhs = rhs.trim();
    let Some(inner) = trimmed_rhs
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return line.to_owned();
    };
    let dep_token = format!("\"dep:{key}\"");
    let plain_token = format!("\"{key}\"");
    let kept: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty() && *item != dep_token && *item != plain_token)
        .collect();
    format!("{} = [{}]", lhs.trim(), kept.join(", "))
}

pub fn snapshot_tree(root: &Path) -> io::Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut map = BTreeMap::new();
    collect_snapshot(root, root, &mut map)?;
    Ok(map)
}

fn collect_snapshot(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        if file_name == "target" {
            continue;
        }
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_snapshot(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.insert(rel, std::fs::read(&path)?);
        }
    }
    Ok(())
}

fn copy_workspace_excluding_target(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "target" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if entry.metadata()?.is_dir() {
            copy_workspace_excluding_target(&src_path, &dst_path)?;
        } else {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}
