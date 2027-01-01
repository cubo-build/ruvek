// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reproducible occurrence-baseline comparison fixture for `cubo-build/ruvek#8`,
//! reconciled directly with `ruvek::check` report schema v1.
//!
//! Kept strictly in test scope so production behavior remains unchanged.

#![cfg(feature = "check")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::check::{CheckOutcome, CheckReport, SCHEMA_VERSION, check};

const RULE_ID: &str = "test-conditional-assertion";
const POLICY_FILE: &str = ".ruvek-policy.toml";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir");
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("ruvek-bf-{prefix}-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("failed to create temp dir: {err}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct GitFixture {
    dir: TempDir,
}

impl GitFixture {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.write(
            "Cargo.toml",
            "[package]\nname = \"fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        repo.write(
            POLICY_FILE,
            "required_rules = [\"test-conditional-assertion\"]\n",
        );
        repo
    }

    fn write(&self, rel: &str, contents: &str) {
        self.write_bytes(rel, contents.as_bytes());
    }

    fn write_bytes(&self, rel: &str, contents: &[u8]) {
        let path = self.dir.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, contents).expect("write fixture file");
    }

    fn remove(&self, rel: &str) {
        fs::remove_file(self.dir.path().join(rel)).expect("remove fixture file");
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
        self.git_stdout(&["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn git_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(self.dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .args([
                "-c",
                "user.name=Ruvek Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.autocrlf=false",
            ])
            .args(args);
        cmd
    }

    fn git(&self, args: &[&str]) {
        let output = self.git_cmd(args).output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn git_stdout(&self, args: &[&str]) -> String {
        let output = self.git_cmd(args).output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8 git output")
    }

    fn resolve_commit(&self, reference: &str) -> Option<String> {
        let peeled = format!("{reference}^{{commit}}");
        let output = self
            .git_cmd(&["rev-parse", "--verify", "--quiet", &peeled])
            .output()
            .expect("run git rev-parse");
        if output.status.success() {
            Some(
                String::from_utf8(output.stdout)
                    .expect("utf-8 commit")
                    .trim()
                    .to_owned(),
            )
        } else {
            None
        }
    }

    fn snapshot_blobs(&self, commit: &str) -> BTreeMap<String, String> {
        let output = self
            .git_cmd(&["ls-tree", "-r", "-z", commit])
            .output()
            .expect("run git ls-tree");
        assert!(output.status.success(), "git ls-tree failed");
        let mut blobs = BTreeMap::new();
        for record in output.stdout.split(|byte| *byte == 0) {
            if record.is_empty() {
                continue;
            }
            let Some(tab) = record.iter().position(|byte| *byte == b'\t') else {
                continue;
            };
            let header = std::str::from_utf8(&record[..tab]).expect("utf-8 header");
            let path = std::str::from_utf8(&record[tab + 1..]).expect("utf-8 path");
            let mut fields = header.split_whitespace();
            let _mode = fields.next();
            let kind = fields.next();
            let oid = fields.next();
            if kind == Some("blob")
                && let Some(oid) = oid
            {
                blobs.insert(path.to_owned(), oid.to_owned());
            }
        }
        blobs
    }

    fn materialize_tree(&self, commit: &str, blobs: &BTreeMap<String, String>) -> TempDir {
        let out = TempDir::new("snap");
        for (rel, oid) in blobs {
            let output = self
                .git_cmd(&["cat-file", "blob", oid])
                .output()
                .expect("run git cat-file");
            assert!(
                output.status.success(),
                "git cat-file failed for {commit}:{rel}"
            );
            let target = out.path().join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create snapshot parent dirs");
            }
            fs::write(target, output.stdout).expect("write snapshot file");
        }
        out
    }

    fn git_renames(&self, base: &str, head: &str) -> BTreeMap<String, String> {
        let output = self
            .git_cmd(&["diff", "--find-renames", "--name-status", "-z", base, head])
            .output()
            .expect("run git diff --find-renames");
        assert!(output.status.success(), "git diff --find-renames failed");
        let tokens: Vec<&str> = output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|slice| !slice.is_empty())
            .map(|slice| std::str::from_utf8(slice).expect("utf-8 diff token"))
            .collect();
        let mut renames = BTreeMap::new();
        let mut index = 0;
        while index < tokens.len() {
            let status = tokens[index];
            index += 1;
            if status.starts_with('R') {
                let old_path = tokens[index];
                let new_path = tokens[index + 1];
                renames.insert(old_path.to_owned(), new_path.to_owned());
                index += 2;
            } else if status.starts_with('C') {
                index += 2;
            } else {
                index += 1;
            }
        }
        renames
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CoverageGap {
    MissingBaseRevision,
    IncompleteScan,
    InvalidBasePolicy(String),
    InvalidHeadPolicy(String),
    AmbiguousCandidateOrigins {
        base_paths: Vec<String>,
        head_path: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OccurrenceKey {
    rule: String,
    path: String,
    enclosing_modules: Vec<String>,
    excerpt: String,
    message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OccurrenceRecord {
    key: OccurrenceKey,
    raw_path: String,
    line: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
struct ComparisonDecision {
    schema_version: u32,
    base_revision: Option<String>,
    head_revision: String,
    outcome: CheckOutcome,
    complete: bool,
    existing_debt: usize,
    introduced: usize,
    fixed_count: usize,
    existing_records: Vec<OccurrenceRecord>,
    introduced_records: Vec<OccurrenceRecord>,
    unmatched_base_records: Vec<OccurrenceRecord>,
    weakened_policy_rules: Vec<String>,
    coverage_gaps: Vec<CoverageGap>,
}

fn wire_path(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn parse_policy_rules(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found_key = false;
    let mut rules = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, rhs)) = trimmed.split_once('=') else {
            return Err(format!("invalid policy line: `{trimmed}`"));
        };
        if key.trim() != "required_rules" {
            return Err(format!("unknown policy key: `{}`", key.trim()));
        }
        if found_key {
            return Err("duplicate `required_rules` key".to_owned());
        }
        found_key = true;
        let rhs = rhs.trim();
        let Some(inner) = rhs.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err("`required_rules` must be a bracketed array".to_owned());
        };
        let inner = inner.trim();
        if inner.is_empty() {
            continue;
        }
        for item in inner.split(',') {
            let item = item.trim();
            let Some(rule) = item.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                return Err(format!("invalid rule entry: `{item}`"));
            };
            if rule.is_empty() || rule.contains('"') {
                return Err(format!("invalid rule id: `{item}`"));
            }
            rules.insert(rule.to_owned());
        }
    }
    if !found_key {
        return Err("missing `required_rules` key".to_owned());
    }
    Ok(rules)
}

fn load_policy_rules(path: &Path) -> Result<BTreeSet<String>, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("cannot read policy: {err}"))?;
    parse_policy_rules(&text)
}

fn detect_ambiguous_origins(
    base_blobs: &BTreeMap<String, String>,
    head_blobs: &BTreeMap<String, String>,
    renames: &BTreeMap<String, String>,
) -> Vec<CoverageGap> {
    let mut gaps = Vec::new();
    for (reported_base, head_path) in renames {
        let Some(origin_oid) = base_blobs.get(reported_base) else {
            continue;
        };
        let head_oid = head_blobs.get(head_path);
        let mut candidates: Vec<String> = base_blobs
            .iter()
            .filter(|(base_path, oid)| {
                !head_blobs.contains_key(*base_path)
                    && (*oid == origin_oid || head_oid.is_some_and(|h| *oid == h))
            })
            .map(|(base_path, _)| base_path.clone())
            .collect();
        if candidates.len() > 1 {
            candidates.sort();
            gaps.push(CoverageGap::AmbiguousCandidateOrigins {
                base_paths: candidates,
                head_path: head_path.clone(),
            });
        }
    }
    gaps
}

fn enclosing_modules(source: &str, target_line: usize) -> Vec<String> {
    let mut stack: Vec<(String, usize)> = Vec::new();
    let mut depth = 0usize;
    for (idx, line) in source.lines().enumerate() {
        let line_no = idx + 1;
        if line_no == target_line {
            return stack.into_iter().map(|(name, _)| name).collect();
        }
        let trimmed = line.trim();
        let mod_rest = trimmed
            .strip_prefix("pub mod ")
            .or_else(|| trimmed.strip_prefix("mod "));
        if let Some(rest) = mod_rest
            && let Some((name, after)) = rest.split_once('{')
        {
            let name = name.trim();
            if !name.is_empty() && !after.contains('}') {
                stack.push((name.to_owned(), depth + 1));
            }
        }
        for ch in line.chars() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    while stack
                        .last()
                        .is_some_and(|(_, open_depth)| depth < *open_depth)
                    {
                        stack.pop();
                    }
                }
                _ => {}
            }
        }
    }
    Vec::new()
}

fn report_records(
    tree_root: &Path,
    report: &CheckReport,
    required_rules: &BTreeSet<String>,
    renames: Option<&BTreeMap<String, String>>,
) -> Vec<OccurrenceRecord> {
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut records = Vec::new();
    for diag in report.diagnostics() {
        if !diag.is_violation() || !required_rules.contains(diag.rule()) {
            continue;
        }
        let raw_path = wire_path(diag.location().path());
        let mapped_path = renames
            .and_then(|map| map.get(&raw_path))
            .cloned()
            .unwrap_or_else(|| raw_path.clone());
        let line = diag.location().position().map(|(line, _)| line);
        let modules = line.map_or_else(Vec::new, |target_line| {
            let source = sources.entry(raw_path.clone()).or_insert_with(|| {
                fs::read_to_string(tree_root.join(diag.location().path())).unwrap_or_default()
            });
            enclosing_modules(source, target_line)
        });
        let excerpt = diag
            .excerpt()
            .map_or_else(String::new, |item| item.text().trim().to_owned());
        let key = OccurrenceKey {
            rule: diag.rule().to_owned(),
            path: mapped_path,
            enclosing_modules: modules,
            excerpt,
            message: diag.message().to_owned(),
        };
        records.push(OccurrenceRecord {
            key,
            raw_path,
            line,
        });
    }
    records
}

fn evaluate_count_only_control(repo: &GitFixture, base_ref: &str, head_ref: &str) -> CheckOutcome {
    let head_commit = repo
        .resolve_commit(head_ref)
        .expect("head revision must resolve");
    let Some(base_commit) = repo.resolve_commit(base_ref) else {
        return CheckOutcome::Incomplete;
    };
    let base_blobs = repo.snapshot_blobs(&base_commit);
    let head_blobs = repo.snapshot_blobs(&head_commit);
    let base_tree = repo.materialize_tree(&base_commit, &base_blobs);
    let head_tree = repo.materialize_tree(&head_commit, &head_blobs);
    let base_report = check(base_tree.path());
    let head_report = check(head_tree.path());
    if !base_report.is_complete() || !head_report.is_complete() {
        return CheckOutcome::Incomplete;
    }
    let Ok(base_rules) = load_policy_rules(&base_tree.path().join(POLICY_FILE)) else {
        return CheckOutcome::Incomplete;
    };
    let mut base_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for diag in base_report.diagnostics() {
        if diag.is_violation() && base_rules.contains(diag.rule()) {
            *base_counts
                .entry((diag.rule().to_owned(), wire_path(diag.location().path())))
                .or_insert(0) += 1;
        }
    }
    let mut head_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for diag in head_report.diagnostics() {
        if diag.is_violation() && base_rules.contains(diag.rule()) {
            *head_counts
                .entry((diag.rule().to_owned(), wire_path(diag.location().path())))
                .or_insert(0) += 1;
        }
    }
    let exceeded = head_counts
        .iter()
        .any(|(key, count)| *count > base_counts.get(key).copied().unwrap_or(0));
    if exceeded {
        CheckOutcome::Violation
    } else {
        CheckOutcome::Passed
    }
}

fn evaluate_git_revisions(repo: &GitFixture, base_ref: &str, head_ref: &str) -> ComparisonDecision {
    let head_commit = repo
        .resolve_commit(head_ref)
        .expect("head revision must resolve");
    let head_blobs = repo.snapshot_blobs(&head_commit);
    let head_tree = repo.materialize_tree(&head_commit, &head_blobs);
    let head_report = check(head_tree.path());

    let Some(base_commit) = repo.resolve_commit(base_ref) else {
        let all_rules: BTreeSet<String> = head_report
            .diagnostics()
            .iter()
            .filter(|diag| diag.is_violation())
            .map(|diag| diag.rule().to_owned())
            .collect();
        let introduced_records = report_records(head_tree.path(), &head_report, &all_rules, None);
        return ComparisonDecision {
            schema_version: head_report.schema_version(),
            base_revision: None,
            head_revision: head_commit,
            outcome: CheckOutcome::Incomplete,
            complete: false,
            existing_debt: 0,
            introduced: introduced_records.len(),
            fixed_count: 0,
            existing_records: Vec::new(),
            introduced_records,
            unmatched_base_records: Vec::new(),
            weakened_policy_rules: Vec::new(),
            coverage_gaps: vec![CoverageGap::MissingBaseRevision],
        };
    };

    let base_blobs = repo.snapshot_blobs(&base_commit);
    let base_tree = repo.materialize_tree(&base_commit, &base_blobs);
    let base_report = check(base_tree.path());
    let renames = repo.git_renames(&base_commit, &head_commit);

    let mut coverage_gaps = detect_ambiguous_origins(&base_blobs, &head_blobs, &renames);
    if !base_report.is_complete() || !head_report.is_complete() {
        coverage_gaps.push(CoverageGap::IncompleteScan);
    }

    let base_rules = match load_policy_rules(&base_tree.path().join(POLICY_FILE)) {
        Ok(rules) => rules,
        Err(err) => {
            coverage_gaps.push(CoverageGap::InvalidBasePolicy(err));
            let all_rules: BTreeSet<String> = head_report
                .diagnostics()
                .iter()
                .filter(|diag| diag.is_violation())
                .map(|diag| diag.rule().to_owned())
                .collect();
            let introduced_records =
                report_records(head_tree.path(), &head_report, &all_rules, None);
            return ComparisonDecision {
                schema_version: head_report.schema_version(),
                base_revision: Some(base_commit),
                head_revision: head_commit,
                outcome: CheckOutcome::Incomplete,
                complete: false,
                existing_debt: 0,
                introduced: introduced_records.len(),
                fixed_count: 0,
                existing_records: Vec::new(),
                introduced_records,
                unmatched_base_records: Vec::new(),
                weakened_policy_rules: Vec::new(),
                coverage_gaps,
            };
        }
    };
    let weakened_policy_rules = match load_policy_rules(&head_tree.path().join(POLICY_FILE)) {
        Ok(head_rules) => base_rules.difference(&head_rules).cloned().collect(),
        Err(err) => {
            coverage_gaps.push(CoverageGap::InvalidHeadPolicy(err));
            Vec::new()
        }
    };

    // Always evaluate both snapshots under the protected base policy, preserving
    // full records and both revisions.
    let base_records = report_records(base_tree.path(), &base_report, &base_rules, Some(&renames));
    let head_records = report_records(head_tree.path(), &head_report, &base_rules, None);

    let mut base_buckets: BTreeMap<OccurrenceKey, Vec<OccurrenceRecord>> = BTreeMap::new();
    for record in base_records {
        base_buckets
            .entry(record.key.clone())
            .or_default()
            .push(record);
    }
    for bucket in base_buckets.values_mut() {
        bucket.reverse();
    }

    let mut existing_records = Vec::new();
    let mut introduced_records = Vec::new();
    for record in head_records {
        if base_buckets
            .get_mut(&record.key)
            .and_then(Vec::pop)
            .is_some()
        {
            existing_records.push(record);
        } else {
            introduced_records.push(record);
        }
    }
    let mut unmatched_base_records: Vec<OccurrenceRecord> = base_buckets
        .into_values()
        .flat_map(|mut bucket| {
            bucket.reverse();
            bucket
        })
        .collect();
    unmatched_base_records.sort_by(|a, b| a.key.cmp(&b.key));

    let existing_debt = existing_records.len();
    let introduced = introduced_records.len();
    let fixed_count = unmatched_base_records.len();

    let complete = coverage_gaps.is_empty();
    let outcome = if !complete {
        CheckOutcome::Incomplete
    } else if introduced > 0 || !weakened_policy_rules.is_empty() {
        CheckOutcome::Violation
    } else {
        CheckOutcome::Passed
    };

    ComparisonDecision {
        schema_version: head_report.schema_version(),
        base_revision: Some(base_commit),
        head_revision: head_commit,
        outcome,
        complete,
        existing_debt,
        introduced,
        fixed_count,
        existing_records,
        introduced_records,
        unmatched_base_records,
        weakened_policy_rules,
        coverage_gaps,
    }
}

#[test]
fn unambiguous_rename_control_preserves_existing_debt() {
    let repo = GitFixture::new("rename-control");
    let source = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                  #[test]\nfn alpha() {\n    if ready() { assert!(true); }\n}\n";
    repo.write("src/lib.rs", "mod old_mod;\n");
    repo.write("src/old_mod.rs", source);
    let base = repo.commit("base");

    repo.remove("src/old_mod.rs");
    repo.write("src/lib.rs", "mod new_mod;\n");
    repo.write("src/new_mod.rs", source);
    let head = repo.commit("rename");

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.schema_version, SCHEMA_VERSION);
    assert_eq!(decision.outcome, CheckOutcome::Passed);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 1);
    assert_eq!(decision.introduced, 0);
    assert_eq!(decision.fixed_count, 0);
    assert!(decision.coverage_gaps.is_empty());
}

#[test]
fn duplicate_content_origins_reject_arbitrary_git_rename() {
    let repo = GitFixture::new("dup-origin");
    let identical = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                     #[test]\nfn shared() {\n    if ready() { assert!(true); }\n}\n";
    repo.write("src/lib.rs", "mod a;\nmod b;\n");
    repo.write("src/a.rs", identical);
    repo.write("src/b.rs", identical);
    let base = repo.commit("base");

    repo.remove("src/a.rs");
    repo.remove("src/b.rs");
    repo.write("src/lib.rs", "mod merged;\n");
    repo.write("src/merged.rs", identical);
    let head = repo.commit("collapse");

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.schema_version, SCHEMA_VERSION);
    assert_eq!(decision.outcome, CheckOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(
        decision.coverage_gaps,
        vec![CoverageGap::AmbiguousCandidateOrigins {
            base_paths: vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()],
            head_path: "src/merged.rs".to_owned(),
        }]
    );
}

#[test]
fn remove_and_add_flat_count_with_head_policy_edit_still_blocks() {
    let repo = GitFixture::new("flat-swap");
    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[test]\nfn old_case() {\n    if ready() { assert!(true); }\n}\n\
         #[test]\nfn new_case() {\n    assert!(true);\n}\n",
    );
    let base = repo.commit("base");

    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[test]\nfn old_case() {\n    assert!(true);\n}\n\
         #[test]\nfn new_case() {\n    if ready() { assert!(true); }\n}\n",
    );
    repo.write(POLICY_FILE, "required_rules = []\n");
    let head = repo.commit("swap and weaken");

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 0);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 1);
    assert_eq!(decision.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn multiplicity_and_moved_duplicate_with_weakened_policy_preserve_debt_and_block() {
    let repo = GitFixture::new("dup-move-weaken");
    let base_mod = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                    mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
                    mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n";
    let head_mod = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                    mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
                    mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
                    mod m3 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n";
    repo.write("src/lib.rs", "mod legacy;\n");
    repo.write("src/legacy.rs", base_mod);
    let base = repo.commit("base");

    repo.remove("src/legacy.rs");
    repo.write("src/lib.rs", "mod modern;\n");
    repo.write("src/modern.rs", head_mod);
    repo.write(POLICY_FILE, "required_rules = []\n");
    let head = repo.commit("rename add weaken");

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 2);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 0);
    assert_eq!(decision.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn missing_base_reports_incomplete_and_deletion_records_fixed_debt() {
    let repo = GitFixture::new("missing-and-delete");
    repo.write("src/lib.rs", "mod obsolete;\n");
    repo.write(
        "src/obsolete.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[test]\nfn gone() {\n    if ready() { assert!(true); }\n}\n",
    );
    let base = repo.commit("base");

    let missing = evaluate_git_revisions(&repo, "refs/heads/does-not-exist", &base);
    assert_eq!(missing.outcome, CheckOutcome::Incomplete);
    assert!(!missing.complete);
    assert_eq!(
        missing.coverage_gaps,
        vec![CoverageGap::MissingBaseRevision]
    );

    repo.remove("src/obsolete.rs");
    repo.write("src/lib.rs", "fn clean() {}\n");
    let head = repo.commit("delete");

    let deleted = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(deleted.outcome, CheckOutcome::Passed);
    assert!(deleted.complete);
    assert_eq!(deleted.existing_debt, 0);
    assert_eq!(deleted.introduced, 0);
    assert_eq!(deleted.fixed_count, 1);
}

#[test]
fn missing_invalid_or_unreadable_base_policy_reports_incomplete() {
    let source = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                  #[test]\nfn alpha() {\n    if ready() { assert!(true); }\n}\n";

    // Missing protected base policy file.
    let missing_repo = GitFixture::new("missing-policy");
    missing_repo.write("src/lib.rs", source);
    missing_repo.remove(POLICY_FILE);
    let base = missing_repo.commit("base without policy");
    let missing = evaluate_git_revisions(&missing_repo, &base, &base);
    assert_eq!(missing.outcome, CheckOutcome::Incomplete);
    assert!(!missing.complete);
    assert_eq!(missing.introduced, 1);
    assert!(matches!(
        missing.coverage_gaps.as_slice(),
        [CoverageGap::InvalidBasePolicy(_)]
    ));

    // Malformed protected base policy syntax.
    let invalid_repo = GitFixture::new("invalid-policy");
    invalid_repo.write("src/lib.rs", source);
    invalid_repo.write(POLICY_FILE, "required_rules = [\"unterminated\n");
    let base = invalid_repo.commit("base malformed policy");
    let invalid = evaluate_git_revisions(&invalid_repo, &base, &base);
    assert_eq!(invalid.outcome, CheckOutcome::Incomplete);
    assert!(!invalid.complete);
    assert!(matches!(
        invalid.coverage_gaps.as_slice(),
        [CoverageGap::InvalidBasePolicy(_)]
    ));

    // Unreadable non-UTF-8 protected base policy bytes.
    let unreadable_repo = GitFixture::new("unreadable-policy");
    unreadable_repo.write("src/lib.rs", source);
    unreadable_repo.write_bytes(POLICY_FILE, &[0xff, 0xfe]);
    let base = unreadable_repo.commit("base non-utf8 policy");
    let unreadable = evaluate_git_revisions(&unreadable_repo, &base, &base);
    assert_eq!(unreadable.outcome, CheckOutcome::Incomplete);
    assert!(!unreadable.complete);
    assert!(matches!(
        unreadable.coverage_gaps.as_slice(),
        [CoverageGap::InvalidBasePolicy(_)]
    ));
}

#[test]
fn partial_scan_with_syntax_error_reports_incomplete() {
    let repo = GitFixture::new("partial-scan");
    repo.write("src/lib.rs", "fn clean() {}\n");
    let base = repo.commit("base clean");

    repo.write("src/broken.rs", "fn broken(\n");
    let head = repo.commit("head syntax error");

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(decision.coverage_gaps, vec![CoverageGap::IncompleteScan]);
}

#[test]
fn valid_policy_control_passes_and_head_policy_change_blocks() {
    let repo = GitFixture::new("policy-control");
    let source = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                  #[test]\nfn existing_case() {\n    if ready() { assert!(true); }\n}\n";
    repo.write("src/lib.rs", source);
    let base = repo.commit("base");

    // Control: valid unchanged policy and unchanged existing debt passes.
    let control = evaluate_git_revisions(&repo, &base, &base);
    assert_eq!(control.outcome, CheckOutcome::Passed);
    assert!(control.complete);
    assert_eq!(control.existing_debt, 1);
    assert_eq!(control.introduced, 0);
    assert!(control.weakened_policy_rules.is_empty());

    // Head weakens policy on identical code: blocks without erasing existing debt.
    repo.write(POLICY_FILE, "required_rules = []\n");
    let head = repo.commit("head weakens policy");
    let weakened = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(weakened.outcome, CheckOutcome::Violation);
    assert!(weakened.complete);
    assert_eq!(weakened.existing_debt, 1);
    assert_eq!(weakened.introduced, 0);
    assert_eq!(weakened.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn moving_violation_from_m1_to_m2_with_flat_count_and_intact_policy_blocks() {
    let repo = GitFixture::new("m1-to-m2-flat-swap");
    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
         mod m2 {\n    #[test]\n    fn dup() { assert!(true); }\n}\n",
    );
    let base = repo.commit("base m1 violation");

    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         mod m1 {\n    #[test]\n    fn dup() { assert!(true); }\n}\n\
         mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n",
    );
    let head = repo.commit("head m2 violation");

    // Control (count-only baseline) on identical inputs falsely passes (1 <= 1).
    assert_eq!(
        evaluate_count_only_control(&repo, &base, &head),
        CheckOutcome::Passed
    );

    // Candidate distinguishes m1::dup from m2::dup, preserves both revisions
    // and full records, and blocks even with intact policy and flat count.
    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.base_revision.as_deref(), Some(base.as_str()));
    assert_eq!(decision.head_revision, head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert!(decision.weakened_policy_rules.is_empty());
    assert_eq!(decision.existing_debt, 0);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 1);
    assert!(decision.existing_records.is_empty());
    assert_eq!(decision.introduced_records.len(), 1);
    assert_eq!(
        decision.introduced_records[0].key.enclosing_modules,
        vec!["m2".to_owned()]
    );
    assert_eq!(decision.introduced_records[0].raw_path, "src/lib.rs");
    assert_eq!(decision.introduced_records[0].line, Some(9));
    assert_eq!(decision.unmatched_base_records.len(), 1);
    assert_eq!(
        decision.unmatched_base_records[0].key.enclosing_modules,
        vec!["m1".to_owned()]
    );
    assert_eq!(decision.unmatched_base_records[0].raw_path, "src/lib.rs");
    assert_eq!(decision.unmatched_base_records[0].line, Some(5));
}
