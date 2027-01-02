// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ci::workflows::Limits;
use crate::ci::workflows::loader::{ReadOutcome, discover_workflows, read_bounded};
use crate::ci::workflows::reach::{JobUses, parse_job_uses};
use crate::ci::workflows::yaml::{self, Node, Value, YamlError};

use super::model::{
    BudgetFinding, BudgetIncompleteKind, BudgetPolicy, BudgetStage, DeadlineSource,
    normalize_stage_path,
};

/// A read-only snapshot of workflow documents at a declared revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowSnapshot {
    revision: String,
    files: BTreeMap<PathBuf, String>,
    load_errors: Vec<BudgetFinding>,
}

impl WorkflowSnapshot {
    /// Constructs a synthetic in-memory snapshot without touching the filesystem.
    #[must_use]
    pub fn from_files(revision: impl Into<String>, files: &[(&Path, &str)]) -> Self {
        let mut by_path = BTreeMap::new();
        for (path, text) in files {
            by_path.insert(normalize_stage_path(path), (*text).to_owned());
        }
        Self {
            revision: revision.into(),
            files: by_path,
            load_errors: Vec::new(),
        }
    }

    /// Loads workflow files read-only from `<root>/.github/workflows/` using
    /// bounded non-blocking reads.
    #[must_use]
    pub fn from_repository(
        revision: impl Into<String>,
        root: impl AsRef<Path>,
        limits: &Limits,
    ) -> Self {
        let root = root.as_ref();
        let revision = revision.into();
        let discovered = match discover_workflows(root) {
            Ok(files) => files,
            Err(error) => {
                return Self {
                    revision,
                    files: BTreeMap::new(),
                    load_errors: vec![BudgetFinding::incomplete(
                        None,
                        BudgetIncompleteKind::Unreadable {
                            message: error.to_string(),
                        },
                        format!("could not list workflows under {}: {error}", root.display()),
                    )],
                };
            }
        };

        let mut files = BTreeMap::new();
        let mut load_errors = Vec::new();
        for full_path in discovered {
            let rel = normalize_stage_path(full_path.strip_prefix(root).unwrap_or(&full_path));
            match read_bounded(&full_path, limits.max_file_bytes()) {
                ReadOutcome::Text(text) => {
                    files.insert(rel, text);
                }
                ReadOutcome::TooLarge => load_errors.push(BudgetFinding::incomplete(
                    None,
                    BudgetIncompleteKind::FileSizeLimit {
                        max_bytes: limits.max_file_bytes(),
                    },
                    format!(
                        "workflow `{}` exceeds the {}-byte size limit",
                        rel.display(),
                        limits.max_file_bytes()
                    ),
                )),
                ReadOutcome::NotRegularFile => load_errors.push(BudgetFinding::incomplete(
                    None,
                    BudgetIncompleteKind::NotRegularFile,
                    format!("workflow `{}` is not a regular file", rel.display()),
                )),
                ReadOutcome::Io(error) => load_errors.push(BudgetFinding::incomplete(
                    None,
                    BudgetIncompleteKind::Unreadable {
                        message: error.to_string(),
                    },
                    format!("could not read workflow `{}`: {error}", rel.display()),
                )),
            }
        }

        Self {
            revision,
            files,
            load_errors,
        }
    }

    /// Revision identifier attached to this snapshot.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Number of workflow files loaded into this snapshot.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty() && self.load_errors.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedDeadline {
    pub(crate) stage: BudgetStage,
    pub(crate) declaration: (PathBuf, String),
    pub(crate) limit: Duration,
}

#[derive(Debug, Default)]
pub(crate) struct ResolvedSnapshot {
    pub(crate) deadlines: BTreeMap<(PathBuf, String), ResolvedDeadline>,
    pub(crate) findings: Vec<BudgetFinding>,
}

pub(crate) fn resolve_snapshot(
    snapshot: &WorkflowSnapshot,
    policy: &BudgetPolicy,
) -> ResolvedSnapshot {
    let mut out = ResolvedSnapshot {
        deadlines: BTreeMap::new(),
        findings: snapshot.load_errors.clone(),
    };
    if snapshot.revision.trim().is_empty() {
        out.findings.push(BudgetFinding::incomplete(
            None,
            BudgetIncompleteKind::MissingRevision,
            "workflow snapshot revision must not be empty",
        ));
    }
    if snapshot.files.is_empty() {
        if out.findings.is_empty() {
            out.findings.push(BudgetFinding::incomplete(
                None,
                BudgetIncompleteKind::NoWorkflows,
                "workflow snapshot contains no workflow files",
            ));
        }
        return out;
    }

    let mut parsed: BTreeMap<PathBuf, Node> = BTreeMap::new();
    for (path, text) in &snapshot.files {
        match yaml::parse(text, policy.limits()) {
            Ok(doc) if matches!(doc.value, Value::Map(_)) => {
                parsed.insert(path.clone(), doc);
            }
            Ok(_) => {
                out.findings.push(BudgetFinding::incomplete(
                    None,
                    BudgetIncompleteKind::ParseError {
                        message: format!("workflow `{}` root must be a mapping", path.display()),
                    },
                    format!("workflow `{}` root must be a mapping", path.display()),
                ));
            }
            Err(error) => out.findings.push(yaml_error_finding(path, error)),
        }
    }

    let callable_only: BTreeSet<PathBuf> = parsed
        .iter()
        .filter(|(_, doc)| is_callable_only(doc))
        .map(|(path, _)| path.clone())
        .collect();

    let locally_called = collect_locally_called_workflows(&parsed);
    let mut visited = BTreeSet::new();

    // 1. Evaluate every non-callable-only workflow as a root.
    for (path, doc) in &parsed {
        if callable_only.contains(path) {
            continue;
        }
        let mut stack = vec![path.clone()];
        let empty_inputs = BTreeMap::new();
        visited.insert(path.clone());
        resolve_workflow(
            path,
            path,
            None,
            doc,
            &parsed,
            &empty_inputs,
            policy,
            &mut stack,
            &mut visited,
            &mut out,
        );
    }

    // 2. Evaluate every uncalled workflow_call workflow as its own root so
    //    adding an unrelated trigger workflow cannot hide its budget changes.
    for (path, doc) in &parsed {
        if !callable_only.contains(path) || locally_called.contains(path) {
            continue;
        }
        let mut stack = vec![path.clone()];
        let empty_inputs = BTreeMap::new();
        visited.insert(path.clone());
        resolve_workflow(
            path,
            path,
            None,
            doc,
            &parsed,
            &empty_inputs,
            policy,
            &mut stack,
            &mut visited,
            &mut out,
        );
    }

    // 3. Evaluate any remaining unvisited workflow_call workflows (e.g. an
    //    uncalled cycle of reusable workflows) so cycles fail closed.
    for (path, doc) in &parsed {
        if visited.contains(path) {
            continue;
        }
        let mut stack = vec![path.clone()];
        let empty_inputs = BTreeMap::new();
        visited.insert(path.clone());
        resolve_workflow(
            path,
            path,
            None,
            doc,
            &parsed,
            &empty_inputs,
            policy,
            &mut stack,
            &mut visited,
            &mut out,
        );
    }

    out
}

fn collect_locally_called_workflows(parsed: &BTreeMap<PathBuf, Node>) -> BTreeSet<PathBuf> {
    let mut called = BTreeSet::new();
    for doc in parsed.values() {
        let Some(jobs_node) = doc.get("jobs") else {
            continue;
        };
        for (_, job_node) in jobs_node.entries() {
            if let Some(uses_node) = job_node.get("uses")
                && let Ok(JobUses::Local(callee)) = parse_job_uses(uses_node)
            {
                called.insert(callee);
            }
        }
    }
    called
}

#[allow(clippy::too_many_arguments)]
fn resolve_workflow(
    owner_path: &Path,
    current_path: &Path,
    caller_prefix: Option<&str>,
    doc: &Node,
    all_docs: &BTreeMap<PathBuf, Node>,
    caller_inputs: &BTreeMap<String, String>,
    policy: &BudgetPolicy,
    stack: &mut Vec<PathBuf>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut ResolvedSnapshot,
) {
    // Only a local `workflow_call` invocation binds `inputs.*` statically from
    // `with:` and `on.workflow_call.inputs.*.default`. Direct triggers such as
    // `workflow_dispatch` (or uncalled reusable workflows) accept arbitrary
    // runtime inputs and must fail closed as dynamic unresolved timeouts.
    let input_defaults = if caller_prefix.is_some() {
        collect_workflow_call_defaults(doc)
    } else {
        BTreeMap::new()
    };
    let workflow_default = match parse_workflow_default_timeout(doc, caller_inputs, &input_defaults)
    {
        Ok(limit) => limit,
        Err(kind) => {
            let msg = format!(
                "workflow `{}` declares an unresolved default timeout",
                current_path.display()
            );
            out.findings
                .push(BudgetFinding::incomplete(None, kind, msg));
            return;
        }
    };

    let Some(jobs_node) = doc.get("jobs") else {
        out.findings.push(BudgetFinding::incomplete(
            None,
            BudgetIncompleteKind::ParseError {
                message: format!(
                    "workflow `{}` must declare a `jobs` mapping",
                    current_path.display()
                ),
            },
            format!(
                "workflow `{}` must declare a `jobs` mapping",
                current_path.display()
            ),
        ));
        return;
    };
    if !matches!(jobs_node.value, Value::Map(_)) {
        out.findings.push(BudgetFinding::incomplete(
            None,
            BudgetIncompleteKind::ParseError {
                message: format!(
                    "workflow `{}` `jobs` must be a mapping",
                    current_path.display()
                ),
            },
            format!(
                "workflow `{}` `jobs` must be a mapping",
                current_path.display()
            ),
        ));
        return;
    }

    for (job_name, job_node) in jobs_node.entries() {
        let stage_job = match caller_prefix {
            Some(prefix) => format!("{prefix}/{job_name}"),
            None => job_name.clone(),
        };
        if !matches!(job_node.value, Value::Map(_)) {
            out.findings.push(BudgetFinding::incomplete(
                Some(BudgetStage::new(
                    owner_path.to_path_buf(),
                    stage_job,
                    job_node.line,
                    DeadlineSource::Direct,
                )),
                BudgetIncompleteKind::ParseError {
                    message: format!("job `{job_name}` must be a mapping"),
                },
                format!("job `{job_name}` must be a mapping"),
            ));
            continue;
        }

        if let Some(uses_node) = job_node.get("uses") {
            resolve_reusable_job(
                owner_path,
                &stage_job,
                job_node,
                uses_node,
                all_docs,
                caller_inputs,
                &input_defaults,
                policy,
                stack,
                visited,
                out,
            );
            continue;
        }

        let source = if caller_prefix.is_some() {
            DeadlineSource::ReusableWorkflow {
                workflow: current_path.to_path_buf(),
                job: job_name.clone(),
            }
        } else if job_node.get("timeout-minutes").is_some() {
            DeadlineSource::Direct
        } else if workflow_default.is_some() {
            DeadlineSource::WorkflowDefault
        } else {
            DeadlineSource::PolicyDefault
        };

        let stage = BudgetStage::new(
            owner_path.to_path_buf(),
            stage_job.clone(),
            job_node.line,
            source,
        );
        let limit = match job_node.get("timeout-minutes") {
            Some(node) => match parse_timeout_node(node, caller_inputs, &input_defaults) {
                Ok(limit) => limit,
                Err(kind) => {
                    let msg = incomplete_timeout_message(&stage_job, &kind);
                    out.findings
                        .push(BudgetFinding::incomplete(Some(stage), kind, msg));
                    continue;
                }
            },
            None => match workflow_default.or_else(|| policy.default_job_timeout()) {
                Some(limit) => limit,
                None => {
                    out.findings.push(BudgetFinding::incomplete(
                        Some(stage),
                        BudgetIncompleteKind::MissingTimeout,
                        format!("job `{stage_job}` declares no `timeout-minutes`"),
                    ));
                    continue;
                }
            },
        };

        out.deadlines.insert(
            (owner_path.to_path_buf(), stage_job),
            ResolvedDeadline {
                stage,
                declaration: (current_path.to_path_buf(), job_name.clone()),
                limit,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_reusable_job(
    owner_path: &Path,
    stage_job: &str,
    job_node: &Node,
    uses_node: &Node,
    all_docs: &BTreeMap<PathBuf, Node>,
    caller_inputs: &BTreeMap<String, String>,
    caller_defaults: &BTreeMap<String, String>,
    policy: &BudgetPolicy,
    stack: &mut Vec<PathBuf>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut ResolvedSnapshot,
) {
    let raw_ref = uses_node.text().map_or("", str::trim);
    let stage = BudgetStage::new(
        owner_path.to_path_buf(),
        stage_job.to_owned(),
        uses_node.line,
        DeadlineSource::Direct,
    );
    let callee = match parse_job_uses(uses_node) {
        Ok(JobUses::Local(callee)) => callee,
        Ok(JobUses::External(_)) => {
            out.findings.push(BudgetFinding::incomplete(
                Some(stage),
                BudgetIncompleteKind::UnresolvedReusableWorkflow {
                    reference: raw_ref.to_owned(),
                },
                format!("external reusable workflow `{raw_ref}` cannot be resolved locally"),
            ));
            return;
        }
        Err(message) => {
            out.findings.push(BudgetFinding::incomplete(
                Some(stage),
                BudgetIncompleteKind::ParseError {
                    message: message.clone(),
                },
                message,
            ));
            return;
        }
    };

    if stack.contains(&callee) {
        out.findings.push(BudgetFinding::incomplete(
            Some(stage),
            BudgetIncompleteKind::CyclicReusableWorkflow {
                reference: raw_ref.to_owned(),
            },
            format!("cyclic reusable workflow call `{raw_ref}`"),
        ));
        return;
    }

    let Some(callee_doc) = all_docs.get(&callee) else {
        out.findings.push(BudgetFinding::incomplete(
            Some(stage),
            BudgetIncompleteKind::UnresolvedReusableWorkflow {
                reference: raw_ref.to_owned(),
            },
            format!("local reusable workflow `{raw_ref}` was not found in snapshot"),
        ));
        return;
    };

    let mut passed_inputs = BTreeMap::new();
    if let Some(with_node) = job_node.get("with") {
        for (key, value_node) in with_node.entries() {
            if let Some(text) = value_node.text() {
                let resolved =
                    resolve_input_expression(text.trim(), caller_inputs, caller_defaults)
                        .unwrap_or_else(|| text.trim().to_owned());
                passed_inputs.insert(key.clone(), resolved);
            }
        }
    }

    visited.insert(callee.clone());
    stack.push(callee.clone());
    resolve_workflow(
        owner_path,
        &callee,
        Some(stage_job),
        callee_doc,
        all_docs,
        &passed_inputs,
        policy,
        stack,
        visited,
        out,
    );
    stack.pop();
}

fn parse_workflow_default_timeout(
    doc: &Node,
    caller_inputs: &BTreeMap<String, String>,
    input_defaults: &BTreeMap<String, String>,
) -> Result<Option<Duration>, BudgetIncompleteKind> {
    let default_node = doc
        .get("defaults")
        .and_then(|defaults| defaults.get("timeout-minutes"))
        .or_else(|| doc.get("timeout-minutes"));
    let Some(node) = default_node else {
        return Ok(None);
    };
    parse_timeout_node(node, caller_inputs, input_defaults).map(Some)
}

fn parse_timeout_node(
    node: &Node,
    caller_inputs: &BTreeMap<String, String>,
    input_defaults: &BTreeMap<String, String>,
) -> Result<Duration, BudgetIncompleteKind> {
    let Some(raw) = node.text().map(str::trim) else {
        return Err(BudgetIncompleteKind::InvalidTimeout {
            value: "<non-scalar>".to_owned(),
        });
    };
    if raw.is_empty() {
        return Err(BudgetIncompleteKind::InvalidTimeout {
            value: String::new(),
        });
    }
    if contains_expression(raw) {
        if let Some(resolved) = resolve_input_expression(raw, caller_inputs, input_defaults) {
            if contains_expression(&resolved) {
                return Err(BudgetIncompleteKind::DynamicTimeout {
                    expression: resolved,
                });
            }
            return parse_positive_minutes(&resolved);
        }
        return Err(BudgetIncompleteKind::DynamicTimeout {
            expression: raw.to_owned(),
        });
    }
    parse_positive_minutes(raw)
}

fn parse_positive_minutes(text: &str) -> Result<Duration, BudgetIncompleteKind> {
    let trimmed = text.trim();
    if !trimmed.is_empty()
        && trimmed.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(minutes) = trimmed.parse::<u64>()
        && minutes >= 1
        && let Some(secs) = minutes.checked_mul(60)
    {
        return Ok(Duration::from_secs(secs));
    }
    Err(BudgetIncompleteKind::InvalidTimeout {
        value: trimmed.to_owned(),
    })
}

fn contains_expression(text: &str) -> bool {
    text.contains("${{") && text.contains("}}")
}

fn resolve_input_expression(
    raw: &str,
    caller_inputs: &BTreeMap<String, String>,
    input_defaults: &BTreeMap<String, String>,
) -> Option<String> {
    let inner = raw
        .strip_prefix("${{")
        .and_then(|rest| rest.strip_suffix("}}"))?
        .trim();
    let input_name = inner.strip_prefix("inputs.")?;
    if input_name.is_empty()
        || !input_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    caller_inputs
        .get(input_name)
        .or_else(|| input_defaults.get(input_name))
        .cloned()
}

fn collect_workflow_call_defaults(doc: &Node) -> BTreeMap<String, String> {
    let mut defaults = BTreeMap::new();
    let Some(inputs) = doc
        .get("on")
        .and_then(|on| on.get("workflow_call"))
        .and_then(|wc| wc.get("inputs"))
    else {
        return defaults;
    };
    for (name, spec) in inputs.entries() {
        if let Some(default_val) = spec.get("default").and_then(Node::text) {
            defaults.insert(name.clone(), default_val.trim().to_owned());
        }
    }
    defaults
}

fn is_callable_only(doc: &Node) -> bool {
    let Some(on_node) = doc.get("on") else {
        return false;
    };
    if let Some(text) = on_node.text() {
        return text.trim() == "workflow_call";
    }
    if let Some(items) = on_node.as_seq() {
        return !items.is_empty()
            && items
                .iter()
                .all(|item| item.text().is_some_and(|t| t.trim() == "workflow_call"));
    }
    let entries = on_node.entries();
    !entries.is_empty() && entries.iter().all(|(key, _)| key == "workflow_call")
}

fn incomplete_timeout_message(stage_job: &str, kind: &BudgetIncompleteKind) -> String {
    match kind {
        BudgetIncompleteKind::DynamicTimeout { expression } => {
            format!("job `{stage_job}` uses dynamic unresolved timeout `{expression}`")
        }
        BudgetIncompleteKind::InvalidTimeout { value } => {
            format!("job `{stage_job}` sets invalid `timeout-minutes: {value}`")
        }
        _ => format!("job `{stage_job}` timeout could not be resolved"),
    }
}

fn yaml_error_finding(path: &Path, error: YamlError) -> BudgetFinding {
    let (kind, detail) = match error {
        YamlError::FileSizeLimit { max_bytes } => (
            BudgetIncompleteKind::FileSizeLimit { max_bytes },
            format!("exceeds the {max_bytes}-byte size limit"),
        ),
        YamlError::DepthLimit { max_depth, .. } => (
            BudgetIncompleteKind::DepthLimit { max_depth },
            format!("exceeds the {max_depth}-level YAML nesting depth limit"),
        ),
        YamlError::RecursiveAlias { name, .. } => (
            BudgetIncompleteKind::RecursiveAlias { name: name.clone() },
            format!("contains recursive YAML alias `*{name}`"),
        ),
        YamlError::AliasLimit { max_aliases, .. } => (
            BudgetIncompleteKind::AliasLimit { max_aliases },
            format!("exceeds the {max_aliases} YAML alias expansion limit"),
        ),
        YamlError::AliasDepthLimit {
            max_alias_depth, ..
        } => (
            BudgetIncompleteKind::AliasDepthLimit { max_alias_depth },
            format!("exceeds the {max_alias_depth} YAML alias nesting depth limit"),
        ),
        YamlError::UnknownAlias { name, .. } => (
            BudgetIncompleteKind::UnknownAlias { name: name.clone() },
            format!("references unknown YAML alias `*{name}`"),
        ),
        YamlError::Parse { message, .. } => (
            BudgetIncompleteKind::ParseError {
                message: message.clone(),
            },
            message,
        ),
    };
    BudgetFinding::incomplete(None, kind, format!("{}: {detail}", path.display()))
}
