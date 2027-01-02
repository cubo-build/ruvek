// Workflow, job, and step reachability propagation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::loader::{has_workflow_extension, normalize_local_reference};
use super::rules::is_valid_external_reusable_workflow_path;
use super::yaml::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reach {
    Never,
    NonBlocking,
    Blocking,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Condition {
    #[default]
    MayRun,
    Never,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum FailurePolicy {
    #[default]
    Blocking,
    ContinueOnError,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SkippedNeeds {
    #[default]
    SkipJob,
    RunJob,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Gate {
    condition: Condition,
    failure: FailurePolicy,
    skipped_needs: SkippedNeeds,
}

impl Gate {
    pub(crate) fn from_node(node: &Node) -> Self {
        let mut gate = Self::default();
        if let Some(if_node) = node.get("if")
            && let Some(text) = if_node.text()
        {
            gate.read_if(text);
        }
        if let Some(coe_node) = node.get("continue-on-error")
            && let Some(text) = coe_node.text()
            && is_true(text)
        {
            gate.failure = FailurePolicy::ContinueOnError;
        }
        gate
    }

    fn read_if(&mut self, value: &str) {
        if expression(value).is_some_and(|inner| inner.eq_ignore_ascii_case("false")) {
            self.condition = Condition::Never;
        }
        if checks_status_beyond_success(value) {
            self.skipped_needs = SkippedNeeds::RunJob;
        }
    }

    pub(crate) fn reach(self) -> Reach {
        match (self.condition, self.failure) {
            (Condition::Never, _) => Reach::Never,
            (Condition::MayRun, FailurePolicy::ContinueOnError) => Reach::NonBlocking,
            (Condition::MayRun, FailurePolicy::Blocking) => Reach::Blocking,
        }
    }

    pub(crate) fn skips_after_skipped_needs(self) -> bool {
        self.skipped_needs == SkippedNeeds::SkipJob
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JobUses {
    Local(PathBuf),
    External(String),
}

pub(crate) fn is_local_workflow_path(path: &Path) -> bool {
    path.parent() == Some(Path::new(".github/workflows"))
        && path
            .file_stem()
            .is_some_and(|stem| !stem.is_empty() && stem != ".")
        && has_workflow_extension(path)
}

pub(crate) fn parse_job_uses(uses_node: &Node) -> Result<JobUses, String> {
    let Some(raw) = uses_node.text() else {
        return Err("`uses` must be a reusable workflow reference string".to_owned());
    };
    let uses_ref = raw.trim();
    if uses_ref.is_empty()
        || uses_ref.chars().any(char::is_whitespace)
        || uses_ref.starts_with("docker://")
    {
        return Err(format!(
            "`uses` `{uses_ref}` is not a valid reusable workflow reference"
        ));
    }
    if uses_ref.starts_with("./") || uses_ref.starts_with("$/") {
        let Some(callee) = normalize_local_reference(uses_ref) else {
            return Err(format!(
                "`uses` `{uses_ref}` is not a valid local reusable workflow reference"
            ));
        };
        if !is_local_workflow_path(&callee) {
            return Err(format!(
                "`uses` `{uses_ref}` is not a valid reusable workflow reference"
            ));
        }
        return Ok(JobUses::Local(callee));
    }
    let Some((workflow_path, git_ref)) = uses_ref.split_once('@') else {
        return Err(format!(
            "`uses` `{uses_ref}` is not a valid reusable workflow reference"
        ));
    };
    if git_ref.is_empty()
        || git_ref.contains('@')
        || !is_valid_external_reusable_workflow_path(workflow_path)
    {
        return Err(format!(
            "`uses` `{uses_ref}` is not a valid reusable workflow reference"
        ));
    }
    Ok(JobUses::External(uses_ref.to_owned()))
}

#[derive(Debug)]
pub(crate) struct WorkflowSummary {
    pub(crate) callable_only: bool,
    pub(crate) jobs: Vec<JobSummary>,
}

#[derive(Debug)]
pub(crate) struct JobSummary {
    pub(crate) name: String,
    pub(crate) local_callee: Option<PathBuf>,
    pub(crate) needs: Vec<String>,
    pub(crate) gate: Gate,
}

impl WorkflowSummary {
    pub(crate) fn from_doc(doc: &Node) -> Self {
        let callable_only = is_callable_only(doc);
        let jobs = doc
            .get("jobs")
            .map(|jobs_node| {
                jobs_node
                    .entries()
                    .iter()
                    .map(|(name, job_node)| JobSummary {
                        name: name.clone(),
                        local_callee: if job_node.get("steps").is_none() {
                            job_node.get("uses").and_then(|uses_node| {
                                match parse_job_uses(uses_node) {
                                    Ok(JobUses::Local(callee)) => Some(callee),
                                    Ok(JobUses::External(_)) | Err(_) => None,
                                }
                            })
                        } else {
                            None
                        },
                        needs: parse_needs(job_node.get("needs")),
                        gate: Gate::from_node(job_node),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            callable_only,
            jobs,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ReachPlan<'a> {
    pub(crate) workflows: BTreeMap<&'a Path, Reach>,
    pub(crate) jobs: BTreeMap<&'a Path, Vec<Reach>>,
}

pub(crate) fn job_reaches(files: &BTreeMap<PathBuf, WorkflowSummary>) -> ReachPlan<'_> {
    let mut workflow_reach: BTreeMap<&Path, Reach> = files
        .iter()
        .map(|(path, workflow)| {
            let reach = if workflow.callable_only {
                Reach::Never
            } else {
                Reach::Blocking
            };
            (path.as_path(), reach)
        })
        .collect();
    for _ in 0..=2 * files.len() {
        if !widen_callees(files, &mut workflow_reach) {
            break;
        }
    }
    let jobs = files
        .iter()
        .map(|(path, workflow)| {
            let reach = workflow_reach
                .get(path.as_path())
                .copied()
                .unwrap_or(Reach::Never);
            (path.as_path(), within(workflow, reach))
        })
        .collect();
    ReachPlan {
        workflows: workflow_reach,
        jobs,
    }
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

fn parse_needs(node: Option<&Node>) -> Vec<String> {
    let Some(node) = node else {
        return Vec::new();
    };
    if let Some(text) = node.text() {
        let trimmed = text.trim();
        return if trimmed.is_empty() {
            Vec::new()
        } else {
            vec![trimmed.to_owned()]
        };
    }
    node.as_seq()
        .into_iter()
        .flatten()
        .filter_map(Node::text)
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .collect()
}

fn widen_callees(
    files: &BTreeMap<PathBuf, WorkflowSummary>,
    workflow_reach: &mut BTreeMap<&Path, Reach>,
) -> bool {
    let mut widened = false;
    for (path, workflow) in files {
        let Some(reach) = workflow_reach.get(path.as_path()).copied() else {
            continue;
        };
        for (job, job_reach) in workflow.jobs.iter().zip(within(workflow, reach)) {
            if let Some(callee) = job.local_callee.as_deref()
                && callee != path.as_path()
                && let Some(entry) = workflow_reach.get_mut(callee)
                && *entry < job_reach
            {
                *entry = job_reach;
                widened = true;
            }
        }
    }
    widened
}

fn within(workflow: &WorkflowSummary, reach: Reach) -> Vec<Reach> {
    let mut reaches: Vec<_> = workflow
        .jobs
        .iter()
        .map(|job| job.gate.reach().min(reach))
        .collect();
    for _ in 0..workflow.jobs.len() {
        let skipped: Vec<bool> = workflow
            .jobs
            .iter()
            .map(|job| {
                job.gate.skips_after_skipped_needs()
                    && job
                        .needs
                        .iter()
                        .any(|need| reach_of(workflow, &reaches, need) == Some(Reach::Never))
            })
            .collect();
        let mut changed = false;
        for (reach, skipped) in reaches.iter_mut().zip(skipped) {
            if skipped && *reach != Reach::Never {
                *reach = Reach::Never;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    reaches
}

fn reach_of(workflow: &WorkflowSummary, reaches: &[Reach], name: &str) -> Option<Reach> {
    let index = workflow.jobs.iter().position(|job| job.name == name)?;
    reaches.get(index).copied()
}

fn expression(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if !trimmed.contains("${{") {
        return Some(trimmed);
    }
    if trimmed.contains('\n') {
        return None;
    }
    trimmed
        .strip_prefix("${{")?
        .strip_suffix("}}")
        .map(str::trim)
}

fn is_true(value: &str) -> bool {
    let candidate = if value.contains("${{") {
        expression(value)
    } else {
        (!value.contains('\n')).then_some(value.trim())
    };
    candidate.is_some_and(|inner| inner.eq_ignore_ascii_case("true"))
}

fn checks_status_beyond_success(condition: &str) -> bool {
    let code = outside_strings(condition);
    status_calls(&code).any(|(negated, name)| match name {
        "always" | "failure" => true,
        "cancelled" => negated,
        _ => false,
    })
}

fn outside_strings(condition: &str) -> String {
    let mut code = String::with_capacity(condition.len());
    let mut quoted = false;
    let mut chars = condition.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\'' {
            if quoted && chars.next_if_eq(&'\'').is_some() {
                continue;
            }
            quoted = !quoted;
            code.push(' ');
        } else if quoted {
            code.push(' ');
        } else {
            code.push(character.to_ascii_lowercase());
        }
    }
    code
}

fn status_calls(code: &str) -> impl Iterator<Item = (bool, &str)> {
    code.match_indices(|character: char| character.is_ascii_alphabetic())
        .filter_map(|(start, _)| status_call(code, start))
}

fn status_call(code: &str, start: usize) -> Option<(bool, &str)> {
    let before = code.get(..start)?;
    let rest = code.get(start..)?;
    if before.ends_with(|character| continues_name(character) || matches!(character, '.' | '-')) {
        return None;
    }
    let end = rest
        .find(|character| !continues_name(character))
        .unwrap_or(rest.len());
    let name = rest.get(..end)?;
    let calls = rest.get(end..)?.trim_start().starts_with('(');
    let status = matches!(name, "always" | "failure" | "cancelled" | "success");
    (calls && status).then(|| (before.trim_end().ends_with('!'), name))
}

fn continues_name(character: char) -> bool {
    matches!(character, 'a'..='z' | '0'..='9' | '_')
}
