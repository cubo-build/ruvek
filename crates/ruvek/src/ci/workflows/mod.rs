//! Bounded local workflow checker that resolves executable steps before
//! enforcing declared policy rules.
//!
//! Workflow YAML is parsed with explicit size, nesting-depth, and alias
//! limits. Job permissions inheritance, checkout credential settings,
//! untrusted expressions, overridden references, and shell execution
//! boundaries (including heredocs and `noexec` mode) are evaluated only on
//! reachable jobs and steps. Any unresolved mandatory evaluation produces
//! [`Outcome::Incomplete`].

mod loader;
mod reach;
mod rules;
mod shell;
mod yaml;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use loader::{
    ReadOutcome, discover_workflows, normalize_local_reference, read_bounded, resolve_local_action,
    resolve_local_workflow,
};
use reach::{Gate, Reach, WorkflowSummary, job_reaches, same_commit_workflow};
use rules::{
    StepContext, check_checkout_credentials, check_permissions, check_run_script, check_uses_pin,
    collect_env,
};
use shell::{RunnerOs, classify_shell};
use yaml::{Node, Value, YamlError};

/// Default maximum workflow or action file size in bytes (1 MiB).
pub const DEFAULT_MAX_FILE_BYTES: usize = 1024 * 1024;
/// Default maximum YAML collection nesting depth.
pub const DEFAULT_MAX_DEPTH: usize = 32;
/// Default maximum number of YAML alias expansions per document.
pub const DEFAULT_MAX_ALIASES: usize = 64;
/// Default maximum nesting depth of chained YAML alias expansions.
pub const DEFAULT_MAX_ALIAS_DEPTH: usize = 8;

/// Resource limits enforced while reading and parsing workflow YAML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    max_file_bytes: usize,
    max_depth: usize,
    max_aliases: usize,
    max_alias_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

impl Limits {
    /// Creates limits with the conservative defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_aliases: DEFAULT_MAX_ALIASES,
            max_alias_depth: DEFAULT_MAX_ALIAS_DEPTH,
        }
    }

    /// Sets the maximum accepted byte length for a workflow or action file.
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Sets the maximum YAML collection nesting depth.
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Sets the maximum total YAML alias expansions per document.
    #[must_use]
    pub const fn with_max_aliases(mut self, max_aliases: usize) -> Self {
        self.max_aliases = max_aliases;
        self
    }

    /// Sets the maximum nesting depth of chained YAML alias expansions.
    #[must_use]
    pub const fn with_max_alias_depth(mut self, max_alias_depth: usize) -> Self {
        self.max_alias_depth = max_alias_depth;
        self
    }

    /// Maximum accepted file size in bytes.
    #[must_use]
    pub const fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }

    /// Maximum accepted YAML collection nesting depth.
    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Maximum accepted YAML alias expansions per document.
    #[must_use]
    pub const fn max_aliases(&self) -> usize {
        self.max_aliases
    }

    /// Maximum accepted YAML alias nesting depth.
    #[must_use]
    pub const fn max_alias_depth(&self) -> usize {
        self.max_alias_depth
    }
}

/// A declared workflow policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Rule {
    /// External `uses:` actions and Docker images must be pinned to immutable SHAs/digests.
    ActionPinning,
    /// Reachable jobs must declare or inherit explicit least-privilege `permissions`.
    JobPermissions,
    /// Reachable `actions/checkout` steps must set `with.persist-credentials: false`.
    CheckoutCredentials,
    /// Active shell commands must not interpolate untrusted event `${{ ... }}` expressions.
    UntrustedExpressions,
    /// Active shell commands must not override previously bound reference variables.
    OverriddenReferences,
}

/// Policy configuration declaring which rules and parser limits to enforce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    rules: BTreeSet<Rule>,
    limits: Limits,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy {
    /// Creates a policy with all built-in rules enabled and default limits.
    #[must_use]
    pub fn new() -> Self {
        let mut rules = BTreeSet::new();
        rules.insert(Rule::ActionPinning);
        rules.insert(Rule::JobPermissions);
        rules.insert(Rule::CheckoutCredentials);
        rules.insert(Rule::UntrustedExpressions);
        rules.insert(Rule::OverriddenReferences);
        Self {
            rules,
            limits: Limits::new(),
        }
    }

    /// Creates a policy with no rules enabled and default limits.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            rules: BTreeSet::new(),
            limits: Limits::new(),
        }
    }

    /// Enables a single rule.
    #[must_use]
    pub fn with_rule(mut self, rule: Rule) -> Self {
        self.rules.insert(rule);
        self
    }

    /// Replaces the parser limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Returns whether `rule` is enabled in this policy.
    #[must_use]
    pub fn is_enabled(&self, rule: Rule) -> bool {
        self.rules.contains(&rule)
    }

    /// Returns the configured parser limits.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    pub(crate) fn requires_shell_analysis(&self) -> bool {
        self.is_enabled(Rule::UntrustedExpressions) || self.is_enabled(Rule::OverriddenReferences)
    }
}

/// Aggregate result of checking one or more workflow files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Every mandatory evaluation completed with zero findings.
    Passed,
    /// Every mandatory evaluation completed, and at least one policy rule failed.
    Violation,
    /// At least one mandatory evaluation could not be completed.
    Incomplete,
}

/// Source location of a workflow finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    path: PathBuf,
    line: usize,
    job: Option<String>,
    step: Option<String>,
}

impl Location {
    pub(crate) fn new(path: &Path, line: usize, job: Option<String>, step: Option<String>) -> Self {
        Self {
            path: path.to_path_buf(),
            line,
            job,
            step,
        }
    }

    /// Path of the workflow or action file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// One-based line number in the source file.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Job identifier, when the finding belongs to a job.
    #[must_use]
    pub fn job(&self) -> Option<&str> {
        self.job.as_deref()
    }

    /// Step name or identifier, when the finding belongs to a step.
    #[must_use]
    pub fn step(&self) -> Option<&str> {
        self.step.as_deref()
    }
}

/// A policy violation detected on a reachable job or step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViolationKind {
    UnpinnedReference {
        reference: String,
    },
    MissingPermissions,
    ExcessivePermissions {
        value: String,
    },
    DisallowedCheckoutCredentials {
        action: String,
        persist_credentials: Option<String>,
    },
    UntrustedExpression {
        expression: String,
    },
    OverriddenReference {
        name: String,
        previous: String,
        current: String,
    },
}

/// Reason a mandatory evaluation could not be completed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncompleteKind {
    NoWorkflows,
    Unreadable { message: String },
    NotRegularFile,
    FileSizeLimit { max_bytes: usize },
    DepthLimit { max_depth: usize },
    RecursiveAlias { name: String },
    AliasLimit { max_aliases: usize },
    AliasDepthLimit { max_alias_depth: usize },
    UnknownAlias { name: String },
    ParseError { message: String },
    UnresolvedLocalReference { reference: String },
    UnsupportedShell { shell: String },
    ShellDepthLimit { max_depth: usize },
}

/// Classification of a [`Finding`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FindingKind {
    Violation(ViolationKind),
    Incomplete(IncompleteKind),
}

/// A single finding reported by [`WorkflowChecker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    location: Location,
    rule: Option<Rule>,
    kind: FindingKind,
    message: String,
}

impl Finding {
    pub(crate) fn incomplete(
        location: Location,
        kind: IncompleteKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            location,
            rule: None,
            kind: FindingKind::Incomplete(kind),
            message: message.into(),
        }
    }

    /// Source location of the finding.
    #[must_use]
    pub fn location(&self) -> &Location {
        &self.location
    }

    /// Declared rule that triggered the finding, if it is a policy violation.
    #[must_use]
    pub const fn rule(&self) -> Option<Rule> {
        self.rule
    }

    /// Structured classification of the finding.
    #[must_use]
    pub fn kind(&self) -> &FindingKind {
        &self.kind
    }

    /// Human-readable description of the finding.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns `true` when this finding is a policy violation.
    #[must_use]
    pub const fn is_violation(&self) -> bool {
        matches!(self.kind, FindingKind::Violation(_))
    }

    /// Returns `true` when this finding represents an incomplete mandatory evaluation.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self.kind, FindingKind::Incomplete(_))
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}",
            self.location.path.display(),
            self.location.line,
            self.message
        )
    }
}

/// Immutable report returned by [`WorkflowChecker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    outcome: Outcome,
    files_checked: usize,
    reachable_steps: usize,
    skipped_steps: usize,
    findings: Vec<Finding>,
}

impl Report {
    fn build(
        files_checked: usize,
        reachable_steps: usize,
        skipped_steps: usize,
        mut findings: Vec<Finding>,
    ) -> Self {
        findings.sort_by(|a, b| {
            a.location
                .path
                .cmp(&b.location.path)
                .then(a.location.line.cmp(&b.location.line))
                .then(a.message.cmp(&b.message))
        });
        let outcome = if findings.iter().any(Finding::is_incomplete) || files_checked == 0 {
            Outcome::Incomplete
        } else if findings.iter().any(Finding::is_violation) {
            Outcome::Violation
        } else {
            Outcome::Passed
        };
        Self {
            outcome,
            files_checked,
            reachable_steps,
            skipped_steps,
            findings,
        }
    }

    /// Aggregate outcome.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Number of workflow/action files evaluated.
    #[must_use]
    pub const fn files_checked(&self) -> usize {
        self.files_checked
    }

    /// Number of reachable steps evaluated.
    #[must_use]
    pub const fn reachable_steps(&self) -> usize {
        self.reachable_steps
    }

    /// Number of unreachable steps skipped.
    #[must_use]
    pub const fn skipped_steps(&self) -> usize {
        self.skipped_steps
    }

    /// All findings in deterministic path/line order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Returns `true` when [`Self::outcome`] is [`Outcome::Passed`].
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self.outcome, Outcome::Passed)
    }
}

/// Stateless local workflow checker configured by a [`Policy`].
#[derive(Debug, Clone, Default)]
pub struct WorkflowChecker {
    policy: Policy,
}

impl WorkflowChecker {
    /// Creates a checker enforcing `policy`.
    #[must_use]
    pub const fn new(policy: Policy) -> Self {
        Self { policy }
    }

    /// Returns the active [`Policy`].
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Checks a single in-memory workflow document.
    #[must_use]
    pub fn check_str(&self, display_path: impl AsRef<Path>, text: &str) -> Report {
        self.check_files(&[(display_path.as_ref(), text)])
    }

    /// Checks a set of in-memory workflow and local action files without
    /// touching the filesystem.
    #[must_use]
    pub fn check_files(&self, files: &[(&Path, &str)]) -> Report {
        let mut by_path: BTreeMap<PathBuf, &str> = BTreeMap::new();
        for (path, text) in files {
            by_path.insert(normalize_display_path(path), *text);
        }
        let workflow_paths: Vec<PathBuf> = by_path
            .keys()
            .filter(|path| !is_action_file(path))
            .cloned()
            .collect();
        if workflow_paths.is_empty() {
            return Report::build(
                0,
                0,
                0,
                vec![Finding::incomplete(
                    Location::new(Path::new(".github/workflows"), 1, None, None),
                    IncompleteKind::NoWorkflows,
                    "no workflow files were supplied",
                )],
            );
        }

        let mut findings = Vec::new();
        let mut parsed_workflows: BTreeMap<PathBuf, Node> = BTreeMap::new();
        let mut summaries: BTreeMap<PathBuf, WorkflowSummary> = BTreeMap::new();
        for path in &workflow_paths {
            let text = by_path[path];
            match yaml::parse(text, self.policy.limits()) {
                Ok(doc) if matches!(doc.value, Value::Map(_)) => {
                    summaries.insert(path.clone(), WorkflowSummary::from_doc(&doc));
                    parsed_workflows.insert(path.clone(), doc);
                }
                Ok(doc) => {
                    findings.push(Finding::incomplete(
                        Location::new(path, doc.line, None, None),
                        IncompleteKind::ParseError {
                            message: "workflow YAML root must be a mapping".to_owned(),
                        },
                        "workflow YAML root must be a mapping",
                    ));
                }
                Err(error) => {
                    findings.push(yaml_error_finding(path, error));
                }
            }
        }

        let mut state = EvalState {
            files_checked: workflow_paths.len(),
            reachable_steps: 0,
            skipped_steps: 0,
            findings,
            checked_actions: BTreeSet::new(),
        };
        let reaches = job_reaches(&summaries);
        for (path, doc) in &parsed_workflows {
            let job_reach = reaches
                .get(path.as_path())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            self.evaluate_workflow(path, doc, job_reach, &mut state, &mut |call, state| {
                self.resolve_memory_local(&by_path, &parsed_workflows, path, call, state);
            });
        }

        Report::build(
            state.files_checked,
            state.reachable_steps,
            state.skipped_steps,
            state.findings,
        )
    }

    /// Checks every workflow under `<root>/.github/workflows/` and any local
    /// `./` reusable workflows or composite actions they invoke.
    #[must_use]
    pub fn check_repository(&self, root: impl AsRef<Path>) -> Report {
        let root = root.as_ref();
        let discovered = match discover_workflows(root) {
            Ok(files) => files,
            Err(error) => {
                return Report::build(
                    0,
                    0,
                    0,
                    vec![Finding::incomplete(
                        Location::new(root, 1, None, None),
                        IncompleteKind::Unreadable {
                            message: error.to_string(),
                        },
                        format!("could not list workflows: {error}"),
                    )],
                );
            }
        };
        if discovered.is_empty() {
            return Report::build(
                0,
                0,
                0,
                vec![Finding::incomplete(
                    Location::new(&root.join(".github").join("workflows"), 1, None, None),
                    IncompleteKind::NoWorkflows,
                    "no workflow files were found under `.github/workflows`",
                )],
            );
        }

        let mut findings = Vec::new();
        let mut parsed_workflows: BTreeMap<PathBuf, Node> = BTreeMap::new();
        let mut summaries: BTreeMap<PathBuf, WorkflowSummary> = BTreeMap::new();
        let mut files_checked = 0;

        for full_path in &discovered {
            files_checked += 1;
            let rel = full_path
                .strip_prefix(root)
                .unwrap_or(full_path)
                .to_path_buf();
            match read_bounded(full_path, self.policy.limits().max_file_bytes()) {
                ReadOutcome::Text(text) => match yaml::parse(&text, self.policy.limits()) {
                    Ok(doc) if matches!(doc.value, Value::Map(_)) => {
                        summaries.insert(rel.clone(), WorkflowSummary::from_doc(&doc));
                        parsed_workflows.insert(rel, doc);
                    }
                    Ok(doc) => findings.push(Finding::incomplete(
                        Location::new(&rel, doc.line, None, None),
                        IncompleteKind::ParseError {
                            message: "workflow YAML root must be a mapping".to_owned(),
                        },
                        "workflow YAML root must be a mapping",
                    )),
                    Err(error) => findings.push(yaml_error_finding(&rel, error)),
                },
                ReadOutcome::TooLarge => findings.push(Finding::incomplete(
                    Location::new(&rel, 1, None, None),
                    IncompleteKind::FileSizeLimit {
                        max_bytes: self.policy.limits().max_file_bytes(),
                    },
                    format!(
                        "workflow exceeds the {}-byte size limit",
                        self.policy.limits().max_file_bytes()
                    ),
                )),
                ReadOutcome::NotRegularFile => findings.push(Finding::incomplete(
                    Location::new(&rel, 1, None, None),
                    IncompleteKind::NotRegularFile,
                    "workflow path is not a regular file",
                )),
                ReadOutcome::Io(error) => findings.push(Finding::incomplete(
                    Location::new(&rel, 1, None, None),
                    IncompleteKind::Unreadable {
                        message: error.to_string(),
                    },
                    format!("could not read workflow: {error}"),
                )),
            }
        }

        let mut state = EvalState {
            files_checked,
            reachable_steps: 0,
            skipped_steps: 0,
            findings,
            checked_actions: BTreeSet::new(),
        };
        let reaches = job_reaches(&summaries);
        for (rel_path, doc) in &parsed_workflows {
            let job_reach = reaches
                .get(rel_path.as_path())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            self.evaluate_workflow(rel_path, doc, job_reach, &mut state, &mut |call, state| {
                self.resolve_disk_local(root, &parsed_workflows, rel_path, call, state);
            });
        }

        Report::build(
            state.files_checked,
            state.reachable_steps,
            state.skipped_steps,
            state.findings,
        )
    }

    fn evaluate_workflow(
        &self,
        path: &Path,
        doc: &Node,
        job_reaches: &[Reach],
        state: &mut EvalState,
        resolve_local: &mut LocalResolver<'_>,
    ) {
        let mut workflow_env = BTreeMap::new();
        collect_env(doc.get("env"), &mut workflow_env);
        if has_non_scalar_default_shell(doc) {
            state.findings.push(Finding::incomplete(
                Location::new(path, doc.line, None, None),
                IncompleteKind::ParseError {
                    message: "workflow `defaults.run.shell` must be a string".to_owned(),
                },
                "workflow `defaults.run.shell` must be a string",
            ));
            return;
        }
        let workflow_default_shell = default_run_shell(doc);

        let Some(jobs_node) = doc.get("jobs") else {
            state.findings.push(Finding::incomplete(
                Location::new(path, doc.line, None, None),
                IncompleteKind::ParseError {
                    message: "workflow YAML must declare a non-empty `jobs` mapping".to_owned(),
                },
                "workflow YAML must declare a non-empty `jobs` mapping",
            ));
            return;
        };
        if !matches!(jobs_node.value, Value::Map(_)) {
            state.findings.push(Finding::incomplete(
                Location::new(path, jobs_node.line, None, None),
                IncompleteKind::ParseError {
                    message: "workflow `jobs` must be a mapping".to_owned(),
                },
                "workflow `jobs` must be a mapping",
            ));
            return;
        }
        let jobs = jobs_node.entries();
        if jobs.is_empty() {
            state.findings.push(Finding::incomplete(
                Location::new(path, jobs_node.line, None, None),
                IncompleteKind::ParseError {
                    message: "workflow `jobs` mapping must not be empty".to_owned(),
                },
                "workflow `jobs` mapping must not be empty",
            ));
            return;
        }

        let mut reachable_jobs: Vec<(String, &Node)> = Vec::new();
        for (idx, (job_name, job_node)) in jobs.iter().enumerate() {
            if !matches!(job_node.value, Value::Map(_)) {
                state.findings.push(Finding::incomplete(
                    Location::new(path, job_node.line, Some(job_name.clone()), None),
                    IncompleteKind::ParseError {
                        message: format!("job `{job_name}` must be a mapping"),
                    },
                    format!("job `{job_name}` must be a mapping"),
                ));
                continue;
            }
            let reach = job_reaches.get(idx).copied().unwrap_or(Reach::Blocking);
            if reach == Reach::Never {
                if let Some(steps) = job_node.get("steps").and_then(Node::as_seq) {
                    state.skipped_steps += steps.len();
                }
                continue;
            }
            reachable_jobs.push((job_name.clone(), job_node));
        }

        check_permissions(
            path,
            doc,
            &reachable_jobs,
            &self.policy,
            &mut state.findings,
        );

        for (job_name, job_node) in reachable_jobs {
            let uses_node = job_node.get("uses");
            let steps_node = job_node.get("steps");
            if uses_node.is_some() && steps_node.is_some() {
                state.findings.push(Finding::incomplete(
                    Location::new(path, job_node.line, Some(job_name.clone()), None),
                    IncompleteKind::ParseError {
                        message: format!("job `{job_name}` cannot declare both `uses` and `steps`"),
                    },
                    format!("job `{job_name}` cannot declare both `uses` and `steps`"),
                ));
                continue;
            }

            if let Some(uses_node) = uses_node {
                let Some(uses_ref) = uses_node.text().map(str::trim) else {
                    state.findings.push(Finding::incomplete(
                        Location::new(path, uses_node.line, Some(job_name.clone()), None),
                        IncompleteKind::ParseError {
                            message: format!(
                                "job `{job_name}` `uses` must be a reusable workflow reference string"
                            ),
                        },
                        format!(
                            "job `{job_name}` `uses` must be a reusable workflow reference string"
                        ),
                    ));
                    continue;
                };
                if !is_valid_job_workflow_uses(uses_ref) {
                    state.findings.push(Finding::incomplete(
                        Location::new(path, uses_node.line, Some(job_name.clone()), None),
                        IncompleteKind::ParseError {
                            message: format!(
                                "job `{job_name}` `uses` `{uses_ref}` is not a valid reusable workflow reference"
                            ),
                        },
                        format!(
                            "job `{job_name}` `uses` `{uses_ref}` is not a valid reusable workflow reference"
                        ),
                    ));
                    continue;
                }
                if uses_ref.starts_with("./") || uses_ref.starts_with("$/") {
                    resolve_local(
                        LocalUse {
                            kind: LocalUseKind::JobWorkflow,
                            reference: uses_ref,
                            line: uses_node.line,
                            job: Some(&job_name),
                            step: None,
                        },
                        state,
                    );
                } else {
                    check_uses_pin(
                        path,
                        uses_node.line,
                        Some(&job_name),
                        None,
                        uses_ref,
                        &self.policy,
                        &mut state.findings,
                    );
                }
                continue;
            }

            let Some(steps_node) = steps_node else {
                state.findings.push(Finding::incomplete(
                    Location::new(path, job_node.line, Some(job_name.clone()), None),
                    IncompleteKind::ParseError {
                        message: format!(
                            "reachable job `{job_name}` must declare a valid `uses` workflow or a non-empty `steps` sequence"
                        ),
                    },
                    format!(
                        "reachable job `{job_name}` must declare a valid `uses` workflow or a non-empty `steps` sequence"
                    ),
                ));
                continue;
            };
            let Some(steps) = steps_node.as_seq() else {
                state.findings.push(Finding::incomplete(
                    Location::new(path, steps_node.line, Some(job_name.clone()), None),
                    IncompleteKind::ParseError {
                        message: format!("job `{job_name}` `steps` must be a YAML sequence"),
                    },
                    format!("job `{job_name}` `steps` must be a YAML sequence"),
                ));
                continue;
            };
            if steps.is_empty() {
                state.findings.push(Finding::incomplete(
                    Location::new(path, steps_node.line, Some(job_name.clone()), None),
                    IncompleteKind::ParseError {
                        message: format!("job `{job_name}` `steps` sequence must not be empty"),
                    },
                    format!("job `{job_name}` `steps` sequence must not be empty"),
                ));
                continue;
            }

            if has_non_scalar_default_shell(job_node) {
                state.findings.push(Finding::incomplete(
                    Location::new(path, job_node.line, Some(job_name.clone()), None),
                    IncompleteKind::ParseError {
                        message: format!("job `{job_name}` `defaults.run.shell` must be a string"),
                    },
                    format!("job `{job_name}` `defaults.run.shell` must be a string"),
                ));
                continue;
            }

            let mut job_env = workflow_env.clone();
            collect_env(job_node.get("env"), &mut job_env);
            let job_default_shell = default_run_shell(job_node).or(workflow_default_shell);
            let runner_os = job_runner_os(job_node);

            self.evaluate_steps(
                StepScope {
                    path,
                    job_name: Some(&job_name),
                    parent_env: &job_env,
                    shell_defaults: ShellDefaults {
                        default_shell: job_default_shell,
                        runner_os,
                    },
                },
                steps,
                state,
                resolve_local,
            );
        }
    }

    fn evaluate_steps(
        &self,
        scope: StepScope<'_>,
        steps: &[Node],
        state: &mut EvalState,
        resolve_local: &mut LocalResolver<'_>,
    ) {
        let path = scope.path;
        let job_name = scope.job_name;
        let parent_env = scope.parent_env;
        let shell_defaults = scope.shell_defaults;
        for step_node in steps {
            if !matches!(step_node.value, Value::Map(_)) {
                state.findings.push(Finding::incomplete(
                    Location::new(path, step_node.line, job_name.map(str::to_owned), None),
                    IncompleteKind::ParseError {
                        message: "workflow step must be a mapping".to_owned(),
                    },
                    "workflow step must be a mapping",
                ));
                continue;
            }
            let step_gate = Gate::from_node(step_node);
            if step_gate.reach() == Reach::Never {
                state.skipped_steps += 1;
                continue;
            }
            state.reachable_steps += 1;
            let step_label = step_node
                .get("name")
                .or_else(|| step_node.get("id"))
                .and_then(Node::text)
                .map(str::trim);

            let uses_node = step_node.get("uses");
            let run_node = step_node.get("run");
            if uses_node.is_none() && run_node.is_none() {
                state.findings.push(Finding::incomplete(
                    Location::new(
                        path,
                        step_node.line,
                        job_name.map(str::to_owned),
                        step_label.map(str::to_owned),
                    ),
                    IncompleteKind::ParseError {
                        message: "reachable step must declare `uses` or `run`".to_owned(),
                    },
                    "reachable step must declare `uses` or `run`",
                ));
                continue;
            }
            if uses_node.is_some() && run_node.is_some() {
                state.findings.push(Finding::incomplete(
                    Location::new(
                        path,
                        step_node.line,
                        job_name.map(str::to_owned),
                        step_label.map(str::to_owned),
                    ),
                    IncompleteKind::ParseError {
                        message: "step cannot declare both `uses` and `run`".to_owned(),
                    },
                    "step cannot declare both `uses` and `run`",
                ));
                continue;
            }

            if let Some(uses_node) = uses_node {
                let Some(uses_ref) = uses_node.text().map(str::trim).filter(|value| {
                    !value.is_empty()
                        && !value.chars().any(char::is_whitespace)
                        && value.contains('/')
                }) else {
                    state.findings.push(Finding::incomplete(
                        Location::new(
                            path,
                            uses_node.line,
                            job_name.map(str::to_owned),
                            step_label.map(str::to_owned),
                        ),
                        IncompleteKind::ParseError {
                            message: "step `uses` must be a valid action reference string"
                                .to_owned(),
                        },
                        "step `uses` must be a valid action reference string",
                    ));
                    continue;
                };
                if uses_ref.starts_with("./") || uses_ref.starts_with("$/") {
                    resolve_local(
                        LocalUse {
                            kind: LocalUseKind::StepAction,
                            reference: uses_ref,
                            line: uses_node.line,
                            job: job_name,
                            step: step_label,
                        },
                        state,
                    );
                } else {
                    check_uses_pin(
                        path,
                        uses_node.line,
                        job_name,
                        step_label,
                        uses_ref,
                        &self.policy,
                        &mut state.findings,
                    );
                    check_checkout_credentials(
                        StepContext {
                            path,
                            job: job_name,
                            step_name: step_label,
                        },
                        step_node,
                        uses_node,
                        uses_ref,
                        &self.policy,
                        &mut state.findings,
                    );
                }
            }

            if let Some(run_node) = run_node {
                if run_node.text().is_none() {
                    state.findings.push(Finding::incomplete(
                        Location::new(
                            path,
                            run_node.line,
                            job_name.map(str::to_owned),
                            step_label.map(str::to_owned),
                        ),
                        IncompleteKind::ParseError {
                            message: "step `run` script must be a string".to_owned(),
                        },
                        "step `run` script must be a string",
                    ));
                    continue;
                }
                if let Some(shell_node) = step_node.get("shell")
                    && shell_node.text().is_none()
                {
                    state.findings.push(Finding::incomplete(
                        Location::new(
                            path,
                            shell_node.line,
                            job_name.map(str::to_owned),
                            step_label.map(str::to_owned),
                        ),
                        IncompleteKind::ParseError {
                            message: "step `shell` must be a string".to_owned(),
                        },
                        "step `shell` must be a string",
                    ));
                    continue;
                }
                if self.policy.requires_shell_analysis() {
                    let mut step_env = parent_env.clone();
                    collect_env(step_node.get("env"), &mut step_env);
                    let effective_shell = step_node
                        .get("shell")
                        .and_then(Node::text)
                        .or(shell_defaults.default_shell);
                    let step_shell = classify_shell(effective_shell, shell_defaults.runner_os);
                    check_run_script(
                        StepContext {
                            path,
                            job: job_name,
                            step_name: step_label,
                        },
                        run_node,
                        &step_shell,
                        &step_env,
                        &self.policy,
                        &mut state.findings,
                    );
                }
            }
        }
    }

    fn resolve_memory_local(
        &self,
        by_path: &BTreeMap<PathBuf, &str>,
        parsed_workflows: &BTreeMap<PathBuf, Node>,
        caller_path: &Path,
        call: LocalUse<'_>,
        state: &mut EvalState,
    ) {
        if call.kind == LocalUseKind::JobWorkflow {
            if let Some(callee) = same_commit_workflow(call.reference)
                && is_local_workflow_path(&callee)
                && parsed_workflows.contains_key(&callee)
            {
                return;
            }
            state.findings.push(Finding::incomplete(
                Location::new(caller_path, call.line, call.job.map(str::to_owned), None),
                IncompleteKind::UnresolvedLocalReference {
                    reference: call.reference.to_owned(),
                },
                format!(
                    "local reusable workflow `{}` could not be resolved",
                    call.reference
                ),
            ));
            return;
        }
        let Some(rel_dir) = normalize_local_reference(call.reference) else {
            state.findings.push(Finding::incomplete(
                Location::new(
                    caller_path,
                    call.line,
                    call.job.map(str::to_owned),
                    call.step.map(str::to_owned),
                ),
                IncompleteKind::UnresolvedLocalReference {
                    reference: call.reference.to_owned(),
                },
                format!(
                    "local action reference `{}` escapes repository root",
                    call.reference
                ),
            ));
            return;
        };
        let action_path = ["action.yml", "action.yaml"]
            .into_iter()
            .map(|file| rel_dir.join(file))
            .find(|candidate| by_path.contains_key(candidate));
        let Some(action_path) = action_path else {
            state.findings.push(Finding::incomplete(
                Location::new(
                    caller_path,
                    call.line,
                    call.job.map(str::to_owned),
                    call.step.map(str::to_owned),
                ),
                IncompleteKind::UnresolvedLocalReference {
                    reference: call.reference.to_owned(),
                },
                format!("local action `{}` could not be resolved", call.reference),
            ));
            return;
        };
        if !state.checked_actions.insert(action_path.clone()) {
            return;
        }
        state.files_checked += 1;
        let text = by_path[&action_path];
        match yaml::parse(text, self.policy.limits()) {
            Ok(doc) if matches!(doc.value, Value::Map(_)) => {
                let Some(steps) = extract_composite_action_steps(&action_path, &doc, state) else {
                    return;
                };
                let empty_env = BTreeMap::new();
                self.evaluate_steps(
                    StepScope {
                        path: &action_path,
                        job_name: None,
                        parent_env: &empty_env,
                        shell_defaults: ShellDefaults {
                            default_shell: None,
                            runner_os: RunnerOs::Unproven,
                        },
                    },
                    steps,
                    state,
                    &mut |nested_call, state| {
                        self.resolve_memory_local(
                            by_path,
                            parsed_workflows,
                            &action_path,
                            nested_call,
                            state,
                        );
                    },
                );
            }
            Ok(doc) => state.findings.push(Finding::incomplete(
                Location::new(&action_path, doc.line, None, None),
                IncompleteKind::ParseError {
                    message: "action YAML root must be a mapping".to_owned(),
                },
                "action YAML root must be a mapping",
            )),
            Err(error) => state.findings.push(yaml_error_finding(&action_path, error)),
        }
    }

    fn resolve_disk_local(
        &self,
        root: &Path,
        parsed_workflows: &BTreeMap<PathBuf, Node>,
        caller_path: &Path,
        call: LocalUse<'_>,
        state: &mut EvalState,
    ) {
        if call.kind == LocalUseKind::JobWorkflow {
            if resolve_local_workflow(root, call.reference).is_some()
                || same_commit_workflow(call.reference).is_some_and(|callee| {
                    is_local_workflow_path(&callee) && parsed_workflows.contains_key(&callee)
                })
            {
                return;
            }
            state.findings.push(Finding::incomplete(
                Location::new(caller_path, call.line, call.job.map(str::to_owned), None),
                IncompleteKind::UnresolvedLocalReference {
                    reference: call.reference.to_owned(),
                },
                format!(
                    "local reusable workflow `{}` could not be resolved",
                    call.reference
                ),
            ));
            return;
        }
        let Some(full_action) = resolve_local_action(root, call.reference) else {
            state.findings.push(Finding::incomplete(
                Location::new(
                    caller_path,
                    call.line,
                    call.job.map(str::to_owned),
                    call.step.map(str::to_owned),
                ),
                IncompleteKind::UnresolvedLocalReference {
                    reference: call.reference.to_owned(),
                },
                format!("local action `{}` could not be resolved", call.reference),
            ));
            return;
        };
        let rel_action = full_action
            .strip_prefix(root)
            .unwrap_or(&full_action)
            .to_path_buf();
        if !state.checked_actions.insert(rel_action.clone()) {
            return;
        }
        state.files_checked += 1;
        match read_bounded(&full_action, self.policy.limits().max_file_bytes()) {
            ReadOutcome::Text(text) => match yaml::parse(&text, self.policy.limits()) {
                Ok(doc) if matches!(doc.value, Value::Map(_)) => {
                    let Some(steps) = extract_composite_action_steps(&rel_action, &doc, state)
                    else {
                        return;
                    };
                    let empty_env = BTreeMap::new();
                    self.evaluate_steps(
                        StepScope {
                            path: &rel_action,
                            job_name: None,
                            parent_env: &empty_env,
                            shell_defaults: ShellDefaults {
                                default_shell: None,
                                runner_os: RunnerOs::Unproven,
                            },
                        },
                        steps,
                        state,
                        &mut |nested_call, state| {
                            self.resolve_disk_local(
                                root,
                                parsed_workflows,
                                &rel_action,
                                nested_call,
                                state,
                            );
                        },
                    );
                }
                Ok(doc) => state.findings.push(Finding::incomplete(
                    Location::new(&rel_action, doc.line, None, None),
                    IncompleteKind::ParseError {
                        message: "action YAML root must be a mapping".to_owned(),
                    },
                    "action YAML root must be a mapping",
                )),
                Err(error) => state.findings.push(yaml_error_finding(&rel_action, error)),
            },
            ReadOutcome::TooLarge => state.findings.push(Finding::incomplete(
                Location::new(&rel_action, 1, None, None),
                IncompleteKind::FileSizeLimit {
                    max_bytes: self.policy.limits().max_file_bytes(),
                },
                format!(
                    "local action exceeds the {}-byte size limit",
                    self.policy.limits().max_file_bytes()
                ),
            )),
            ReadOutcome::NotRegularFile => state.findings.push(Finding::incomplete(
                Location::new(&rel_action, 1, None, None),
                IncompleteKind::NotRegularFile,
                "local action path is not a regular file",
            )),
            ReadOutcome::Io(error) => state.findings.push(Finding::incomplete(
                Location::new(&rel_action, 1, None, None),
                IncompleteKind::Unreadable {
                    message: error.to_string(),
                },
                format!("could not read local action: {error}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StepScope<'a> {
    path: &'a Path,
    job_name: Option<&'a str>,
    parent_env: &'a BTreeMap<String, String>,
    shell_defaults: ShellDefaults<'a>,
}

#[derive(Debug, Clone, Copy)]
struct ShellDefaults<'a> {
    default_shell: Option<&'a str>,
    runner_os: RunnerOs,
}

fn has_non_scalar_default_shell(node: &Node) -> bool {
    node.get("defaults")
        .and_then(|defaults| defaults.get("run"))
        .and_then(|run| run.get("shell"))
        .is_some_and(|shell| shell.text().is_none())
}

fn default_run_shell(node: &Node) -> Option<&str> {
    node.get("defaults")
        .and_then(|defaults| defaults.get("run"))
        .and_then(|run| run.get("shell"))
        .and_then(Node::text)
        .map(str::trim)
        .filter(|shell| !shell.is_empty())
}

fn is_local_workflow_path(path: &Path) -> bool {
    path.parent() == Some(Path::new(".github/workflows"))
        && path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

fn is_valid_job_workflow_uses(reference: &str) -> bool {
    if reference.is_empty()
        || reference.chars().any(char::is_whitespace)
        || reference.starts_with("docker://")
    {
        return false;
    }
    if reference.starts_with("./") || reference.starts_with("$/") {
        return same_commit_workflow(reference).is_some_and(|path| is_local_workflow_path(&path));
    }
    let Some((workflow_path, git_ref)) = reference.split_once('@') else {
        return false;
    };
    if git_ref.is_empty() {
        return false;
    }
    let segments: Vec<&str> = workflow_path.split('/').collect();
    if segments.len() < 3 || segments.iter().any(|segment| segment.is_empty()) {
        return false;
    }
    let filename = segments[segments.len() - 1].to_ascii_lowercase();
    filename.ends_with(".yml") || filename.ends_with(".yaml")
}

fn extract_composite_action_steps<'a>(
    action_path: &Path,
    doc: &'a Node,
    state: &mut EvalState,
) -> Option<&'a [Node]> {
    let Some(runs_node) = doc.get("runs") else {
        state.findings.push(Finding::incomplete(
            Location::new(action_path, doc.line, None, None),
            IncompleteKind::ParseError {
                message: "action YAML must declare a `runs` mapping".to_owned(),
            },
            "action YAML must declare a `runs` mapping",
        ));
        return None;
    };
    if !matches!(runs_node.value, Value::Map(_)) {
        state.findings.push(Finding::incomplete(
            Location::new(action_path, runs_node.line, None, None),
            IncompleteKind::ParseError {
                message: "action `runs` must be a mapping".to_owned(),
            },
            "action `runs` must be a mapping",
        ));
        return None;
    }
    if let Some(using_node) = runs_node.get("using") {
        let Some(using) = using_node.text().map(str::trim) else {
            state.findings.push(Finding::incomplete(
                Location::new(action_path, using_node.line, None, None),
                IncompleteKind::ParseError {
                    message: "action `runs.using` must be a string".to_owned(),
                },
                "action `runs.using` must be a string",
            ));
            return None;
        };
        if !using.eq_ignore_ascii_case("composite") {
            state.findings.push(Finding::incomplete(
                Location::new(action_path, using_node.line, None, None),
                IncompleteKind::ParseError {
                    message: format!(
                        "local action `runs.using: {using}` is not a composite step sequence"
                    ),
                },
                format!("local action `runs.using: {using}` is not a composite step sequence"),
            ));
            return None;
        }
    }
    let Some(steps_node) = runs_node.get("steps") else {
        state.findings.push(Finding::incomplete(
            Location::new(action_path, runs_node.line, None, None),
            IncompleteKind::ParseError {
                message: "composite action `runs` must declare a `steps` sequence".to_owned(),
            },
            "composite action `runs` must declare a `steps` sequence",
        ));
        return None;
    };
    let Some(steps) = steps_node.as_seq() else {
        state.findings.push(Finding::incomplete(
            Location::new(action_path, steps_node.line, None, None),
            IncompleteKind::ParseError {
                message: "composite action `runs.steps` must be a YAML sequence".to_owned(),
            },
            "composite action `runs.steps` must be a YAML sequence",
        ));
        return None;
    };
    if steps.is_empty() {
        state.findings.push(Finding::incomplete(
            Location::new(action_path, steps_node.line, None, None),
            IncompleteKind::ParseError {
                message: "composite action `runs.steps` sequence must not be empty".to_owned(),
            },
            "composite action `runs.steps` sequence must not be empty",
        ));
        return None;
    }
    Some(steps)
}

fn job_runner_os(job_node: &Node) -> RunnerOs {
    let Some(runs_on) = job_node.get("runs-on") else {
        return RunnerOs::Unproven;
    };
    classify_runs_on_node(runs_on, job_node)
}

fn classify_runs_on_node(runs_on: &Node, job_node: &Node) -> RunnerOs {
    if let Some(text) = runs_on.text() {
        return classify_runner_label(text, job_node);
    }
    if let Some(items) = runs_on.as_seq() {
        return classify_runner_label_list(items, job_node);
    }
    if let Some(labels) = runs_on.get("labels") {
        if let Some(text) = labels.text() {
            return classify_runner_label(text, job_node);
        }
        if let Some(items) = labels.as_seq() {
            return classify_runner_label_list(items, job_node);
        }
    }
    RunnerOs::Unproven
}

fn classify_runner_label_list(items: &[Node], job_node: &Node) -> RunnerOs {
    let mut has_proven_non_windows = false;
    for item in items {
        let Some(text) = item.text() else {
            return RunnerOs::Unproven;
        };
        match classify_runner_label(text, job_node) {
            RunnerOs::Windows => return RunnerOs::Windows,
            RunnerOs::NonWindows => has_proven_non_windows = true,
            RunnerOs::Unproven => {}
        }
    }
    if has_proven_non_windows {
        RunnerOs::NonWindows
    } else {
        RunnerOs::Unproven
    }
}

fn classify_static_runner_label(label: &str) -> RunnerOs {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return RunnerOs::Unproven;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("windows") {
        return RunnerOs::Windows;
    }
    let is_positive_posix_os = matches!(lower.as_str(), "ubuntu" | "linux" | "macos")
        || lower.starts_with("ubuntu-")
        || lower.starts_with("linux-")
        || lower.starts_with("macos-");
    if is_positive_posix_os {
        RunnerOs::NonWindows
    } else {
        RunnerOs::Unproven
    }
}

fn classify_runner_label(raw_label: &str, job_node: &Node) -> RunnerOs {
    let trimmed = raw_label.trim();
    if trimmed.is_empty() {
        return RunnerOs::Unproven;
    }
    if !trimmed.contains("${{") {
        return classify_static_runner_label(trimmed);
    }
    let Some(expanded) = expand_single_matrix_placeholder(trimmed, job_node) else {
        return RunnerOs::Unproven;
    };
    if expanded.is_empty() {
        return RunnerOs::Unproven;
    }
    let classified: Vec<RunnerOs> = expanded
        .iter()
        .map(|candidate| classify_static_runner_label(candidate))
        .collect();
    if classified.iter().all(|&os| os == RunnerOs::NonWindows) {
        RunnerOs::NonWindows
    } else if classified.iter().all(|&os| os == RunnerOs::Windows) {
        RunnerOs::Windows
    } else {
        RunnerOs::Unproven
    }
}

fn expand_single_matrix_placeholder(label: &str, job_node: &Node) -> Option<Vec<String>> {
    let (prefix, rest) = label.split_once("${{")?;
    let (expr, suffix) = rest.split_once("}}")?;
    if expr.contains("${{") || suffix.contains("${{") {
        return None;
    }
    let dim = expr.trim().strip_prefix("matrix.")?;
    if dim.is_empty()
        || !dim
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    let matrix = job_node.get("strategy")?.get("matrix")?;
    if !matches!(matrix.value, Value::Map(_)) {
        return None;
    }

    let mut values = Vec::new();
    let base_dim = matrix.get(dim);
    if let Some(dim_node) = base_dim {
        let items = dim_node.as_seq()?;
        if items.is_empty() {
            return None;
        }
        for item in items {
            let val = item.text()?.trim();
            if val.is_empty() || val.contains("${{") {
                return None;
            }
            values.push(format!("{prefix}{val}{suffix}"));
        }
    }
    if let Some(include_node) = matrix.get("include") {
        let rows = include_node.as_seq()?;
        for row in rows {
            if !matches!(row.value, Value::Map(_)) {
                return None;
            }
            let val = row.get(dim)?.text()?.trim();
            if val.is_empty() || val.contains("${{") {
                return None;
            }
            values.push(format!("{prefix}{val}{suffix}"));
        }
    }
    (!values.is_empty()).then_some(values)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalUseKind {
    JobWorkflow,
    StepAction,
}

#[derive(Debug, Clone, Copy)]
struct LocalUse<'a> {
    kind: LocalUseKind,
    reference: &'a str,
    line: usize,
    job: Option<&'a str>,
    step: Option<&'a str>,
}

type LocalResolver<'a> = dyn FnMut(LocalUse<'_>, &mut EvalState) + 'a;

struct EvalState {
    files_checked: usize,
    reachable_steps: usize,
    skipped_steps: usize,
    findings: Vec<Finding>,
    checked_actions: BTreeSet<PathBuf>,
}

fn normalize_display_path(path: &Path) -> PathBuf {
    path.components()
        .filter(|part| !matches!(part, std::path::Component::CurDir))
        .collect()
}

fn is_action_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("action.yml" | "action.yaml")
    )
}

fn yaml_error_finding(path: &Path, error: YamlError) -> Finding {
    let line = error.line();
    let (kind, message) = match error {
        YamlError::FileSizeLimit { max_bytes } => (
            IncompleteKind::FileSizeLimit { max_bytes },
            format!("workflow exceeds the {max_bytes}-byte size limit"),
        ),
        YamlError::DepthLimit { max_depth, .. } => (
            IncompleteKind::DepthLimit { max_depth },
            format!("YAML nesting depth exceeds the limit of {max_depth}"),
        ),
        YamlError::RecursiveAlias { name, .. } => (
            IncompleteKind::RecursiveAlias { name: name.clone() },
            format!("recursive YAML alias `*{name}` is not allowed"),
        ),
        YamlError::AliasLimit { max_aliases, .. } => (
            IncompleteKind::AliasLimit { max_aliases },
            format!("YAML alias expansions exceed the limit of {max_aliases}"),
        ),
        YamlError::AliasDepthLimit {
            max_alias_depth, ..
        } => (
            IncompleteKind::AliasDepthLimit { max_alias_depth },
            format!("YAML alias nesting exceeds the limit of {max_alias_depth}"),
        ),
        YamlError::UnknownAlias { name, .. } => (
            IncompleteKind::UnknownAlias { name: name.clone() },
            format!("YAML alias `*{name}` has no matching anchor"),
        ),
        YamlError::Parse { message, .. } => (
            IncompleteKind::ParseError {
                message: message.clone(),
            },
            format!("unparsable YAML: {message}"),
        ),
    };
    Finding::incomplete(Location::new(path, line, None, None), kind, message)
}
