// Policy rules applied to resolved, reachable workflow jobs and steps.

use std::collections::BTreeMap;
use std::path::Path;

use super::shell::{ActiveCommand, StepShell, executable_commands, is_assignment};
use super::yaml::Node;
use super::{Finding, FindingKind, IncompleteKind, Location, Policy, Rule, ViolationKind};

/// Checks effective workflow-level and job-level `permissions` after overrides.
pub(crate) fn check_permissions(
    path: &Path,
    doc: &Node,
    reachable_jobs: &[(String, &Node)],
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if !policy.is_enabled(Rule::JobPermissions) {
        return;
    }
    let workflow_perms = doc.get("permissions");

    if reachable_jobs.is_empty() {
        return;
    }

    for (job_name, job_node) in reachable_jobs {
        let effective = job_node.get("permissions").or(workflow_perms);
        match effective {
            Some(perms)
                if perms
                    .text()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("write-all")) =>
            {
                findings.push(Finding::violation(
                    Location::new(path, perms.line, Some(job_name.clone()), None),
                    Rule::JobPermissions,
                    ViolationKind::ExcessivePermissions {
                        value: "write-all".to_owned(),
                    },
                    format!(
                        "job `{job_name}` resolves to `permissions: write-all`; declare least-privilege permissions"
                    ),
                ));
            }
            Some(_) => {}
            None => {
                findings.push(Finding::violation(
                    Location::new(path, job_node.line, Some(job_name.clone()), None),
                    Rule::JobPermissions,
                    ViolationKind::MissingPermissions,
                    format!(
                        "job `{job_name}` neither declares nor inherits workflow `permissions`"
                    ),
                ));
            }
        }
    }
}

/// Checks a single external step `uses:` reference for SHA/digest pinning.
pub(crate) fn check_uses_pin(
    path: &Path,
    line: usize,
    job: Option<&str>,
    step: Option<&str>,
    reference: &str,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if !policy.is_enabled(Rule::ActionPinning) {
        return;
    }
    if reference.starts_with("./") || reference.starts_with("$/") {
        return;
    }
    if let Some(reason) = unpinned_reason(reference) {
        findings.push(Finding::violation(
            Location::new(path, line, job.map(str::to_owned), step.map(str::to_owned)),
            Rule::ActionPinning,
            ViolationKind::UnpinnedReference {
                reference: reference.to_owned(),
            },
            reason,
        ));
    }
}

/// Checks a single external job-level reusable workflow `uses:` reference
/// (`owner/repo/.github/workflows/<file>.{yml,yaml}@<ref>`) against the active
/// reference pinning policy.
pub(crate) fn check_job_uses_pin(
    path: &Path,
    line: usize,
    job: &str,
    reference: &str,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if !policy.is_enabled(Rule::ActionPinning) {
        return;
    }
    if reference.starts_with("./") || reference.starts_with("$/") {
        return;
    }
    if let Some(reason) = unpinned_job_workflow_reason(reference) {
        findings.push(Finding::violation(
            Location::new(path, line, Some(job.to_owned()), None),
            Rule::ActionPinning,
            ViolationKind::UnpinnedReference {
                reference: reference.to_owned(),
            },
            reason,
        ));
    }
}

pub(crate) fn is_valid_external_reusable_workflow_path(workflow_path: &str) -> bool {
    let segments: Vec<&str> = workflow_path.split('/').collect();
    let [owner, repo, dot_github, workflows, filename] = segments.as_slice() else {
        return false;
    };
    if owner.is_empty()
        || repo.is_empty()
        || matches!(*owner, "." | "..")
        || matches!(*repo, "." | "..")
        || *dot_github != ".github"
        || *workflows != "workflows"
    {
        return false;
    }
    filename
        .strip_suffix(".yml")
        .or_else(|| filename.strip_suffix(".yaml"))
        .is_some_and(|stem| !stem.is_empty() && !matches!(stem, "." | ".."))
}

fn unpinned_job_workflow_reason(reference: &str) -> Option<String> {
    let Some((workflow_path, target)) = reference.split_once('@') else {
        return Some(format!(
            "`{reference}` has no `@` ref; pin a 40-character lowercase commit SHA"
        ));
    };
    if !is_valid_external_reusable_workflow_path(workflow_path) {
        return Some(format!(
            "`{reference}` is not `owner/repo/.github/workflows/<file>.{{yml,yaml}}@<sha>`"
        ));
    }
    if is_hex(target, 40) {
        None
    } else {
        Some(format!(
            "`{reference}` is not pinned to a 40-character lowercase commit SHA"
        ))
    }
}

fn unpinned_reason(reference: &str) -> Option<String> {
    if let Some(image) = reference.strip_prefix("docker://") {
        let valid = image
            .split_once("@sha256:")
            .is_some_and(|(name, digest)| !name.is_empty() && is_hex(digest, 64));
        return (!valid).then(|| {
            format!("`{reference}` is not pinned to a 64-character lowercase `@sha256:` digest")
        });
    }
    let Some((action, target)) = reference.split_once('@') else {
        return Some(format!(
            "`{reference}` has no `@` ref; pin a 40-character lowercase commit SHA"
        ));
    };
    let mut parts = action.split('/');
    let valid_path = matches!((parts.next(), parts.next()), (Some(owner), Some(repo)) if !owner.is_empty() && !repo.is_empty())
        && parts.all(|segment| !segment.is_empty());
    if !valid_path {
        return Some(format!("`{reference}` is not `owner/repo[/path]@<sha>`"));
    }
    if is_hex(target, 40) {
        None
    } else {
        Some(format!(
            "`{reference}` is not pinned to a 40-character lowercase commit SHA"
        ))
    }
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct StepContext<'a> {
    pub(crate) path: &'a Path,
    pub(crate) job: Option<&'a str>,
    pub(crate) step_name: Option<&'a str>,
}

/// Checks `actions/checkout` steps for `with.persist-credentials: false`.
pub(crate) fn check_checkout_credentials(
    ctx: StepContext<'_>,
    step_node: &Node,
    uses_node: &Node,
    uses_ref: &str,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if !policy.is_enabled(Rule::CheckoutCredentials) {
        return;
    }
    if !is_checkout_action(uses_ref) {
        return;
    }
    let persist = step_node
        .get("with")
        .and_then(|with| with.get("persist-credentials"));
    match persist {
        Some(node)
            if node
                .text()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("false")) => {}
        Some(node) => {
            let value = node.text().unwrap_or("<non-scalar>").trim().to_owned();
            findings.push(Finding::violation(
                Location::new(
                    ctx.path,
                    node.line,
                    ctx.job.map(str::to_owned),
                    ctx.step_name.map(str::to_owned),
                ),
                Rule::CheckoutCredentials,
                ViolationKind::DisallowedCheckoutCredentials {
                    action: uses_ref.to_owned(),
                    persist_credentials: Some(value.clone()),
                },
                format!(
                    "`{uses_ref}` sets `persist-credentials: {value}`; set `persist-credentials: false`"
                ),
            ));
        }
        None => {
            findings.push(Finding::violation(
                Location::new(
                    ctx.path,
                    uses_node.line,
                    ctx.job.map(str::to_owned),
                    ctx.step_name.map(str::to_owned),
                ),
                Rule::CheckoutCredentials,
                ViolationKind::DisallowedCheckoutCredentials {
                    action: uses_ref.to_owned(),
                    persist_credentials: None,
                },
                format!(
                    "`{uses_ref}` omits `with.persist-credentials: false` (GitHub Actions defaults to `true`)"
                ),
            ));
        }
    }
}

fn is_checkout_action(reference: &str) -> bool {
    let action = reference.split_once('@').map_or(reference, |(a, _)| a);
    action.eq_ignore_ascii_case("actions/checkout")
}

/// Checks active executable shell commands in a `run:` step for untrusted
/// expressions and overridden reference variables, respecting the resolved
/// explicit or inherited `shell:`.
pub(crate) fn check_run_script(
    ctx: StepContext<'_>,
    run_node: &Node,
    step_shell: &StepShell,
    inherited_env: &BTreeMap<String, String>,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if !policy.requires_shell_analysis() {
        return;
    }
    let Some(script) = run_node.text() else {
        return;
    };
    let base_line = run_node.content_line;

    match step_shell {
        StepShell::PosixNoExec => return,
        StepShell::Unproven => {
            if policy.is_enabled(Rule::UntrustedExpressions) {
                check_raw_untrusted_expressions(ctx, base_line, script, findings);
            }
            findings.push(Finding::incomplete(
                Location::new(
                    ctx.path,
                    run_node.line,
                    ctx.job.map(str::to_owned),
                    ctx.step_name.map(str::to_owned),
                ),
                IncompleteKind::UnsupportedShell {
                    shell: "unproven".to_owned(),
                },
                "default `run` shell cannot be proven POSIX from `runs-on` (runner platform is unproven or may select Windows); declare an explicit `shell:`",
            ));
            return;
        }
        StepShell::Unsupported(shell_name) => {
            if policy.is_enabled(Rule::UntrustedExpressions) {
                check_raw_untrusted_expressions(ctx, base_line, script, findings);
            }
            findings.push(Finding::incomplete(
                Location::new(
                    ctx.path,
                    run_node.line,
                    ctx.job.map(str::to_owned),
                    ctx.step_name.map(str::to_owned),
                ),
                IncompleteKind::UnsupportedShell {
                    shell: shell_name.clone(),
                },
                format!(
                    "shell `{shell_name}` execution boundaries are not supported; evaluation is incomplete"
                ),
            ));
            return;
        }
        StepShell::Posix => {}
    }

    let commands = match executable_commands(script) {
        Ok(commands) => commands,
        Err(exceeded) => {
            findings.push(Finding::incomplete(
                Location::new(
                    ctx.path,
                    base_line + exceeded.line_offset,
                    ctx.job.map(str::to_owned),
                    ctx.step_name.map(str::to_owned),
                ),
                IncompleteKind::ShellDepthLimit {
                    max_depth: exceeded.max_depth,
                },
                format!(
                    "nested shell evaluation exceeds the limit of {} levels",
                    exceeded.max_depth
                ),
            ));
            return;
        }
    };

    if policy.is_enabled(Rule::UntrustedExpressions) {
        check_untrusted_expressions(ctx, base_line, &commands, findings);
    }
    if policy.is_enabled(Rule::OverriddenReferences) {
        check_overridden_references(ctx, base_line, &commands, inherited_env, findings);
    }
}

fn check_raw_untrusted_expressions(
    ctx: StepContext<'_>,
    base_line: usize,
    script: &str,
    findings: &mut Vec<Finding>,
) {
    for (offset, line) in script.lines().enumerate() {
        for expr in extract_expressions(line) {
            if let Some(untrusted) = first_untrusted_context(expr) {
                findings.push(Finding::violation(
                    Location::new(
                        ctx.path,
                        base_line + offset,
                        ctx.job.map(str::to_owned),
                        ctx.step_name.map(str::to_owned),
                    ),
                    Rule::UntrustedExpressions,
                    ViolationKind::UntrustedExpression {
                        expression: untrusted.to_owned(),
                    },
                    format!(
                        "active command interpolates untrusted expression `${{{{ {untrusted} }}}}`; pass it via `env:` instead"
                    ),
                ));
            }
        }
    }
}

fn check_untrusted_expressions(
    ctx: StepContext<'_>,
    base_line: usize,
    commands: &[ActiveCommand],
    findings: &mut Vec<Finding>,
) {
    for cmd in commands {
        for word in &cmd.words {
            for expr in extract_expressions(word) {
                if let Some(untrusted) = first_untrusted_context(expr) {
                    findings.push(Finding::violation(
                        Location::new(
                            ctx.path,
                            base_line + cmd.line_offset,
                            ctx.job.map(str::to_owned),
                            ctx.step_name.map(str::to_owned),
                        ),
                        Rule::UntrustedExpressions,
                        ViolationKind::UntrustedExpression {
                            expression: untrusted.to_owned(),
                        },
                        format!(
                            "active shell command interpolates untrusted expression `${{{{ {untrusted} }}}}`; pass it via `env:` instead"
                        ),
                    ));
                }
            }
        }
    }
}

fn extract_expressions(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once("${{") {
        let Some(close) = find_expression_end(after) else {
            break;
        };
        out.push(after[..close].trim());
        rest = &after[close + 2..];
    }
    out
}

fn find_expression_end(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut in_single_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                if in_single_quote && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single_quote = !in_single_quote;
            }
            b'}' if !in_single_quote && bytes.get(i + 1) == Some(&b'}') => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn first_untrusted_context(expr: &str) -> Option<&'static str> {
    let normalized = strip_single_quoted_strings(expr);
    for token in normalized
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.' | '*' | '[' | ']'))
    {
        if token.is_empty() {
            continue;
        }
        let canonical = collapse_index_segments(token);
        for &pattern in UNTRUSTED_CONTEXTS {
            if canonical == pattern {
                return Some(pattern);
            }
        }
    }
    None
}

fn strip_single_quoted_strings(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len());
    let mut quoted = false;
    let mut chars = expr.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if quoted && chars.next_if_eq(&'\'').is_some() {
                continue;
            }
            quoted = !quoted;
            out.push(' ');
        } else if quoted {
            out.push(' ');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn collapse_index_segments(token: &str) -> String {
    // Normalize `commits[0].message` or `commits.*.message` to `commits.*.message`.
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '[' {
            out.push_str(".*");
            for inner in chars.by_ref() {
                if inner == ']' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

const UNTRUSTED_CONTEXTS: &[&str] = &[
    "github.head_ref",
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message",
    "github.event.commits.*.author.email",
    "github.event.commits.*.author.name",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.head_commit.author.name",
];

fn check_overridden_references(
    ctx: StepContext<'_>,
    base_line: usize,
    commands: &[ActiveCommand],
    inherited_env: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) {
    let mut bindings: BTreeMap<String, String> = inherited_env
        .iter()
        .filter(|(name, _)| is_reference_var(name))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    for cmd in commands {
        let mut iter = cmd.words.iter().peekable();
        if matches!(
            iter.peek().map(|s| s.as_str()),
            Some("export" | "readonly" | "local")
        ) {
            iter.next();
        }
        for word in iter {
            if !is_assignment(word) {
                break;
            }
            if let Some((name, value)) = word.split_once('=')
                && is_reference_var(name)
            {
                if let Some(previous) = bindings.get(name)
                    && previous != value
                {
                    findings.push(Finding::violation(
                        Location::new(
                            ctx.path,
                            base_line + cmd.line_offset,
                            ctx.job.map(str::to_owned),
                            ctx.step_name.map(str::to_owned),
                        ),
                        Rule::OverriddenReferences,
                        ViolationKind::OverriddenReference {
                            name: name.to_owned(),
                            previous: previous.clone(),
                            current: value.to_owned(),
                        },
                        format!(
                            "reference variable `{name}` is overridden from `{previous}` to `{value}`"
                        ),
                    ));
                }
                bindings.insert(name.to_owned(), value.to_owned());
            }
        }
    }
}

pub(crate) fn collect_env(node: Option<&Node>, target: &mut BTreeMap<String, String>) {
    let Some(env_node) = node else {
        return;
    };
    for (key, value) in env_node.entries() {
        if let Some(text) = value.text() {
            target.insert(key.clone(), text.to_owned());
        }
    }
}

fn is_reference_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper == "REF"
        || upper.ends_with("_REF")
        || upper.ends_with("_SHA")
        || upper.ends_with("_COMMIT")
        || upper.ends_with("_REV")
        || upper.ends_with("_PIN")
}

impl Finding {
    pub(crate) fn violation(
        location: Location,
        rule: Rule,
        kind: ViolationKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            location,
            rule: Some(rule),
            kind: FindingKind::Violation(kind),
            message: message.into(),
        }
    }
}
