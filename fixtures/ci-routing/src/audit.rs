use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use crate::ci::{ShellCall, command_enables_noexec, parse_shell_call};
use crate::model::{
    AuditCost, AuditInput, AuditReport, InvocationRecord, RoutingPolicy, StepAudit, StepVerdict,
    Strategy, WrapperKind,
};
use crate::shell_words::{ShellCommand, invocation, shell_commands};
use crate::workflow::{
    Limits, MatrixCell, Step, contains_dynamic_expression, parse_workflow, substitute_matrix,
};

const MAX_SCRIPT_DEPTH: usize = 16;

/// Runs either the control or candidate routing audit on identical inputs.
/// No workflow or script command is ever executed.
#[must_use]
pub fn run_audit(input: &AuditInput, strategy: Strategy, limits: &Limits) -> AuditReport {
    let started = Instant::now();
    let mut cost = AuditCost::default();
    let mut steps = Vec::new();
    let mut parse_errors = Vec::new();
    let mut matched_invocations = vec![false; input.invocations.len()];
    let mut consumed_invocations = vec![false; input.invocations.len()];

    for (workflow_path, yaml_text) in &input.workflows {
        cost.workflows_parsed += 1;
        let parsed = match parse_workflow(yaml_text, limits) {
            Ok(wf) => wf,
            Err(err) => {
                parse_errors.push(format!("{workflow_path}: {err}"));
                continue;
            }
        };

        for job in &parsed.jobs {
            if job.is_disabled() {
                continue;
            }
            cost.jobs_evaluated += 1;

            match strategy {
                Strategy::ControlSurface => {
                    evaluate_job_control(workflow_path, job, &input.policy, &mut cost, &mut steps);
                }
                Strategy::CandidateReconciled => {
                    evaluate_job_candidate(
                        workflow_path,
                        job,
                        input,
                        limits,
                        &mut cost,
                        &mut parse_errors,
                        &mut matched_invocations,
                        &mut consumed_invocations,
                        &mut steps,
                    );
                }
            }
        }
    }

    let unmatched_invocations: Vec<InvocationRecord> = match strategy {
        Strategy::ControlSurface => Vec::new(),
        Strategy::CandidateReconciled => input
            .invocations
            .iter()
            .enumerate()
            .filter(|(idx, _)| !matched_invocations[*idx])
            .map(|(_, rec)| rec.clone())
            .collect(),
    };

    let mut routed = 0;
    let mut exempt = 0;
    let mut deviations = 0;
    let mut unknowns = 0;
    let mut unrelated = 0;

    for entry in &steps {
        match entry.verdict {
            StepVerdict::Routed => routed += 1,
            StepVerdict::Exempt { .. } => exempt += 1,
            StepVerdict::Deviation { .. } => deviations += 1,
            StepVerdict::Unknown { .. } => unknowns += 1,
            StepVerdict::Unrelated => unrelated += 1,
        }
    }

    let full_coverage = deviations == 0
        && unknowns == 0
        && parse_errors.is_empty()
        && unmatched_invocations.is_empty();

    cost.elapsed_us = started.elapsed().as_micros();

    AuditReport {
        strategy,
        steps,
        routed,
        exempt,
        deviations,
        unknowns,
        unrelated,
        unmatched_invocations,
        parse_errors,
        full_coverage,
        cost,
    }
}

/// Control strategy: inspects only top-level `run:` lines without matrix override
/// expansion, nested-script/wrapper following, dynamic-matrix gating, or invocation
/// reconciliation.
fn evaluate_job_control(
    workflow_path: &str,
    job: &crate::workflow::Job,
    policy: &RoutingPolicy,
    cost: &mut AuditCost,
    steps: &mut Vec<StepAudit>,
) {
    let step_labels = job.step_labels();
    for (idx, step) in job.steps.iter().enumerate() {
        if step.is_disabled() {
            continue;
        }
        cost.steps_evaluated += 1;
        let step_label = step_labels[idx].clone();
        let Some(run_script) = step.run.as_deref() else {
            steps.push(StepAudit {
                workflow: workflow_path.to_owned(),
                job: job.id.clone(),
                matrix_cell: None,
                step: step_label,
                verdict: StepVerdict::Unrelated,
                declared_commands: Vec::new(),
                observed_invocations: 0,
            });
            continue;
        };

        let mut declared = Vec::new();
        let mut saw_routed = false;
        let mut saw_exempt: Option<String> = None;
        let mut deviation: Option<StepVerdict> = None;

        for command in shell_commands(run_script) {
            let ShellCommand::Words(words) = command else {
                continue;
            };
            cost.commands_inspected += 1;
            let invoked = invocation(&words);
            if invoked.is_empty() {
                continue;
            }
            let rendered = invoked.join(" ");
            declared.push(rendered.clone());

            if matches_route_prefix(invoked, &policy.route_prefixes) {
                saw_routed = true;
            } else if let Some(sub) = direct_cargo_build_subcommand(invoked, &policy.cargo_aliases)
            {
                if let Some(reason) =
                    find_exemption(policy, workflow_path, &job.id, &step_label, &sub)
                {
                    saw_exempt = Some(reason);
                } else {
                    deviation = Some(StepVerdict::Deviation {
                        command: rendered,
                        source: format!("{workflow_path}:{}:{step_label}", job.id),
                        detail: format!("unrouted top-level `cargo {sub}`"),
                    });
                    break;
                }
            }
        }

        let verdict = if let Some(dev) = deviation {
            dev
        } else if saw_routed {
            StepVerdict::Routed
        } else if let Some(reason) = saw_exempt {
            StepVerdict::Exempt { reason }
        } else {
            StepVerdict::Unrelated
        };

        steps.push(StepAudit {
            workflow: workflow_path.to_owned(),
            job: job.id.clone(),
            matrix_cell: None,
            step: step_label,
            verdict,
            declared_commands: declared,
            observed_invocations: 0,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_job_candidate(
    workflow_path: &str,
    job: &crate::workflow::Job,
    input: &AuditInput,
    limits: &Limits,
    cost: &mut AuditCost,
    parse_errors: &mut Vec<String>,
    matched_invocations: &mut [bool],
    consumed_invocations: &mut [bool],
    steps: &mut Vec<StepAudit>,
) {
    let expanded = match job.expand_matrix(limits) {
        Ok(cells) => cells,
        Err(err) => {
            parse_errors.push(format!("{workflow_path}: {err}"));
            return;
        }
    };

    match expanded {
        Some(cells) => {
            for cell in &cells {
                if cell.label.is_some() {
                    cost.matrix_cells_expanded += 1;
                }
                let step_labels = job.resolved_step_labels(&cell.values);
                for (idx, step) in job.steps.iter().enumerate() {
                    evaluate_step_candidate(
                        workflow_path,
                        job,
                        Some(cell),
                        &step_labels[idx],
                        step,
                        input,
                        cost,
                        matched_invocations,
                        consumed_invocations,
                        steps,
                    );
                }
            }
        }
        None => {
            // Dynamic matrix: cannot enumerate cells statically; require every applicable
            // step to have conclusive captured evidence in every known concrete cell.
            let expr = match &job.matrix {
                crate::workflow::MatrixSpec::Dynamic { expression } => expression.as_str(),
                _ => "dynamic matrix",
            };
            let known_cells: BTreeSet<String> = input
                .invocations
                .iter()
                .filter(|rec| rec.workflow == workflow_path && rec.job == job.id)
                .filter_map(|rec| rec.matrix_cell.clone())
                .collect();
            let base_step_labels = job.step_labels();
            let cell_contexts: BTreeMap<String, (BTreeMap<String, String>, Vec<String>)> =
                known_cells
                    .iter()
                    .map(|cell_name| {
                        let vals = parse_cell_values(cell_name);
                        let lbls = job.resolved_step_labels(&vals);
                        (cell_name.clone(), (vals, lbls))
                    })
                    .collect();

            for (idx, step) in job.steps.iter().enumerate() {
                if step.is_disabled() {
                    continue;
                }
                cost.steps_evaluated += 1;
                let base_step_label = &base_step_labels[idx];
                let cell_less = collect_matching_invocations(
                    input,
                    matched_invocations,
                    workflow_path,
                    &job.id,
                    None,
                    base_step_label,
                );
                cost.invocations_reconciled += cell_less.len();

                if known_cells.is_empty() && cell_less.is_empty() {
                    let verdict = if step.run.is_some() {
                        StepVerdict::Unknown {
                            reason: format!(
                                "dynamic matrix `{expr}` cannot be statically enumerated without captured invocation evidence"
                            ),
                            source: format!("{workflow_path}:{}:{base_step_label}", job.id),
                        }
                    } else {
                        StepVerdict::Unrelated
                    };
                    steps.push(StepAudit {
                        workflow: workflow_path.to_owned(),
                        job: job.id.clone(),
                        matrix_cell: Some("<dynamic>".to_owned()),
                        step: base_step_label.clone(),
                        verdict,
                        declared_commands: step.run.iter().cloned().collect(),
                        observed_invocations: 0,
                    });
                    continue;
                }

                for (cell_name, (cell_values, cell_step_labels)) in &cell_contexts {
                    let step_label = &cell_step_labels[idx];
                    let cell_records = collect_matching_invocations(
                        input,
                        matched_invocations,
                        workflow_path,
                        &job.id,
                        Some(cell_name.as_str()),
                        step_label,
                    );
                    cost.invocations_reconciled += cell_records.len();
                    let cell_source =
                        format!("{workflow_path}:{}[{cell_name}]:{step_label}", job.id);
                    let mut declared_commands: Vec<String> = step.run.iter().cloned().collect();
                    let verdict = if cell_records.is_empty() {
                        if step.run.is_some() {
                            StepVerdict::Unknown {
                                reason: format!(
                                    "dynamic matrix cell `{cell_name}` has no captured invocation evidence for step `{step_label}`"
                                ),
                                source: cell_source,
                            }
                        } else {
                            StepVerdict::Unrelated
                        }
                    } else if let Some(raw_run) = step.run.as_deref() {
                        let resolved_run = substitute_matrix(raw_run, cell_values);
                        let effective_shell = step
                            .shell
                            .as_deref()
                            .or(job.default_shell.as_deref())
                            .map(|s| substitute_matrix(s, cell_values));
                        if let Some(shell_tpl) = effective_shell.as_deref()
                            && !is_supported_posix_shell(shell_tpl)
                        {
                            declared_commands = vec![resolved_run.clone()];
                            reconcile_non_posix_shell(
                                shell_tpl,
                                &resolved_run,
                                &cell_source,
                                workflow_path,
                                &job.id,
                                step_label,
                                &cell_records,
                                &input.policy,
                            )
                        } else {
                            let mut scanner =
                                ScriptScanner::new(workflow_path, &job.id, step_label, input, cost);
                            scanner.scan_top_level_run(&resolved_run, &cell_source);
                            if !scanner.declared.is_empty() {
                                declared_commands = scanner.declared;
                            }
                            if let Some(dev) = scanner.deviation {
                                dev
                            } else if !scanner.unknowns.is_empty() {
                                let require_explicit =
                                    scanner.unknowns.len() > 1 || declared_commands.len() > 1;
                                reconcile_observed_for_unknown(
                                    workflow_path,
                                    &job.id,
                                    step_label,
                                    &cell_records,
                                    &input.policy,
                                    &scanner.unknowns,
                                    require_explicit,
                                    consumed_invocations,
                                )
                            } else {
                                match reconcile_observed_only(
                                    workflow_path,
                                    &job.id,
                                    step_label,
                                    &cell_records,
                                    &input.policy,
                                ) {
                                    verdict @ (StepVerdict::Routed
                                    | StepVerdict::Exempt { .. }
                                    | StepVerdict::Deviation { .. }
                                    | StepVerdict::Unknown { .. }) => verdict,
                                    StepVerdict::Unrelated => StepVerdict::Unknown {
                                        reason: format!(
                                            "dynamic matrix cell `{cell_name}` lacks conclusive routed or exempt invocation evidence"
                                        ),
                                        source: cell_source,
                                    },
                                }
                            }
                        }
                    } else {
                        reconcile_observed_only(
                            workflow_path,
                            &job.id,
                            step_label,
                            &cell_records,
                            &input.policy,
                        )
                    };

                    steps.push(StepAudit {
                        workflow: workflow_path.to_owned(),
                        job: job.id.clone(),
                        matrix_cell: Some(cell_name.clone()),
                        step: step_label.clone(),
                        verdict,
                        declared_commands,
                        observed_invocations: cell_records.len(),
                    });
                }

                if !cell_less.is_empty() {
                    steps.push(StepAudit {
                        workflow: workflow_path.to_owned(),
                        job: job.id.clone(),
                        matrix_cell: Some("<dynamic>".to_owned()),
                        step: base_step_label.clone(),
                        verdict: StepVerdict::Unknown {
                            reason: format!(
                                "dynamic matrix `{expr}` invocation lacks matrix cell identity"
                            ),
                            source: format!("{workflow_path}:{}:{base_step_label}", job.id),
                        },
                        declared_commands: step.run.iter().cloned().collect(),
                        observed_invocations: cell_less.len(),
                    });
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_step_candidate(
    workflow_path: &str,
    job: &crate::workflow::Job,
    cell: Option<&MatrixCell>,
    resolved_step_label: &str,
    step: &Step,
    input: &AuditInput,
    cost: &mut AuditCost,
    matched_invocations: &mut [bool],
    consumed_invocations: &mut [bool],
    steps: &mut Vec<StepAudit>,
) {
    let empty_map = BTreeMap::new();
    let cell_values = cell.map_or(&empty_map, |c| &c.values);
    let cell_label = cell.and_then(|c| c.label.clone());

    if let Some(cond) = step.condition.as_deref() {
        let resolved_cond = substitute_matrix(cond, cell_values);
        let trimmed = resolved_cond.trim();
        if trimmed.eq_ignore_ascii_case("false")
            || trimmed
                .strip_prefix("${{")
                .and_then(|s| s.strip_suffix("}}"))
                .is_some_and(|inner| inner.trim().eq_ignore_ascii_case("false"))
        {
            return;
        }
    }

    cost.steps_evaluated += 1;
    let step_label = resolved_step_label.to_owned();

    let observed = collect_matching_invocations(
        input,
        matched_invocations,
        workflow_path,
        &job.id,
        cell_label.as_deref(),
        &step_label,
    );
    cost.invocations_reconciled += observed.len();

    let Some(raw_run) = step.run.as_deref() else {
        let verdict = if observed.is_empty() {
            StepVerdict::Unrelated
        } else {
            reconcile_observed_only(
                workflow_path,
                &job.id,
                &step_label,
                &observed,
                &input.policy,
            )
        };
        steps.push(StepAudit {
            workflow: workflow_path.to_owned(),
            job: job.id.clone(),
            matrix_cell: cell_label,
            step: step_label,
            verdict,
            declared_commands: Vec::new(),
            observed_invocations: observed.len(),
        });
        return;
    };

    let resolved_run = substitute_matrix(raw_run, cell_values);
    let effective_shell = step
        .shell
        .as_deref()
        .or(job.default_shell.as_deref())
        .map(|s| substitute_matrix(s, cell_values));

    let step_source = match cell_label.as_deref() {
        Some(lbl) => format!("{workflow_path}:{}[{lbl}]:{step_label}", job.id),
        None => format!("{workflow_path}:{}:{step_label}", job.id),
    };

    // Unsupported non-POSIX shell templates fail closed as Unknown (unless an observed capture
    // proves a Deviation), never certifying ambiguous coverage without a non-POSIX parser.
    if let Some(shell_tpl) = effective_shell.as_deref()
        && !is_supported_posix_shell(shell_tpl)
    {
        let verdict = reconcile_non_posix_shell(
            shell_tpl,
            &resolved_run,
            &step_source,
            workflow_path,
            &job.id,
            &step_label,
            &observed,
            &input.policy,
        );
        steps.push(StepAudit {
            workflow: workflow_path.to_owned(),
            job: job.id.clone(),
            matrix_cell: cell_label,
            step: step_label,
            verdict,
            declared_commands: vec![resolved_run],
            observed_invocations: observed.len(),
        });
        return;
    }

    let mut scanner = ScriptScanner::new(workflow_path, &job.id, &step_label, input, cost);
    scanner.scan_top_level_run(&resolved_run, &step_source);

    let declared_commands = scanner.declared;
    let unknown_items = scanner.unknowns;
    let static_verdict = if let Some(dev) = scanner.deviation {
        dev
    } else if let Some(first) = unknown_items.first() {
        StepVerdict::Unknown {
            reason: first.reason.clone(),
            source: first.source.clone(),
        }
    } else if scanner.saw_routed {
        StepVerdict::Routed
    } else if let Some(reason) = scanner.exempt_reasons.into_iter().next() {
        StepVerdict::Exempt { reason }
    } else {
        StepVerdict::Unrelated
    };

    let require_explicit = unknown_items.len() > 1 || declared_commands.len() > 1;
    let final_verdict = reconcile_static_and_observed(
        static_verdict,
        &unknown_items,
        require_explicit,
        workflow_path,
        &job.id,
        &step_label,
        &observed,
        &input.policy,
        consumed_invocations,
    );

    steps.push(StepAudit {
        workflow: workflow_path.to_owned(),
        job: job.id.clone(),
        matrix_cell: cell_label,
        step: step_label,
        verdict: final_verdict,
        declared_commands,
        observed_invocations: observed.len(),
    });
}

struct UnknownItem {
    command: String,
    reason: String,
    source: String,
    requires_explicit_binding: bool,
    reconcilable: bool,
}

struct ScriptScanner<'a> {
    workflow_path: &'a str,
    job_id: &'a str,
    step_label: &'a str,
    input: &'a AuditInput,
    cost: &'a mut AuditCost,
    active_scripts: BTreeSet<PathBuf>,
    declared: Vec<String>,
    saw_routed: bool,
    exempt_reasons: Vec<String>,
    deviation: Option<StepVerdict>,
    unknowns: Vec<UnknownItem>,
}

impl<'a> ScriptScanner<'a> {
    fn new(
        workflow_path: &'a str,
        job_id: &'a str,
        step_label: &'a str,
        input: &'a AuditInput,
        cost: &'a mut AuditCost,
    ) -> Self {
        Self {
            workflow_path,
            job_id,
            step_label,
            input,
            cost,
            active_scripts: BTreeSet::new(),
            declared: Vec::new(),
            saw_routed: false,
            exempt_reasons: Vec::new(),
            deviation: None,
            unknowns: Vec::new(),
        }
    }

    fn scan_top_level_run(&mut self, resolved_run: &str, origin: &str) {
        self.scan_script(resolved_run, origin, 0);
        if contains_unresolved_gha_expression(resolved_run)
            && !self.unknowns.iter().any(|u| !u.reconcilable)
        {
            self.record_unreconcilable_unknown(
                resolved_run.to_owned(),
                "unresolved dynamic expression in `run:` script".to_owned(),
                origin,
            );
        }
    }

    fn scan_script(&mut self, script: &str, origin: &str, depth: usize) {
        if depth > MAX_SCRIPT_DEPTH {
            self.record_unreconcilable_unknown(
                origin.to_owned(),
                format!("nested script depth exceeded limit ({MAX_SCRIPT_DEPTH})"),
                origin,
            );
            return;
        }

        let (masked, gha_originals) = mask_gha_expressions(script);
        let mut iter = shell_commands(&masked);
        while let Some(command) = iter.next() {
            if self.deviation.is_some() {
                return;
            }
            let ShellCommand::Words(mut words) = command else {
                continue;
            };
            restore_gha_expressions(&mut words, &gha_originals);
            if command_enables_noexec(&words)
                && !words.iter().any(|w| contains_unresolved_gha_expression(w))
            {
                skip_subshell(&mut iter);
                continue;
            }

            self.cost.commands_inspected += 1;
            let invoked = invocation(&words);
            if words.iter().any(|w| contains_unresolved_gha_expression(w)) {
                let rendered = if invoked.is_empty() {
                    words.join(" ")
                } else {
                    invoked.join(" ")
                };
                self.declared.push(rendered.clone());
                if let Some(ShellCall::Inline(inline)) = parse_shell_call(&words)
                    && words
                        .iter()
                        .filter(|w| w.as_str() != inline)
                        .all(|w| !contains_unresolved_gha_expression(w))
                {
                    self.scan_script(inline, &format!("{origin} -> inline"), depth + 1);
                    if !self.unknowns.iter().any(|u| !u.reconcilable) {
                        self.record_unreconcilable_unknown(
                            rendered,
                            "unresolved dynamic expression in `run:` script".to_owned(),
                            origin,
                        );
                    }
                    continue;
                }
                self.record_unreconcilable_unknown(
                    rendered,
                    "unresolved dynamic expression in `run:` script".to_owned(),
                    origin,
                );
                continue;
            }

            if invoked.is_empty() {
                continue;
            }

            // Skip syntax-only shell invocations (`bash -n script.sh` / `sh -o noexec ...`).
            if is_explicit_noexec_shell(invoked) {
                continue;
            }

            let rendered = invoked.join(" ");
            self.declared.push(rendered.clone());

            // 1. Check configured build route prefix.
            if matches_route_prefix(invoked, &self.input.policy.route_prefixes) {
                self.saw_routed = true;
                continue;
            }

            // 2. Check declared project wrapper.
            if let Some((wrapper_key, kind)) = self.match_declared_wrapper(invoked) {
                match kind {
                    WrapperKind::DeclaredScript => {
                        self.follow_local_script(
                            Path::new(&wrapper_key),
                            &rendered,
                            origin,
                            depth + 1,
                        );
                    }
                    WrapperKind::OpaqueWrapper => {
                        self.record_unknown(
                            rendered,
                            format!(
                                "opaque project wrapper `{wrapper_key}` requires captured invocation evidence"
                            ),
                            origin,
                        );
                    }
                }
                continue;
            }

            // 3. Check direct Cargo command classification (build-capable vs opaque vs non-build).
            match classify_cargo_invocation(invoked, &self.input.policy.cargo_aliases) {
                CargoClass::BuildCapable(sub) => {
                    if let Some(reason) = find_exemption(
                        &self.input.policy,
                        self.workflow_path,
                        self.job_id,
                        self.step_label,
                        &sub,
                    ) {
                        self.exempt_reasons.push(reason);
                    } else {
                        self.deviation = Some(StepVerdict::Deviation {
                            command: rendered,
                            source: origin.to_owned(),
                            detail: format!("unrouted `cargo {sub}` outside configured route"),
                        });
                        return;
                    }
                    continue;
                }
                CargoClass::Opaque(reason) => {
                    self.record_unknown(rendered, reason, origin);
                    continue;
                }
                CargoClass::NonBuild => continue,
                CargoClass::NotCargo => {}
            }

            // 4. Check shell invocations (`bash -c`, `bash script.sh`, `sh ...`) using transferred W13 parser.
            match parse_shell_call(&words) {
                Some(ShellCall::Inline(inline)) => {
                    self.scan_script(inline, &format!("{origin} -> inline"), depth + 1);
                    continue;
                }
                Some(ShellCall::ScriptFile(path)) => {
                    self.follow_local_script(Path::new(path), &rendered, origin, depth + 1);
                    continue;
                }
                Some(ShellCall::Unknown) => {
                    self.record_unknown(
                        rendered.clone(),
                        format!("unresolvable shell invocation `{rendered}` without evidence"),
                        origin,
                    );
                    continue;
                }
                None => {}
            }

            // 5. Check direct local script execution (`./scripts/foo.sh` or `scripts/foo.sh`).
            if let Some(script_path) = direct_script_path(invoked) {
                self.follow_local_script(Path::new(script_path), &rendered, origin, depth + 1);
                continue;
            }

            // 6. Check dynamic command word (`$CMD ...` or `` `...` ``).
            if let Some(program) = invoked.first()
                && (program.contains('$') || program.contains('`'))
            {
                self.record_unknown(
                    rendered.clone(),
                    format!("dynamic command `{rendered}` requires captured invocation evidence"),
                    origin,
                );
            }
        }
    }

    fn match_declared_wrapper(&self, invoked: &[String]) -> Option<(String, WrapperKind)> {
        let program = invoked.first()?;
        let norm = normalize_rel_path(Path::new(program))?;
        let key = slash_path(&norm);
        self.input
            .policy
            .wrappers
            .get(&key)
            .copied()
            .map(|kind| (key, kind))
    }

    fn follow_local_script(
        &mut self,
        raw_path: &Path,
        rendered_cmd: &str,
        origin: &str,
        depth: usize,
    ) {
        let Some(norm) = normalize_rel_path(raw_path) else {
            self.record_unknown(
                rendered_cmd.to_owned(),
                format!(
                    "script path `{}` escapes workspace root",
                    raw_path.display()
                ),
                origin,
            );
            return;
        };
        if self.active_scripts.contains(&norm) {
            self.record_unreconcilable_unknown(
                rendered_cmd.to_owned(),
                format!(
                    "recursive local script cycle detected at `{}`",
                    slash_path(&norm)
                ),
                origin,
            );
            return;
        }
        let Some(body) = self.input.scripts.get(&norm) else {
            self.record_unknown(
                rendered_cmd.to_owned(),
                format!(
                    "referenced local script `{}` is missing from fixture",
                    slash_path(&norm)
                ),
                origin,
            );
            return;
        };
        self.active_scripts.insert(norm.clone());
        self.cost.scripts_followed += 1;
        let next_origin = format!("{origin} -> {}", slash_path(&norm));
        self.scan_script(body, &next_origin, depth);
        self.active_scripts.remove(&norm);
    }

    fn record_unknown(&mut self, command: String, reason: String, origin: &str) {
        self.unknowns.push(UnknownItem {
            command,
            reason,
            source: origin.to_owned(),
            requires_explicit_binding: false,
            reconcilable: true,
        });
    }

    fn record_unreconcilable_unknown(&mut self, command: String, reason: String, origin: &str) {
        self.unknowns.push(UnknownItem {
            command,
            reason,
            source: origin.to_owned(),
            requires_explicit_binding: true,
            reconcilable: false,
        });
    }
}

fn collect_matching_invocations<'a>(
    input: &'a AuditInput,
    matched: &mut [bool],
    workflow: &str,
    job: &str,
    matrix_cell: Option<&str>,
    step: &str,
) -> Vec<(usize, &'a InvocationRecord)> {
    let mut found = Vec::new();
    for (idx, rec) in input.invocations.iter().enumerate() {
        if !matched[idx]
            && rec.workflow == workflow
            && rec.job == job
            && rec.step == step
            && rec.matrix_cell.as_deref() == matrix_cell
        {
            matched[idx] = true;
            found.push((idx, rec));
        }
    }
    found
}

enum ObservedOutcome {
    Routed,
    Exempt(String),
    Deviation(StepVerdict),
    Opaque(StepVerdict),
    Unrelated,
}

fn classify_observed_record(
    workflow: &str,
    job: &str,
    step: &str,
    rec: &InvocationRecord,
    policy: &RoutingPolicy,
) -> ObservedOutcome {
    let invoked = invocation(&rec.argv);
    let source = match rec.matrix_cell.as_deref() {
        Some(cell) => format!("{workflow}:{job}[{cell}]:{step} (observed)"),
        None => format!("{workflow}:{job}:{step} (observed)"),
    };

    if rec.via_route || matches_route_prefix(invoked, &policy.route_prefixes) {
        return ObservedOutcome::Routed;
    }

    match classify_cargo_invocation(invoked, &policy.cargo_aliases) {
        CargoClass::BuildCapable(sub) => {
            if let Some(reason) = find_exemption(policy, workflow, job, step, &sub) {
                ObservedOutcome::Exempt(reason)
            } else {
                ObservedOutcome::Deviation(StepVerdict::Deviation {
                    command: invoked.join(" "),
                    source,
                    detail: format!("captured invocation ran unrouted `cargo {sub}`"),
                })
            }
        }
        CargoClass::Opaque(reason) => {
            ObservedOutcome::Opaque(StepVerdict::Unknown { reason, source })
        }
        CargoClass::NonBuild | CargoClass::NotCargo => ObservedOutcome::Unrelated,
    }
}

fn reconcile_observed_only(
    workflow: &str,
    job: &str,
    step: &str,
    observed: &[(usize, &InvocationRecord)],
    policy: &RoutingPolicy,
) -> StepVerdict {
    let mut saw_routed = false;
    let mut exempt_reason = None;
    let mut opaque_unknown = None;

    for (_, rec) in observed {
        match classify_observed_record(workflow, job, step, rec, policy) {
            ObservedOutcome::Deviation(dev) => return dev,
            ObservedOutcome::Opaque(unk) => {
                if opaque_unknown.is_none() {
                    opaque_unknown = Some(unk);
                }
            }
            ObservedOutcome::Routed => saw_routed = true,
            ObservedOutcome::Exempt(reason) => exempt_reason = Some(reason),
            ObservedOutcome::Unrelated => {}
        }
    }

    if let Some(unk) = opaque_unknown {
        unk
    } else if saw_routed {
        StepVerdict::Routed
    } else if let Some(reason) = exempt_reason {
        StepVerdict::Exempt { reason }
    } else {
        StepVerdict::Unrelated
    }
}

/// Resolves an `Unknown` static step or dynamic matrix cell against observed records.
/// Preserves `Unknown` unless every declared unknown command occurrence has a distinct
/// conclusive routed or exempt capture bound to it (global single-consumption across the
/// entire audit run, no opaque/inconclusive observed invocation remaining). When a step
/// contains multiple commands (e.g. `ruvek build` followed by `cargo xtask package`) or
/// multiple unknown occurrences (including identical ones), explicit `declared_command`
/// attribution is required so an unattributed capture from another command or a single
/// capture cannot vouch for uncovered occurrences.
#[allow(clippy::too_many_arguments)]
fn reconcile_observed_for_unknown(
    workflow: &str,
    job: &str,
    step: &str,
    observed: &[(usize, &InvocationRecord)],
    policy: &RoutingPolicy,
    unknowns: &[UnknownItem],
    require_explicit_binding: bool,
    consumed_invocations: &mut [bool],
) -> StepVerdict {
    let mut conclusive: Vec<(usize, &InvocationRecord, Option<String>)> = Vec::new();
    let mut opaque_unknown = None;

    for (inv_idx, rec) in observed {
        match classify_observed_record(workflow, job, step, rec, policy) {
            ObservedOutcome::Deviation(dev) => return dev,
            ObservedOutcome::Opaque(unk) => {
                if opaque_unknown.is_none() {
                    opaque_unknown = Some(unk);
                }
            }
            ObservedOutcome::Routed => conclusive.push((*inv_idx, *rec, None)),
            ObservedOutcome::Exempt(reason) => conclusive.push((*inv_idx, *rec, Some(reason))),
            ObservedOutcome::Unrelated => {}
        }
    }

    if let Some(unreconcilable) = unknowns.iter().find(|item| !item.reconcilable) {
        return StepVerdict::Unknown {
            reason: unreconcilable.reason.clone(),
            source: unreconcilable.source.clone(),
        };
    }

    if let Some(unk) = opaque_unknown {
        return unk;
    }

    let must_bind = require_explicit_binding
        || unknowns.len() > 1
        || unknowns.iter().any(|item| item.requires_explicit_binding);
    let mut saw_routed = false;
    let mut exempt_reason = None;

    for item in unknowns {
        let item_must_bind = must_bind || item.requires_explicit_binding;
        let matched_entry = conclusive.iter().find_map(|(inv_idx, rec, exempt)| {
            if consumed_invocations[*inv_idx] {
                return None;
            }
            let matches_cmd = if item_must_bind {
                rec.declared_command.as_deref() == Some(item.command.as_str())
            } else {
                rec.declared_command
                    .as_deref()
                    .is_none_or(|cmd| cmd == item.command)
            };
            matches_cmd.then_some((*inv_idx, exempt.as_ref()))
        });
        let Some((inv_idx, exempt)) = matched_entry else {
            return StepVerdict::Unknown {
                reason: item.reason.clone(),
                source: item.source.clone(),
            };
        };
        consumed_invocations[inv_idx] = true;
        if let Some(reason) = exempt {
            exempt_reason = Some(reason.clone());
        } else {
            saw_routed = true;
        }
    }

    if saw_routed {
        StepVerdict::Routed
    } else if let Some(reason) = exempt_reason {
        StepVerdict::Exempt { reason }
    } else if let Some(first) = unknowns.first() {
        StepVerdict::Unknown {
            reason: first.reason.clone(),
            source: first.source.clone(),
        }
    } else {
        StepVerdict::Unrelated
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_static_and_observed(
    static_verdict: StepVerdict,
    unknown_items: &[UnknownItem],
    require_explicit_binding: bool,
    workflow: &str,
    job: &str,
    step: &str,
    observed: &[(usize, &InvocationRecord)],
    policy: &RoutingPolicy,
    consumed_invocations: &mut [bool],
) -> StepVerdict {
    if matches!(static_verdict, StepVerdict::Deviation { .. }) {
        return static_verdict;
    }

    // Any observed unrouted non-exempt build-capable invocation is a hard deviation,
    // and any observed opaque invocation without route proof fails closed as Unknown.
    let mut observed_opaque = None;
    for (_, rec) in observed {
        match classify_observed_record(workflow, job, step, rec, policy) {
            ObservedOutcome::Deviation(dev) => return dev,
            ObservedOutcome::Opaque(unk) => {
                if observed_opaque.is_none() {
                    observed_opaque = Some(unk);
                }
            }
            ObservedOutcome::Routed | ObservedOutcome::Exempt(_) | ObservedOutcome::Unrelated => {}
        }
    }

    match static_verdict {
        StepVerdict::Unknown { reason, source } => {
            if observed.is_empty() {
                StepVerdict::Unknown { reason, source }
            } else {
                reconcile_observed_for_unknown(
                    workflow,
                    job,
                    step,
                    observed,
                    policy,
                    unknown_items,
                    require_explicit_binding,
                    consumed_invocations,
                )
            }
        }
        other => observed_opaque.unwrap_or(other),
    }
}

fn parse_cell_values(cell_name: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for pair in cell_name.split(',') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                values.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    }
    values
}

enum CargoClass {
    BuildCapable(String),
    Opaque(String),
    NonBuild,
    NotCargo,
}

fn classify_cargo_invocation(
    invoked: &[String],
    aliases: &BTreeMap<String, Vec<String>>,
) -> CargoClass {
    let Some((program, args)) = invoked.split_first() else {
        return CargoClass::NotCargo;
    };
    let is_cargo = Path::new(program)
        .file_name()
        .is_some_and(|name| name == "cargo");
    if !is_cargo {
        return CargoClass::NotCargo;
    }

    let args = args
        .split_first()
        .filter(|(w, _)| w.starts_with('+'))
        .map_or(args, |(_, rest)| rest);
    let args = match args {
        [word, rest @ ..] if word == "hack" => rest,
        _ => args,
    };
    let Some((verb, rest)) = args.split_first() else {
        return CargoClass::NonBuild;
    };

    if verb.contains('$') || verb.contains('`') {
        return CargoClass::Opaque(format!(
            "dynamic cargo subcommand `cargo {verb}` requires captured invocation evidence"
        ));
    }

    let expanded: Vec<String> = if let Some(alias_words) = aliases.get(verb) {
        alias_words.iter().chain(rest.iter()).cloned().collect()
    } else {
        args.to_vec()
    };

    let Some((resolved_verb, resolved_rest)) = expanded.split_first() else {
        return CargoClass::NonBuild;
    };

    if is_opaque_cargo_subcommand(resolved_verb) {
        return CargoClass::Opaque(format!(
            "opaque cargo runner `cargo {resolved_verb}` requires captured invocation evidence"
        ));
    }
    if resolved_verb == "nextest" && resolved_rest.first().is_some_and(|w| w == "run") {
        return CargoClass::BuildCapable("nextest run".to_owned());
    }
    if is_build_capable_cargo_subcommand(resolved_verb) {
        return CargoClass::BuildCapable(resolved_verb.clone());
    }
    CargoClass::NonBuild
}

fn direct_cargo_build_subcommand(
    invoked: &[String],
    aliases: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    match classify_cargo_invocation(invoked, aliases) {
        CargoClass::BuildCapable(sub) => Some(sub),
        _ => None,
    }
}

fn is_build_capable_cargo_subcommand(verb: &str) -> bool {
    matches!(
        verb,
        "build"
            | "b"
            | "test"
            | "t"
            | "clippy"
            | "check"
            | "c"
            | "doc"
            | "d"
            | "bench"
            | "run"
            | "r"
            | "package"
            | "publish"
            | "install"
            | "rustc"
    )
}

fn is_opaque_cargo_subcommand(verb: &str) -> bool {
    matches!(
        verb,
        "xtask" | "llvm-cov" | "tarpaulin" | "miri" | "mutants"
    )
}

fn matches_route_prefix(invoked: &[String], prefixes: &[Vec<String>]) -> bool {
    prefixes.iter().any(|prefix| {
        !prefix.is_empty()
            && invoked.len() >= prefix.len()
            && invoked
                .iter()
                .zip(prefix.iter())
                .all(|(actual, expected)| actual == expected)
    })
}

fn find_exemption(
    policy: &RoutingPolicy,
    workflow: &str,
    job: &str,
    step: &str,
    subcommand: &str,
) -> Option<String> {
    policy
        .exemptions
        .iter()
        .find(|ex| ex.matches(workflow, job, step, subcommand))
        .map(|ex| ex.reason.clone())
}

fn direct_script_path(invoked: &[String]) -> Option<&str> {
    let program = invoked.first()?;
    let looks_like_script = program.starts_with("./")
        || (program.contains('/')
            && Path::new(program)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sh")));
    Some(program.as_str()).filter(|p| looks_like_script && !p.contains(['$', '`']))
}

fn slash_path(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_rel_path(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => normalized.push(name),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    (!normalized.as_os_str().is_empty()).then_some(normalized)
}

fn is_explicit_noexec_shell(invoked: &[String]) -> bool {
    let Some((shell, args)) = invoked.split_first() else {
        return false;
    };
    if !matches!(shell.as_str(), "bash" | "sh" | "/bin/bash" | "/bin/sh") {
        return false;
    }
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if let Some(short) = arg.strip_prefix('-')
            && !short.starts_with('-')
            && short.bytes().all(|b| b.is_ascii_alphabetic())
        {
            if short.contains('n') {
                return true;
            }
            if short.contains('o') && iter.next().is_some_and(|opt| opt == "noexec") {
                return true;
            }
        }
    }
    false
}

fn is_supported_posix_shell(shell_tpl: &str) -> bool {
    let trimmed = shell_tpl.trim();
    if trimmed.is_empty() {
        return true;
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    matches!(
        first,
        "bash" | "sh" | "/bin/bash" | "/bin/sh" | "/usr/bin/bash" | "/usr/bin/sh"
    )
}

#[allow(clippy::too_many_arguments)]
fn reconcile_non_posix_shell(
    shell_tpl: &str,
    resolved_run: &str,
    source: &str,
    workflow: &str,
    job: &str,
    step: &str,
    observed: &[(usize, &InvocationRecord)],
    policy: &RoutingPolicy,
) -> StepVerdict {
    for (_, rec) in observed {
        if let ObservedOutcome::Deviation(dev) =
            classify_observed_record(workflow, job, step, rec, policy)
        {
            return dev;
        }
    }
    let reason = if contains_unresolved_gha_expression(resolved_run) {
        "unresolved dynamic expression in `run:` script".to_owned()
    } else {
        format!(
            "non-POSIX shell `{shell_tpl}` cannot be statically split into commands to certify routing coverage"
        )
    };
    StepVerdict::Unknown {
        reason,
        source: source.to_owned(),
    }
}

fn contains_unresolved_gha_expression(text: &str) -> bool {
    contains_dynamic_expression(text) || text.contains("${{")
}

fn mask_gha_expressions(script: &str) -> (String, Vec<String>) {
    if !script.contains("${{") {
        return (script.to_owned(), Vec::new());
    }
    let mut masked = String::with_capacity(script.len());
    let mut originals = Vec::new();
    let mut rest = script;
    while let Some(start) = rest.find("${{") {
        masked.push_str(&rest[..start]);
        let after = &rest[start + 3..];
        let idx = originals.len();
        let placeholder = format!("__RUVEK_GHA_EXPR_{idx}__");
        if let Some(end) = after.find("}}") {
            let span_len = 3 + end + 2;
            originals.push(rest[start..start + span_len].to_owned());
            masked.push_str(&placeholder);
            rest = &rest[start + span_len..];
        } else {
            let line_end = after.find('\n').map_or(rest.len() - start, |nl| 3 + nl);
            originals.push(rest[start..start + line_end].to_owned());
            masked.push_str(&placeholder);
            rest = &rest[start + line_end..];
        }
    }
    masked.push_str(rest);
    (masked, originals)
}

fn restore_gha_expressions(words: &mut [String], originals: &[String]) {
    if originals.is_empty() {
        return;
    }
    for word in words {
        for (idx, orig) in originals.iter().enumerate() {
            let placeholder = format!("__RUVEK_GHA_EXPR_{idx}__");
            if word.contains(&placeholder) {
                *word = word.replace(&placeholder, orig);
            }
        }
    }
}

fn skip_subshell(iter: &mut std::vec::IntoIter<ShellCommand>) {
    let mut depth = 0usize;
    for cmd in iter.by_ref() {
        match cmd {
            ShellCommand::EnterSubshell => depth += 1,
            ShellCommand::ExitSubshell if depth == 0 => break,
            ShellCommand::ExitSubshell => depth -= 1,
            ShellCommand::Words(_) => {}
        }
    }
}
