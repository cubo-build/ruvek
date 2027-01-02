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
    for (idx, step) in job.steps.iter().enumerate() {
        if step.is_disabled() {
            continue;
        }
        cost.steps_evaluated += 1;
        let step_label = step.label(idx);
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
                for (idx, step) in job.steps.iter().enumerate() {
                    evaluate_step_candidate(
                        workflow_path,
                        job,
                        Some(cell),
                        idx,
                        step,
                        input,
                        cost,
                        matched_invocations,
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

            for (idx, step) in job.steps.iter().enumerate() {
                if step.is_disabled() {
                    continue;
                }
                cost.steps_evaluated += 1;
                let step_label = step.label(idx);
                let observed = collect_matching_invocations(
                    input,
                    matched_invocations,
                    workflow_path,
                    &job.id,
                    None,
                    &step_label,
                    true,
                );
                cost.invocations_reconciled += observed.len();

                let mut by_cell: BTreeMap<String, Vec<&InvocationRecord>> = BTreeMap::new();
                let mut cell_less: Vec<&InvocationRecord> = Vec::new();
                for rec in observed {
                    match &rec.matrix_cell {
                        Some(cell_name) => by_cell.entry(cell_name.clone()).or_default().push(rec),
                        None => cell_less.push(rec),
                    }
                }

                if known_cells.is_empty() && cell_less.is_empty() {
                    let verdict = if step.run.is_some() {
                        StepVerdict::Unknown {
                            reason: format!(
                                "dynamic matrix `{expr}` cannot be statically enumerated without captured invocation evidence"
                            ),
                            source: format!("{workflow_path}:{}:{step_label}", job.id),
                        }
                    } else {
                        StepVerdict::Unrelated
                    };
                    steps.push(StepAudit {
                        workflow: workflow_path.to_owned(),
                        job: job.id.clone(),
                        matrix_cell: Some("<dynamic>".to_owned()),
                        step: step_label,
                        verdict,
                        declared_commands: step.run.iter().cloned().collect(),
                        observed_invocations: 0,
                    });
                    continue;
                }

                for cell_name in &known_cells {
                    let cell_records = by_cell.remove(cell_name).unwrap_or_default();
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
                        let cell_values = parse_cell_values(cell_name);
                        let resolved_run = substitute_matrix(raw_run, &cell_values);
                        let mut scanner = ScriptScanner {
                            workflow_path,
                            job_id: &job.id,
                            step_label: &step_label,
                            input,
                            cost,
                            visited: BTreeSet::new(),
                            declared: Vec::new(),
                            saw_routed: false,
                            exempt_reasons: Vec::new(),
                            deviation: None,
                            unknowns: Vec::new(),
                        };
                        if contains_dynamic_expression(&resolved_run) {
                            scanner.record_unknown(
                                resolved_run.clone(),
                                "unresolved dynamic expression in `run:` script".to_owned(),
                                &cell_source,
                            );
                        } else {
                            scanner.scan_script(&resolved_run, &cell_source, 0);
                        }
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
                                &step_label,
                                &cell_records,
                                &input.policy,
                                &scanner.unknowns,
                                require_explicit,
                            )
                        } else {
                            let unknown_item = UnknownItem {
                                command: resolved_run,
                                reason: format!(
                                    "dynamic matrix cell `{cell_name}` lacks conclusive routed or exempt invocation evidence"
                                ),
                                source: cell_source,
                            };
                            reconcile_observed_for_unknown(
                                workflow_path,
                                &job.id,
                                &step_label,
                                &cell_records,
                                &input.policy,
                                &[unknown_item],
                                false,
                            )
                        }
                    } else {
                        reconcile_observed_only(
                            workflow_path,
                            &job.id,
                            &step_label,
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
                        step: step_label.clone(),
                        verdict: StepVerdict::Unknown {
                            reason: format!(
                                "dynamic matrix `{expr}` invocation lacks matrix cell identity"
                            ),
                            source: format!("{workflow_path}:{}:{step_label}", job.id),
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
    step_idx: usize,
    step: &Step,
    input: &AuditInput,
    cost: &mut AuditCost,
    matched_invocations: &mut [bool],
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
    let step_label = substitute_matrix(&step.label(step_idx), cell_values);

    let observed = collect_matching_invocations(
        input,
        matched_invocations,
        workflow_path,
        &job.id,
        cell_label.as_deref(),
        &step_label,
        false,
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

    // Check unsupported non-POSIX shell templates (fail closed unless conclusive invocation evidence exists).
    if let Some(shell_tpl) = effective_shell.as_deref()
        && !is_supported_posix_shell(shell_tpl)
    {
        let fallback_reason = format!(
            "non-POSIX shell `{shell_tpl}` cannot be statically audited without captured invocation evidence"
        );
        let verdict = if observed.is_empty() {
            StepVerdict::Unknown {
                reason: fallback_reason,
                source: step_source,
            }
        } else {
            let unknown_item = UnknownItem {
                command: resolved_run.clone(),
                reason: fallback_reason,
                source: step_source,
            };
            reconcile_observed_for_unknown(
                workflow_path,
                &job.id,
                &step_label,
                &observed,
                &input.policy,
                &[unknown_item],
                false,
            )
        };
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

    let mut scanner = ScriptScanner {
        workflow_path,
        job_id: &job.id,
        step_label: &step_label,
        input,
        cost,
        visited: BTreeSet::new(),
        declared: Vec::new(),
        saw_routed: false,
        exempt_reasons: Vec::new(),
        deviation: None,
        unknowns: Vec::new(),
    };

    if contains_dynamic_expression(&resolved_run) {
        scanner.record_unknown(
            resolved_run.clone(),
            "unresolved dynamic expression in `run:` script".to_owned(),
            &step_source,
        );
    } else {
        scanner.scan_script(&resolved_run, &step_source, 0);
    }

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
}

struct ScriptScanner<'a> {
    workflow_path: &'a str,
    job_id: &'a str,
    step_label: &'a str,
    input: &'a AuditInput,
    cost: &'a mut AuditCost,
    visited: BTreeSet<PathBuf>,
    declared: Vec<String>,
    saw_routed: bool,
    exempt_reasons: Vec<String>,
    deviation: Option<StepVerdict>,
    unknowns: Vec<UnknownItem>,
}

impl<'a> ScriptScanner<'a> {
    fn scan_script(&mut self, script: &str, origin: &str, depth: usize) {
        if depth > MAX_SCRIPT_DEPTH {
            self.record_unknown(
                origin.to_owned(),
                format!("nested script depth exceeded limit ({MAX_SCRIPT_DEPTH})"),
                origin,
            );
            return;
        }

        let mut iter = shell_commands(script);
        while let Some(command) = iter.next() {
            if self.deviation.is_some() {
                return;
            }
            let ShellCommand::Words(words) = command else {
                continue;
            };
            if command_enables_noexec(&words) {
                skip_subshell(&mut iter);
                continue;
            }

            self.cost.commands_inspected += 1;
            let invoked = invocation(&words);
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
        let key = norm.to_string_lossy().into_owned();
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
        if self.visited.contains(&norm) {
            return;
        }
        let Some(body) = self.input.scripts.get(&norm) else {
            self.record_unknown(
                rendered_cmd.to_owned(),
                format!(
                    "referenced local script `{}` is missing from fixture",
                    norm.display()
                ),
                origin,
            );
            return;
        };
        self.visited.insert(norm.clone());
        self.cost.scripts_followed += 1;
        let next_origin = format!("{origin} -> {}", norm.display());
        self.scan_script(body, &next_origin, depth);
    }

    fn record_unknown(&mut self, command: String, reason: String, origin: &str) {
        self.unknowns.push(UnknownItem {
            command,
            reason,
            source: origin.to_owned(),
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
    any_cell: bool,
) -> Vec<&'a InvocationRecord> {
    let mut found = Vec::new();
    for (idx, rec) in input.invocations.iter().enumerate() {
        if rec.workflow == workflow
            && rec.job == job
            && rec.step == step
            && (any_cell || rec.matrix_cell.as_deref() == matrix_cell)
        {
            matched[idx] = true;
            found.push(rec);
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
    observed: &[&InvocationRecord],
    policy: &RoutingPolicy,
) -> StepVerdict {
    let mut saw_routed = false;
    let mut exempt_reason = None;
    let mut opaque_unknown = None;

    for rec in observed {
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
/// conclusive routed or exempt capture bound to it (1-to-1 consumption, no opaque/inconclusive
/// observed invocation remaining). When a step contains multiple commands (e.g. `ruvek build`
/// followed by `cargo xtask package`) or multiple unknown occurrences (including identical ones),
/// explicit `declared_command` attribution is required so an unattributed capture from another
/// command or a single capture cannot vouch for uncovered occurrences.
fn reconcile_observed_for_unknown(
    workflow: &str,
    job: &str,
    step: &str,
    observed: &[&InvocationRecord],
    policy: &RoutingPolicy,
    unknowns: &[UnknownItem],
    require_explicit_binding: bool,
) -> StepVerdict {
    let mut conclusive: Vec<(&InvocationRecord, Option<String>)> = Vec::new();
    let mut opaque_unknown = None;

    for rec in observed {
        match classify_observed_record(workflow, job, step, rec, policy) {
            ObservedOutcome::Deviation(dev) => return dev,
            ObservedOutcome::Opaque(unk) => {
                if opaque_unknown.is_none() {
                    opaque_unknown = Some(unk);
                }
            }
            ObservedOutcome::Routed => conclusive.push((rec, None)),
            ObservedOutcome::Exempt(reason) => conclusive.push((rec, Some(reason))),
            ObservedOutcome::Unrelated => {}
        }
    }

    if let Some(unk) = opaque_unknown {
        return unk;
    }

    let must_bind = require_explicit_binding || unknowns.len() > 1;
    let mut used = vec![false; conclusive.len()];
    let mut saw_routed = false;
    let mut exempt_reason = None;

    for item in unknowns {
        let matched_idx = conclusive.iter().enumerate().find_map(|(idx, (rec, _))| {
            if used[idx] {
                return None;
            }
            let matches_cmd = if must_bind {
                rec.declared_command.as_deref() == Some(item.command.as_str())
            } else {
                rec.declared_command
                    .as_deref()
                    .is_none_or(|cmd| cmd == item.command)
            };
            matches_cmd.then_some(idx)
        });
        let Some(idx) = matched_idx else {
            return StepVerdict::Unknown {
                reason: item.reason.clone(),
                source: item.source.clone(),
            };
        };
        used[idx] = true;
        if let Some(reason) = &conclusive[idx].1 {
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
    observed: &[&InvocationRecord],
    policy: &RoutingPolicy,
) -> StepVerdict {
    if matches!(static_verdict, StepVerdict::Deviation { .. }) {
        return static_verdict;
    }

    // Any observed unrouted non-exempt build-capable invocation is a hard deviation,
    // and any observed opaque invocation without route proof fails closed as Unknown.
    let mut observed_opaque = None;
    for rec in observed {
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
