use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Conservative resource bounds for parsing local workflow YAML fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_file_bytes: usize,
    pub max_jobs: usize,
    pub max_steps_per_job: usize,
    pub max_matrix_cells: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 256 * 1024,
            max_jobs: 64,
            max_steps_per_job: 128,
            max_matrix_cells: 64,
        }
    }
}

/// Failure while parsing or bounding a workflow fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    FileTooLarge {
        bytes: usize,
        limit: usize,
    },
    TabIndentation {
        line: usize,
    },
    MalformedLine {
        line: usize,
        detail: String,
    },
    TooManyJobs {
        count: usize,
        limit: usize,
    },
    TooManySteps {
        job: String,
        count: usize,
        limit: usize,
    },
    MatrixLimitExceeded {
        job: String,
        cells: usize,
        limit: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileTooLarge { bytes, limit } => {
                write!(f, "workflow file size {bytes} exceeds limit {limit}")
            }
            Self::TabIndentation { line } => {
                write!(f, "tab indentation at line {line} is unsupported")
            }
            Self::MalformedLine { line, detail } => {
                write!(f, "malformed workflow YAML at line {line}: {detail}")
            }
            Self::TooManyJobs { count, limit } => {
                write!(f, "job count {count} exceeds limit {limit}")
            }
            Self::TooManySteps { job, count, limit } => {
                write!(f, "job `{job}` step count {count} exceeds limit {limit}")
            }
            Self::MatrixLimitExceeded { job, cells, limit } => {
                write!(
                    f,
                    "job `{job}` matrix expansion ({cells} cells) exceeds limit {limit}"
                )
            }
        }
    }
}

/// Parsed workflow representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workflow {
    pub jobs: Vec<Job>,
}

/// Parsed job definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub runs_on: Option<String>,
    pub condition: Option<String>,
    pub default_shell: Option<String>,
    pub matrix: MatrixSpec,
    pub steps: Vec<Step>,
}

/// Matrix configuration for a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatrixSpec {
    None,
    Static {
        axes: BTreeMap<String, Vec<String>>,
        include: Vec<BTreeMap<String, String>>,
        exclude: Vec<BTreeMap<String, String>>,
    },
    Dynamic {
        expression: String,
    },
}

/// Concrete matrix cell after expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixCell {
    pub label: Option<String>,
    pub values: BTreeMap<String, String>,
}

/// Parsed workflow step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub id: Option<String>,
    pub name: Option<String>,
    pub condition: Option<String>,
    pub shell: Option<String>,
    pub run: Option<String>,
    pub uses: Option<String>,
}

impl Step {
    #[must_use]
    pub fn label(&self, index: usize) -> String {
        if let Some(id) = self.id.as_deref().filter(|s| !s.is_empty()) {
            return id.to_owned();
        }
        if let Some(name) = self.name.as_deref().filter(|s| !s.is_empty()) {
            return name.to_owned();
        }
        format!("step-{}", index + 1)
    }

    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.condition.as_deref().is_some_and(is_always_false_if)
    }
}

impl Job {
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.condition.as_deref().is_some_and(is_always_false_if)
    }

    /// Returns pairwise-unique canonical labels for all steps in this job.
    /// Any colliding `id`-less step names (or fallback labels) are disambiguated
    /// by 1-based step occurrence (`<label>#<index>`) so ambiguous bare names
    /// cannot alias multiple step occurrences.
    #[must_use]
    pub fn step_labels(&self) -> Vec<String> {
        self.resolved_step_labels(&BTreeMap::new())
    }

    /// Returns pairwise-unique canonical labels for all steps in this job after
    /// substituting concrete matrix cell values.
    #[must_use]
    pub fn resolved_step_labels(&self, cell_values: &BTreeMap<String, String>) -> Vec<String> {
        let base_labels: Vec<String> = self
            .steps
            .iter()
            .enumerate()
            .map(|(idx, step)| step.label(idx))
            .collect();
        let sub_labels: Vec<String> = base_labels
            .iter()
            .map(|lbl| substitute_matrix(lbl, cell_values))
            .collect();

        let mut base_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for lbl in &base_labels {
            *base_counts.entry(lbl.as_str()).or_insert(0) += 1;
        }
        let mut sub_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for lbl in &sub_labels {
            *sub_counts.entry(lbl.as_str()).or_insert(0) += 1;
        }

        let mut labels: Vec<String> = sub_labels
            .iter()
            .enumerate()
            .map(|(idx, sub)| {
                let base_collides = base_counts
                    .get(base_labels[idx].as_str())
                    .copied()
                    .unwrap_or(0)
                    > 1;
                let sub_collides = sub_counts.get(sub.as_str()).copied().unwrap_or(0) > 1;
                if base_collides || sub_collides {
                    format!("{sub}#{}", idx + 1)
                } else {
                    sub.clone()
                }
            })
            .collect();

        loop {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for lbl in &labels {
                *counts.entry(lbl.clone()).or_insert(0) += 1;
            }
            if counts.values().all(|&c| c <= 1) {
                break;
            }
            for (idx, lbl) in labels.iter_mut().enumerate() {
                if counts.get(lbl.as_str()).copied().unwrap_or(0) > 1 {
                    *lbl = format!("{lbl}@step-{}", idx + 1);
                }
            }
        }

        labels
    }

    /// Expands a static matrix into concrete cells, or returns `None` if the matrix is dynamic.
    pub fn expand_matrix(&self, limits: &Limits) -> Result<Option<Vec<MatrixCell>>, ParseError> {
        match &self.matrix {
            MatrixSpec::None => Ok(Some(vec![MatrixCell {
                label: None,
                values: BTreeMap::new(),
            }])),
            MatrixSpec::Dynamic { .. } => Ok(None),
            MatrixSpec::Static {
                axes,
                include,
                exclude,
            } => {
                let mut cells: Vec<BTreeMap<String, String>> = if axes.is_empty() {
                    Vec::new()
                } else {
                    vec![BTreeMap::new()]
                };

                for (axis, vals) in axes {
                    if vals.is_empty() {
                        cells.clear();
                        break;
                    }
                    let mut next = Vec::new();
                    for cell in &cells {
                        for val in vals {
                            let mut expanded = cell.clone();
                            expanded.insert(axis.clone(), val.clone());
                            next.push(expanded);
                            if next.len() > limits.max_matrix_cells {
                                return Err(ParseError::MatrixLimitExceeded {
                                    job: self.id.clone(),
                                    cells: next.len(),
                                    limit: limits.max_matrix_cells,
                                });
                            }
                        }
                    }
                    cells = next;
                }

                // Apply `exclude` filters.
                if !exclude.is_empty() {
                    cells.retain(|cell| {
                        !exclude.iter().any(|rule| {
                            !rule.is_empty()
                                && rule
                                    .iter()
                                    .all(|(k, v)| cell.get(k).is_some_and(|cv| cv == v))
                        })
                    });
                }

                // Apply `include` overrides or additions.
                for inc in include {
                    if inc.is_empty() {
                        continue;
                    }
                    let mut matched_any = false;
                    for cell in &mut cells {
                        let shared_match = axes.keys().all(|axis| {
                            inc.get(axis)
                                .is_none_or(|iv| cell.get(axis).is_some_and(|cv| cv == iv))
                        });
                        if shared_match && !axes.is_empty() {
                            matched_any = true;
                            for (k, v) in inc {
                                cell.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if !matched_any {
                        if cells.len() + 1 > limits.max_matrix_cells {
                            return Err(ParseError::MatrixLimitExceeded {
                                job: self.id.clone(),
                                cells: cells.len() + 1,
                                limit: limits.max_matrix_cells,
                            });
                        }
                        cells.push(inc.clone());
                    }
                }

                let labeled = cells
                    .into_iter()
                    .map(|values| {
                        let label = if values.is_empty() {
                            None
                        } else {
                            let joined = values
                                .iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect::<Vec<_>>()
                                .join(",");
                            Some(joined)
                        };
                        MatrixCell { label, values }
                    })
                    .collect();

                Ok(Some(labeled))
            }
        }
    }
}

/// Substitutes `${{ matrix.<key> }}` placeholders using concrete matrix cell values.
#[must_use]
pub fn substitute_matrix(text: &str, values: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 3..];
        let Some(end) = after_open.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let expr = after_open[..end].trim();
        if let Some(key) = expr.strip_prefix("matrix.")
            && let Some(val) = values.get(key.trim())
        {
            out.push_str(val);
        } else {
            out.push_str(&rest[start..start + 3 + end + 2]);
        }
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Returns `true` if text contains an unresolved `${{ matrix.* }}` expression.
#[must_use]
pub fn contains_dynamic_expression(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find("${{") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("}}") else {
            return true;
        };
        let expr = after[..end].trim();
        if expr.contains("fromJson")
            || expr.contains("needs.")
            || expr.contains("inputs.")
            || expr.contains("matrix.")
        {
            return true;
        }
        rest = &after[end + 2..];
    }
    false
}

fn is_always_false_if(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("false") {
        return true;
    }
    trimmed
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
        .is_some_and(|inner| inner.trim().eq_ignore_ascii_case("false"))
}

/// Parses a bounded local GitHub Actions workflow YAML document.
pub fn parse_workflow(source: &str, limits: &Limits) -> Result<Workflow, ParseError> {
    if source.len() > limits.max_file_bytes {
        return Err(ParseError::FileTooLarge {
            bytes: source.len(),
            limit: limits.max_file_bytes,
        });
    }

    let raw_lines: Vec<&str> = source.lines().collect();
    for (idx, line) in raw_lines.iter().enumerate() {
        let leading = line.bytes().take_while(|b| *b == b' ' || *b == b'\t');
        if leading.into_iter().any(|b| b == b'\t') {
            return Err(ParseError::TabIndentation { line: idx + 1 });
        }
    }

    let mut jobs = Vec::new();
    let mut i = 0;
    while i < raw_lines.len() {
        let line = raw_lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent == 0 && trimmed == "jobs:" {
            i += 1;
            i = parse_jobs_block(&raw_lines, i, limits, &mut jobs)?;
            continue;
        }
        i += 1;
    }

    Ok(Workflow { jobs })
}

fn parse_jobs_block(
    lines: &[&str],
    mut i: usize,
    limits: &Limits,
    jobs: &mut Vec<Job>,
) -> Result<usize, ParseError> {
    let mut job_indent: Option<usize> = None;
    let mut seen_job_ids: BTreeSet<String> = BTreeSet::new();
    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent == 0 {
            break;
        }
        let expected = *job_indent.get_or_insert(indent);
        if indent < expected {
            break;
        }
        if indent > expected {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: "unexpected indentation inside jobs block".to_owned(),
            });
        }
        let Some(job_id) = trimmed.strip_suffix(':') else {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: "expected `<job-id>:` mapping key".to_owned(),
            });
        };
        let job_id_trimmed = job_id.trim();
        if !seen_job_ids.insert(job_id_trimmed.to_owned()) {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: format!("duplicate job id `{job_id_trimmed}`"),
            });
        }
        if jobs.len() >= limits.max_jobs {
            return Err(ParseError::TooManyJobs {
                count: jobs.len() + 1,
                limit: limits.max_jobs,
            });
        }
        i += 1;
        let (job, next_i) = parse_job(lines, i, expected, job_id_trimmed, limits)?;
        jobs.push(job);
        i = next_i;
    }
    Ok(i)
}

fn parse_job(
    lines: &[&str],
    mut i: usize,
    job_indent: usize,
    job_id: &str,
    limits: &Limits,
) -> Result<(Job, usize), ParseError> {
    let mut job = Job {
        id: job_id.to_owned(),
        runs_on: None,
        condition: None,
        default_shell: None,
        matrix: MatrixSpec::None,
        steps: Vec::new(),
    };

    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= job_indent {
            break;
        }

        let Some((key, raw_val)) = split_kv(trimmed) else {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: "expected key: value inside job".to_owned(),
            });
        };
        match key {
            "runs-on" => {
                job.runs_on = Some(unquote(raw_val));
                i += 1;
            }
            "if" => {
                job.condition = Some(unquote(raw_val));
                i += 1;
            }
            "defaults" => {
                i = parse_defaults(lines, i + 1, indent, &mut job.default_shell);
            }
            "strategy" => {
                let (matrix, next_i) = parse_strategy(lines, i + 1, indent)?;
                job.matrix = matrix;
                i = next_i;
            }
            "steps" => {
                i = parse_steps(lines, i + 1, indent, job_id, limits, &mut job.steps)?;
            }
            _ => {
                i = skip_indented_block(lines, i + 1, indent);
            }
        }
    }

    Ok((job, i))
}

fn parse_defaults(
    lines: &[&str],
    mut i: usize,
    defaults_indent: usize,
    default_shell: &mut Option<String>,
) -> usize {
    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= defaults_indent {
            break;
        }
        if let Some(("shell", val)) = split_kv(trimmed)
            && !val.is_empty()
        {
            *default_shell = Some(unquote(val));
        }
        i += 1;
    }
    i
}

fn parse_strategy(
    lines: &[&str],
    mut i: usize,
    strategy_indent: usize,
) -> Result<(MatrixSpec, usize), ParseError> {
    let mut matrix = MatrixSpec::None;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= strategy_indent {
            break;
        }
        if let Some(("matrix", val)) = split_kv(trimmed) {
            if !val.is_empty() {
                let unquoted = unquote(val);
                matrix = MatrixSpec::Dynamic {
                    expression: unquoted,
                };
                i += 1;
            } else {
                let (spec, next_i) = parse_matrix_block(lines, i + 1, indent)?;
                matrix = spec;
                i = next_i;
            }
        } else {
            i = skip_indented_block(lines, i + 1, indent);
        }
    }
    Ok((matrix, i))
}

fn parse_matrix_block(
    lines: &[&str],
    mut i: usize,
    matrix_indent: usize,
) -> Result<(MatrixSpec, usize), ParseError> {
    let mut axes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut include: Vec<BTreeMap<String, String>> = Vec::new();
    let mut exclude: Vec<BTreeMap<String, String>> = Vec::new();

    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= matrix_indent {
            break;
        }
        let Some((key, val)) = split_kv(trimmed) else {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: "expected matrix key".to_owned(),
            });
        };
        match key {
            "include" => {
                if !val.is_empty() && contains_dynamic_expression(val) {
                    return Ok((
                        MatrixSpec::Dynamic {
                            expression: unquote(val),
                        },
                        skip_indented_block(lines, i + 1, matrix_indent),
                    ));
                }
                i = parse_map_list(lines, i + 1, indent, &mut include)?;
            }
            "exclude" => {
                i = parse_map_list(lines, i + 1, indent, &mut exclude)?;
            }
            axis => {
                if !val.is_empty() {
                    if contains_dynamic_expression(val) {
                        return Ok((
                            MatrixSpec::Dynamic {
                                expression: unquote(val),
                            },
                            skip_indented_block(lines, i + 1, matrix_indent),
                        ));
                    }
                    let items = parse_flow_list(val, i + 1)?;
                    axes.insert(axis.to_owned(), items);
                    i += 1;
                } else {
                    let (items, next_i) = parse_block_string_list(lines, i + 1, indent)?;
                    axes.insert(axis.to_owned(), items);
                    i = next_i;
                }
            }
        }
    }

    Ok((
        MatrixSpec::Static {
            axes,
            include,
            exclude,
        },
        i,
    ))
}

fn parse_flow_list(raw: &str, line: usize) -> Result<Vec<String>, ParseError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(ParseError::MalformedLine {
            line,
            detail: format!("expected flow sequence `[...]` in `{trimmed}`"),
        });
    };
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in inner.chars() {
        match (quote, ch) {
            (None, '\'' | '"') => {
                quote = Some(ch);
                current.push(ch);
            }
            (Some(q), c) if c == q => {
                quote = None;
                current.push(c);
            }
            (None, ',') => {
                let item = unquote(current.trim());
                if !item.is_empty() {
                    items.push(item);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if quote.is_some() {
        return Err(ParseError::MalformedLine {
            line,
            detail: "unterminated quote in flow sequence".to_owned(),
        });
    }
    let last = unquote(current.trim());
    if !last.is_empty() {
        items.push(last);
    }
    Ok(items)
}

fn parse_block_string_list(
    lines: &[&str],
    mut i: usize,
    parent_indent: usize,
) -> Result<(Vec<String>, usize), ParseError> {
    let mut items = Vec::new();
    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= parent_indent {
            break;
        }
        let Some(item) = trimmed.strip_prefix('-') else {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: "expected `- <value>` sequence item".to_owned(),
            });
        };
        items.push(unquote(item.trim()));
        i += 1;
    }
    Ok((items, i))
}

fn parse_map_list(
    lines: &[&str],
    mut i: usize,
    parent_indent: usize,
    out: &mut Vec<BTreeMap<String, String>>,
) -> Result<usize, ParseError> {
    let mut current: Option<BTreeMap<String, String>> = None;
    let mut item_indent: Option<usize> = None;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= parent_indent {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix('-') {
            if let Some(prev) = current.take() {
                out.push(prev);
            }
            item_indent = Some(indent);
            let mut map = BTreeMap::new();
            let rest = rest.trim();
            if !rest.is_empty() {
                let Some((k, v)) = split_kv(rest) else {
                    return Err(ParseError::MalformedLine {
                        line: i + 1,
                        detail: "expected `key: value` in matrix map item".to_owned(),
                    });
                };
                map.insert(k.to_owned(), unquote(v));
            }
            current = Some(map);
            i += 1;
        } else if item_indent.is_some_and(|ii| indent > ii) {
            let Some((k, v)) = split_kv(trimmed) else {
                return Err(ParseError::MalformedLine {
                    line: i + 1,
                    detail: "expected `key: value` in matrix map continuation".to_owned(),
                });
            };
            if let Some(map) = current.as_mut() {
                map.insert(k.to_owned(), unquote(v));
            }
            i += 1;
        } else {
            break;
        }
    }
    if let Some(last) = current {
        out.push(last);
    }
    Ok(i)
}

fn parse_steps(
    lines: &[&str],
    mut i: usize,
    steps_indent: usize,
    job_id: &str,
    limits: &Limits,
    steps: &mut Vec<Step>,
) -> Result<usize, ParseError> {
    let mut item_indent: Option<usize> = None;
    let mut seen_step_ids: BTreeSet<String> = BTreeSet::new();

    while i < lines.len() {
        let step_start_line = i + 1;
        let line = lines[i];
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= steps_indent {
            break;
        }
        let expected_item = *item_indent.get_or_insert(indent);
        if indent != expected_item || !trimmed.starts_with('-') {
            return Err(ParseError::MalformedLine {
                line: i + 1,
                detail: "expected `- ` step item".to_owned(),
            });
        }
        if steps.len() >= limits.max_steps_per_job {
            return Err(ParseError::TooManySteps {
                job: job_id.to_owned(),
                count: steps.len() + 1,
                limit: limits.max_steps_per_job,
            });
        }
        let mut step = Step {
            id: None,
            name: None,
            condition: None,
            shell: None,
            run: None,
            uses: None,
        };
        let after_dash = trimmed.strip_prefix('-').unwrap_or("").trim();
        if !after_dash.is_empty() {
            i = apply_step_kv(lines, i, expected_item, after_dash, &mut step)?;
        } else {
            i += 1;
        }
        while i < lines.len() {
            let sub = lines[i];
            let sub_trimmed = strip_comment(sub).trim();
            if sub_trimmed.is_empty() {
                i += 1;
                continue;
            }
            let sub_indent = leading_spaces(sub);
            if sub_indent <= expected_item {
                break;
            }
            i = apply_step_kv(lines, i, sub_indent, sub_trimmed, &mut step)?;
        }
        if let Some(id) = step.id.as_deref().filter(|s| !s.is_empty())
            && !seen_step_ids.insert(id.to_owned())
        {
            return Err(ParseError::MalformedLine {
                line: step_start_line,
                detail: format!("duplicate step id `{id}` in job `{job_id}`"),
            });
        }
        steps.push(step);
    }

    Ok(i)
}

fn apply_step_kv(
    lines: &[&str],
    i: usize,
    key_indent: usize,
    kv_text: &str,
    step: &mut Step,
) -> Result<usize, ParseError> {
    let Some((key, val)) = split_kv(kv_text) else {
        return Err(ParseError::MalformedLine {
            line: i + 1,
            detail: "expected `key: value` inside step".to_owned(),
        });
    };
    match key {
        "id" => {
            step.id = Some(unquote(val));
            Ok(i + 1)
        }
        "name" => {
            step.name = Some(unquote(val));
            Ok(i + 1)
        }
        "if" => {
            step.condition = Some(unquote(val));
            Ok(i + 1)
        }
        "shell" => {
            step.shell = Some(unquote(val));
            Ok(i + 1)
        }
        "uses" => {
            step.uses = Some(unquote(val));
            Ok(i + 1)
        }
        "run" => {
            if matches!(val, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                let (block, next_i) = read_block_scalar(lines, i + 1, key_indent);
                step.run = Some(block);
                Ok(next_i)
            } else {
                step.run = Some(unquote(val));
                Ok(i + 1)
            }
        }
        _ => Ok(skip_indented_block(lines, i + 1, key_indent)),
    }
}

fn read_block_scalar(lines: &[&str], mut i: usize, key_indent: usize) -> (String, usize) {
    let mut block_indent: Option<usize> = None;
    let mut collected = Vec::new();
    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            collected.push("");
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= key_indent {
            break;
        }
        let content_indent = *block_indent.get_or_insert(indent);
        let slice_at = content_indent.min(line.len());
        collected.push(&line[slice_at..]);
        i += 1;
    }
    while collected.last().is_some_and(|l| l.is_empty()) {
        collected.pop();
    }
    (collected.join("\n"), i)
}

fn skip_indented_block(lines: &[&str], mut i: usize, parent_indent: usize) -> usize {
    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        if leading_spaces(line) <= parent_indent {
            break;
        }
        i += 1;
    }
    i
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ').count()
}

fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let bytes = line.as_bytes();
    for (idx, ch) in line.char_indices() {
        match (quote, ch) {
            (None, '\'' | '"') => quote = Some(ch),
            (Some(q), c) if c == q => quote = None,
            (None, '#') if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn split_kv(trimmed: &str) -> Option<(&str, &str)> {
    let colon = trimmed.find(':')?;
    let key = trimmed[..colon].trim();
    if key.is_empty() {
        return None;
    }
    let rest = &trimmed[colon + 1..];
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    Some((key, rest.trim()))
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    trimmed.to_owned()
}
