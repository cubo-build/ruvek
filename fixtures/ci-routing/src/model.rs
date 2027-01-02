use std::collections::BTreeMap;
use std::path::PathBuf;

/// Audit strategy compared on identical inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strategy {
    /// Control: inspects only top-level `run:` lines with literal prefix matching.
    /// Does not expand matrix overrides, follow wrappers/nested scripts, gate unknown
    /// commands/dynamic matrices, or reconcile synthetic invocation records.
    ControlSurface,
    /// Candidate: bounded static matrix/wrapper/nested-script analysis reconciled
    /// against synthetic captured invocation records, failing closed on deviations
    /// and unverified unknown commands.
    CandidateReconciled,
}

impl Strategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlSurface => "control-surface",
            Self::CandidateReconciled => "candidate-reconciled",
        }
    }
}

/// How a declared project wrapper should be treated during audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperKind {
    /// Local wrapper script whose contents are inspected statically (never executed)
    /// and reconciled with invocation records.
    DeclaredScript,
    /// Prebuilt or external wrapper binary that cannot be inspected statically and
    /// requires captured invocation evidence.
    OpaqueWrapper,
}

/// Explicit scoped exemption allowing a specific workflow/job/step to invoke
/// named Cargo subcommands outside the configured build route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedExemption {
    pub workflow: String,
    pub job: String,
    pub step: String,
    pub allowed_subcommands: Vec<String>,
    pub reason: String,
}

impl ScopedExemption {
    #[must_use]
    pub fn matches(&self, workflow: &str, job: &str, step: &str, subcommand: &str) -> bool {
        self.workflow == workflow
            && self.job == job
            && self.step == step
            && self
                .allowed_subcommands
                .iter()
                .any(|allowed| allowed == subcommand)
    }
}

/// Routing policy evaluated against workflow steps and invocation records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingPolicy {
    /// Command prefixes representing the configured build route (e.g. `["ruvek", "build"]`).
    pub route_prefixes: Vec<Vec<String>>,
    /// Declared project wrappers keyed by normalized repo-relative path.
    pub wrappers: BTreeMap<String, WrapperKind>,
    /// Scoped exemptions bound to workflow, job, step, and Cargo subcommand.
    pub exemptions: Vec<ScopedExemption>,
    /// Cargo subcommand aliases (e.g. from `.cargo/config.toml`).
    pub cargo_aliases: BTreeMap<String, Vec<String>>,
}

/// Synthetic captured invocation record representing an observed process launch
/// during a workflow step. Never executed by this fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationRecord {
    pub workflow: String,
    pub job: String,
    pub matrix_cell: Option<String>,
    pub step: String,
    pub declared_command: Option<String>,
    pub argv: Vec<String>,
    pub via_route: bool,
    pub wrapper: Option<String>,
}

/// Complete deterministic input bundle shared identically by control and candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditInput {
    /// Local workflow YAML contents keyed by repo-relative workflow path.
    pub workflows: BTreeMap<String, String>,
    /// Local script contents keyed by repo-relative path (never executed).
    pub scripts: BTreeMap<PathBuf, String>,
    /// Routing policy, wrappers, scoped exemptions, and cargo aliases.
    pub policy: RoutingPolicy,
    /// Synthetic captured invocation records for reconciliation.
    pub invocations: Vec<InvocationRecord>,
}

/// Classification verdict for a single workflow step (or matrix cell step).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepVerdict {
    /// Every build-capable Cargo invocation is routed through the configured path.
    Routed,
    /// Every unrouted build-capable invocation falls within a matching scoped exemption.
    Exempt { reason: String },
    /// At least one build-capable Cargo invocation bypassed the configured route
    /// without a valid scoped exemption.
    Deviation {
        command: String,
        source: String,
        detail: String,
    },
    /// Coverage cannot be established statically and lacks reconciling invocation evidence.
    Unknown { reason: String, source: String },
    /// Step performs no build-capable Cargo work.
    Unrelated,
}

/// Per-step audit result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepAudit {
    pub workflow: String,
    pub job: String,
    pub matrix_cell: Option<String>,
    pub step: String,
    pub verdict: StepVerdict,
    pub declared_commands: Vec<String>,
    pub observed_invocations: usize,
}

/// Deterministic work and raw timing counters for an audit run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditCost {
    pub workflows_parsed: usize,
    pub jobs_evaluated: usize,
    pub matrix_cells_expanded: usize,
    pub steps_evaluated: usize,
    pub scripts_followed: usize,
    pub commands_inspected: usize,
    pub invocations_reconciled: usize,
    pub elapsed_us: u128,
}

/// Aggregated report produced by an audit strategy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub strategy: Strategy,
    pub steps: Vec<StepAudit>,
    pub routed: usize,
    pub exempt: usize,
    pub deviations: usize,
    pub unknowns: usize,
    pub unrelated: usize,
    pub unmatched_invocations: Vec<InvocationRecord>,
    pub parse_errors: Vec<String>,
    pub full_coverage: bool,
    pub cost: AuditCost,
}

impl AuditReport {
    #[must_use]
    pub fn find_step(&self, job: &str, step: &str) -> Option<&StepAudit> {
        self.steps
            .iter()
            .find(|entry| entry.job == job && entry.step == step)
    }

    #[must_use]
    pub fn find_cell_step(
        &self,
        job: &str,
        matrix_cell: Option<&str>,
        step: &str,
    ) -> Option<&StepAudit> {
        self.steps.iter().find(|entry| {
            entry.job == job && entry.matrix_cell.as_deref() == matrix_cell && entry.step == step
        })
    }
}
