// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-`std` domain types for comparing ordinary Cargo restart against an opt-in reload adapter.

use std::fmt;

/// Strategy evaluated on a [`ScenarioInput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StrategyKind {
    /// Ordinary supervised Cargo rebuild and process restart (no reload adapter).
    ControlCargoRestart,
    /// Consumer-supplied opt-in reload adapter with fail-closed fallback to ordinary restart.
    CandidateOptInAdapter,
}

impl fmt::Display for StrategyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ControlCargoRestart => f.write_str("control-cargo-restart"),
            Self::CandidateOptInAdapter => f.write_str("candidate-opt-in-adapter"),
        }
    }
}

/// Reason an edit is incompatible with in-process reload and requires a supervised restart.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncompatibilityReason {
    /// Public or internal handler signature changed structurally.
    SignatureChange,
    /// Persistent or in-memory state layout changed.
    StateLayoutChange,
    /// Startup, environment, or dependency contract changed.
    StartupContractChange,
    /// Consumer adapter rejected the edit with an explicit diagnostic reason.
    AdapterRejected(String),
}

impl fmt::Display for IncompatibilityReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignatureChange => f.write_str("signature-change"),
            Self::StateLayoutChange => f.write_str("state-layout-change"),
            Self::StartupContractChange => f.write_str("startup-contract-change"),
            Self::AdapterRejected(detail) => write!(f, "adapter-rejected({detail})"),
        }
    }
}

/// Classification of a synthetic edit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EditKind {
    /// Edit is compatible with consumer-supplied in-process reload.
    Compatible,
    /// Edit is incompatible and must fall back to ordinary supervised restart.
    Incompatible { reason: IncompatibilityReason },
}

/// Specification of a single synthetic workspace edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditSpec {
    edit_id: u64,
    edit_timestamp_ms: u64,
    target_generation: u64,
    expected_reply_tag: String,
    kind: EditKind,
    compile_cost_ms: u64,
    restart_cost_ms: u64,
    adapter_apply_cost_ms: u64,
}

impl EditSpec {
    /// Construct a new synthetic edit specification.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        edit_id: u64,
        edit_timestamp_ms: u64,
        target_generation: u64,
        expected_reply_tag: impl Into<String>,
        kind: EditKind,
        compile_cost_ms: u64,
        restart_cost_ms: u64,
        adapter_apply_cost_ms: u64,
    ) -> Self {
        Self {
            edit_id,
            edit_timestamp_ms,
            target_generation,
            expected_reply_tag: expected_reply_tag.into(),
            kind,
            compile_cost_ms,
            restart_cost_ms,
            adapter_apply_cost_ms,
        }
    }

    /// Monotonic edit identifier.
    pub fn edit_id(&self) -> u64 {
        self.edit_id
    }

    /// Synthetic timestamp (in milliseconds) when the edit occurred.
    pub fn edit_timestamp_ms(&self) -> u64 {
        self.edit_timestamp_ms
    }

    /// Generation expected after the edit takes effect.
    pub fn target_generation(&self) -> u64 {
        self.target_generation
    }

    /// Expected reply tag served by `target_generation`.
    pub fn expected_reply_tag(&self) -> &str {
        &self.expected_reply_tag
    }

    /// Compatibility classification of the edit.
    pub fn kind(&self) -> &EditKind {
        &self.kind
    }

    /// Synthetic ordinary Cargo rebuild duration in milliseconds.
    pub fn compile_cost_ms(&self) -> u64 {
        self.compile_cost_ms
    }

    /// Synthetic process stop/reap/startup duration in milliseconds.
    pub fn restart_cost_ms(&self) -> u64 {
        self.restart_cost_ms
    }

    /// Synthetic opt-in adapter reload duration in milliseconds.
    pub fn adapter_apply_cost_ms(&self) -> u64 {
        self.adapter_apply_cost_ms
    }
}

/// One synthetic request on the shared request stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntheticRequest {
    request_id: u64,
    issued_at_ms: u64,
    service_duration_ms: u64,
}

impl SyntheticRequest {
    /// Create a synthetic request issued at `issued_at_ms` taking `service_duration_ms` to serve.
    pub const fn new(request_id: u64, issued_at_ms: u64, service_duration_ms: u64) -> Self {
        Self {
            request_id,
            issued_at_ms,
            service_duration_ms,
        }
    }

    /// Unique request identifier within the scenario.
    pub const fn request_id(self) -> u64 {
        self.request_id
    }

    /// Timestamp (in milliseconds) when the client issues the request.
    pub const fn issued_at_ms(self) -> u64 {
        self.issued_at_ms
    }

    /// Synthetic processing duration in milliseconds.
    pub const fn service_duration_ms(self) -> u64 {
        self.service_duration_ms
    }

    /// Timestamp when the request would finish if uninterrupted.
    pub const fn natural_finish_ms(self) -> u64 {
        self.issued_at_ms.saturating_add(self.service_duration_ms)
    }
}

/// Reason a synthetic request was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LossReason {
    /// Process was stopped and restarted while the request was in-flight.
    ProcessRestartedInFlight,
    /// Process was unavailable while a supervised restart was in progress.
    ProcessUnavailableDuringRestart,
    /// Opt-in reload adapter dropped an in-flight request during swap.
    AdapterDroppedInFlight,
}

/// Observed outcome for a single synthetic request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestOutcome {
    /// Request completed coherently under a single generation.
    Completed {
        request_id: u64,
        process_id: u64,
        start_generation: u64,
        finish_generation: u64,
        reply_tag: String,
        completed_at_ms: u64,
    },
    /// Request was lost before producing a response.
    Lost {
        request_id: u64,
        process_id: u64,
        reason: LossReason,
        failed_at_ms: u64,
    },
    /// Request observed mixed generations between start and completion.
    Inconsistent {
        request_id: u64,
        process_id: u64,
        start_generation: u64,
        finish_generation: u64,
        reply_tag: String,
        completed_at_ms: u64,
    },
    /// Request after an edit served a stale generation as though it were current.
    StaleServedAsCurrent {
        request_id: u64,
        process_id: u64,
        served_generation: u64,
        expected_generation: u64,
        reply_tag: String,
        completed_at_ms: u64,
    },
}

impl RequestOutcome {
    /// Request identifier associated with this outcome.
    pub fn request_id(&self) -> u64 {
        match self {
            Self::Completed { request_id, .. }
            | Self::Lost { request_id, .. }
            | Self::Inconsistent { request_id, .. }
            | Self::StaleServedAsCurrent { request_id, .. } => *request_id,
        }
    }

    /// Returns `true` if the request completed coherently with `expected_generation` and `expected_tag`.
    pub fn is_correct_for(&self, expected_generation: u64, expected_tag: &str) -> bool {
        matches!(
            self,
            Self::Completed {
                start_generation,
                finish_generation,
                reply_tag,
                ..
            } if *start_generation == expected_generation
                && *finish_generation == expected_generation
                && reply_tag == expected_tag
        )
    }
}

/// Reason an opt-in adapter fell back to ordinary supervised restart.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackReason {
    /// Edit was classified as incompatible with in-process reload.
    IncompatibleEdit(IncompatibilityReason),
    /// Consumer adapter failed while applying the reload.
    AdapterApplyFailed(String),
    /// Consumer adapter exceeded its reload apply budget.
    AdapterTimedOut,
    /// Adapter was removed; ordinary supervised restart ran directly.
    AdapterRemoved,
}

/// Reason process retention was rejected after observing a violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetentionRejection {
    /// One or more in-flight requests were lost during in-process reload.
    LostInFlightRequest { lost_count: usize },
    /// One or more requests observed mixed generations.
    InconsistentGenerationOutput { inconsistent_count: usize },
    /// A stale generation was served as current after an edit.
    StaleResultServedAsCurrent { stale_count: usize },
    /// Adapter attempted in-process reload on an incompatible edit; restart is required regardless of traffic.
    IncompatibleEditNotReloadable,
}

/// Retained decision recorded for each edit transition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterDecision {
    /// Ordinary supervised Cargo restart executed without an adapter.
    NoAdapterConfigured {
        from_generation: u64,
        to_generation: u64,
        old_process_id: u64,
        new_process_id: u64,
    },
    /// Adapter preserved the running process while keeping in-flight requests coherent.
    RetainedProcess {
        from_generation: u64,
        to_generation: u64,
        process_id: u64,
        drained_in_flight: usize,
    },
    /// Adapter fell back to ordinary supervised restart with an explicit reason.
    FallbackToRestart {
        from_generation: u64,
        to_generation: u64,
        old_process_id: u64,
        new_process_id: u64,
        reason: FallbackReason,
    },
    /// Process retention was rejected due to lost requests, inconsistent output, or stale replies.
    RejectedRetention {
        from_generation: u64,
        to_generation: u64,
        old_process_id: u64,
        new_process_id: u64,
        reason: RetentionRejection,
    },
}

/// Deterministic scenario input evaluated identically by Control and Candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioInput {
    name: String,
    initial_generation: u64,
    initial_reply_tag: String,
    edit: EditSpec,
    requests: Vec<SyntheticRequest>,
}

impl ScenarioInput {
    /// Build a scenario input with an initial generation, one edit, and a synthetic request stream.
    pub fn new(
        name: impl Into<String>,
        initial_generation: u64,
        initial_reply_tag: impl Into<String>,
        edit: EditSpec,
        requests: Vec<SyntheticRequest>,
    ) -> Self {
        Self {
            name: name.into(),
            initial_generation,
            initial_reply_tag: initial_reply_tag.into(),
            edit,
            requests,
        }
    }

    /// Human-readable scenario name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Starting generation before the edit.
    pub fn initial_generation(&self) -> u64 {
        self.initial_generation
    }

    /// Reply tag served by the initial generation.
    pub fn initial_reply_tag(&self) -> &str {
        &self.initial_reply_tag
    }

    /// Synthetic edit applied during the scenario.
    pub fn edit(&self) -> &EditSpec {
        &self.edit
    }

    /// Ordered synthetic request stream.
    pub fn requests(&self) -> &[SyntheticRequest] {
        &self.requests
    }
}

/// Raw observed outcomes and costs for one strategy run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunMetrics {
    scenario_name: String,
    strategy: StrategyKind,
    initial_process_id: u64,
    final_process_id: u64,
    process_restarts: usize,
    edit_timestamp_ms: u64,
    first_correct_response_ms: Option<u64>,
    decisions: Vec<AdapterDecision>,
    outcomes: Vec<RequestOutcome>,
    completed_coherent: usize,
    lost_requests: usize,
    inconsistent_outputs: usize,
    stale_served_as_current: usize,
    total_transition_cost_ms: u64,
    retention_accepted: bool,
}

impl RunMetrics {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        scenario_name: String,
        strategy: StrategyKind,
        initial_process_id: u64,
        final_process_id: u64,
        process_restarts: usize,
        edit_timestamp_ms: u64,
        first_correct_response_ms: Option<u64>,
        decisions: Vec<AdapterDecision>,
        outcomes: Vec<RequestOutcome>,
        completed_coherent: usize,
        lost_requests: usize,
        inconsistent_outputs: usize,
        stale_served_as_current: usize,
        total_transition_cost_ms: u64,
        retention_accepted: bool,
    ) -> Self {
        Self {
            scenario_name,
            strategy,
            initial_process_id,
            final_process_id,
            process_restarts,
            edit_timestamp_ms,
            first_correct_response_ms,
            decisions,
            outcomes,
            completed_coherent,
            lost_requests,
            inconsistent_outputs,
            stale_served_as_current,
            total_transition_cost_ms,
            retention_accepted,
        }
    }

    /// Scenario identifier.
    pub fn scenario_name(&self) -> &str {
        &self.scenario_name
    }

    /// Strategy executed.
    pub fn strategy(&self) -> StrategyKind {
        self.strategy
    }

    /// Initial synthetic process identity.
    pub fn initial_process_id(&self) -> u64 {
        self.initial_process_id
    }

    /// Final synthetic process identity after the edit transition.
    pub fn final_process_id(&self) -> u64 {
        self.final_process_id
    }

    /// Returns `true` when the initial process remained alive through the edit.
    pub fn process_preserved(&self) -> bool {
        self.initial_process_id == self.final_process_id && self.process_restarts == 0
    }

    /// Number of supervised process restarts performed.
    pub fn process_restarts(&self) -> usize {
        self.process_restarts
    }

    /// Synthetic timestamp of the edit in milliseconds.
    pub fn edit_timestamp_ms(&self) -> u64 {
        self.edit_timestamp_ms
    }

    /// Timestamp of the first coherent response reflecting the edited generation.
    pub fn first_correct_response_ms(&self) -> Option<u64> {
        self.first_correct_response_ms
    }

    /// Elapsed milliseconds from edit timestamp to the first correct response.
    pub fn edit_to_first_correct_ms(&self) -> Option<u64> {
        self.first_correct_response_ms
            .map(|ts| ts.saturating_sub(self.edit_timestamp_ms))
    }

    /// Retained adapter decisions recorded during the run.
    pub fn decisions(&self) -> &[AdapterDecision] {
        &self.decisions
    }

    /// Per-request outcomes in stream order.
    pub fn outcomes(&self) -> &[RequestOutcome] {
        &self.outcomes
    }

    /// Count of requests that completed coherently under a single generation.
    pub fn completed_coherent(&self) -> usize {
        self.completed_coherent
    }

    /// Count of requests lost during transition.
    pub fn lost_requests(&self) -> usize {
        self.lost_requests
    }

    /// Count of requests that observed mixed generations.
    pub fn inconsistent_outputs(&self) -> usize {
        self.inconsistent_outputs
    }

    /// Count of post-edit requests that served stale output as current.
    pub fn stale_served_as_current(&self) -> usize {
        self.stale_served_as_current
    }

    /// Synthetic transition cost in milliseconds (rebuild/restart or adapter apply).
    pub fn total_transition_cost_ms(&self) -> u64 {
        self.total_transition_cost_ms
    }

    /// Returns `true` only when process retention succeeded without lost, inconsistent, or stale replies.
    pub fn retention_accepted(&self) -> bool {
        self.retention_accepted
    }
}
