// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Private disposable directories and bound loopback port leases for concurrent test runs.
//!
//! Each allocation records an explicit [`PoolId`], [`OwnerId`], and monotonic [`Generation`],
//! supports safe handoff to a new owner or listener consumer, and releases directories and
//! ports only after supervised descendants have stopped.
//!
//! Resource allocation prevents accidental collisions between cooperating runs, but does
//! **not** provide hermetic OS, filesystem, network, or container isolation.

mod pool;
mod ports;
mod runner;
#[cfg(test)]
mod tests;
mod tree;
mod types;

pub use pool::{LeaseSnapshot, ReleaseReceipt, ResourcePool};
pub use ports::PortHandoff;
pub use runner::{
    ENV_GENERATION, ENV_ISOLATION, ENV_OWNER, ENV_PORT_FD_PREFIX, ENV_PORT_PREFIX, ENV_PORTS,
    ENV_SCRATCH_DIR, ENV_TARGET_DIR, RunConfig, RunReport, RunStatus,
    SANDBOX_REPORT_SCHEMA_VERSION, apply_lease_env, execute_run, retained_recoveries, run_in_pool,
};
pub use types::{
    AllocationRequest, ErrorKind, ExecutionId, ExecutionProof, Generation, IsolationNotice,
    LeaseId, LeaseRecovery, LeaseToken, MAX_OWNER_LEN, MAX_PORTS_PER_LEASE, OwnerId, PoolId,
    PortLeaseState, ResourceError,
};
