// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Test execution, fixture coordination, catalog discovery, and target-bound reconciliation.

pub mod readiness;
#[cfg(feature = "cache")]
pub mod runner;
