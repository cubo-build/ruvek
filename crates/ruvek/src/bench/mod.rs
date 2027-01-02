// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Optional benchmark execution modules.

// Issue #50 specifies `bench/bench` as the integration point under `crates/ruvek/src/`.
#[allow(clippy::module_inception)]
pub mod bench;
