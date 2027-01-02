// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Optional sandbox primitives for isolated local test execution.
//!
//! This module manages local resource ownership (private disposable directories and
//! bound loopback ports). It does **not** provide hermetic filesystem, network, or
//! container isolation.

pub mod resources;
