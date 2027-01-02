// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated investigation fixture for `cubo-build/ruvek#79`:
//! comparing fresh-process, disk-backed, local in-memory, and stable `rust-analyzer`
//! symbol lookup lifetimes on identical known-answer inputs.

pub mod disk_cache;
pub mod probe;
pub mod protocol;
pub mod runner;
pub mod source_text;
pub mod stats;
