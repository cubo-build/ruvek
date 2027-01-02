// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated investigation fixture for `cubo-build/ruvek#49`:
//! comparing exact source search (control) with local full-text ranked lookup
//! (candidate) on identical synthetic Rust workspace snapshots.

pub mod alloc_tracker;
pub mod corpus;
pub mod eval;
pub mod exact;
pub mod paired;
pub mod ranked;
#[allow(dead_code)]
pub mod source_text;
