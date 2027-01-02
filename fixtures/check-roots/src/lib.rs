// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated investigation fixture for `cubo-build/ruvek#98`.

pub mod accounting;
pub mod alloc_tracker;
pub mod discovery;
pub(crate) mod glob;
pub(crate) mod ignore;
pub mod report;
#[allow(dead_code)]
pub mod source_text;
