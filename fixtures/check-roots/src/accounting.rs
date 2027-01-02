// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Retained directory graph node built during physical discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirNode {
    pub has_direct_files: bool,
    pub has_direct_error: bool,
    pub has_direct_unreadable: bool,
    pub child_dirs: Vec<PathBuf>,
}

impl DirNode {
    #[must_use]
    pub const fn has_direct_activity(&self) -> bool {
        self.has_direct_files || self.has_direct_error || self.has_direct_unreadable
    }
}

/// Per-root activity accounting strategy under evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    /// Current `crates/ruvek/src/check/sources.rs` behavior: traverse retained
    /// edges for every requested valid root before deduplicating empty diagnostics.
    Baseline,
    /// Candidate 1: evaluate `reachable_has_activity` once per canonical root
    /// using the precomputed `root_labels` map.
    CanonicalOnce,
    /// Candidate 2: evaluate once per canonical root with a scan-local,
    /// iterative, cycle-safe Tarjan SCC memoization over retained directory edges.
    SubtreeMemo,
}

impl Strategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::CanonicalOnce => "canonical-once",
            Self::SubtreeMemo => "subtree-memo",
        }
    }
}

/// Deterministic work counters collected during per-root activity accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountingCounters {
    pub roots_evaluated: usize,
    pub dir_node_visits: usize,
    pub retained_edge_visits: usize,
    pub memo_hits: usize,
}

/// Evaluate which requested roots are empty under the chosen `Strategy`.
/// Returns `(empty_labels, counters)` where each entry is `(canonical_root, display_label)`.
#[must_use]
pub fn evaluate_empty_roots(
    strategy: Strategy,
    requested_canonical_roots: &[(PathBuf, PathBuf)],
    root_labels: &BTreeMap<PathBuf, PathBuf>,
    dir_nodes: &BTreeMap<PathBuf, DirNode>,
) -> (Vec<(PathBuf, PathBuf)>, AccountingCounters) {
    let mut counters = AccountingCounters::default();
    let mut empty = Vec::new();

    match strategy {
        Strategy::Baseline => {
            let mut reported_empty = BTreeSet::new();
            for (canonical, fallback_label) in requested_canonical_roots {
                counters.roots_evaluated += 1;
                if !reachable_has_activity(canonical, dir_nodes, &mut counters)
                    && reported_empty.insert(canonical.as_path())
                {
                    let label = root_labels
                        .get(canonical)
                        .cloned()
                        .unwrap_or_else(|| fallback_label.clone());
                    empty.push((canonical.clone(), label));
                }
            }
        }
        Strategy::CanonicalOnce => {
            for (canonical, label) in root_labels {
                counters.roots_evaluated += 1;
                if !reachable_has_activity(canonical, dir_nodes, &mut counters) {
                    empty.push((canonical.clone(), label.clone()));
                }
            }
        }
        Strategy::SubtreeMemo => {
            let mut memo = SubtreeMemoizer::default();
            for (canonical, label) in root_labels {
                counters.roots_evaluated += 1;
                if !memo.has_activity(canonical, dir_nodes, &mut counters) {
                    empty.push((canonical.clone(), label.clone()));
                }
            }
        }
    }

    (empty, counters)
}

/// Baseline DFS reachability matching `crates/ruvek/src/check/sources.rs`.
pub fn reachable_has_activity(
    start: &Path,
    dir_nodes: &BTreeMap<PathBuf, DirNode>,
    counters: &mut AccountingCounters,
) -> bool {
    let mut stack = vec![start];
    let mut seen = BTreeSet::new();
    while let Some(dir) = stack.pop() {
        if !seen.insert(dir) {
            continue;
        }
        counters.dir_node_visits += 1;
        let Some(node) = dir_nodes.get(dir) else {
            continue;
        };
        if node.has_direct_activity() {
            return true;
        }
        for child in &node.child_dirs {
            counters.retained_edge_visits += 1;
            stack.push(child.as_path());
        }
    }
    false
}

/// Scan-local iterative Tarjan SCC memoizer for cycle-safe subtree activity.
#[derive(Default)]
struct SubtreeMemoizer<'a> {
    memo: BTreeMap<&'a Path, bool>,
}

struct Frame<'a> {
    dir: &'a Path,
    next_child: usize,
    active: bool,
}

impl<'a> SubtreeMemoizer<'a> {
    fn has_activity(
        &mut self,
        start: &'a Path,
        dir_nodes: &'a BTreeMap<PathBuf, DirNode>,
        counters: &mut AccountingCounters,
    ) -> bool {
        if let Some(&cached) = self.memo.get(start) {
            counters.memo_hits += 1;
            return cached;
        }
        let Some(start_node) = dir_nodes.get(start) else {
            self.memo.insert(start, false);
            return false;
        };

        let mut index: BTreeMap<&'a Path, usize> = BTreeMap::new();
        let mut lowlink: BTreeMap<&'a Path, usize> = BTreeMap::new();
        let mut on_stack: BTreeSet<&'a Path> = BTreeSet::new();
        let mut tarjan_stack: Vec<&'a Path> = Vec::new();
        let mut next_index = 0usize;

        let mut call_stack = Vec::new();
        index.insert(start, next_index);
        lowlink.insert(start, next_index);
        next_index += 1;
        on_stack.insert(start);
        tarjan_stack.push(start);
        counters.dir_node_visits += 1;
        call_stack.push(Frame {
            dir: start,
            next_child: 0,
            active: start_node.has_direct_activity(),
        });

        while let Some(frame) = call_stack.last_mut() {
            let children = dir_nodes
                .get(frame.dir)
                .map_or(&[][..], |node| node.child_dirs.as_slice());

            if frame.next_child < children.len() {
                let child = children[frame.next_child].as_path();
                frame.next_child += 1;
                counters.retained_edge_visits += 1;

                if let Some(&cached) = self.memo.get(child) {
                    counters.memo_hits += 1;
                    frame.active |= cached;
                } else if let Some(&child_idx) = index.get(child) {
                    if on_stack.contains(child)
                        && let Some(low) = lowlink.get_mut(frame.dir)
                    {
                        *low = (*low).min(child_idx);
                    }
                } else if let Some(child_node) = dir_nodes.get(child) {
                    index.insert(child, next_index);
                    lowlink.insert(child, next_index);
                    next_index += 1;
                    on_stack.insert(child);
                    tarjan_stack.push(child);
                    counters.dir_node_visits += 1;
                    call_stack.push(Frame {
                        dir: child,
                        next_child: 0,
                        active: child_node.has_direct_activity(),
                    });
                } else {
                    self.memo.insert(child, false);
                }
            } else {
                let finished = call_stack.pop().expect("frame present");
                let finished_low = lowlink[finished.dir];
                let finished_idx = index[finished.dir];

                if let Some(parent) = call_stack.last_mut() {
                    if let Some(parent_low) = lowlink.get_mut(parent.dir) {
                        *parent_low = (*parent_low).min(finished_low);
                    }
                    parent.active |= finished.active;
                }

                if finished_low == finished_idx {
                    let scc_active = finished.active;
                    while let Some(member) = tarjan_stack.pop() {
                        on_stack.remove(member);
                        self.memo.insert(member, scc_active);
                        if member == finished.dir {
                            break;
                        }
                    }
                }
            }
        }

        self.memo.get(start).copied().unwrap_or(false)
    }
}
