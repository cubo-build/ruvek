// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek_roots_fixture::accounting::{DirNode, Strategy, evaluate_empty_roots};
use ruvek_roots_fixture::alloc_tracker::TrackingAllocator;
use ruvek_roots_fixture::discovery::{EntryKind, FsOps, RealFs, RunResult, ScopeMode, run_scan};
use ruvek_roots_fixture::report::{ErrorKind, Outcome};

#[global_allocator]
static ALLOC: TrackingAllocator = TrackingAllocator::new();

static MEASURE_LOCK: Mutex<()> = Mutex::new(());

const CLEAN_RS: &str = "pub fn clean() -> usize { 42 }\n";
const BROKEN_RS: &str = "pub fn broken(\n";

struct TempTree(PathBuf);

impl TempTree {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir()
            .canonicalize()
            .expect("canonicalize temp_dir");
        loop {
            let path = temp.join(format!(
                "ruvek-roots-inv-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create temp tree: {error}"),
            }
        }
    }

    fn mkdir(&self, relative: &str) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(&path).expect("create_dir_all");
        path
    }

    fn write(&self, relative: &str, content: &str) -> PathBuf {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create_dir_all parent");
        }
        fs::write(&path, content).expect("write file");
        path
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_wide_tree(label: &str, dir_count: usize, sparse_rust: bool) -> TempTree {
    let tree = TempTree::new(label);
    for idx in 0..dir_count {
        tree.mkdir(&format!("d_{idx:04}"));
    }
    if sparse_rust && dir_count > 0 {
        tree.write("d_0000/lib.rs", CLEAN_RS);
        tree.write(&format!("d_{:04}/leaf.rs", dir_count - 1), CLEAN_RS);
    }
    tree
}

fn build_deep_tree(label: &str, depth: usize, sparse_rust: bool) -> (TempTree, Vec<PathBuf>) {
    let tree = TempTree::new(label);
    let mut chain = Vec::with_capacity(depth + 1);
    chain.push(tree.0.clone());
    let mut current = tree.0.clone();
    for idx in 0..depth {
        current = current.join(format!("d_{idx:04}"));
        fs::create_dir_all(&current).expect("create deep dir");
        chain.push(current.clone());
    }
    if sparse_rust {
        let leaf = current.join("leaf.rs");
        fs::write(leaf, CLEAN_RS).expect("write deep leaf");
    }
    (tree, chain)
}

fn repeated_with_aliases(root: &Path, count: usize) -> Vec<PathBuf> {
    let name = root.file_name().expect("root file name").to_owned();
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let path = match idx % 3 {
            0 => root.to_path_buf(),
            1 => root.join("."),
            _ => root.join("..").join(&name),
        };
        out.push(path);
    }
    out
}

fn render_ruvek_pair(report: &ruvek::check::CheckReport) -> (String, String) {
    let mut text = Vec::new();
    let mut json = Vec::new();
    report.write_text(&mut text).expect("ruvek write_text");
    report.write_json(&mut json).expect("ruvek write_json");
    (
        String::from_utf8(text).expect("ruvek text utf8"),
        String::from_utf8(json).expect("ruvek json utf8"),
    )
}

struct PairedOutcome {
    baseline_fwd: RunResult,
    canonical_fwd: RunResult,
    memo_fwd: RunResult,
    baseline_rev: RunResult,
    canonical_rev: RunResult,
    memo_rev: RunResult,
}

fn run_paired_real_fs(roots: &[PathBuf], verify_against_ruvek: bool) -> PairedOutcome {
    let _guard = MEASURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let reversed: Vec<PathBuf> = roots.iter().rev().cloned().collect();

    let baseline_fwd = run_scan(
        None,
        roots,
        ScopeMode::MultiRoot,
        Strategy::Baseline,
        &mut RealFs,
        Some(&ALLOC),
    );
    let canonical_fwd = run_scan(
        None,
        roots,
        ScopeMode::MultiRoot,
        Strategy::CanonicalOnce,
        &mut RealFs,
        Some(&ALLOC),
    );
    let memo_fwd = run_scan(
        None,
        roots,
        ScopeMode::MultiRoot,
        Strategy::SubtreeMemo,
        &mut RealFs,
        Some(&ALLOC),
    );

    // Reversed input order and reversed strategy order for paired comparison.
    let memo_rev = run_scan(
        None,
        &reversed,
        ScopeMode::MultiRoot,
        Strategy::SubtreeMemo,
        &mut RealFs,
        Some(&ALLOC),
    );
    let canonical_rev = run_scan(
        None,
        &reversed,
        ScopeMode::MultiRoot,
        Strategy::CanonicalOnce,
        &mut RealFs,
        Some(&ALLOC),
    );
    let baseline_rev = run_scan(
        None,
        &reversed,
        ScopeMode::MultiRoot,
        Strategy::Baseline,
        &mut RealFs,
        Some(&ALLOC),
    );

    let expected_files = &baseline_fwd.files;
    let expected_pair = baseline_fwd.report.render_pair();

    for (label, run) in [
        ("canonical_fwd", &canonical_fwd),
        ("memo_fwd", &memo_fwd),
        ("baseline_rev", &baseline_rev),
        ("canonical_rev", &canonical_rev),
        ("memo_rev", &memo_rev),
    ] {
        assert_eq!(run.files, *expected_files, "{label}: files mismatch");
        assert_eq!(
            run.report.render_pair(),
            expected_pair,
            "{label}: text/JSON mismatch"
        );
        assert_eq!(
            run.metrics.physical_dir_visits, baseline_fwd.metrics.physical_dir_visits,
            "{label}: physical dir visits mismatch"
        );
        assert_eq!(
            run.metrics.file_reads, baseline_fwd.metrics.file_reads,
            "{label}: file reads mismatch"
        );
        assert_eq!(
            run.metrics.file_parses, baseline_fwd.metrics.file_parses,
            "{label}: file parses mismatch"
        );
    }

    if verify_against_ruvek {
        let ruvek_fwd = ruvek::check::check_roots(roots);
        let ruvek_rev = ruvek::check::check_roots(&reversed);
        let ruvek_fwd_pair = render_ruvek_pair(&ruvek_fwd);
        let ruvek_rev_pair = render_ruvek_pair(&ruvek_rev);
        assert_eq!(ruvek_fwd_pair, ruvek_rev_pair, "ruvek order invariance");
        assert_eq!(
            expected_pair, ruvek_fwd_pair,
            "fixture text/JSON must match ruvek::check::check_roots"
        );
    }

    PairedOutcome {
        baseline_fwd,
        canonical_fwd,
        memo_fwd,
        baseline_rev,
        canonical_rev,
        memo_rev,
    }
}

#[test]
fn single_root_common_case_matches_ruvek_and_preserves_counts() {
    let empty_wide = build_wide_tree("single-empty-wide", 32, false);
    let empty_res = run_paired_real_fs(std::slice::from_ref(&empty_wide.0), true);
    assert_eq!(empty_res.baseline_fwd.report.outcome(), Outcome::Incomplete);
    assert_eq!(
        empty_res.baseline_fwd.metrics.accounting.dir_node_visits,
        empty_res.canonical_fwd.metrics.accounting.dir_node_visits
    );
    assert_eq!(
        empty_res.baseline_fwd.metrics.accounting.dir_node_visits,
        empty_res.memo_fwd.metrics.accounting.dir_node_visits
    );
    assert_eq!(empty_res.memo_fwd.metrics.accounting.dir_node_visits, 33);
    assert_eq!(
        empty_res.memo_fwd.metrics.accounting.retained_edge_visits,
        32
    );

    let sparse_wide = build_wide_tree("single-sparse-wide", 32, true);
    let sparse_res = run_paired_real_fs(std::slice::from_ref(&sparse_wide.0), true);
    assert_eq!(sparse_res.baseline_fwd.report.outcome(), Outcome::Passed);
    assert_eq!(sparse_res.baseline_fwd.metrics.file_reads, 2);
    assert_eq!(sparse_res.baseline_fwd.metrics.file_parses, 2);
    // Note: Baseline and CanonicalOnce stop early on first active node; SubtreeMemo
    // explores the subtree to memoize it when traversing, so on a single active root
    // SubtreeMemo can visit more nodes than Baseline.
    assert_eq!(
        sparse_res.baseline_fwd.metrics.accounting.dir_node_visits,
        sparse_res.canonical_fwd.metrics.accounting.dir_node_visits
    );
}

#[test]
fn repeated_roots_and_aliases_never_duplicate_reads_or_parses() {
    let tree = build_wide_tree("repeat-alias", 32, true);
    let roots = repeated_with_aliases(&tree.0, 24);
    let res = run_paired_real_fs(&roots, true);

    assert_eq!(res.baseline_fwd.report.outcome(), Outcome::Passed);
    assert_eq!(res.baseline_fwd.metrics.physical_dir_visits, 33);
    assert_eq!(res.baseline_fwd.metrics.file_reads, 2);
    assert_eq!(res.baseline_fwd.metrics.file_parses, 2);
    assert_eq!(res.baseline_fwd.metrics.accounting.roots_evaluated, 24);
    assert_eq!(res.canonical_fwd.metrics.accounting.roots_evaluated, 1);
    assert_eq!(res.memo_fwd.metrics.accounting.roots_evaluated, 1);

    // Compare distinct root against scanning it alone.
    let solo = run_scan(
        None,
        std::slice::from_ref(&tree.0),
        ScopeMode::MultiRoot,
        Strategy::Baseline,
        &mut RealFs,
        None,
    );
    assert_eq!(res.baseline_fwd.files, solo.files);
    assert_eq!(
        res.baseline_fwd.report.render_pair(),
        solo.report.render_pair()
    );
}

#[test]
fn overlapping_and_disjoint_roots_match_solo_root_decisions_in_both_orders() {
    let tree = TempTree::new("overlap-disjoint");
    let alpha = tree.mkdir("alpha");
    tree.mkdir("alpha/empty_sub");
    let alpha_nested = tree.mkdir("alpha/nested");
    tree.write("alpha/nested/lib.rs", CLEAN_RS);
    let beta = tree.mkdir("beta");
    tree.mkdir("beta/empty_a");
    tree.mkdir("beta/empty_b");

    let roots = vec![
        alpha.clone(),
        alpha_nested.clone(),
        beta.clone(),
        beta.join("."),
    ];
    let res = run_paired_real_fs(&roots, true);

    assert_eq!(res.baseline_fwd.report.outcome(), Outcome::Incomplete);
    assert_eq!(res.baseline_fwd.metrics.file_reads, 1);
    assert_eq!(res.baseline_fwd.metrics.file_parses, 1);
    assert_eq!(res.baseline_fwd.report.diagnostics.len(), 1);
    assert_eq!(
        res.baseline_fwd.report.diagnostics[0].error_kind,
        Some(ErrorKind::Empty)
    );
    assert_eq!(res.baseline_fwd.report.diagnostics[0].path, beta);

    // Verify each distinct root against scanning it alone.
    for (distinct, expected_empty) in [(&alpha, false), (&alpha_nested, false), (&beta, true)] {
        let solo = run_scan(
            None,
            std::slice::from_ref(distinct),
            ScopeMode::MultiRoot,
            Strategy::Baseline,
            &mut RealFs,
            None,
        );
        let solo_empty = solo
            .report
            .diagnostics
            .iter()
            .any(|diag| diag.error_kind == Some(ErrorKind::Empty));
        assert_eq!(solo_empty, expected_empty, "solo check for {distinct:?}");
    }
}

#[test]
fn parent_excluding_nested_git_repo_remains_empty_in_both_orders() {
    let tree = TempTree::new("excluded-nested-git");
    let parent = tree.mkdir("parent");
    tree.write("parent/.gitignore", "/sub/\n");
    let sub = tree.mkdir("parent/sub");
    tree.mkdir("parent/sub/.git");
    tree.write("parent/sub/lib.rs", CLEAN_RS);

    let roots = vec![parent.clone(), sub.clone(), parent.join(".")];
    let res = run_paired_real_fs(&roots, true);

    assert_eq!(res.baseline_fwd.report.outcome(), Outcome::Incomplete);
    assert_eq!(res.baseline_fwd.files.len(), 1);
    assert_eq!(res.baseline_fwd.metrics.file_reads, 1);
    assert_eq!(res.baseline_fwd.metrics.file_parses, 1);
    assert_eq!(res.baseline_fwd.report.diagnostics.len(), 1);
    assert_eq!(
        res.baseline_fwd.report.diagnostics[0].error_kind,
        Some(ErrorKind::Empty)
    );
    assert_eq!(res.baseline_fwd.report.diagnostics[0].path, parent);

    // Solo parent check also reports Empty with 0 files.
    let solo_parent = run_scan(
        None,
        std::slice::from_ref(&parent),
        ScopeMode::MultiRoot,
        Strategy::Baseline,
        &mut RealFs,
        None,
    );
    assert!(solo_parent.files.is_empty());
    assert_eq!(solo_parent.report.diagnostics.len(), 1);
    assert_eq!(
        solo_parent.report.diagnostics[0].error_kind,
        Some(ErrorKind::Empty)
    );
}

#[test]
fn injected_listing_failure_non_regular_entry_and_post_failure_recovery() {
    struct DenyReadDir(PathBuf);
    impl FsOps for DenyReadDir {
        fn read_dir(&mut self, path: &Path) -> io::Result<fs::ReadDir> {
            if path == self.0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied listing directory",
                ));
            }
            RealFs.read_dir(path)
        }
    }

    // Negative control 1: injected listing failure.
    let tree = TempTree::new("injected-listing");
    tree.write("top.rs", CLEAN_RS);
    let locked = tree.mkdir("locked_child");
    tree.write("locked_child/lib.rs", CLEAN_RS);
    let denied = locked.canonicalize().expect("canonicalize locked");
    let alias = locked.join("..").join("locked_child");
    let fwd_roots = vec![tree.0.clone(), locked.clone(), alias.clone()];
    let rev_roots: Vec<PathBuf> = fwd_roots.iter().rev().cloned().collect();

    let mut pairs = Vec::new();
    for roots in [&fwd_roots, &rev_roots] {
        for strategy in [
            Strategy::Baseline,
            Strategy::CanonicalOnce,
            Strategy::SubtreeMemo,
        ] {
            let mut fs = DenyReadDir(denied.clone());
            let run = run_scan(None, roots, ScopeMode::MultiRoot, strategy, &mut fs, None);
            assert_eq!(run.report.outcome(), Outcome::Incomplete);
            assert_eq!(run.report.coverage.discovery_errors, 1);
            assert_eq!(run.report.diagnostics.len(), 1);
            assert_eq!(
                run.report.diagnostics[0].error_kind,
                Some(ErrorKind::Discovery)
            );
            assert_eq!(run.report.diagnostics[0].path, locked);
            pairs.push(run.report.render_pair());
        }
    }
    for pair in &pairs[1..] {
        assert_eq!(pair, &pairs[0], "injected failure text/JSON must match");
    }

    // Negative control 2: non-regular .rs entry alongside empty sibling root.
    struct SpecialFileFs(PathBuf);
    impl FsOps for SpecialFileFs {
        fn entry_kind(&mut self, entry: &fs::DirEntry) -> io::Result<EntryKind> {
            if entry.path() == self.0 {
                return Ok(EntryKind::Other);
            }
            RealFs.entry_kind(entry)
        }
    }

    let special_tree = TempTree::new("special-entry");
    let fifo_root = special_tree.mkdir("fifo");
    special_tree.write("fifo/x.rs", "");
    let empty_root = special_tree.mkdir("empty");
    let special_path = fifo_root.canonicalize().expect("canonicalize").join("x.rs");
    let sp_fwd = vec![fifo_root.clone(), empty_root.clone(), empty_root.join(".")];
    let sp_rev: Vec<PathBuf> = sp_fwd.iter().rev().cloned().collect();

    let mut sp_pairs = Vec::new();
    for roots in [&sp_fwd, &sp_rev] {
        for strategy in [
            Strategy::Baseline,
            Strategy::CanonicalOnce,
            Strategy::SubtreeMemo,
        ] {
            let mut fs = SpecialFileFs(special_path.clone());
            let run = run_scan(None, roots, ScopeMode::MultiRoot, strategy, &mut fs, None);
            assert_eq!(run.report.outcome(), Outcome::Incomplete);
            assert_eq!(run.report.coverage.read_errors, 1);
            assert_eq!(run.report.diagnostics.len(), 2);
            assert!(run.report.diagnostics.iter().any(|diag| {
                diag.error_kind == Some(ErrorKind::Read) && diag.path == Path::new("fifo/x.rs")
            }));
            assert!(run.report.diagnostics.iter().any(|diag| {
                diag.error_kind == Some(ErrorKind::Empty) && diag.path == empty_root
            }));
            sp_pairs.push(run.report.render_pair());
        }
    }
    for pair in &sp_pairs[1..] {
        assert_eq!(pair, &sp_pairs[0], "special file text/JSON must match");
    }

    // Negative control 3 + post-failure recovery control: unparseable source then repair.
    let parse_tree = TempTree::new("parse-recovery");
    let broken_path = parse_tree.write("src/lib.rs", BROKEN_RS);
    let broken_res = run_paired_real_fs(std::slice::from_ref(&parse_tree.0), false);
    assert_eq!(
        broken_res.baseline_fwd.report.outcome(),
        Outcome::Incomplete
    );
    assert_eq!(broken_res.baseline_fwd.report.coverage.parse_errors, 1);

    fs::write(&broken_path, CLEAN_RS).expect("repair source");
    let recovered_res = run_paired_real_fs(std::slice::from_ref(&parse_tree.0), true);
    assert_eq!(recovered_res.baseline_fwd.report.outcome(), Outcome::Passed);
    assert_eq!(recovered_res.baseline_fwd.report.coverage.examined, 1);
    assert!(recovered_res.baseline_fwd.report.diagnostics.is_empty());
}

#[test]
fn cycle_safe_subtree_memo_matches_baseline_on_active_and_inactive_cycles() {
    let a = PathBuf::from("/synth/a");
    let b = PathBuf::from("/synth/b");
    let c = PathBuf::from("/synth/c");
    let x = PathBuf::from("/synth/x");
    let y = PathBuf::from("/synth/y");
    let d = PathBuf::from("/synth/d");
    let e = PathBuf::from("/synth/e");
    let f = PathBuf::from("/synth/f");
    let g = PathBuf::from("/synth/g");
    let s = PathBuf::from("/synth/s");

    let mut dir_nodes = BTreeMap::new();
    // Active cycle: a -> b -> a, b -> c (active)
    dir_nodes.insert(
        a.clone(),
        DirNode {
            child_dirs: vec![b.clone()],
            ..DirNode::default()
        },
    );
    dir_nodes.insert(
        b.clone(),
        DirNode {
            child_dirs: vec![a.clone(), c.clone()],
            ..DirNode::default()
        },
    );
    dir_nodes.insert(
        c.clone(),
        DirNode {
            has_direct_files: true,
            ..DirNode::default()
        },
    );
    // Inactive cycle: x -> y -> x
    dir_nodes.insert(
        x.clone(),
        DirNode {
            child_dirs: vec![y.clone()],
            ..DirNode::default()
        },
    );
    dir_nodes.insert(
        y.clone(),
        DirNode {
            child_dirs: vec![x.clone()],
            ..DirNode::default()
        },
    );
    // Inactive diamond: d -> {e, f} -> g
    dir_nodes.insert(
        d.clone(),
        DirNode {
            child_dirs: vec![e.clone(), f.clone()],
            ..DirNode::default()
        },
    );
    dir_nodes.insert(
        e.clone(),
        DirNode {
            child_dirs: vec![g.clone()],
            ..DirNode::default()
        },
    );
    dir_nodes.insert(
        f.clone(),
        DirNode {
            child_dirs: vec![g.clone()],
            ..DirNode::default()
        },
    );
    dir_nodes.insert(g.clone(), DirNode::default());
    // Self-loop: s -> s
    dir_nodes.insert(
        s.clone(),
        DirNode {
            child_dirs: vec![s.clone()],
            ..DirNode::default()
        },
    );

    let all_roots = vec![
        a.clone(),
        b.clone(),
        x.clone(),
        y.clone(),
        d.clone(),
        e.clone(),
        f.clone(),
        s.clone(),
        x.clone(),
    ];
    let requested: Vec<(PathBuf, PathBuf)> = all_roots
        .iter()
        .map(|path| (path.clone(), path.clone()))
        .collect();
    let labels: BTreeMap<PathBuf, PathBuf> = all_roots
        .iter()
        .map(|path| (path.clone(), path.clone()))
        .collect();

    let (mut base_empty, _) =
        evaluate_empty_roots(Strategy::Baseline, &requested, &labels, &dir_nodes);
    let (mut canon_empty, _) =
        evaluate_empty_roots(Strategy::CanonicalOnce, &requested, &labels, &dir_nodes);
    let (mut memo_empty, memo_counters) =
        evaluate_empty_roots(Strategy::SubtreeMemo, &requested, &labels, &dir_nodes);

    base_empty.sort();
    canon_empty.sort();
    memo_empty.sort();

    assert_eq!(base_empty, canon_empty);
    assert_eq!(base_empty, memo_empty);
    let empty_paths: Vec<PathBuf> = memo_empty.into_iter().map(|(canon, _)| canon).collect();
    assert_eq!(empty_paths, vec![d, e, f, s, x, y]);
    // Every node in the 10-node graph is visited at most once by SubtreeMemo.
    assert_eq!(memo_counters.dir_node_visits, dir_nodes.len());
}

#[test]
fn scaling_tree_size_and_repetitions_separately_confirms_complexity_bounds() {
    // Factor A1: vary D (wide empty tree) with fixed R = 32 repetitions.
    for d in [16usize, 64, 128] {
        let tree = build_wide_tree(&format!("scale-wide-d{d}"), d, false);
        let roots = repeated_with_aliases(&tree.0, 32);
        let res = run_paired_real_fs(&roots, false);
        assert_eq!(
            res.baseline_fwd.metrics.accounting.dir_node_visits,
            32 * (d + 1)
        );
        assert_eq!(res.canonical_fwd.metrics.accounting.dir_node_visits, d + 1);
        assert_eq!(res.memo_fwd.metrics.accounting.dir_node_visits, d + 1);
        assert_eq!(
            res.baseline_fwd.metrics.accounting.retained_edge_visits,
            32 * d
        );
        assert_eq!(res.canonical_fwd.metrics.accounting.retained_edge_visits, d);
        assert_eq!(res.memo_fwd.metrics.accounting.retained_edge_visits, d);
    }

    // Factor A2: vary D (deep empty chain) with all D+1 nested distinct roots requested.
    for d in [16usize, 48] {
        let (_tree, chain) = build_deep_tree(&format!("scale-deep-chain-d{d}"), d, false);
        let res = run_paired_real_fs(&chain, false);
        let n = d + 1;
        let expected_quadratic = n * (n + 1) / 2;
        assert_eq!(
            res.baseline_fwd.metrics.accounting.dir_node_visits,
            expected_quadratic
        );
        assert_eq!(
            res.canonical_fwd.metrics.accounting.dir_node_visits,
            expected_quadratic
        );
        assert_eq!(res.memo_fwd.metrics.accounting.dir_node_visits, n);
        assert_eq!(
            res.baseline_fwd.metrics.accounting.retained_edge_visits,
            d * (d + 1) / 2
        );
        assert_eq!(res.memo_fwd.metrics.accounting.retained_edge_visits, d);
    }

    // Factor B: vary R (repetitions + aliases) on fixed wide empty tree D = 64.
    let fixed_wide = build_wide_tree("scale-rep-fixed-d64", 64, false);
    for r in [1usize, 8, 32, 128] {
        let roots = repeated_with_aliases(&fixed_wide.0, r);
        let res = run_paired_real_fs(&roots, false);
        assert_eq!(res.baseline_fwd.metrics.accounting.dir_node_visits, r * 65);
        assert_eq!(res.canonical_fwd.metrics.accounting.dir_node_visits, 65);
        assert_eq!(res.memo_fwd.metrics.accounting.dir_node_visits, 65);
    }
}

#[test]
fn observed_comparison_summary() {
    struct CaseSpec {
        name: String,
        roots: Vec<PathBuf>,
        _keep_alive: TempTree,
    }

    let mut cases = Vec::new();

    // 1. Single-root common cases (empty & sparse Rust)
    let t = build_wide_tree("sum-single-empty-d64", 64, false);
    let r = vec![t.0.clone()];
    cases.push(CaseSpec {
        name: "single-wide-empty(D=64,R=1)".to_owned(),
        roots: r,
        _keep_alive: t,
    });
    let t = build_wide_tree("sum-single-sparse-d64", 64, true);
    let r = vec![t.0.clone()];
    cases.push(CaseSpec {
        name: "single-wide-sparse(D=64,R=1)".to_owned(),
        roots: r,
        _keep_alive: t,
    });

    // 2. Vary tree size D (fixed R=32 repetitions + aliases)
    for d in [16usize, 64, 256] {
        let t = build_wide_tree(&format!("sum-wide-d{d}-r32"), d, false);
        let r = repeated_with_aliases(&t.0, 32);
        cases.push(CaseSpec {
            name: format!("wide-empty(D={d},R=32)"),
            roots: r,
            _keep_alive: t,
        });
    }
    for d in [16usize, 64, 128] {
        let (t, chain) = build_deep_tree(&format!("sum-deep-d{d}-r32"), d, false);
        let r = repeated_with_aliases(&chain[0], 32);
        cases.push(CaseSpec {
            name: format!("deep-empty(D={d},R=32)"),
            roots: r,
            _keep_alive: t,
        });
    }

    // 3. Vary repetitions R (fixed D=64 wide & deep)
    for r_count in [1usize, 8, 32, 128] {
        let t = build_wide_tree(&format!("sum-rep-wide-r{r_count}"), 64, false);
        let r = repeated_with_aliases(&t.0, r_count);
        cases.push(CaseSpec {
            name: format!("wide-rep-empty(D=64,R={r_count})"),
            roots: r,
            _keep_alive: t,
        });
    }
    for r_count in [1usize, 8, 32, 128] {
        let t = build_wide_tree(&format!("sum-rep-sparse-r{r_count}"), 64, true);
        let r = repeated_with_aliases(&t.0, r_count);
        cases.push(CaseSpec {
            name: format!("wide-rep-sparse(D=64,R={r_count})"),
            roots: r,
            _keep_alive: t,
        });
    }

    // 4. Overlapping nested distinct roots (deep chain, empty & sparse)
    for d in [16usize, 64] {
        let (t, chain) = build_deep_tree(&format!("sum-nested-empty-d{d}"), d, false);
        cases.push(CaseSpec {
            name: format!("deep-nested-empty(D={d},K={})", chain.len()),
            roots: chain,
            _keep_alive: t,
        });
    }
    {
        let (t, chain) = build_deep_tree("sum-nested-sparse-d64", 64, true);
        cases.push(CaseSpec {
            name: format!("deep-nested-sparse(D=64,K={})", chain.len()),
            roots: chain,
            _keep_alive: t,
        });
    }

    // 5. Excluded nested git repository
    {
        let t = TempTree::new("sum-excluded-git");
        let parent = t.mkdir("parent");
        t.write("parent/.gitignore", "/sub/\n");
        let sub = t.mkdir("parent/sub");
        t.mkdir("parent/sub/.git");
        t.write("parent/sub/lib.rs", CLEAN_RS);
        let roots = vec![parent.clone(), sub, parent.join(".")];
        cases.push(CaseSpec {
            name: "excluded-nested-git(R=3)".to_owned(),
            roots,
            _keep_alive: t,
        });
    }

    println!(
        "| Case | Order | Strategy | PhysDirs | AcctDirs | Edges | MemoHits | Reads | Parses | Allocs | PeakB | Disc_us | Acct_us | Scan_us | Total_us |"
    );
    println!(
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for case in &cases {
        let res = run_paired_real_fs(&case.roots, false);
        for (order, strategy, run) in [
            ("fwd", Strategy::Baseline, &res.baseline_fwd),
            ("fwd", Strategy::CanonicalOnce, &res.canonical_fwd),
            ("fwd", Strategy::SubtreeMemo, &res.memo_fwd),
            ("rev", Strategy::Baseline, &res.baseline_rev),
            ("rev", Strategy::CanonicalOnce, &res.canonical_rev),
            ("rev", Strategy::SubtreeMemo, &res.memo_rev),
        ] {
            let m = &run.metrics;
            println!(
                "| `{}` | `{order}` | `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                case.name,
                strategy.as_str(),
                m.physical_dir_visits,
                m.accounting.dir_node_visits,
                m.accounting.retained_edge_visits,
                m.accounting.memo_hits,
                m.file_reads,
                m.file_parses,
                m.accounting_alloc.alloc_count,
                m.accounting_alloc.peak_live_bytes,
                m.discovery_us,
                m.accounting_us,
                m.scan_us,
                m.total_us,
            );
        }
    }
}
