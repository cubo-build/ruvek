// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reproducible occurrence-baseline comparison fixture for `cubo-build/ruvek#8`,
//! reconciled directly with `ruvek::check` report schema v1.
//!
//! Kept strictly in test scope so production behavior remains unchanged.

#![cfg(feature = "check")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use proc_macro2::Span;
use ruvek::check::{CheckOutcome, CheckReport, SCHEMA_VERSION, check};
use syn::visit::Visit;
use syn::{
    Attribute, Fields, Item, ItemFn, ItemMod, ItemStruct, Macro, Safety, Signature, Visibility,
};

const RULE_ID: &str = "test-conditional-assertion";
const POLICY_FILE: &str = ".ruvek-policy.toml";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir");
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("ruvek-bf-{prefix}-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("failed to create temp dir: {err}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct GitFixture {
    dir: TempDir,
}

impl GitFixture {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.write(
            "Cargo.toml",
            "[package]\nname = \"fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        repo.write(
            POLICY_FILE,
            "required_rules = [\"test-conditional-assertion\"]\n",
        );
        repo
    }

    fn write(&self, rel: &str, contents: &str) {
        self.write_bytes(rel, contents.as_bytes());
    }

    fn write_bytes(&self, rel: &str, contents: &[u8]) {
        let path = self.dir.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, contents).expect("write fixture file");
    }

    fn remove(&self, rel: &str) {
        fs::remove_file(self.dir.path().join(rel)).expect("remove fixture file");
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
        self.git_stdout(&["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn git_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(self.dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .args([
                "-c",
                "user.name=Ruvek Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.autocrlf=false",
            ])
            .args(args);
        cmd
    }

    fn git(&self, args: &[&str]) {
        let output = self.git_cmd(args).output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn git_stdout(&self, args: &[&str]) -> String {
        let output = self.git_cmd(args).output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8 git output")
    }

    fn resolve_commit(&self, reference: &str) -> Option<String> {
        let peeled = format!("{reference}^{{commit}}");
        let output = self
            .git_cmd(&["rev-parse", "--verify", "--quiet", &peeled])
            .output()
            .expect("run git rev-parse");
        if output.status.success() {
            Some(
                String::from_utf8(output.stdout)
                    .expect("utf-8 commit")
                    .trim()
                    .to_owned(),
            )
        } else {
            None
        }
    }

    fn snapshot_blobs(&self, commit: &str) -> BTreeMap<String, String> {
        let output = self
            .git_cmd(&["ls-tree", "-r", "-z", commit])
            .output()
            .expect("run git ls-tree");
        assert!(output.status.success(), "git ls-tree failed");
        let mut blobs = BTreeMap::new();
        for record in output.stdout.split(|byte| *byte == 0) {
            if record.is_empty() {
                continue;
            }
            let Some(tab) = record.iter().position(|byte| *byte == b'\t') else {
                continue;
            };
            let header = std::str::from_utf8(&record[..tab]).expect("utf-8 header");
            let path = std::str::from_utf8(&record[tab + 1..]).expect("utf-8 path");
            let mut fields = header.split_whitespace();
            let _mode = fields.next();
            let kind = fields.next();
            let oid = fields.next();
            if kind == Some("blob")
                && let Some(oid) = oid
            {
                blobs.insert(path.to_owned(), oid.to_owned());
            }
        }
        blobs
    }

    fn materialize_tree(&self, commit: &str, blobs: &BTreeMap<String, String>) -> TempDir {
        let out = TempDir::new("snap");
        for (rel, oid) in blobs {
            let output = self
                .git_cmd(&["cat-file", "blob", oid])
                .output()
                .expect("run git cat-file");
            assert!(
                output.status.success(),
                "git cat-file failed for {commit}:{rel}"
            );
            let target = out.path().join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create snapshot parent dirs");
            }
            fs::write(target, output.stdout).expect("write snapshot file");
        }
        out
    }

    fn git_renames(&self, base: &str, head: &str) -> BTreeMap<String, String> {
        let output = self
            .git_cmd(&["diff", "--find-renames", "--name-status", "-z", base, head])
            .output()
            .expect("run git diff --find-renames");
        assert!(output.status.success(), "git diff --find-renames failed");
        let tokens: Vec<&str> = output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|slice| !slice.is_empty())
            .map(|slice| std::str::from_utf8(slice).expect("utf-8 diff token"))
            .collect();
        let mut renames = BTreeMap::new();
        let mut index = 0;
        while index < tokens.len() {
            let status = tokens[index];
            index += 1;
            if status.starts_with('R') {
                let old_path = tokens[index];
                let new_path = tokens[index + 1];
                renames.insert(old_path.to_owned(), new_path.to_owned());
                index += 2;
            } else if status.starts_with('C') {
                index += 2;
            } else {
                index += 1;
            }
        }
        renames
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CoverageGap {
    MissingBaseRevision,
    IncompleteScan,
    InvalidBasePolicy(String),
    InvalidHeadPolicy(String),
    AmbiguousCandidateOrigins {
        base_paths: Vec<String>,
        head_path: String,
    },
    UnresolvedOccurrenceContext {
        path: String,
        line: Option<usize>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OccurrenceKey {
    rule: String,
    path: String,
    enclosing_modules: Vec<String>,
    enclosing_items: Vec<String>,
    resolved_context: bool,
    excerpt: String,
    message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OccurrenceRecord {
    key: OccurrenceKey,
    raw_path: String,
    line: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
struct ComparisonDecision {
    schema_version: u32,
    base_revision: Option<String>,
    head_revision: String,
    outcome: CheckOutcome,
    complete: bool,
    existing_debt: usize,
    introduced: usize,
    fixed_count: usize,
    existing_records: Vec<OccurrenceRecord>,
    introduced_records: Vec<OccurrenceRecord>,
    unmatched_base_records: Vec<OccurrenceRecord>,
    weakened_policy_rules: Vec<String>,
    coverage_gaps: Vec<CoverageGap>,
}

fn wire_path(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn parse_policy_rules(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found_key = false;
    let mut rules = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, rhs)) = trimmed.split_once('=') else {
            return Err(format!("invalid policy line: `{trimmed}`"));
        };
        if key.trim() != "required_rules" {
            return Err(format!("unknown policy key: `{}`", key.trim()));
        }
        if found_key {
            return Err("duplicate `required_rules` key".to_owned());
        }
        found_key = true;
        let rhs = rhs.trim();
        let Some(inner) = rhs.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err("`required_rules` must be a bracketed array".to_owned());
        };
        let inner = inner.trim();
        if inner.is_empty() {
            continue;
        }
        for item in inner.split(',') {
            let item = item.trim();
            let Some(rule) = item.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                return Err(format!("invalid rule entry: `{item}`"));
            };
            if rule.is_empty() || rule.contains('"') {
                return Err(format!("invalid rule id: `{item}`"));
            }
            rules.insert(rule.to_owned());
        }
    }
    if !found_key {
        return Err("missing `required_rules` key".to_owned());
    }
    Ok(rules)
}

fn load_policy_rules(path: &Path) -> Result<BTreeSet<String>, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("cannot read policy: {err}"))?;
    parse_policy_rules(&text)
}

fn detect_ambiguous_origins(
    base_blobs: &BTreeMap<String, String>,
    head_blobs: &BTreeMap<String, String>,
    renames: &BTreeMap<String, String>,
) -> Vec<CoverageGap> {
    let mut gaps = Vec::new();
    for (reported_base, head_path) in renames {
        let Some(origin_oid) = base_blobs.get(reported_base) else {
            continue;
        };
        let head_oid = head_blobs.get(head_path);
        let mut candidates: Vec<String> = base_blobs
            .iter()
            .filter(|(base_path, oid)| {
                !head_blobs.contains_key(*base_path)
                    && (*oid == origin_oid || head_oid.is_some_and(|h| *oid == h))
            })
            .map(|(base_path, _)| base_path.clone())
            .collect();
        if candidates.len() > 1 {
            candidates.sort();
            gaps.push(CoverageGap::AmbiguousCandidateOrigins {
                base_paths: candidates,
                head_path: head_path.clone(),
            });
        }
    }
    gaps
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SyntacticContext {
    enclosing_modules: Vec<String>,
    enclosing_items: Vec<String>,
}

enum ParsedSource {
    Parsed {
        prefix: usize,
        len: usize,
        file: syn::File,
    },
    Unresolved,
}

impl ParsedSource {
    fn load(path: &Path) -> Self {
        let Ok(text) = fs::read_to_string(path) else {
            return Self::Unresolved;
        };
        let without_bom = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let bom_len = text.len() - without_bom.len();
        match syn::parse_file(&text) {
            Ok(file) => {
                let prefix = bom_len + file.shebang.as_ref().map_or(0, String::len);
                Self::Parsed {
                    prefix,
                    len: text.len(),
                    file,
                }
            }
            Err(_) => Self::Unresolved,
        }
    }

    fn resolve(&self, raw_bytes: Option<Range<usize>>) -> Option<SyntacticContext> {
        let Self::Parsed { prefix, len, file } = self else {
            return None;
        };
        let raw_bytes = raw_bytes?;
        if raw_bytes.start < *prefix || raw_bytes.end < raw_bytes.start || raw_bytes.end > *len {
            return None;
        }
        let target = (raw_bytes.start - *prefix)..(raw_bytes.end - *prefix);
        let mut enclosing_modules = Vec::new();
        let enclosing_items = resolve_in_items(&file.items, &target, &mut enclosing_modules)?;
        if enclosing_items.is_empty() {
            return None;
        }
        Some(SyntacticContext {
            enclosing_modules,
            enclosing_items,
        })
    }
}

fn unraw_ident(ident: &proc_macro2::Ident) -> String {
    let text = ident.to_string();
    if let Some(stripped) = text.strip_prefix("r#") {
        stripped.to_owned()
    } else {
        text
    }
}

fn earliest_byte(attrs: &[Attribute], vis: Option<&Visibility>, anchors: &[Span]) -> usize {
    let attr = attrs.first().map(|attr| attr.pound_token.span);
    let vis = vis.and_then(|vis| match vis {
        Visibility::Public(token) => Some(token.span),
        Visibility::Restricted(restricted) => Some(restricted.pub_token.span),
        Visibility::Inherited => None,
    });
    attr.into_iter()
        .chain(vis)
        .chain(anchors.iter().copied())
        .map(|span| span.byte_range().start)
        .min()
        .unwrap_or(0)
}

fn fn_signature_spans(sig: &Signature) -> Vec<Span> {
    let constness = sig.constness.as_ref().map(|token| token.span);
    let asyncness = sig.asyncness.as_ref().map(|token| token.span);
    let safety = match &sig.safety {
        Safety::Safe(token) => Some(token.span),
        Safety::Unsafe(token) => Some(token.span),
        Safety::Default => None,
    };
    let abi = sig.abi.as_ref().map(|abi| abi.extern_token.span);
    constness
        .into_iter()
        .chain(asyncness)
        .chain(safety)
        .chain(abi)
        .chain([sig.fn_token.span])
        .collect()
}

fn macro_start(mac: &Macro) -> Span {
    mac.path
        .segments
        .first()
        .map_or(mac.bang_token.span, |segment| segment.ident.span())
}

fn macro_byte_range(attrs: &[Attribute], mac: &Macro, semi: Option<Span>) -> Range<usize> {
    let start = earliest_byte(attrs, None, &[macro_start(mac)]);
    let end = semi
        .unwrap_or_else(|| mac.delimiter.span().close())
        .byte_range()
        .end;
    start..end
}

fn struct_end(item: &ItemStruct) -> Span {
    match (&item.semi_token, &item.fields) {
        (Some(semi), _) => semi.span,
        (None, Fields::Named(fields)) => fields.brace_token.span.close(),
        (None, Fields::Unnamed(fields)) => fields.paren_token.span.close(),
        (None, Fields::Unit) => item.ident.span(),
    }
}

fn item_byte_range(item: &Item) -> Option<Range<usize>> {
    match item {
        Item::Mod(it) => {
            let anchors: Vec<Span> = it
                .unsafety
                .as_ref()
                .map(|token| token.span)
                .into_iter()
                .chain([it.mod_token.span])
                .collect();
            let start = earliest_byte(&it.attrs, Some(&it.vis), &anchors);
            let end = match (&it.content, &it.semi) {
                (Some((brace, _)), _) => brace.span.close(),
                (None, Some(semi)) => semi.span,
                (None, None) => it.ident.span(),
            }
            .byte_range()
            .end;
            Some(start..end)
        }
        Item::Fn(it) => {
            let mut anchors = fn_signature_spans(&it.sig);
            if let Some(defaultness) = &it.modifiers.defaultness {
                anchors.push(defaultness.span);
            }
            let start = earliest_byte(&it.attrs, Some(&it.vis), &anchors);
            let end = it.block.brace_token.span.close().byte_range().end;
            Some(start..end)
        }
        Item::Const(it) => {
            let anchors: Vec<Span> = it
                .modifiers
                .defaultness
                .as_ref()
                .map(|token| token.span)
                .into_iter()
                .chain([it.const_token.span])
                .collect();
            Some(
                earliest_byte(&it.attrs, Some(&it.vis), &anchors)
                    ..it.semi_token.span.byte_range().end,
            )
        }
        Item::Static(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.static_token.span])
                ..it.semi_token.span.byte_range().end,
        ),
        Item::Struct(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.struct_token.span])
                ..struct_end(it).byte_range().end,
        ),
        Item::Enum(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.enum_token.span])
                ..it.brace_token.span.close().byte_range().end,
        ),
        Item::Union(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.union_token.span])
                ..it.fields.brace_token.span.close().byte_range().end,
        ),
        Item::Type(it) => {
            let anchors: Vec<Span> = it
                .modifiers
                .defaultness
                .as_ref()
                .map(|token| token.span)
                .into_iter()
                .chain([it.type_token.span])
                .collect();
            Some(
                earliest_byte(&it.attrs, Some(&it.vis), &anchors)
                    ..it.semi_token.span.byte_range().end,
            )
        }
        Item::Trait(it) => {
            let anchors: Vec<Span> = it
                .unsafety
                .as_ref()
                .map(|token| token.span)
                .into_iter()
                .chain(it.modifiers.auto_token.as_ref().map(|token| token.span))
                .chain([it.trait_token.span])
                .collect();
            Some(
                earliest_byte(&it.attrs, Some(&it.vis), &anchors)
                    ..it.brace_token.span.close().byte_range().end,
            )
        }
        Item::TraitAlias(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.trait_token.span])
                ..it.semi_token.span.byte_range().end,
        ),
        Item::Impl(it) => {
            let anchors: Vec<Span> = it
                .modifiers
                .defaultness
                .as_ref()
                .map(|token| token.span)
                .into_iter()
                .chain(it.unsafety.as_ref().map(|token| token.span))
                .chain([it.impl_token.span])
                .collect();
            Some(
                earliest_byte(&it.attrs, None, &anchors)
                    ..it.brace_token.span.close().byte_range().end,
            )
        }
        Item::Macro(it) => Some(macro_byte_range(
            &it.attrs,
            &it.mac,
            it.semi_token.as_ref().map(|semi| semi.span),
        )),
        Item::ForeignMod(it) => {
            let anchors: Vec<Span> = it
                .unsafety
                .as_ref()
                .map(|token| token.span)
                .into_iter()
                .chain([it.abi.extern_token.span])
                .collect();
            Some(
                earliest_byte(&it.attrs, None, &anchors)
                    ..it.brace_token.span.close().byte_range().end,
            )
        }
        Item::Use(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.use_token.span])
                ..it.semi_token.span.byte_range().end,
        ),
        Item::ExternCrate(it) => Some(
            earliest_byte(&it.attrs, Some(&it.vis), &[it.extern_token.span])
                ..it.semi_token.span.byte_range().end,
        ),
        Item::Verbatim(tokens) => {
            let mut iter = tokens.clone().into_iter();
            let first = iter.next()?;
            let first_range = first.span().byte_range();
            let end = iter
                .last()
                .map_or(first_range.end, |last| last.span().byte_range().end);
            Some(first_range.start..end)
        }
        _ => None,
    }
}

fn ranges_contain(outer: &Range<usize>, inner: &Range<usize>) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn ranges_overlap(left: &Range<usize>, right: &Range<usize>) -> bool {
    left.start < right.end && right.start < left.end
}

struct BlockHazardVisitor<'a> {
    target: &'a Range<usize>,
    uncertain: bool,
}

impl<'ast> Visit<'ast> for BlockHazardVisitor<'_> {
    fn visit_item(&mut self, nested: &'ast Item) {
        if item_byte_range(nested).is_none_or(|range| ranges_overlap(&range, self.target)) {
            self.uncertain = true;
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let range = macro_byte_range(&[], mac, None);
        if ranges_overlap(&range, self.target) {
            self.uncertain = true;
        }
    }
}

fn resolve_in_mod(
    siblings: &[Item],
    item_mod: &ItemMod,
    target: &Range<usize>,
    modules: &mut Vec<String>,
) -> Option<Vec<String>> {
    let (_, child_items) = item_mod.content.as_ref()?;
    let mod_name = unraw_ident(&item_mod.ident);
    let same_name_mods = siblings
        .iter()
        .filter(|it| matches!(it, Item::Mod(other) if unraw_ident(&other.ident) == mod_name))
        .count();
    if same_name_mods != 1 {
        return None;
    }
    modules.push(mod_name);
    resolve_in_items(child_items, target, modules)
}

fn resolve_in_fn(
    siblings: &[Item],
    item_fn: &ItemFn,
    target: &Range<usize>,
) -> Option<Vec<String>> {
    let fn_name = unraw_ident(&item_fn.sig.ident);
    let same_name_fns = siblings
        .iter()
        .filter(|it| matches!(it, Item::Fn(other) if unraw_ident(&other.sig.ident) == fn_name))
        .count();
    if same_name_fns != 1 {
        return None;
    }
    let mut visitor = BlockHazardVisitor {
        target,
        uncertain: false,
    };
    visitor.visit_block(&item_fn.block);
    if visitor.uncertain {
        return None;
    }
    Some(vec![fn_name])
}

fn resolve_in_items(
    items: &[Item],
    target: &Range<usize>,
    modules: &mut Vec<String>,
) -> Option<Vec<String>> {
    let mut containing = Vec::new();
    for item in items {
        let range = item_byte_range(item)?;
        if ranges_contain(&range, target) {
            containing.push(item);
        } else if ranges_overlap(&range, target) {
            return None;
        }
    }
    let [item] = containing.as_slice() else {
        return None;
    };
    match item {
        Item::Mod(item_mod) => resolve_in_mod(items, item_mod, target, modules),
        Item::Fn(item_fn) => resolve_in_fn(items, item_fn, target),
        _ => None,
    }
}

fn report_records(
    tree_root: &Path,
    report: &CheckReport,
    required_rules: &BTreeSet<String>,
    renames: Option<&BTreeMap<String, String>>,
) -> (Vec<OccurrenceRecord>, Vec<CoverageGap>) {
    let mut sources: BTreeMap<String, ParsedSource> = BTreeMap::new();
    let mut records = Vec::new();
    let mut gaps = Vec::new();
    for diag in report.diagnostics() {
        if !diag.is_violation() || !required_rules.contains(diag.rule()) {
            continue;
        }
        let raw_path = wire_path(diag.location().path());
        let mapped_path = renames
            .and_then(|map| map.get(&raw_path))
            .cloned()
            .unwrap_or_else(|| raw_path.clone());
        let line = diag.location().position().map(|(line, _)| line);
        let parsed = sources
            .entry(raw_path.clone())
            .or_insert_with(|| ParsedSource::load(&tree_root.join(diag.location().path())));
        let (enclosing_modules, enclosing_items, resolved_context) =
            if let Some(ctx) = parsed.resolve(diag.location().byte_range()) {
                (ctx.enclosing_modules, ctx.enclosing_items, true)
            } else {
                gaps.push(CoverageGap::UnresolvedOccurrenceContext {
                    path: raw_path.clone(),
                    line,
                });
                (Vec::new(), Vec::new(), false)
            };
        let excerpt = diag
            .excerpt()
            .map_or_else(String::new, |item| item.text().trim().to_owned());
        let key = OccurrenceKey {
            rule: diag.rule().to_owned(),
            path: mapped_path,
            enclosing_modules,
            enclosing_items,
            resolved_context,
            excerpt,
            message: diag.message().to_owned(),
        };
        records.push(OccurrenceRecord {
            key,
            raw_path,
            line,
        });
    }
    (records, gaps)
}

#[derive(Debug, PartialEq, Eq)]
struct HeadScanControl {
    outcome: CheckOutcome,
    violation_count: usize,
}

fn evaluate_head_full_scan_control(repo: &GitFixture, head_ref: &str) -> HeadScanControl {
    let head_commit = repo
        .resolve_commit(head_ref)
        .expect("head revision must resolve");
    let head_blobs = repo.snapshot_blobs(&head_commit);
    let head_tree = repo.materialize_tree(&head_commit, &head_blobs);
    let head_report = check(head_tree.path());
    let violation_count = head_report
        .diagnostics()
        .iter()
        .filter(|diag| diag.is_violation())
        .count();
    HeadScanControl {
        outcome: head_report.outcome(),
        violation_count,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CountControlReport {
    outcome: CheckOutcome,
    base_counts: BTreeMap<(String, String), usize>,
    head_counts: BTreeMap<(String, String), usize>,
}

fn evaluate_count_only_control_details(
    repo: &GitFixture,
    base_ref: &str,
    head_ref: &str,
) -> CountControlReport {
    let head_commit = repo
        .resolve_commit(head_ref)
        .expect("head revision must resolve");
    let Some(base_commit) = repo.resolve_commit(base_ref) else {
        return CountControlReport {
            outcome: CheckOutcome::Incomplete,
            base_counts: BTreeMap::new(),
            head_counts: BTreeMap::new(),
        };
    };
    let base_blobs = repo.snapshot_blobs(&base_commit);
    let head_blobs = repo.snapshot_blobs(&head_commit);
    let base_tree = repo.materialize_tree(&base_commit, &base_blobs);
    let head_tree = repo.materialize_tree(&head_commit, &head_blobs);
    let base_report = check(base_tree.path());
    let head_report = check(head_tree.path());
    if !base_report.is_complete() || !head_report.is_complete() {
        return CountControlReport {
            outcome: CheckOutcome::Incomplete,
            base_counts: BTreeMap::new(),
            head_counts: BTreeMap::new(),
        };
    }
    let Ok(base_rules) = load_policy_rules(&base_tree.path().join(POLICY_FILE)) else {
        return CountControlReport {
            outcome: CheckOutcome::Incomplete,
            base_counts: BTreeMap::new(),
            head_counts: BTreeMap::new(),
        };
    };
    let mut base_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for diag in base_report.diagnostics() {
        if diag.is_violation() && base_rules.contains(diag.rule()) {
            *base_counts
                .entry((diag.rule().to_owned(), wire_path(diag.location().path())))
                .or_insert(0) += 1;
        }
    }
    let mut head_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for diag in head_report.diagnostics() {
        if diag.is_violation() && base_rules.contains(diag.rule()) {
            *head_counts
                .entry((diag.rule().to_owned(), wire_path(diag.location().path())))
                .or_insert(0) += 1;
        }
    }
    let exceeded = head_counts
        .iter()
        .any(|(key, count)| *count > base_counts.get(key).copied().unwrap_or(0));
    let outcome = if exceeded {
        CheckOutcome::Violation
    } else {
        CheckOutcome::Passed
    };
    CountControlReport {
        outcome,
        base_counts,
        head_counts,
    }
}

fn evaluate_count_only_control(repo: &GitFixture, base_ref: &str, head_ref: &str) -> CheckOutcome {
    evaluate_count_only_control_details(repo, base_ref, head_ref).outcome
}

fn evaluate_git_revisions(repo: &GitFixture, base_ref: &str, head_ref: &str) -> ComparisonDecision {
    let head_commit = repo
        .resolve_commit(head_ref)
        .expect("head revision must resolve");
    let head_blobs = repo.snapshot_blobs(&head_commit);
    let head_tree = repo.materialize_tree(&head_commit, &head_blobs);
    let head_report = check(head_tree.path());

    let Some(base_commit) = repo.resolve_commit(base_ref) else {
        let all_rules: BTreeSet<String> = head_report
            .diagnostics()
            .iter()
            .filter(|diag| diag.is_violation())
            .map(|diag| diag.rule().to_owned())
            .collect();
        let (introduced_records, context_gaps) =
            report_records(head_tree.path(), &head_report, &all_rules, None);
        let mut coverage_gaps = vec![CoverageGap::MissingBaseRevision];
        coverage_gaps.extend(context_gaps);
        return ComparisonDecision {
            schema_version: head_report.schema_version(),
            base_revision: None,
            head_revision: head_commit,
            outcome: CheckOutcome::Incomplete,
            complete: false,
            existing_debt: 0,
            introduced: introduced_records.len(),
            fixed_count: 0,
            existing_records: Vec::new(),
            introduced_records,
            unmatched_base_records: Vec::new(),
            weakened_policy_rules: Vec::new(),
            coverage_gaps,
        };
    };

    let base_blobs = repo.snapshot_blobs(&base_commit);
    let base_tree = repo.materialize_tree(&base_commit, &base_blobs);
    let base_report = check(base_tree.path());
    let renames = repo.git_renames(&base_commit, &head_commit);

    let mut coverage_gaps = detect_ambiguous_origins(&base_blobs, &head_blobs, &renames);
    if !base_report.is_complete() || !head_report.is_complete() {
        coverage_gaps.push(CoverageGap::IncompleteScan);
    }

    let base_rules = match load_policy_rules(&base_tree.path().join(POLICY_FILE)) {
        Ok(rules) => rules,
        Err(err) => {
            coverage_gaps.push(CoverageGap::InvalidBasePolicy(err));
            let all_rules: BTreeSet<String> = head_report
                .diagnostics()
                .iter()
                .filter(|diag| diag.is_violation())
                .map(|diag| diag.rule().to_owned())
                .collect();
            let (introduced_records, context_gaps) =
                report_records(head_tree.path(), &head_report, &all_rules, None);
            coverage_gaps.extend(context_gaps);
            return ComparisonDecision {
                schema_version: head_report.schema_version(),
                base_revision: Some(base_commit),
                head_revision: head_commit,
                outcome: CheckOutcome::Incomplete,
                complete: false,
                existing_debt: 0,
                introduced: introduced_records.len(),
                fixed_count: 0,
                existing_records: Vec::new(),
                introduced_records,
                unmatched_base_records: Vec::new(),
                weakened_policy_rules: Vec::new(),
                coverage_gaps,
            };
        }
    };
    let weakened_policy_rules = match load_policy_rules(&head_tree.path().join(POLICY_FILE)) {
        Ok(head_rules) => base_rules.difference(&head_rules).cloned().collect(),
        Err(err) => {
            coverage_gaps.push(CoverageGap::InvalidHeadPolicy(err));
            Vec::new()
        }
    };

    // Always evaluate both snapshots under the protected base policy, preserving
    // full records and both revisions. Any unresolved syntactic context fails
    // closed with Incomplete and never matches another unresolved occurrence.
    let (base_records, base_context_gaps) =
        report_records(base_tree.path(), &base_report, &base_rules, Some(&renames));
    let (head_records, head_context_gaps) =
        report_records(head_tree.path(), &head_report, &base_rules, None);
    coverage_gaps.extend(base_context_gaps);
    coverage_gaps.extend(head_context_gaps);

    let mut base_buckets: BTreeMap<OccurrenceKey, Vec<OccurrenceRecord>> = BTreeMap::new();
    let mut unmatched_base_records = Vec::new();
    for record in base_records {
        if record.key.resolved_context {
            base_buckets
                .entry(record.key.clone())
                .or_default()
                .push(record);
        } else {
            unmatched_base_records.push(record);
        }
    }
    for bucket in base_buckets.values_mut() {
        bucket.reverse();
    }

    let mut existing_records = Vec::new();
    let mut introduced_records = Vec::new();
    for record in head_records {
        if record.key.resolved_context
            && base_buckets
                .get_mut(&record.key)
                .and_then(Vec::pop)
                .is_some()
        {
            existing_records.push(record);
        } else {
            introduced_records.push(record);
        }
    }
    unmatched_base_records.extend(base_buckets.into_values().flat_map(|mut bucket| {
        bucket.reverse();
        bucket
    }));
    unmatched_base_records.sort_by(|a, b| a.key.cmp(&b.key));

    let existing_debt = existing_records.len();
    let introduced = introduced_records.len();
    let fixed_count = unmatched_base_records.len();

    let complete = coverage_gaps.is_empty();
    let outcome = if !complete {
        CheckOutcome::Incomplete
    } else if introduced > 0 || !weakened_policy_rules.is_empty() {
        CheckOutcome::Violation
    } else {
        CheckOutcome::Passed
    };

    ComparisonDecision {
        schema_version: head_report.schema_version(),
        base_revision: Some(base_commit),
        head_revision: head_commit,
        outcome,
        complete,
        existing_debt,
        introduced,
        fixed_count,
        existing_records,
        introduced_records,
        unmatched_base_records,
        weakened_policy_rules,
        coverage_gaps,
    }
}

#[test]
fn unambiguous_rename_control_preserves_existing_debt() {
    let repo = GitFixture::new("rename-control");
    let source = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                  #[test]\nfn alpha() {\n    if ready() { assert!(true); }\n}\n";
    repo.write("src/lib.rs", "mod old_mod;\n");
    repo.write("src/old_mod.rs", source);
    let base = repo.commit("base");

    repo.remove("src/old_mod.rs");
    repo.write("src/lib.rs", "mod new_mod;\n");
    repo.write("src/new_mod.rs", source);
    let head = repo.commit("rename");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    let count_control = evaluate_count_only_control_details(&repo, &base, &head);
    assert_eq!(count_control.outcome, CheckOutcome::Violation);
    assert_eq!(
        count_control
            .base_counts
            .get(&(RULE_ID.to_owned(), "src/old_mod.rs".to_owned())),
        Some(&1)
    );
    assert_eq!(
        count_control
            .head_counts
            .get(&(RULE_ID.to_owned(), "src/new_mod.rs".to_owned())),
        Some(&1)
    );

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.schema_version, SCHEMA_VERSION);
    assert_eq!(decision.outcome, CheckOutcome::Passed);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 1);
    assert_eq!(decision.introduced, 0);
    assert_eq!(decision.fixed_count, 0);
    assert!(decision.coverage_gaps.is_empty());
}

#[test]
fn duplicate_content_origins_reject_arbitrary_git_rename() {
    let repo = GitFixture::new("dup-origin");
    let identical = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                     #[test]\nfn shared() {\n    if ready() { assert!(true); }\n}\n";
    repo.write("src/lib.rs", "mod a;\nmod b;\n");
    repo.write("src/a.rs", identical);
    repo.write("src/b.rs", identical);
    let base = repo.commit("base");

    repo.remove("src/a.rs");
    repo.remove("src/b.rs");
    repo.write("src/lib.rs", "mod merged;\n");
    repo.write("src/merged.rs", identical);
    let head = repo.commit("collapse");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    let count_control = evaluate_count_only_control_details(&repo, &base, &head);
    assert_eq!(count_control.outcome, CheckOutcome::Violation);
    assert_eq!(
        count_control
            .head_counts
            .get(&(RULE_ID.to_owned(), "src/merged.rs".to_owned())),
        Some(&1)
    );

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.schema_version, SCHEMA_VERSION);
    assert_eq!(decision.outcome, CheckOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(
        decision.coverage_gaps,
        vec![CoverageGap::AmbiguousCandidateOrigins {
            base_paths: vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()],
            head_path: "src/merged.rs".to_owned(),
        }]
    );
}

#[test]
fn remove_and_add_flat_count_with_head_policy_edit_still_blocks() {
    let repo = GitFixture::new("flat-swap");
    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[test]\nfn old_case() {\n    if ready() { assert!(true); }\n}\n\
         #[test]\nfn new_case() {\n    assert!(true);\n}\n",
    );
    let base = repo.commit("base");

    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[test]\nfn old_case() {\n    assert!(true);\n}\n\
         #[test]\nfn new_case() {\n    if ready() { assert!(true); }\n}\n",
    );
    repo.write(POLICY_FILE, "required_rules = []\n");
    let head = repo.commit("swap and weaken");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    assert_eq!(
        evaluate_count_only_control(&repo, &base, &head),
        CheckOutcome::Passed
    );

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 0);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 1);
    assert_eq!(decision.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn same_path_multiplicity_two_to_three_executes_controls_and_preserves_existing_debt() {
    let repo = GitFixture::new("same-path-mult");
    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
         mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n",
    );
    let base = repo.commit("base two modules");

    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
         mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
         mod m3 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n",
    );
    let head = repo.commit("head three modules");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 3,
        }
    );
    let count_control = evaluate_count_only_control_details(&repo, &base, &head);
    assert_eq!(count_control.outcome, CheckOutcome::Violation);
    assert_eq!(
        count_control
            .base_counts
            .get(&(RULE_ID.to_owned(), "src/lib.rs".to_owned())),
        Some(&2)
    );
    assert_eq!(
        count_control
            .head_counts
            .get(&(RULE_ID.to_owned(), "src/lib.rs".to_owned())),
        Some(&3)
    );

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 2);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 0);
    assert!(decision.weakened_policy_rules.is_empty());
    assert_eq!(
        decision.introduced_records[0].key.enclosing_modules,
        vec!["m3".to_owned()]
    );
}

#[test]
fn multiplicity_and_moved_duplicate_with_weakened_policy_preserve_debt_and_block() {
    let repo = GitFixture::new("dup-move-weaken");
    let base_mod = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                    mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
                    mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n";
    let head_mod = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                    mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
                    mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
                    mod m3 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n";
    repo.write("src/lib.rs", "mod legacy;\n");
    repo.write("src/legacy.rs", base_mod);
    let base = repo.commit("base");

    repo.remove("src/legacy.rs");
    repo.write("src/lib.rs", "mod modern;\n");
    repo.write("src/modern.rs", head_mod);
    repo.write(POLICY_FILE, "required_rules = []\n");
    let head = repo.commit("rename add weaken");

    // Real HEAD scan via `ruvek::check::check` ignores `.ruvek-policy.toml` and finds 3 violations.
    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 3,
        }
    );
    // Path-keyed count control under base policy sees `0 -> 3` on `src/modern.rs` (no rename map).
    let count_control = evaluate_count_only_control_details(&repo, &base, &head);
    assert_eq!(count_control.outcome, CheckOutcome::Violation);
    assert_eq!(
        count_control
            .base_counts
            .get(&(RULE_ID.to_owned(), "src/legacy.rs".to_owned())),
        Some(&2)
    );
    assert_eq!(
        count_control
            .base_counts
            .get(&(RULE_ID.to_owned(), "src/modern.rs".to_owned())),
        None
    );
    assert_eq!(
        count_control
            .head_counts
            .get(&(RULE_ID.to_owned(), "src/modern.rs".to_owned())),
        Some(&3)
    );

    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt, 2);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 0);
    assert_eq!(decision.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn missing_base_reports_incomplete_and_deletion_records_fixed_debt() {
    let repo = GitFixture::new("missing-and-delete");
    repo.write("src/lib.rs", "mod obsolete;\n");
    repo.write(
        "src/obsolete.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[test]\nfn gone() {\n    if ready() { assert!(true); }\n}\n",
    );
    let base = repo.commit("base");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &base),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    assert_eq!(
        evaluate_count_only_control(&repo, "refs/heads/does-not-exist", &base),
        CheckOutcome::Incomplete
    );
    let missing = evaluate_git_revisions(&repo, "refs/heads/does-not-exist", &base);
    assert_eq!(missing.outcome, CheckOutcome::Incomplete);
    assert!(!missing.complete);
    assert_eq!(
        missing.coverage_gaps,
        vec![CoverageGap::MissingBaseRevision]
    );

    repo.remove("src/obsolete.rs");
    repo.write("src/lib.rs", "fn clean() {}\n");
    let head = repo.commit("delete");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Passed,
            violation_count: 0,
        }
    );
    assert_eq!(
        evaluate_count_only_control(&repo, &base, &head),
        CheckOutcome::Passed
    );
    let deleted = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(deleted.outcome, CheckOutcome::Passed);
    assert!(deleted.complete);
    assert_eq!(deleted.existing_debt, 0);
    assert_eq!(deleted.introduced, 0);
    assert_eq!(deleted.fixed_count, 1);
}

#[test]
fn missing_invalid_or_unreadable_base_policy_reports_incomplete() {
    let source = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                  #[test]\nfn alpha() {\n    if ready() { assert!(true); }\n}\n";

    // Missing protected base policy file.
    let missing_repo = GitFixture::new("missing-policy");
    missing_repo.write("src/lib.rs", source);
    missing_repo.remove(POLICY_FILE);
    let base = missing_repo.commit("base without policy");
    assert_eq!(
        evaluate_head_full_scan_control(&missing_repo, &base),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    assert_eq!(
        evaluate_count_only_control(&missing_repo, &base, &base),
        CheckOutcome::Incomplete
    );
    let missing = evaluate_git_revisions(&missing_repo, &base, &base);
    assert_eq!(missing.outcome, CheckOutcome::Incomplete);
    assert!(!missing.complete);
    assert_eq!(missing.introduced, 1);
    assert!(matches!(
        missing.coverage_gaps.as_slice(),
        [CoverageGap::InvalidBasePolicy(_)]
    ));

    // Malformed protected base policy syntax.
    let invalid_repo = GitFixture::new("invalid-policy");
    invalid_repo.write("src/lib.rs", source);
    invalid_repo.write(POLICY_FILE, "required_rules = [\"unterminated\n");
    let base = invalid_repo.commit("base malformed policy");
    let invalid = evaluate_git_revisions(&invalid_repo, &base, &base);
    assert_eq!(invalid.outcome, CheckOutcome::Incomplete);
    assert!(!invalid.complete);
    assert!(matches!(
        invalid.coverage_gaps.as_slice(),
        [CoverageGap::InvalidBasePolicy(_)]
    ));

    // Unreadable non-UTF-8 protected base policy bytes.
    let unreadable_repo = GitFixture::new("unreadable-policy");
    unreadable_repo.write("src/lib.rs", source);
    unreadable_repo.write_bytes(POLICY_FILE, &[0xff, 0xfe]);
    let base = unreadable_repo.commit("base non-utf8 policy");
    let unreadable = evaluate_git_revisions(&unreadable_repo, &base, &base);
    assert_eq!(unreadable.outcome, CheckOutcome::Incomplete);
    assert!(!unreadable.complete);
    assert!(matches!(
        unreadable.coverage_gaps.as_slice(),
        [CoverageGap::InvalidBasePolicy(_)]
    ));
}

#[test]
fn partial_scan_with_syntax_error_reports_incomplete() {
    let repo = GitFixture::new("partial-scan");
    repo.write("src/lib.rs", "fn clean() {}\n");
    let base = repo.commit("base clean");

    repo.write("src/broken.rs", "fn broken(\n");
    let head = repo.commit("head syntax error");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Incomplete,
            violation_count: 0,
        }
    );
    assert_eq!(
        evaluate_count_only_control(&repo, &base, &head),
        CheckOutcome::Incomplete
    );
    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.outcome, CheckOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(decision.coverage_gaps, vec![CoverageGap::IncompleteScan]);
}

#[test]
fn valid_policy_control_passes_and_head_policy_change_blocks() {
    let repo = GitFixture::new("policy-control");
    let source = "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
                  #[test]\nfn existing_case() {\n    if ready() { assert!(true); }\n}\n";
    repo.write("src/lib.rs", source);
    let base = repo.commit("base");

    // Control: valid unchanged policy and unchanged existing debt passes.
    let control = evaluate_git_revisions(&repo, &base, &base);
    assert_eq!(control.outcome, CheckOutcome::Passed);
    assert!(control.complete);
    assert_eq!(control.existing_debt, 1);
    assert_eq!(control.introduced, 0);
    assert!(control.weakened_policy_rules.is_empty());

    // Head weakens policy on identical code: blocks without erasing existing debt.
    repo.write(POLICY_FILE, "required_rules = []\n");
    let head = repo.commit("head weakens policy");
    let weakened = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(weakened.outcome, CheckOutcome::Violation);
    assert!(weakened.complete);
    assert_eq!(weakened.existing_debt, 1);
    assert_eq!(weakened.introduced, 0);
    assert_eq!(weakened.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn moving_violation_from_m1_to_m2_with_flat_count_and_intact_policy_blocks() {
    let repo = GitFixture::new("m1-to-m2-flat-swap");
    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
         mod m2 {\n    #[test]\n    fn dup() { assert!(true); }\n}\n",
    );
    let base = repo.commit("base m1 violation");

    repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         mod m1 {\n    #[test]\n    fn dup() { assert!(true); }\n}\n\
         mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n",
    );
    let head = repo.commit("head m2 violation");

    assert_eq!(
        evaluate_head_full_scan_control(&repo, &head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    // Control (count-only baseline) on identical inputs falsely passes (1 <= 1).
    assert_eq!(
        evaluate_count_only_control(&repo, &base, &head),
        CheckOutcome::Passed
    );

    // Candidate distinguishes m1::dup from m2::dup, preserves both revisions
    // and full records, and blocks even with intact policy and flat count.
    let decision = evaluate_git_revisions(&repo, &base, &head);
    assert_eq!(decision.base_revision.as_deref(), Some(base.as_str()));
    assert_eq!(decision.head_revision, head);
    assert_eq!(decision.outcome, CheckOutcome::Violation);
    assert!(decision.complete);
    assert!(decision.weakened_policy_rules.is_empty());
    assert_eq!(decision.existing_debt, 0);
    assert_eq!(decision.introduced, 1);
    assert_eq!(decision.fixed_count, 1);
    assert!(decision.existing_records.is_empty());
    assert_eq!(decision.introduced_records.len(), 1);
    assert_eq!(
        decision.introduced_records[0].key.enclosing_modules,
        vec!["m2".to_owned()]
    );
    assert_eq!(
        decision.introduced_records[0].key.enclosing_items,
        vec!["dup".to_owned()]
    );
    assert_eq!(decision.introduced_records[0].raw_path, "src/lib.rs");
    assert_eq!(decision.introduced_records[0].line, Some(9));
    assert_eq!(decision.unmatched_base_records.len(), 1);
    assert_eq!(
        decision.unmatched_base_records[0].key.enclosing_modules,
        vec!["m1".to_owned()]
    );
    assert_eq!(
        decision.unmatched_base_records[0].key.enclosing_items,
        vec!["dup".to_owned()]
    );
    assert_eq!(decision.unmatched_base_records[0].raw_path, "src/lib.rs");
    assert_eq!(decision.unmatched_base_records[0].line, Some(5));
}

#[test]
fn restricted_visibility_and_nested_modules_block_moved_dup_and_uncertain_context_is_incomplete() {
    // 1. Restricted visibility (`pub(crate) mod`) unchanged control vs. flat-count move.
    let restricted_repo = GitFixture::new("pub-crate-m1-to-m2");
    restricted_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         pub(crate) mod m1 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n\
         pub(crate) mod m2 {\n    #[test]\n    fn dup() { assert!(true); }\n}\n",
    );
    let restricted_base = restricted_repo.commit("base pub(crate) m1 violation");

    let unchanged_control =
        evaluate_git_revisions(&restricted_repo, &restricted_base, &restricted_base);
    assert_eq!(unchanged_control.outcome, CheckOutcome::Passed);
    assert!(unchanged_control.complete);
    assert_eq!(unchanged_control.existing_debt, 1);
    assert_eq!(unchanged_control.introduced, 0);
    assert_eq!(
        unchanged_control.existing_records[0].key.enclosing_modules,
        vec!["m1".to_owned()]
    );

    restricted_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         pub(crate) mod m1 {\n    #[test]\n    fn dup() { assert!(true); }\n}\n\
         pub(crate) mod m2 {\n    use super::ready;\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n}\n",
    );
    let restricted_head = restricted_repo.commit("head pub(crate) m2 violation");

    assert_eq!(
        evaluate_head_full_scan_control(&restricted_repo, &restricted_head),
        HeadScanControl {
            outcome: CheckOutcome::Violation,
            violation_count: 1,
        }
    );
    assert_eq!(
        evaluate_count_only_control(&restricted_repo, &restricted_base, &restricted_head),
        CheckOutcome::Passed
    );

    let restricted_decision =
        evaluate_git_revisions(&restricted_repo, &restricted_base, &restricted_head);
    assert_eq!(restricted_decision.outcome, CheckOutcome::Violation);
    assert!(restricted_decision.complete);
    assert_eq!(restricted_decision.existing_debt, 0);
    assert_eq!(restricted_decision.introduced, 1);
    assert_eq!(restricted_decision.fixed_count, 1);
    assert_eq!(
        restricted_decision.introduced_records[0]
            .key
            .enclosing_modules,
        vec!["m2".to_owned()]
    );
    assert_eq!(
        restricted_decision.introduced_records[0]
            .key
            .enclosing_items,
        vec!["dup".to_owned()]
    );
    assert_eq!(
        restricted_decision.unmatched_base_records[0]
            .key
            .enclosing_modules,
        vec!["m1".to_owned()]
    );
    assert_eq!(
        restricted_decision.unmatched_base_records[0]
            .key
            .enclosing_items,
        vec!["dup".to_owned()]
    );

    // 2. Nested modules with restricted visibilities (`pub(crate)`, `pub(super)`, `pub(in ...)`).
    let nested_repo = GitFixture::new("nested-restricted-swap");
    nested_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         pub(crate) mod left {\n    pub(super) mod nested {\n        #[test]\n        fn dup() { if crate::ready() { assert!(true); } }\n    }\n}\n\
         pub(crate) mod right {\n    pub(in crate::right) mod nested {\n        #[test]\n        fn dup() { assert!(true); }\n    }\n}\n",
    );
    let nested_base = nested_repo.commit("base left::nested::dup");

    let nested_unchanged = evaluate_git_revisions(&nested_repo, &nested_base, &nested_base);
    assert_eq!(nested_unchanged.outcome, CheckOutcome::Passed);
    assert!(nested_unchanged.complete);
    assert_eq!(nested_unchanged.existing_debt, 1);

    nested_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         pub(crate) mod left {\n    pub(super) mod nested {\n        #[test]\n        fn dup() { assert!(true); }\n    }\n}\n\
         pub(crate) mod right {\n    pub(in crate::right) mod nested {\n        #[test]\n        fn dup() { if crate::ready() { assert!(true); } }\n    }\n}\n",
    );
    let nested_head = nested_repo.commit("head right::nested::dup");

    assert_eq!(
        evaluate_count_only_control(&nested_repo, &nested_base, &nested_head),
        CheckOutcome::Passed
    );
    let nested_decision = evaluate_git_revisions(&nested_repo, &nested_base, &nested_head);
    assert_eq!(nested_decision.outcome, CheckOutcome::Violation);
    assert!(nested_decision.complete);
    assert_eq!(nested_decision.existing_debt, 0);
    assert_eq!(nested_decision.introduced, 1);
    assert_eq!(nested_decision.fixed_count, 1);
    assert_eq!(
        nested_decision.introduced_records[0].key.enclosing_modules,
        vec!["right".to_owned(), "nested".to_owned()]
    );
    assert_eq!(
        nested_decision.unmatched_base_records[0]
            .key
            .enclosing_modules,
        vec!["left".to_owned(), "nested".to_owned()]
    );

    // 3. Uncertain syntactic contexts (unnamed `const _:` containers and duplicate
    // conditional sibling modules) fail closed with `Incomplete` rather than `Passed`.
    let uncertain_repo = GitFixture::new("uncertain-anon-const");
    uncertain_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         const _: () = {\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n};\n\
         const _: () = {\n    #[test]\n    fn dup() { assert!(true); }\n};\n",
    );
    let uncertain_base = uncertain_repo.commit("base first const block");
    uncertain_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         const _: () = {\n    #[test]\n    fn dup() { assert!(true); }\n};\n\
         const _: () = {\n    #[test]\n    fn dup() { if ready() { assert!(true); } }\n};\n",
    );
    let uncertain_head = uncertain_repo.commit("head second const block");

    assert_eq!(
        evaluate_count_only_control(&uncertain_repo, &uncertain_base, &uncertain_head),
        CheckOutcome::Passed
    );
    let uncertain_decision =
        evaluate_git_revisions(&uncertain_repo, &uncertain_base, &uncertain_head);
    assert_eq!(uncertain_decision.outcome, CheckOutcome::Incomplete);
    assert!(!uncertain_decision.complete);
    assert_eq!(uncertain_decision.existing_debt, 0);
    assert_eq!(uncertain_decision.introduced, 1);
    assert_eq!(
        uncertain_decision.coverage_gaps,
        vec![
            CoverageGap::UnresolvedOccurrenceContext {
                path: "src/lib.rs".to_owned(),
                line: Some(4),
            },
            CoverageGap::UnresolvedOccurrenceContext {
                path: "src/lib.rs".to_owned(),
                line: Some(8),
            },
        ]
    );

    let dup_mod_repo = GitFixture::new("uncertain-dup-cfg-mod");
    dup_mod_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[cfg(unix)]\nmod plat {\n    #[test]\n    fn dup() { if crate::ready() { assert!(true); } }\n}\n\
         #[cfg(windows)]\nmod plat {\n    #[test]\n    fn dup() { assert!(true); }\n}\n",
    );
    let dup_mod_base = dup_mod_repo.commit("base unix mod violation");
    dup_mod_repo.write(
        "src/lib.rs",
        "fn ready() -> bool { std::env::var_os(\"R\").is_some() }\n\
         #[cfg(unix)]\nmod plat {\n    #[test]\n    fn dup() { assert!(true); }\n}\n\
         #[cfg(windows)]\nmod plat {\n    #[test]\n    fn dup() { if crate::ready() { assert!(true); } }\n}\n",
    );
    let dup_mod_head = dup_mod_repo.commit("head windows mod violation");

    let dup_mod_decision = evaluate_git_revisions(&dup_mod_repo, &dup_mod_base, &dup_mod_head);
    assert_eq!(dup_mod_decision.outcome, CheckOutcome::Incomplete);
    assert!(!dup_mod_decision.complete);
    assert_eq!(dup_mod_decision.existing_debt, 0);
    assert_eq!(dup_mod_decision.introduced, 1);
    assert_eq!(
        dup_mod_decision.coverage_gaps,
        vec![
            CoverageGap::UnresolvedOccurrenceContext {
                path: "src/lib.rs".to_owned(),
                line: Some(5),
            },
            CoverageGap::UnresolvedOccurrenceContext {
                path: "src/lib.rs".to_owned(),
                line: Some(10),
            },
        ]
    );
}
