use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Fields, Item, Path, Stmt, Type, TypePath};

use crate::justification::justified_lines;
use crate::uses::leaves_of;
use crate::{
    EvalReport, InconclusiveReason, InconclusiveSite, LocatedViolation, Location, Policy, Verdict,
};

const CONSTRUCTOR_METHODS: &[&str] = &[
    "new",
    "from",
    "default",
    "const_new",
    "new_with",
    "const_new_with",
];

#[must_use]
pub fn evaluate(source: &str, policy: &Policy) -> EvalReport {
    let started = Instant::now();
    let justified = justified_lines(source, &policy.tag);
    let file = match syn::parse_file(source) {
        Ok(file) => file,
        Err(err) => {
            return EvalReport {
                verdict: Verdict::ParseError(err.to_string()),
                elapsed_us: started.elapsed().as_micros(),
                visited_units: 0,
            };
        }
    };

    let mut analyzer = CandidateAnalyzer {
        policy,
        justified,
        scopes: vec![ScopeFrame::default()],
        field_justifications: BTreeMap::new(),
        current_impl_owner: None,
        struct_ctx: StructContext::Outside,
        current_field_init: None,
        site: None,
        suppressed_justification_lines: BTreeSet::new(),
        violations: Vec::new(),
        inconclusive: Vec::new(),
        visited_units: 0,
    };
    analyzer.visit_file(&file);

    EvalReport {
        verdict: Verdict::from_parts(analyzer.violations, analyzer.inconclusive),
        elapsed_us: started.elapsed().as_micros(),
        visited_units: analyzer.visited_units,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ScopeKind {
    #[default]
    Module,
    Block,
}

#[derive(Clone, Debug, Default)]
struct ScopeFrame {
    kind: ScopeKind,
    module_path: Vec<String>,
    imports: BTreeMap<String, Vec<String>>,
    globs: Vec<Vec<String>>,
    local_types: BTreeSet<String>,
    tuple_constructors: BTreeSet<String>,
    local_values: BTreeSet<String>,
}

#[derive(Clone, Debug)]
enum ResolvedPath {
    Known(String),
    Local(String),
    GlobAmbiguous(String),
    Unresolved(String),
}

#[derive(Clone, Debug)]
enum StructContext {
    Outside,
    Declaring,
    LocalLiteral(String),
    ExternalLiteral,
}

#[derive(Clone, Debug)]
struct Site {
    line: usize,
    reported_targets: BTreeSet<String>,
}

struct CandidateAnalyzer<'a> {
    policy: &'a Policy,
    justified: BTreeSet<usize>,
    scopes: Vec<ScopeFrame>,
    field_justifications: BTreeMap<(String, String), bool>,
    current_impl_owner: Option<String>,
    struct_ctx: StructContext,
    current_field_init: Option<String>,
    site: Option<Site>,
    suppressed_justification_lines: BTreeSet<usize>,
    violations: Vec<LocatedViolation>,
    inconclusive: Vec<InconclusiveSite>,
    visited_units: usize,
}

impl CandidateAnalyzer<'_> {
    fn current_module_path(&self) -> Vec<String> {
        self.scopes
            .last()
            .map(|frame| frame.module_path.clone())
            .unwrap_or_default()
    }

    fn populate_scope<'ast>(&mut self, items: impl IntoIterator<Item = &'ast Item>) {
        let collected: Vec<&Item> = items
            .into_iter()
            .filter(|item| !is_test_only(item_attrs(item)))
            .collect();

        let mut raw_imports: Vec<(Option<String>, Vec<String>, bool)> = Vec::new();
        {
            let frame = self.scopes.last_mut().expect("root scope always exists");
            for item in &collected {
                match item {
                    Item::Use(node) => {
                        let mut leaves = Vec::new();
                        leaves_of(&node.tree, &[], &mut leaves);
                        let leading = node.leading_colon.is_some();
                        for (alias, target) in leaves {
                            raw_imports.push((alias, target, leading));
                        }
                    }
                    Item::Struct(node) => {
                        let name = node.ident.to_string();
                        frame.local_types.insert(name.clone());
                        if matches!(node.fields, Fields::Unnamed(_)) {
                            frame.tuple_constructors.insert(name);
                        }
                    }
                    Item::Enum(node) => {
                        frame.local_types.insert(node.ident.to_string());
                        for variant in &node.variants {
                            if matches!(variant.fields, Fields::Unnamed(_)) {
                                frame.tuple_constructors.insert(variant.ident.to_string());
                            }
                        }
                    }
                    Item::Union(node) => {
                        frame.local_types.insert(node.ident.to_string());
                    }
                    Item::Type(node) => {
                        frame.local_types.insert(node.ident.to_string());
                    }
                    Item::Fn(node) => {
                        frame.local_values.insert(node.sig.ident.to_string());
                    }
                    Item::Const(node) => {
                        frame.local_values.insert(node.ident.to_string());
                    }
                    Item::Static(node) => {
                        frame.local_values.insert(node.ident.to_string());
                    }
                    _ => {}
                }
            }
        }

        // Insert imports, resolving chained aliases within the same or enclosing scopes.
        for (alias, target, leading) in raw_imports {
            let expanded = if leading {
                target
            } else {
                self.expand_import_target(&target)
            };
            let frame = self.scopes.last_mut().expect("root scope always exists");
            match alias {
                Some(name) => {
                    frame.imports.insert(name, expanded);
                }
                None => {
                    frame.globs.push(expanded);
                }
            }
        }
    }

    fn expand_import_target(&self, target: &[String]) -> Vec<String> {
        let Some(first) = target.first() else {
            return Vec::new();
        };
        if matches!(first.as_str(), "crate" | "self" | "super") {
            return target.to_vec();
        }
        for frame in self.scopes.iter().rev() {
            if let Some(prefix) = frame.imports.get(first) {
                let mut out = prefix.clone();
                out.extend_from_slice(&target[1..]);
                return out;
            }
            if frame.kind == ScopeKind::Module {
                break;
            }
        }
        target.to_vec()
    }

    fn push_scope<'ast>(
        &mut self,
        kind: ScopeKind,
        module_path: Vec<String>,
        items: impl IntoIterator<Item = &'ast Item>,
        f: impl FnOnce(&mut Self),
    ) {
        self.scopes.push(ScopeFrame {
            kind,
            module_path,
            ..ScopeFrame::default()
        });
        self.populate_scope(items);
        f(self);
        self.scopes.pop();
    }

    fn qualify_local(&self, name: &str) -> String {
        let module = self.current_module_path();
        if module.is_empty() {
            format!("crate::{name}")
        } else {
            format!("crate::{}::{name}", module.join("::"))
        }
    }

    fn is_tuple_constructor(&self, name: &str) -> bool {
        for frame in self.scopes.iter().rev() {
            if frame.tuple_constructors.contains(name) {
                return true;
            }
            if frame.imports.contains_key(name) || frame.local_types.contains(name) {
                return false;
            }
            if frame.kind == ScopeKind::Module {
                break;
            }
        }
        false
    }

    fn resolve_segments(&self, segs: &[String], leading_colon: bool) -> ResolvedPath {
        if segs.is_empty() {
            return ResolvedPath::Unresolved(String::new());
        }
        if leading_colon {
            return ResolvedPath::Known(segs.join("::"));
        }

        let first = &segs[0];
        if first == "Self" {
            if let Some(owner) = &self.current_impl_owner {
                if segs.len() == 1 {
                    return ResolvedPath::Local(owner.clone());
                }
                return ResolvedPath::Local(format!("{owner}::{}", segs[1..].join("::")));
            }
            return ResolvedPath::Unresolved(segs.join("::"));
        }

        if matches!(first.as_str(), "crate" | "self" | "super") {
            return ResolvedPath::Local(segs.join("::"));
        }

        let mut saw_glob = false;
        for frame in self.scopes.iter().rev() {
            if saw_glob {
                return ResolvedPath::GlobAmbiguous(segs.join("::"));
            }
            if segs.len() == 1
                && (frame.local_types.contains(first) || frame.local_values.contains(first))
            {
                return ResolvedPath::Local(self.qualify_local(first));
            }
            if frame.local_types.contains(first) && segs.len() > 1 {
                return ResolvedPath::Local(format!(
                    "{}::{}",
                    self.qualify_local(first),
                    segs[1..].join("::")
                ));
            }
            if let Some(prefix) = frame.imports.get(first) {
                let mut full = prefix.clone();
                full.extend_from_slice(&segs[1..]);
                let joined = full.join("::");
                if full
                    .first()
                    .is_some_and(|s| matches!(s.as_str(), "crate" | "self" | "super"))
                {
                    return ResolvedPath::Local(joined);
                }
                return ResolvedPath::Known(joined);
            }
            if !frame.globs.is_empty() {
                saw_glob = true;
            }
            if frame.kind == ScopeKind::Module {
                break;
            }
        }

        if segs.len() >= 2 {
            let joined = segs.join("::");
            if self.policy.is_protected_path(&joined)
                || matches!(
                    joined.as_str(),
                    "parking_lot::const_mutex" | "parking_lot::const_rwlock"
                )
            {
                return ResolvedPath::Known(joined);
            }
            return ResolvedPath::Local(joined);
        }

        if saw_glob {
            ResolvedPath::GlobAmbiguous(first.clone())
        } else {
            ResolvedPath::Unresolved(first.clone())
        }
    }

    fn resolve_path(&self, path: &Path) -> ResolvedPath {
        let segs: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        self.resolve_segments(&segs, path.leading_colon.is_some())
    }

    fn at_site(&mut self, line: usize, f: impl FnOnce(&mut Self)) {
        let outer = self.site.replace(Site {
            line,
            reported_targets: BTreeSet::new(),
        });
        f(self);
        self.site = outer;
    }

    fn is_justified_at(&self, line: usize) -> bool {
        self.site.as_ref().is_some_and(|site| {
            !self.suppressed_justification_lines.contains(&site.line)
                && self.justified.contains(&site.line)
        }) || (!self.suppressed_justification_lines.contains(&line)
            && self.justified.contains(&line))
    }

    fn record_violation(&mut self, target: String, ident: &syn::Ident) {
        let start = ident.span().start();
        if self.is_justified_at(start.line) {
            return;
        }
        if let Some(site) = self.site.as_mut()
            && !site.reported_targets.insert(target.clone())
        {
            return;
        }
        self.violations.push(LocatedViolation {
            target,
            location: Location {
                line: start.line,
                column: start.column + 1,
            },
        });
    }

    fn record_inconclusive(
        &mut self,
        symbol: String,
        reason: InconclusiveReason,
        ident: &syn::Ident,
    ) {
        let start = ident.span().start();
        if self.is_justified_at(start.line) {
            return;
        }
        self.inconclusive.push(InconclusiveSite {
            symbol,
            reason,
            location: Location {
                line: start.line,
                column: start.column + 1,
            },
        });
    }

    fn inspect_type(&mut self, ty: &Type) {
        let mut type_visitor = TypePositionScanner { analyzer: self };
        type_visitor.visit_type(ty);
    }

    fn short_name_is_protected(&self, symbol: &str) -> bool {
        if self.policy.is_protected_path(symbol) {
            return true;
        }
        let short = symbol.rsplit("::").next().unwrap_or(symbol);
        if self.policy.short_names().contains(&short) {
            return true;
        }
        let first = symbol.split("::").next().unwrap_or(symbol);
        // If an enclosing module aliased `symbol` (or its leading segment) to a protected
        // lock, keep unresolved uses in child/inner-glob scopes explicitly Inconclusive.
        for frame in &self.scopes {
            if frame.kind == ScopeKind::Module
                && let Some(target) = frame.imports.get(first)
                && self.policy.is_protected_path(&target.join("::"))
            {
                return true;
            }
        }
        false
    }
}

struct TypePositionScanner<'a, 'b> {
    analyzer: &'a mut CandidateAnalyzer<'b>,
}

impl<'ast> Visit<'ast> for TypePositionScanner<'_, '_> {
    fn visit_type_path(&mut self, node: &'ast TypePath) {
        self.analyzer.visited_units += 1;
        if node.qself.is_none()
            && let Some(last) = node.path.segments.last()
        {
            if last.ident == "PhantomData" {
                return;
            }
            match self.analyzer.resolve_path(&node.path) {
                ResolvedPath::Known(canonical) => {
                    if self.analyzer.policy.is_protected_path(&canonical) {
                        self.analyzer.record_violation(canonical, &last.ident);
                    }
                }
                ResolvedPath::Local(_) => {}
                ResolvedPath::GlobAmbiguous(sym) => {
                    if self.analyzer.short_name_is_protected(&sym) {
                        self.analyzer.record_inconclusive(
                            sym,
                            InconclusiveReason::GlobImportAmbiguity,
                            &last.ident,
                        );
                    }
                }
                ResolvedPath::Unresolved(sym) => {
                    if self.analyzer.short_name_is_protected(&sym) {
                        self.analyzer.record_inconclusive(
                            sym,
                            InconclusiveReason::UnresolvedPath,
                            &last.ident,
                        );
                    }
                }
            }
        }
        visit::visit_type_path(self, node);
    }

    fn visit_type_fn_ptr(&mut self, _: &'ast syn::TypeFnPtr) {}

    fn visit_parenthesized_generic_arguments(
        &mut self,
        _: &'ast syn::ParenthesizedGenericArguments,
    ) {
    }
}

impl<'ast> Visit<'ast> for CandidateAnalyzer<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.populate_scope(&file.items);
        // Pre-pass: record field justifications for top-level structs so impls before struct
        // or structs before impls both know whether a local field is justified.
        self.precollect_struct_fields(&file.items, &[]);
        visit::visit_file(self, file);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = item_attrs(item);
        if is_test_only(attrs) || attrs.iter().any(|attr| attr.path().is_ident("bench")) {
            return;
        }
        self.visited_units += 1;
        let prev_site = self.site.take();
        visit::visit_item(self, item);
        self.site = prev_site;
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if let Some((_, items)) = &node.content {
            let mut next_mod = self.current_module_path();
            next_mod.push(node.ident.to_string());
            self.precollect_struct_fields(items, &next_mod);
            self.push_scope(ScopeKind::Module, next_mod, items, |analyzer| {
                for item in items {
                    analyzer.visit_item(item);
                }
            });
        }
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let items: Vec<&Item> = node
            .stmts
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::Item(item) => Some(item),
                _ => None,
            })
            .collect();
        let mod_path = self.current_module_path();
        let prev_site = self.site.take();
        let suppressed_site = prev_site
            .as_ref()
            .map(|site| site.line)
            .filter(|line| self.suppressed_justification_lines.insert(*line));
        let prev_ctx = std::mem::replace(&mut self.struct_ctx, StructContext::Outside);
        let prev_field = self.current_field_init.take();
        self.push_scope(ScopeKind::Block, mod_path, items, |analyzer| {
            visit::visit_block(analyzer, node);
        });
        self.current_field_init = prev_field;
        self.struct_ctx = prev_ctx;
        if let Some(line) = suppressed_site {
            self.suppressed_justification_lines.remove(&line);
        }
        self.site = prev_site;
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let prev_site = self.site.take();
        let suppressed_site = prev_site
            .as_ref()
            .map(|site| site.line)
            .filter(|line| self.suppressed_justification_lines.insert(*line));
        let closure_line = node.inputs_begin.span.start().line;
        let suppressed_closure = self.suppressed_justification_lines.insert(closure_line);
        let prev_ctx = std::mem::replace(&mut self.struct_ctx, StructContext::Outside);
        let prev_field = self.current_field_init.take();
        visit::visit_expr_closure(self, node);
        self.current_field_init = prev_field;
        self.struct_ctx = prev_ctx;
        if suppressed_closure {
            self.suppressed_justification_lines.remove(&closure_line);
        }
        if let Some(line) = suppressed_site {
            self.suppressed_justification_lines.remove(&line);
        }
        self.site = prev_site;
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        let prev_site = self.site.take();
        let suppressed_site = prev_site
            .as_ref()
            .map(|site| site.line)
            .filter(|line| self.suppressed_justification_lines.insert(*line));
        let async_line = node.async_token.span.start().line;
        let suppressed_async = self.suppressed_justification_lines.insert(async_line);
        let prev_ctx = std::mem::replace(&mut self.struct_ctx, StructContext::Outside);
        let prev_field = self.current_field_init.take();
        visit::visit_expr_async(self, node);
        self.current_field_init = prev_field;
        self.struct_ctx = prev_ctx;
        if suppressed_async {
            self.suppressed_justification_lines.remove(&async_line);
        }
        if let Some(line) = suppressed_site {
            self.suppressed_justification_lines.remove(&line);
        }
        self.site = prev_site;
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let prev_owner = self.current_impl_owner.take();
        if let Type::Path(type_path) = node.self_ty.as_ref()
            && type_path.qself.is_none()
            && let ResolvedPath::Local(local) = self.resolve_path(&type_path.path)
        {
            self.current_impl_owner = Some(local);
        }
        visit::visit_item_impl(self, node);
        self.current_impl_owner = prev_owner;
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        let prev_ctx = std::mem::replace(&mut self.struct_ctx, StructContext::Declaring);
        visit::visit_item_struct(self, node);
        self.struct_ctx = prev_ctx;
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        if is_test_only(&node.attrs) {
            return;
        }
        let line = field_start_line(node);
        self.at_site(line, |analyzer| {
            analyzer.inspect_type(&node.ty);
        });
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        let line =
            first_attr_line(&node.attrs).unwrap_or_else(|| node.static_token.span.start().line);
        self.at_site(line, |analyzer| {
            analyzer.inspect_type(&node.ty);
            analyzer.visit_expr(&node.expr);
        });
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        let line =
            first_attr_line(&node.attrs).unwrap_or_else(|| node.const_token.span.start().line);
        self.at_site(line, |analyzer| {
            analyzer.inspect_type(&node.ty);
            analyzer.visit_expr(&node.expr);
        });
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        let line =
            first_attr_line(&node.attrs).unwrap_or_else(|| node.type_token.span.start().line);
        self.at_site(line, |analyzer| {
            analyzer.inspect_type(&node.ty);
        });
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let line = first_attr_line(&node.attrs).unwrap_or_else(|| node.let_token.span.start().line);
        self.at_site(line, |analyzer| {
            if let syn::Pat::Type(pat_type) = &node.pat {
                analyzer.inspect_type(&pat_type.ty);
            }
            visit::visit_local(analyzer, node);
        });
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        let next_ctx = if node.qself.is_none() {
            match self.resolve_path(&node.path) {
                ResolvedPath::Local(local) => {
                    if self.field_justifications.keys().any(|(s, _)| s == &local) {
                        StructContext::LocalLiteral(local)
                    } else {
                        StructContext::ExternalLiteral
                    }
                }
                ResolvedPath::Known(_)
                | ResolvedPath::GlobAmbiguous(_)
                | ResolvedPath::Unresolved(_) => StructContext::ExternalLiteral,
            }
        } else {
            StructContext::ExternalLiteral
        };
        let prev_ctx = std::mem::replace(&mut self.struct_ctx, next_ctx);
        let prev_field = self.current_field_init.take();
        visit::visit_expr_struct(self, node);
        self.current_field_init = prev_field;
        self.struct_ctx = prev_ctx;
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        let field_name = match &node.member {
            syn::Member::Named(ident) => Some(ident.to_string()),
            syn::Member::Unnamed(_) => None,
        };
        let prev_field = std::mem::replace(&mut self.current_field_init, field_name);
        visit::visit_field_value(self, node);
        self.current_field_init = prev_field;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.visited_units += 1;
        if let Expr::Path(expr_path) = peel_expr(&node.func)
            && expr_path.qself.is_none()
        {
            self.inspect_call_path(&expr_path.path);
        }
        visit::visit_expr_call(self, node);
    }
}

impl CandidateAnalyzer<'_> {
    fn precollect_struct_fields(&mut self, items: &[Item], module_path: &[String]) {
        for item in items {
            if let Item::Struct(node) = item
                && !is_test_only(&node.attrs)
            {
                let struct_name = if module_path.is_empty() {
                    format!("crate::{}", node.ident)
                } else {
                    format!("crate::{}::{}", module_path.join("::"), node.ident)
                };
                for field in &node.fields {
                    if let Some(ident) = &field.ident {
                        let line = field_start_line(field);
                        let is_justified = self.justified.contains(&line);
                        self.field_justifications
                            .insert((struct_name.clone(), ident.to_string()), is_justified);
                    }
                }
            }
        }
    }

    fn inspect_call_path(&mut self, path: &Path) {
        let segs: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        if segs.is_empty() {
            return;
        }

        // Case 1: Single-segment call `Foo(...)`
        if segs.len() == 1 {
            let ident = &path.segments[0].ident;
            let name = &segs[0];
            // A local tuple struct constructor (e.g. `struct Mutex(u8); Mutex(0)`) is clean.
            if self.is_tuple_constructor(name) {
                return;
            }
            if let ResolvedPath::Known(canonical) = self.resolve_path(path)
                && let Some(target) = free_constructor_target(&canonical)
            {
                self.handle_protected_call(target.to_owned(), ident);
            }
            return;
        }

        // Case 2: Multi-segment free constructor (`parking_lot::const_mutex(...)`)
        if let ResolvedPath::Known(canonical) = self.resolve_path(path)
            && let Some(target) = free_constructor_target(&canonical)
        {
            let ident = &path.segments.last().expect("non-empty").ident;
            self.handle_protected_call(target.to_owned(), ident);
            return;
        }

        // Case 3: Associated constructor (`Type::new(...)`, `Alias::default(...)`, etc.)
        let last_name = segs.last().expect("non-empty");
        if !CONSTRUCTOR_METHODS.contains(&last_name.as_str()) {
            return;
        }
        let type_segs = &segs[..segs.len() - 1];
        let type_ident = &path.segments[segs.len() - 2].ident;

        match self.resolve_segments(type_segs, path.leading_colon.is_some()) {
            ResolvedPath::Known(canonical) => {
                if self.policy.is_protected_path(&canonical) {
                    self.handle_protected_call(canonical, type_ident);
                }
            }
            ResolvedPath::Local(_) => {}
            ResolvedPath::GlobAmbiguous(sym) => {
                if self.short_name_is_protected(&sym) {
                    self.record_inconclusive(
                        sym,
                        InconclusiveReason::GlobImportAmbiguity,
                        type_ident,
                    );
                }
            }
            ResolvedPath::Unresolved(sym) => {
                if self.short_name_is_protected(&sym) {
                    self.record_inconclusive(sym, InconclusiveReason::UnresolvedPath, type_ident);
                }
            }
        }
    }

    fn handle_protected_call(&mut self, canonical: String, ident: &syn::Ident) {
        match &self.struct_ctx {
            StructContext::LocalLiteral(owner) => {
                if let Some(field_name) = &self.current_field_init
                    && self
                        .field_justifications
                        .get(&(owner.clone(), field_name.clone()))
                        .copied()
                        .unwrap_or(false)
                {
                    return;
                }
                self.record_violation(canonical, ident);
            }
            StructContext::ExternalLiteral => {
                self.record_inconclusive(
                    canonical,
                    InconclusiveReason::UnresolvedExternalStructField,
                    ident,
                );
            }
            StructContext::Outside | StructContext::Declaring => {
                self.record_violation(canonical, ident);
            }
        }
    }
}

fn first_attr_line(attrs: &[Attribute]) -> Option<usize> {
    attrs.first().map(|attr| attr.pound_token.span.start().line)
}

fn field_start_line(field: &syn::Field) -> usize {
    first_attr_line(&field.attrs)
        .or_else(|| field.ident.as_ref().map(|ident| ident.span().start().line))
        .or_else(|| {
            field
                .colon_token
                .as_ref()
                .map(|colon| colon.span.start().line)
        })
        .unwrap_or(0)
}

fn free_constructor_target(canonical: &str) -> Option<&'static str> {
    match canonical {
        "parking_lot::const_mutex" => Some("parking_lot::Mutex"),
        "parking_lot::const_rwlock" => Some("parking_lot::RwLock"),
        _ => None,
    }
}

fn peel_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Group(group) => expr = &group.expr,
            Expr::Paren(paren) => expr = &paren.expr,
            _ => return expr,
        }
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg")
            && let Ok(meta) = attr.meta.require_list()
            && meta.tokens.to_string().trim() == "test"
        {
            return true;
        }
        false
    })
}
