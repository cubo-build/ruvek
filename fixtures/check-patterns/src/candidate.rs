use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use syn::visit::{self, Visit};
use syn::{
    Block, Expr, ExprCall, ExprIf, ExprMatch, ExprMethodCall, FnArg, GenericArgument, Item, Local,
    Pat, Path, PathArguments, Stmt, Type,
};

use crate::uses::{Leaf, leaves_of};
use crate::{EvalOutcome, Verdict};

const KNOWN_STD_LOCKS: &[&str] = &[
    "std::sync::Mutex",
    "std::sync::RwLock",
    "std::sync::MutexGuard",
    "std::sync::RwLockReadGuard",
    "std::sync::RwLockWriteGuard",
];

const KNOWN_LOCK_METHODS: &[&str] = &["lock", "read", "write", "try_lock", "try_read", "try_write"];

#[derive(Clone, Debug, PartialEq, Eq)]
enum LockOrigin {
    KnownStd(String),
    LocalNonLock,
    UnknownExternal(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BindingState {
    NonGuard,
    DirectGuard(LockOrigin),
    OptionGuard(LockOrigin),
    OptionEmpty,
    UnresolvedOwnership(String),
}

impl BindingState {
    fn is_live_known(&self) -> bool {
        matches!(
            self,
            Self::DirectGuard(LockOrigin::KnownStd(_)) | Self::OptionGuard(LockOrigin::KnownStd(_))
        )
    }

    fn unknown_reason(&self) -> Option<String> {
        match self {
            Self::DirectGuard(LockOrigin::UnknownExternal(path))
            | Self::OptionGuard(LockOrigin::UnknownExternal(path)) => {
                Some(format!("unresolved external lock type `{path}`"))
            }
            Self::UnresolvedOwnership(reason) => Some(reason.clone()),
            _ => None,
        }
    }

    fn merge(&mut self, other: &Self) {
        if self.is_live_known() {
            return;
        }
        if other.is_live_known() {
            *self = other.clone();
            return;
        }
        if self.unknown_reason().is_none() && other.unknown_reason().is_some() {
            *self = other.clone();
        }
    }
}

#[derive(Clone, Debug)]
struct Slot {
    name: String,
    state: BindingState,
}

#[derive(Clone, Debug, Default)]
struct ScopeEnv {
    imports: Vec<Leaf>,
    local_structs: BTreeSet<String>,
}

impl ScopeEnv {
    fn collect_items(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Use(use_item) => {
                    leaves_of(&use_item.tree, &[], &mut self.imports);
                }
                Item::Struct(s) => {
                    self.local_structs.insert(s.ident.to_string());
                }
                Item::Enum(e) => {
                    self.local_structs.insert(e.ident.to_string());
                }
                _ => {}
            }
        }
    }

    fn resolve_segments(&self, leading_colon: bool, segments: &[String]) -> String {
        let Some((first, rest)) = segments.split_first() else {
            return String::new();
        };
        if !leading_colon
            && let Some((_, target)) = self
                .imports
                .iter()
                .rev()
                .find(|(alias, _)| alias.as_deref() == Some(first.as_str()))
        {
            let mut resolved = target.clone();
            resolved.extend_from_slice(rest);
            return resolved.join("::");
        }
        segments.join("::")
    }

    fn classify_segments(&self, leading_colon: bool, segments: &[String]) -> LockOrigin {
        let resolved = self.resolve_segments(leading_colon, segments);
        if KNOWN_STD_LOCKS.contains(&resolved.as_str()) {
            return LockOrigin::KnownStd(resolved);
        }
        if segments.len() == 1 && self.local_structs.contains(&segments[0]) {
            return LockOrigin::LocalNonLock;
        }
        if matches!(
            resolved.as_str(),
            "bool"
                | "char"
                | "str"
                | "String"
                | "usize"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "f32"
                | "f64"
                | "Option"
                | "Result"
                | "Vec"
                | "Box"
        ) {
            return LockOrigin::LocalNonLock;
        }
        LockOrigin::UnknownExternal(resolved)
    }

    fn classify_type_path(&self, path: &Path) -> LockOrigin {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        self.classify_segments(path.leading_colon.is_some(), &segments)
    }

    fn is_std_smart_pointer_wrapper(&self, path: &Path) -> bool {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        let resolved = self.resolve_segments(path.leading_colon.is_some(), &segments);
        if matches!(
            resolved.as_str(),
            "std::sync::Arc"
                | "alloc::sync::Arc"
                | "std::rc::Rc"
                | "alloc::rc::Rc"
                | "std::boxed::Box"
                | "alloc::boxed::Box"
        ) {
            return true;
        }
        // `Box` is in the Rust prelude; unwrap it only when not shadowed by a local struct or import.
        resolved == "Box" && !self.local_structs.contains("Box")
    }

    fn classify_type(&self, ty: &Type) -> Option<LockOrigin> {
        match ty {
            Type::Reference(r) => self.classify_type(&r.elem),
            Type::Group(g) => self.classify_type(&g.elem),
            Type::Paren(p) => self.classify_type(&p.elem),
            Type::Path(tp) => {
                let last = tp.path.segments.last()?;
                if self.is_std_smart_pointer_wrapper(&tp.path)
                    && let PathArguments::AngleBracketed(args) = &last.arguments
                    && let Some(GenericArgument::Type(inner)) = args.args.first()
                {
                    return self.classify_type(inner);
                }
                Some(self.classify_type_path(&tp.path))
            }
            _ => None,
        }
    }
}

struct FunctionAnalyzer<'a> {
    env: &'a ScopeEnv,
    asynchronous: bool,
    param_origins: BTreeMap<String, LockOrigin>,
    slots: Vec<Slot>,
    events: Vec<Verdict>,
}

impl<'a> FunctionAnalyzer<'a> {
    fn new(
        env: &'a ScopeEnv,
        asynchronous: bool,
        param_origins: BTreeMap<String, LockOrigin>,
    ) -> Self {
        Self {
            env,
            asynchronous,
            param_origins,
            slots: Vec::new(),
            events: Vec::new(),
        }
    }

    fn find_slot_mut(&mut self, name: &str) -> Option<&mut Slot> {
        self.slots.iter_mut().rev().find(|s| s.name == name)
    }

    fn find_slot(&self, name: &str) -> Option<&Slot> {
        self.slots.iter().rev().find(|s| s.name == name)
    }

    fn classify_receiver(&self, expr: &Expr) -> LockOrigin {
        match expr {
            Expr::Paren(p) => self.classify_receiver(&p.expr),
            Expr::Reference(r) => self.classify_receiver(&r.expr),
            Expr::Unary(u) => self.classify_receiver(&u.expr),
            Expr::Path(p) => {
                if let Some(ident) = p.path.get_ident() {
                    let name = ident.to_string();
                    if let Some(origin) = self.param_origins.get(&name) {
                        return origin.clone();
                    }
                    if let Some(slot) = self.find_slot(&name) {
                        return match &slot.state {
                            BindingState::DirectGuard(o) | BindingState::OptionGuard(o) => {
                                o.clone()
                            }
                            BindingState::NonGuard | BindingState::OptionEmpty => {
                                LockOrigin::LocalNonLock
                            }
                            BindingState::UnresolvedOwnership(r) => {
                                LockOrigin::UnknownExternal(r.clone())
                            }
                        };
                    }
                    return LockOrigin::UnknownExternal(name);
                }
                self.env.classify_type_path(&p.path)
            }
            _ => LockOrigin::UnknownExternal("<expr>".to_owned()),
        }
    }

    fn eval_init(&mut self, expr: &Expr) -> BindingState {
        match expr {
            Expr::Paren(p) => self.eval_init(&p.expr),
            Expr::Try(t) => self.eval_init(&t.expr),
            Expr::Path(p) => {
                if p.path.segments.last().is_some_and(|s| s.ident == "None") {
                    return BindingState::OptionEmpty;
                }
                BindingState::NonGuard
            }
            Expr::Call(call) => self.eval_call(call),
            Expr::MethodCall(mc) => self.eval_method_call(mc),
            _ => BindingState::NonGuard,
        }
    }

    fn eval_call(&mut self, call: &ExprCall) -> BindingState {
        let Expr::Path(func) = call.func.as_ref() else {
            return BindingState::NonGuard;
        };
        let last_seg = func.path.segments.last().map(|s| s.ident.to_string());
        if last_seg.as_deref() == Some("Some") && call.args.len() == 1 {
            let inner = self.eval_init(&call.args[0]);
            return match inner {
                BindingState::DirectGuard(origin) | BindingState::OptionGuard(origin) => {
                    BindingState::OptionGuard(origin)
                }
                BindingState::UnresolvedOwnership(reason) => {
                    BindingState::UnresolvedOwnership(reason)
                }
                BindingState::NonGuard | BindingState::OptionEmpty => BindingState::NonGuard,
            };
        }

        // Single-segment call: distinguish local tuple constructors (e.g., `Lock(1)`, `Mutex(1)`)
        // from imported external callables whose lock semantics cannot be proven syntactically.
        if func.path.segments.len() == 1 {
            if let Some(ident) = func.path.get_ident() {
                let name = ident.to_string();
                if self.env.local_structs.contains(&name) {
                    return BindingState::NonGuard;
                }
                if let Some((_, target)) = self
                    .env
                    .imports
                    .iter()
                    .rev()
                    .find(|(alias, _)| alias.as_deref() == Some(name.as_str()))
                {
                    let resolved = target.join("::");
                    return BindingState::UnresolvedOwnership(format!(
                        "unresolved imported call `{resolved}`"
                    ));
                }
            }
            return BindingState::NonGuard;
        }

        // Associated function call: `Type::method(args...)`, e.g., `Gate::lock(m)` or `Mutex::lock(m)`.
        let segs: Vec<String> = func
            .path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        if segs.len() >= 2 {
            let method = &segs[segs.len() - 1];
            let owner_origin = self
                .env
                .classify_segments(func.path.leading_colon.is_some(), &segs[..segs.len() - 1]);
            if KNOWN_LOCK_METHODS.contains(&method.as_str()) {
                return match owner_origin {
                    LockOrigin::KnownStd(path) => {
                        BindingState::DirectGuard(LockOrigin::KnownStd(path))
                    }
                    LockOrigin::LocalNonLock => BindingState::NonGuard,
                    LockOrigin::UnknownExternal(path) => {
                        BindingState::DirectGuard(LockOrigin::UnknownExternal(path))
                    }
                };
            }
            if let LockOrigin::UnknownExternal(path) = owner_origin {
                return BindingState::UnresolvedOwnership(format!(
                    "unresolved external call `{path}::{method}`"
                ));
            }
        }

        BindingState::NonGuard
    }

    fn eval_method_call(&mut self, mc: &ExprMethodCall) -> BindingState {
        let method = mc.method.to_string();
        if method == "unwrap" || method == "expect" {
            return self.eval_init(&mc.receiver);
        }
        if method == "ok" && mc.args.is_empty() {
            return match self.eval_init(&mc.receiver) {
                BindingState::DirectGuard(origin) => BindingState::OptionGuard(origin),
                other => other,
            };
        }
        if method == "take" && mc.args.is_empty() {
            return self.take_from_option(&mc.receiver);
        }

        let receiver_origin = self.classify_receiver(&mc.receiver);
        if KNOWN_LOCK_METHODS.contains(&method.as_str()) && mc.args.is_empty() {
            return match receiver_origin {
                LockOrigin::KnownStd(path) => BindingState::DirectGuard(LockOrigin::KnownStd(path)),
                LockOrigin::LocalNonLock => BindingState::NonGuard,
                LockOrigin::UnknownExternal(path) => {
                    BindingState::DirectGuard(LockOrigin::UnknownExternal(path))
                }
            };
        }

        if let LockOrigin::UnknownExternal(path) = receiver_origin {
            return BindingState::UnresolvedOwnership(format!(
                "unresolved external method `{method}` on `{path}`"
            ));
        }

        BindingState::NonGuard
    }

    fn take_from_option(&mut self, receiver: &Expr) -> BindingState {
        let Expr::Path(path) = receiver else {
            return BindingState::NonGuard;
        };
        let Some(ident) = path.path.get_ident() else {
            return BindingState::NonGuard;
        };
        let name = ident.to_string();
        if let Some(slot) = self.find_slot_mut(&name) {
            let previous = std::mem::replace(&mut slot.state, BindingState::OptionEmpty);
            return previous;
        }
        BindingState::NonGuard
    }

    fn handle_drop_call(&mut self, call: &ExprCall) {
        let Expr::Path(func) = call.func.as_ref() else {
            return;
        };
        if call.args.len() != 1 || !is_drop_path(&func.path) {
            return;
        }
        match &call.args[0] {
            Expr::Path(arg) => {
                if let Some(ident) = arg.path.get_ident()
                    && let Some(slot) = self.find_slot_mut(&ident.to_string())
                {
                    slot.state = BindingState::NonGuard;
                }
            }
            Expr::MethodCall(mc) if mc.method == "take" && mc.args.is_empty() => {
                let _ = self.take_from_option(&mc.receiver);
            }
            _ => {}
        }
    }

    fn bind_local(&mut self, local: &Local) {
        let pat = match &local.pat {
            Pat::Type(typed) => typed.pat.as_ref(),
            other => other,
        };
        let Pat::Ident(pat_ident) = pat else {
            return;
        };
        let name = pat_ident.ident.to_string();
        let state = match &local.init {
            Some(init) => self.eval_init(&init.expr),
            None => BindingState::NonGuard,
        };
        self.slots.push(Slot { name, state });
    }

    fn record_await(&mut self, await_line: usize) {
        // First priority: any live known std lock guard -> Detected.
        for slot in &self.slots {
            if slot.state.is_live_known() {
                let kind = match &slot.state {
                    BindingState::DirectGuard(LockOrigin::KnownStd(p)) => {
                        format!("direct guard from `{p}` live across `.await`")
                    }
                    BindingState::OptionGuard(LockOrigin::KnownStd(p)) => {
                        format!("`Option`-wrapped guard from `{p}` live across `.await`")
                    }
                    _ => "known guard live across `.await`".to_owned(),
                };
                self.events.push(Verdict::Detected {
                    await_line,
                    binding: slot.name.clone(),
                    reason: kind,
                });
                return;
            }
        }
        // Second priority: any unresolved external lock or ownership -> Inconclusive (fail-closed).
        for slot in &self.slots {
            if let Some(reason) = slot.state.unknown_reason() {
                self.events.push(Verdict::Inconclusive {
                    await_line,
                    binding: Some(slot.name.clone()),
                    reason,
                });
                return;
            }
        }
    }
}

impl<'ast> Visit<'ast> for FunctionAnalyzer<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        let depth = self.slots.len();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        self.visit_expr(&init.expr);
                    }
                    if self.asynchronous {
                        self.bind_local(local);
                    }
                }
                Stmt::Expr(expr, _) => self.visit_expr(expr),
                Stmt::Item(_) | Stmt::Macro(_) => {}
            }
        }
        self.slots.truncate(depth);
    }

    fn visit_expr_if(&mut self, branch: &'ast ExprIf) {
        let before = self.slots.clone();
        let depth = self.slots.len();

        // Handle `if let Some(taken) = holder.take() { ... }`.
        if let Expr::Let(expr_let) = branch.cond.as_ref() {
            let taken_state = self.eval_init(&expr_let.expr);
            // Persist mutation to outer Option (e.g. `holder.take()` emptied `holder`).
            let after_cond = self.slots.clone();
            if let Some(inner_name) = extract_some_pat_ident(&expr_let.pat) {
                let bound_state = match taken_state {
                    BindingState::OptionGuard(origin) => BindingState::DirectGuard(origin),
                    other => other,
                };
                self.slots.push(Slot {
                    name: inner_name,
                    state: bound_state,
                });
            }
            self.visit_block(&branch.then_branch);
            self.slots.truncate(depth);
            let then_slots = std::mem::replace(&mut self.slots, after_cond);
            if let Some((_, else_expr)) = &branch.else_branch {
                self.visit_expr(else_expr);
            }
            merge_slots(&mut self.slots, &then_slots);
            return;
        }

        self.visit_expr(&branch.cond);
        self.visit_block(&branch.then_branch);
        let then_slots = std::mem::replace(&mut self.slots, before);
        if let Some((_, else_expr)) = &branch.else_branch {
            self.visit_expr(else_expr);
        }
        merge_slots(&mut self.slots, &then_slots);
    }

    fn visit_expr_match(&mut self, expr: &'ast ExprMatch) {
        self.visit_expr(&expr.expr);
        let mut arms = expr.arms.iter();
        let Some(first) = arms.next() else {
            return;
        };
        let before = self.slots.clone();
        self.visit_arm(first);
        for arm in arms {
            let merged = std::mem::replace(&mut self.slots, before.clone());
            self.visit_arm(arm);
            merge_slots(&mut self.slots, &merged);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Async(async_block) => {
                let mut child = FunctionAnalyzer::new(self.env, true, self.param_origins.clone());
                child.visit_block(&async_block.block);
                self.events.extend(child.events);
                return;
            }
            Expr::If(branch) => {
                self.visit_expr_if(branch);
                return;
            }
            Expr::Match(m) => {
                self.visit_expr_match(m);
                return;
            }
            _ => {}
        }

        visit::visit_expr(self, expr);
        if !self.asynchronous {
            return;
        }

        match expr {
            Expr::Call(call) => self.handle_drop_call(call),
            Expr::Await(await_expr) => {
                let line = await_expr.await_token.span.start().line;
                self.record_await(line);
            }
            _ => {}
        }
    }
}

fn merge_slots(target: &mut [Slot], other: &[Slot]) {
    for (left, right) in target.iter_mut().zip(other.iter()) {
        if left.name == right.name {
            left.state.merge(&right.state);
        }
    }
}

fn extract_some_pat_ident(pat: &Pat) -> Option<String> {
    if let Pat::TupleStruct(ts) = pat
        && ts.path.segments.last().is_some_and(|s| s.ident == "Some")
        && let Some(Pat::Ident(ident)) = ts.elems.first()
    {
        return Some(ident.ident.to_string());
    }
    None
}

fn is_drop_path(path: &Path) -> bool {
    let mut parts = path.segments.iter().rev();
    parts.next().is_some_and(|p| p.ident == "drop") && parts.next().is_none_or(|p| p.ident == "mem")
}

/// Evaluates Rust source using the fail-closed syntax binding-lifetime candidate.
pub fn evaluate(source: &str) -> EvalOutcome {
    let start = Instant::now();
    let parsed = match syn::parse_file(source) {
        Ok(file) => file,
        Err(err) => {
            return EvalOutcome {
                verdict: Verdict::Inconclusive {
                    await_line: 0,
                    binding: None,
                    reason: format!("parse error: {err}"),
                },
                findings_count: 0,
                elapsed_micros: start.elapsed().as_micros(),
            };
        }
    };

    let mut env = ScopeEnv::default();
    env.collect_items(&parsed.items);

    let mut events = Vec::new();
    for item in &parsed.items {
        if let Item::Fn(function) = item {
            let mut param_origins = BTreeMap::new();
            for input in &function.sig.inputs {
                if let FnArg::Typed(pat_type) = input
                    && let Pat::Ident(ident) = pat_type.pat.as_ref()
                    && let Some(origin) = env.classify_type(&pat_type.ty)
                {
                    param_origins.insert(ident.ident.to_string(), origin);
                }
            }
            let mut analyzer =
                FunctionAnalyzer::new(&env, function.sig.asyncness.is_some(), param_origins);
            analyzer.visit_block(&function.block);
            events.extend(analyzer.events);
        }
    }

    let elapsed_micros = start.elapsed().as_micros();
    let findings_count = events.len();

    // Prioritize Detected over Inconclusive over Clean.
    let verdict = if let Some(detected) = events
        .iter()
        .find(|e| matches!(e, Verdict::Detected { .. }))
    {
        detected.clone()
    } else if let Some(inconclusive) = events
        .iter()
        .find(|e| matches!(e, Verdict::Inconclusive { .. }))
    {
        inconclusive.clone()
    } else {
        Verdict::Clean
    };

    EvalOutcome {
        verdict,
        findings_count,
        elapsed_micros,
    }
}
