// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Single-pass syntax extraction of Rust symbols, signatures, locations, dependencies,
//! conditional-compilation state, and generated-declaration coverage gaps.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use syn::{Attribute, Fields, ImplItem, Item, TraitItem, Type, Visibility};

use super::cfg::{
    AttrOutcome, CfgState, evaluate_attrs, is_builtin_attribute, is_builtin_derive, path_to_string,
};
use super::provenance::ResolvedFeatureConfig;
use super::uses;

/// Supported declaration kinds indexed by `project::symbols`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SymbolKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    TypeAlias,
    Const,
    Static,
    Module,
    Macro,
}

impl SymbolKind {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Function => "fn",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::TypeAlias => "type",
            Self::Const => "const",
            Self::Static => "static",
            Self::Module => "mod",
            Self::Macro => "macro",
        }
    }
}

/// Visibility of an indexed Rust declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SymbolVisibility {
    Public,
    Restricted,
    Private,
}

impl SymbolVisibility {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "pub",
            Self::Restricted => "pub(restricted)",
            Self::Private => "private",
        }
    }
}

/// Source location of an indexed symbol or coverage gap.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SymbolLocation {
    path: PathBuf,
    line: usize,
    column: usize,
    byte_start: usize,
    byte_end: usize,
}

impl SymbolLocation {
    pub(super) fn new(path: PathBuf, line: usize, column: usize, byte_range: Range<usize>) -> Self {
        Self {
            path,
            line,
            column,
            byte_start: byte_range.start,
            byte_end: byte_range.end,
        }
    }

    /// Relative path to the source file within the indexed root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// One-based line number.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// One-based Unicode scalar column number.
    #[must_use]
    pub fn column(&self) -> usize {
        self.column
    }

    /// Zero-based, end-exclusive UTF-8 byte range in the source file.
    #[must_use]
    pub fn byte_range(&self) -> Range<usize> {
        self.byte_start..self.byte_end
    }
}

/// One source-extracted Rust symbol declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolRecord {
    qualified_name: String,
    name: String,
    module_path: String,
    kind: SymbolKind,
    visibility: SymbolVisibility,
    signature: String,
    location: SymbolLocation,
    dependencies: BTreeSet<String>,
    cfg_state: CfgState,
    cfg_predicates: Vec<String>,
}

impl SymbolRecord {
    /// Fully qualified symbol path (for example `demo::alpha::compute`).
    #[must_use]
    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    /// Bare declaration identifier (for example `compute`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Enclosing module path (for example `demo::alpha`).
    #[must_use]
    pub fn module_path(&self) -> &str {
        &self.module_path
    }

    /// Declaration kind.
    #[must_use]
    pub fn kind(&self) -> SymbolKind {
        self.kind
    }

    /// Declared visibility.
    #[must_use]
    pub fn visibility(&self) -> SymbolVisibility {
        self.visibility
    }

    /// Normalized single-line Rust signature extracted from source syntax.
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Source file path, line, column, and UTF-8 byte range.
    #[must_use]
    pub fn location(&self) -> &SymbolLocation {
        &self.location
    }

    /// Known module/crate dependencies imported in the symbol's enclosing scope.
    #[must_use]
    pub fn dependencies(&self) -> &BTreeSet<String> {
        &self.dependencies
    }

    /// Conditional compilation state under the snapshot's feature configuration.
    #[must_use]
    pub fn cfg_state(&self) -> CfgState {
        self.cfg_state
    }

    /// Raw `#[cfg(...)]` predicates attached to this symbol or its enclosing modules.
    #[must_use]
    pub fn cfg_predicates(&self) -> &[String] {
        &self.cfg_predicates
    }
}

/// Category of an indexing gap that prevents certifying complete symbol coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CoverageGapKind {
    Discovery,
    Read,
    Parse,
    GeneratedDeclarations,
    UnresolvedCfg,
    StaleSnapshot,
}

impl CoverageGapKind {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Read => "read",
            Self::Parse => "parse",
            Self::GeneratedDeclarations => "generated_declarations",
            Self::UnresolvedCfg => "unresolved_cfg",
            Self::StaleSnapshot => "stale_snapshot",
        }
    }
}

/// A single coverage gap recorded while indexing or verifying a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoverageGap {
    path: PathBuf,
    kind: CoverageGapKind,
    line: Option<usize>,
    message: String,
}

impl CoverageGap {
    pub(super) fn new(
        path: PathBuf,
        kind: CoverageGapKind,
        line: Option<usize>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path,
            kind,
            line,
            message: message.into(),
        }
    }

    /// Affected relative path (or `.` for workspace-level gaps).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Structured category of the gap.
    #[must_use]
    pub fn kind(&self) -> CoverageGapKind {
        self.kind
    }

    /// Optional one-based line number where the gap was detected.
    #[must_use]
    pub fn line(&self) -> Option<usize> {
        self.line
    }

    /// Human-readable explanation of the unavailable coverage.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

pub(super) struct OutOfLineMod {
    pub(super) name: String,
    pub(super) logical_module_path: String,
    pub(super) path_attr: Option<String>,
    pub(super) cfg_state: CfgState,
    pub(super) cfg_predicates: Vec<String>,
    pub(super) inline_parents: Vec<String>,
    pub(super) line: usize,
}

pub(super) struct FileExtraction {
    pub(super) symbols: Vec<SymbolRecord>,
    pub(super) gaps: Vec<CoverageGap>,
    pub(super) out_of_line_mods: Vec<OutOfLineMod>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal single-pass file extraction entry point"
)]
pub(super) fn extract_file(
    display_path: &Path,
    module_root: &str,
    text: &str,
    parsed: &syn::File,
    feature_config: &ResolvedFeatureConfig<'_>,
    package_deps: &BTreeSet<String>,
    parent_cfg: CfgState,
    parent_predicates: &[String],
) -> FileExtraction {
    let without_bom = text.strip_prefix('\u{feff}').unwrap_or(text);
    let bom_len = text.len() - without_bom.len();
    let shebang_len = parsed.shebang.as_ref().map_or(0, String::len);
    let prefix = bom_len + shebang_len;
    let lines = LineStarts::new(text);

    let file_attr = evaluate_attrs(&parsed.attrs, feature_config);
    let file_cfg = parent_cfg.combine(file_attr.state);
    let mut file_predicates = parent_predicates.to_vec();
    file_predicates.extend(file_attr.predicates);

    let mut out = FileExtraction {
        symbols: Vec::new(),
        gaps: Vec::new(),
        out_of_line_mods: Vec::new(),
    };

    if file_attr.state == CfgState::Unknown && parent_cfg != CfgState::Inactive {
        out.gaps.push(CoverageGap::new(
            display_path.to_path_buf(),
            CoverageGapKind::UnresolvedCfg,
            Some(1),
            format!(
                "file-level cfg predicate cannot be decided from feature config: {}",
                file_predicates.join(", ")
            ),
        ));
    }
    if file_cfg != CfgState::Inactive {
        for (span, msg) in file_attr.cfg_attr_generated_gaps {
            let line = span.map(|s| {
                let raw = s.byte_range();
                let start = prefix.saturating_add(raw.start).min(text.len());
                lines.line_column(text, start).0
            });
            out.gaps.push(CoverageGap::new(
                display_path.to_path_buf(),
                CoverageGapKind::GeneratedDeclarations,
                line,
                msg,
            ));
        }
        for (span, msg) in file_attr.cfg_attr_unresolved_gaps {
            let line = span.map(|s| {
                let raw = s.byte_range();
                let start = prefix.saturating_add(raw.start).min(text.len());
                lines.line_column(text, start).0
            });
            out.gaps.push(CoverageGap::new(
                display_path.to_path_buf(),
                CoverageGapKind::UnresolvedCfg,
                line,
                msg,
            ));
        }
    }

    let mut ctx = ExtractContext {
        display_path,
        text,
        prefix,
        lines: &lines,
        feature_config,
        package_deps,
        out: &mut out,
    };
    ctx.visit_items(
        &parsed.items,
        module_root,
        file_cfg,
        &file_predicates,
        &BTreeSet::new(),
        &[],
    );
    out
}

struct ExtractContext<'a> {
    display_path: &'a Path,
    text: &'a str,
    prefix: usize,
    lines: &'a LineStarts,
    feature_config: &'a ResolvedFeatureConfig<'a>,
    package_deps: &'a BTreeSet<String>,
    out: &'a mut FileExtraction,
}

impl<'a> ExtractContext<'a> {
    fn visit_items(
        &mut self,
        items: &[Item],
        module_path: &str,
        inherited_cfg: CfgState,
        inherited_predicates: &[String],
        inherited_deps: &BTreeSet<String>,
        inline_parents: &[String],
    ) {
        let mut scope_deps = inherited_deps.clone();
        for item in items {
            if let Item::Use(use_item) = item {
                let use_attr = evaluate_attrs(&use_item.attrs, self.feature_config);
                if inherited_cfg.combine(use_attr.state) != CfgState::Inactive {
                    let mut leaves = Vec::new();
                    uses::leaves_of(&use_item.tree, &[], &mut leaves);
                    for (_, segments) in leaves {
                        if !segments.is_empty() {
                            scope_deps.insert(segments.join("::"));
                        }
                    }
                }
            }
        }
        scope_deps.extend(self.package_deps.iter().cloned());

        for item in items {
            self.visit_item(
                item,
                module_path,
                inherited_cfg,
                inherited_predicates,
                &scope_deps,
                inline_parents,
            );
        }
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "syn::Item is #[non_exhaustive]"
    )]
    fn visit_item(
        &mut self,
        item: &Item,
        module_path: &str,
        inherited_cfg: CfgState,
        inherited_predicates: &[String],
        scope_deps: &BTreeSet<String>,
        inline_parents: &[String],
    ) {
        match item {
            Item::Fn(item_fn) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_fn.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_fn.attrs, cfg_state);
                let name = item_fn.sig.ident.to_string();
                let start = vis_start(&item_fn.vis)
                    .or_else(|| fn_sig_start(&item_fn.sig))
                    .unwrap_or_else(|| item_fn.sig.ident.span().byte_range().start);
                let end = item_fn.block.brace_token.span.open().byte_range().start;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_fn.sig.ident.span());
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Function,
                    visibility_of(&item_fn.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates,
                );
            }
            Item::Struct(item_struct) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_struct.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_struct.attrs, cfg_state);
                let name = item_struct.ident.to_string();
                let start = vis_start(&item_struct.vis)
                    .unwrap_or_else(|| item_struct.struct_token.span.byte_range().start);
                let end = match &item_struct.fields {
                    Fields::Named(fields) => fields.brace_token.span.open().byte_range().start,
                    Fields::Unnamed(fields) => fields.paren_token.span.close().byte_range().end,
                    Fields::Unit => item_struct.ident.span().byte_range().end,
                };
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_struct.ident.span());
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Struct,
                    visibility_of(&item_struct.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates,
                );
            }
            Item::Enum(item_enum) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_enum.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_enum.attrs, cfg_state);
                let name = item_enum.ident.to_string();
                let start = vis_start(&item_enum.vis)
                    .unwrap_or_else(|| item_enum.enum_token.span.byte_range().start);
                let end = item_enum.brace_token.span.open().byte_range().start;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_enum.ident.span());
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Enum,
                    visibility_of(&item_enum.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates,
                );
            }
            Item::Trait(item_trait) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_trait.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_trait.attrs, cfg_state);
                let name = item_trait.ident.to_string();
                let start = vis_start(&item_trait.vis)
                    .or_else(|| {
                        item_trait
                            .unsafety
                            .as_ref()
                            .map(|t| t.span.byte_range().start)
                    })
                    .or_else(|| {
                        item_trait
                            .modifiers
                            .auto_token
                            .as_ref()
                            .map(|t| t.span.byte_range().start)
                    })
                    .unwrap_or_else(|| item_trait.trait_token.span.byte_range().start);
                let end = item_trait.brace_token.span.open().byte_range().start;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_trait.ident.span());
                let trait_qualified = join_qualified(module_path, &name);
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Trait,
                    visibility_of(&item_trait.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates.clone(),
                );
                for member in &item_trait.items {
                    match member {
                        TraitItem::Fn(method) => {
                            let (m_cfg, m_preds) =
                                self.combine_cfg(&method.attrs, cfg_state, &cfg_predicates);
                            self.check_macro_attrs(&method.attrs, m_cfg);
                            let m_name = method.sig.ident.to_string();
                            let m_start = fn_sig_start(&method.sig)
                                .unwrap_or_else(|| method.sig.ident.span().byte_range().start);
                            let m_end = method
                                .default
                                .as_ref()
                                .map(|b| b.brace_token.span.open().byte_range().start)
                                .or_else(|| {
                                    method
                                        .semi_token
                                        .as_ref()
                                        .map(|t| t.span.byte_range().start)
                                })
                                .unwrap_or_else(|| method.sig.ident.span().byte_range().end);
                            let m_sig = self.slice_signature(m_start, m_end);
                            let m_loc = self.location_of(method.sig.ident.span());
                            self.push_symbol(
                                &trait_qualified,
                                &m_name,
                                SymbolKind::Method,
                                visibility_of(&item_trait.vis),
                                m_sig,
                                m_loc,
                                scope_deps,
                                m_cfg,
                                m_preds,
                            );
                        }
                        TraitItem::Macro(mac) => {
                            let (m_cfg, _) =
                                self.combine_cfg(&mac.attrs, cfg_state, &cfg_predicates);
                            if m_cfg != CfgState::Inactive {
                                let macro_path = path_to_string(&mac.mac.path);
                                let span = mac
                                    .mac
                                    .path
                                    .segments
                                    .first()
                                    .map_or(mac.mac.bang_token.span, |s| s.ident.span());
                                let loc = self.location_of(span);
                                self.out.gaps.push(CoverageGap::new(
                                    self.display_path.to_path_buf(),
                                    CoverageGapKind::GeneratedDeclarations,
                                    Some(loc.line()),
                                    format!(
                                        "trait macro invocation '{macro_path}!' inside '{trait_qualified}' may generate declarations not visible to syntax-only indexing"
                                    ),
                                ));
                            }
                        }
                        TraitItem::Const(item_const) => {
                            let (m_cfg, _) =
                                self.combine_cfg(&item_const.attrs, cfg_state, &cfg_predicates);
                            self.check_macro_attrs(&item_const.attrs, m_cfg);
                        }
                        TraitItem::Type(item_type) => {
                            let (m_cfg, _) =
                                self.combine_cfg(&item_type.attrs, cfg_state, &cfg_predicates);
                            self.check_macro_attrs(&item_type.attrs, m_cfg);
                        }
                        _ => {}
                    }
                }
            }
            Item::Type(item_type) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_type.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_type.attrs, cfg_state);
                let name = item_type.ident.to_string();
                let start = vis_start(&item_type.vis)
                    .unwrap_or_else(|| item_type.type_token.span.byte_range().start);
                let end = item_type.semi_token.span.byte_range().start;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_type.ident.span());
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::TypeAlias,
                    visibility_of(&item_type.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates,
                );
            }
            Item::Const(item_const) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_const.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_const.attrs, cfg_state);
                let name = item_const.ident.to_string();
                let start = vis_start(&item_const.vis)
                    .unwrap_or_else(|| item_const.const_token.span.byte_range().start);
                let end = item_const.eq_token.span.byte_range().start;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_const.ident.span());
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Const,
                    visibility_of(&item_const.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates,
                );
            }
            Item::Static(item_static) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_static.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_static.attrs, cfg_state);
                let name = item_static.ident.to_string();
                let start = vis_start(&item_static.vis)
                    .unwrap_or_else(|| item_static.static_token.span.byte_range().start);
                let end = item_static.eq_token.span.byte_range().start;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_static.ident.span());
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Static,
                    visibility_of(&item_static.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates,
                );
            }
            Item::Mod(item_mod) => {
                let (cfg_state, cfg_predicates, path_attr) = self.combine_cfg_with_path(
                    &item_mod.attrs,
                    inherited_cfg,
                    inherited_predicates,
                );
                self.check_macro_attrs(&item_mod.attrs, cfg_state);
                let name = item_mod.ident.to_string();
                let start = vis_start(&item_mod.vis)
                    .or_else(|| {
                        item_mod
                            .unsafety
                            .as_ref()
                            .map(|t| t.span.byte_range().start)
                    })
                    .unwrap_or_else(|| item_mod.mod_token.span.byte_range().start);
                let end = item_mod.ident.span().byte_range().end;
                let signature = self.slice_signature(start, end);
                let location = self.location_of(item_mod.ident.span());
                let child_module = join_qualified(module_path, &name);
                let mod_line = location.line();
                self.push_symbol(
                    module_path,
                    &name,
                    SymbolKind::Module,
                    visibility_of(&item_mod.vis),
                    signature,
                    location,
                    scope_deps,
                    cfg_state,
                    cfg_predicates.clone(),
                );
                if let Some((_, child_items)) = &item_mod.content {
                    let mut child_inline = inline_parents.to_vec();
                    child_inline.push(path_attr.unwrap_or(name));
                    self.visit_items(
                        child_items,
                        &child_module,
                        cfg_state,
                        &cfg_predicates,
                        scope_deps,
                        &child_inline,
                    );
                } else {
                    self.out.out_of_line_mods.push(OutOfLineMod {
                        name,
                        logical_module_path: child_module,
                        path_attr,
                        cfg_state,
                        cfg_predicates,
                        inline_parents: inline_parents.to_vec(),
                        line: mod_line,
                    });
                }
            }
            Item::Impl(item_impl) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_impl.attrs, inherited_cfg, inherited_predicates);
                self.check_macro_attrs(&item_impl.attrs, cfg_state);
                let self_ty = impl_type_name(&item_impl.self_ty);
                let container = join_qualified(module_path, &self_ty);
                for member in &item_impl.items {
                    match member {
                        ImplItem::Fn(method) => {
                            let (m_cfg, m_preds) =
                                self.combine_cfg(&method.attrs, cfg_state, &cfg_predicates);
                            self.check_macro_attrs(&method.attrs, m_cfg);
                            let m_name = method.sig.ident.to_string();
                            let m_start = vis_start(&method.vis)
                                .or_else(|| fn_sig_start(&method.sig))
                                .unwrap_or_else(|| method.sig.ident.span().byte_range().start);
                            let m_end = method.block.brace_token.span.open().byte_range().start;
                            let m_sig = self.slice_signature(m_start, m_end);
                            let m_loc = self.location_of(method.sig.ident.span());
                            self.push_symbol(
                                &container,
                                &m_name,
                                SymbolKind::Method,
                                visibility_of(&method.vis),
                                m_sig,
                                m_loc,
                                scope_deps,
                                m_cfg,
                                m_preds,
                            );
                        }
                        ImplItem::Macro(mac) => {
                            let (m_cfg, _) =
                                self.combine_cfg(&mac.attrs, cfg_state, &cfg_predicates);
                            if m_cfg != CfgState::Inactive {
                                let macro_path = path_to_string(&mac.mac.path);
                                let span = mac
                                    .mac
                                    .path
                                    .segments
                                    .first()
                                    .map_or(mac.mac.bang_token.span, |s| s.ident.span());
                                let loc = self.location_of(span);
                                self.out.gaps.push(CoverageGap::new(
                                    self.display_path.to_path_buf(),
                                    CoverageGapKind::GeneratedDeclarations,
                                    Some(loc.line()),
                                    format!(
                                        "impl macro invocation '{macro_path}!' inside '{container}' may generate declarations not visible to syntax-only indexing"
                                    ),
                                ));
                            }
                        }
                        ImplItem::Const(item_const) => {
                            let (m_cfg, _) =
                                self.combine_cfg(&item_const.attrs, cfg_state, &cfg_predicates);
                            self.check_macro_attrs(&item_const.attrs, m_cfg);
                        }
                        ImplItem::Type(item_type) => {
                            let (m_cfg, _) =
                                self.combine_cfg(&item_type.attrs, cfg_state, &cfg_predicates);
                            self.check_macro_attrs(&item_type.attrs, m_cfg);
                        }
                        _ => {}
                    }
                }
            }
            Item::Macro(item_macro) => {
                let (cfg_state, cfg_predicates) =
                    self.combine_cfg(&item_macro.attrs, inherited_cfg, inherited_predicates);
                if let Some(ident) = &item_macro.ident {
                    let name = ident.to_string();
                    let start = item_macro.mac.path.segments.first().map_or_else(
                        || ident.span().byte_range().start,
                        |s| s.ident.span().byte_range().start,
                    );
                    let end = ident.span().byte_range().end;
                    let signature = self.slice_signature(start, end);
                    let location = self.location_of(ident.span());
                    self.push_symbol(
                        module_path,
                        &name,
                        SymbolKind::Macro,
                        SymbolVisibility::Private,
                        signature,
                        location,
                        scope_deps,
                        cfg_state,
                        cfg_predicates,
                    );
                } else if cfg_state != CfgState::Inactive {
                    let macro_path = path_to_string(&item_macro.mac.path);
                    let span = item_macro
                        .mac
                        .path
                        .segments
                        .first()
                        .map_or(item_macro.mac.bang_token.span, |s| s.ident.span());
                    let loc = self.location_of(span);
                    self.out.gaps.push(CoverageGap::new(
                        self.display_path.to_path_buf(),
                        CoverageGapKind::GeneratedDeclarations,
                        Some(loc.line()),
                        format!(
                            "macro invocation '{macro_path}!' may generate declarations not visible to syntax-only indexing"
                        ),
                    ));
                }
            }
            _ => {}
        }
    }

    fn combine_cfg(
        &mut self,
        attrs: &[Attribute],
        inherited_cfg: CfgState,
        inherited_predicates: &[String],
    ) -> (CfgState, Vec<String>) {
        let (state, preds, _) =
            self.combine_cfg_with_path(attrs, inherited_cfg, inherited_predicates);
        (state, preds)
    }

    fn combine_cfg_with_path(
        &mut self,
        attrs: &[Attribute],
        inherited_cfg: CfgState,
        inherited_predicates: &[String],
    ) -> (CfgState, Vec<String>, Option<String>) {
        let AttrOutcome {
            state: own_cfg,
            predicates: own_preds,
            path_attr,
            cfg_attr_generated_gaps,
            cfg_attr_unresolved_gaps,
        } = evaluate_attrs(attrs, self.feature_config);
        let combined = inherited_cfg.combine(own_cfg);
        let mut preds = inherited_predicates.to_vec();
        preds.extend(own_preds);
        if own_cfg == CfgState::Unknown && inherited_cfg != CfgState::Inactive {
            let line = attrs
                .iter()
                .find(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
                .and_then(|a| a.path().segments.first())
                .map(|s| self.location_of(s.ident.span()).line());
            self.out.gaps.push(CoverageGap::new(
                self.display_path.to_path_buf(),
                CoverageGapKind::UnresolvedCfg,
                line,
                format!(
                    "cfg predicate cannot be decided from feature config: {}",
                    preds.join(", ")
                ),
            ));
        }
        if combined != CfgState::Inactive {
            for (span, msg) in cfg_attr_generated_gaps {
                let line = span.map(|s| self.location_of(s).line());
                self.out.gaps.push(CoverageGap::new(
                    self.display_path.to_path_buf(),
                    CoverageGapKind::GeneratedDeclarations,
                    line,
                    msg,
                ));
            }
            for (span, msg) in cfg_attr_unresolved_gaps {
                let line = span.map(|s| self.location_of(s).line());
                self.out.gaps.push(CoverageGap::new(
                    self.display_path.to_path_buf(),
                    CoverageGapKind::UnresolvedCfg,
                    line,
                    msg,
                ));
            }
        }
        (combined, preds, path_attr)
    }

    fn check_macro_attrs(&mut self, attrs: &[Attribute], cfg_state: CfgState) {
        if cfg_state == CfgState::Inactive {
            return;
        }
        for attr in attrs {
            let attr_path = path_to_string(attr.path());
            if attr_path == "derive" {
                let mut custom_derives = Vec::new();
                let _ = attr.parse_nested_meta(|meta| {
                    let name = path_to_string(&meta.path);
                    if !is_builtin_derive(&name) {
                        custom_derives.push(name);
                    }
                    Ok(())
                });
                if !custom_derives.is_empty() {
                    let line = attr
                        .path()
                        .segments
                        .first()
                        .map(|s| self.location_of(s.ident.span()).line());
                    self.out.gaps.push(CoverageGap::new(
                        self.display_path.to_path_buf(),
                        CoverageGapKind::GeneratedDeclarations,
                        line,
                        format!(
                            "custom derive macro(s) '{}' may generate declarations",
                            custom_derives.join(", ")
                        ),
                    ));
                }
            } else if !is_builtin_attribute(&attr_path) {
                let line = attr
                    .path()
                    .segments
                    .first()
                    .map(|s| self.location_of(s.ident.span()).line());
                self.out.gaps.push(CoverageGap::new(
                    self.display_path.to_path_buf(),
                    CoverageGapKind::GeneratedDeclarations,
                    line,
                    format!(
                        "attribute macro '#[{attr_path}]' may transform or generate declarations"
                    ),
                ));
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper constructing a SymbolRecord from parsed syntax"
    )]
    fn push_symbol(
        &mut self,
        module_path: &str,
        name: &str,
        kind: SymbolKind,
        visibility: SymbolVisibility,
        signature: String,
        location: SymbolLocation,
        dependencies: &BTreeSet<String>,
        cfg_state: CfgState,
        cfg_predicates: Vec<String>,
    ) {
        let qualified_name = join_qualified(module_path, name);
        self.out.symbols.push(SymbolRecord {
            qualified_name,
            name: name.to_owned(),
            module_path: module_path.to_owned(),
            kind,
            visibility,
            signature,
            location,
            dependencies: dependencies.clone(),
            cfg_state,
            cfg_predicates,
        });
    }

    fn slice_signature(&self, rel_start: usize, rel_end: usize) -> String {
        let start = self.prefix.saturating_add(rel_start);
        let end = self.prefix.saturating_add(rel_end);
        let raw = self.text.get(start..end).unwrap_or_default().trim();
        normalize_whitespace(raw)
    }

    fn location_of(&self, span: proc_macro2::Span) -> SymbolLocation {
        let raw = span.byte_range();
        let start = self.prefix.saturating_add(raw.start).min(self.text.len());
        let end = self.prefix.saturating_add(raw.end).min(self.text.len());
        let (line, column) = self.lines.line_column(self.text, start);
        SymbolLocation::new(self.display_path.to_path_buf(), line, column, start..end)
    }
}

fn vis_start(vis: &Visibility) -> Option<usize> {
    match vis {
        Visibility::Public(pub_tok) => Some(pub_tok.span.byte_range().start),
        Visibility::Restricted(res) => Some(res.pub_token.span.byte_range().start),
        Visibility::Inherited => None,
    }
}

fn fn_sig_start(sig: &syn::Signature) -> Option<usize> {
    sig.constness
        .as_ref()
        .map(|t| t.span.byte_range().start)
        .or_else(|| sig.asyncness.as_ref().map(|t| t.span.byte_range().start))
        .or_else(|| match &sig.safety {
            syn::Safety::Safe(t) => Some(t.span.byte_range().start),
            syn::Safety::Unsafe(t) => Some(t.span.byte_range().start),
            syn::Safety::Default => None,
        })
        .or_else(|| {
            sig.abi
                .as_ref()
                .map(|a| a.extern_token.span.byte_range().start)
        })
        .or_else(|| Some(sig.fn_token.span.byte_range().start))
}

fn visibility_of(vis: &Visibility) -> SymbolVisibility {
    match vis {
        Visibility::Public(_) => SymbolVisibility::Public,
        Visibility::Restricted(_) => SymbolVisibility::Restricted,
        Visibility::Inherited => SymbolVisibility::Private,
    }
}

fn impl_type_name(ty: &Type) -> String {
    match ty {
        Type::Path(type_path) => type_path
            .path
            .segments
            .last()
            .map_or_else(|| "<impl>".to_owned(), |s| s.ident.to_string()),
        Type::Reference(reference) => impl_type_name(&reference.elem),
        Type::Paren(paren) => impl_type_name(&paren.elem),
        Type::Group(group) => impl_type_name(&group.elem),
        _ => "<impl>".to_owned(),
    }
}

fn join_qualified(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}::{name}")
    }
}

fn normalize_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !in_space && !out.is_empty() {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out.trim_end().to_owned()
}

struct LineStarts {
    starts: Vec<usize>,
    len: usize,
}

impl LineStarts {
    fn new(text: &str) -> Self {
        let breaks = text.match_indices('\n').map(|(at, _)| at + 1);
        let starts = std::iter::once(0).chain(breaks).collect();
        Self {
            starts,
            len: text.len(),
        }
    }

    fn line_column(&self, text: &str, offset: usize) -> (usize, usize) {
        let line = self.starts.partition_point(|start| *start <= offset).max(1);
        let start = self
            .starts
            .get(line.saturating_sub(1))
            .copied()
            .unwrap_or(self.len);
        let end = self.starts.get(line).copied().unwrap_or(self.len);
        let clamped = offset.clamp(start, end);
        let before = text.get(start..clamped).unwrap_or_default();
        (line, before.chars().count() + 1)
    }
}
