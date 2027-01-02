// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Evaluation of `#[cfg(...)]` and `#[cfg_attr(...)]` attributes against a package's
//! resolved feature configuration.

use syn::meta::ParseNestedMeta;
use syn::{Attribute, Expr, ExprLit, Lit, LitStr, Meta};

use super::provenance::ResolvedFeatureConfig;

/// Static evaluation outcome for an item's or module's `#[cfg(...)]` attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CfgState {
    /// Compiled under the snapshot's feature/cfg configuration.
    Active,
    /// Excluded under the snapshot's feature/cfg configuration.
    Inactive,
    /// Depends on a `cfg` predicate not fixed by the snapshot's configuration.
    Unknown,
}

impl CfgState {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
            Self::Unknown => "unknown",
        }
    }

    pub(super) fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Inactive, _) | (_, Self::Inactive) => Self::Inactive,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Active, Self::Active) => Self::Active,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

impl Tri {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    fn into_state(self) -> CfgState {
        match self {
            Self::True => CfgState::Active,
            Self::False => CfgState::Inactive,
            Self::Unknown => CfgState::Unknown,
        }
    }
}

/// Combined outcome of evaluating `#[cfg]`, `#[cfg_attr]`, and `#[path]` attributes.
pub(super) struct AttrOutcome {
    pub(super) state: CfgState,
    pub(super) predicates: Vec<String>,
    pub(super) path_attr: Option<String>,
    pub(super) cfg_attr_generated_gaps: Vec<(Option<proc_macro2::Span>, String)>,
    pub(super) cfg_attr_unresolved_gaps: Vec<(Option<proc_macro2::Span>, String)>,
}

/// Evaluates all `#[cfg(...)]`, `#[cfg_attr(...)]`, and `#[path = "..."]` attributes
/// on a syntax item against `config`.
pub(super) fn evaluate_attrs(
    attrs: &[Attribute],
    config: &ResolvedFeatureConfig<'_>,
) -> AttrOutcome {
    let mut state = CfgState::Active;
    let mut predicates = Vec::new();
    let mut path_attr = None;
    let mut cfg_attr_generated_gaps = Vec::new();
    let mut cfg_attr_unresolved_gaps = Vec::new();

    for attr in attrs {
        if attr.path().is_ident("cfg") {
            let mut parsed_any = false;
            let mut attr_result = Tri::True;
            let mut attr_parts = Vec::new();
            let parse_status = attr.parse_nested_meta(|meta| {
                parsed_any = true;
                let (tri, label) = eval_meta(&meta, config)?;
                attr_parts.push(label);
                attr_result = match (attr_result.clone(), tri) {
                    (Tri::False, _) | (_, Tri::False) => Tri::False,
                    (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                    (Tri::True, Tri::True) => Tri::True,
                };
                Ok(())
            });
            if parse_status.is_err() || !parsed_any {
                state = state.combine(CfgState::Unknown);
                predicates.push("cfg(<unparsed>)".to_owned());
            } else {
                state = state.combine(attr_result.into_state());
                predicates.extend(attr_parts);
            }
        } else if attr.path().is_ident("path") {
            if let Some(value) = extract_path_value(&attr.meta) {
                path_attr = Some(value);
            }
        } else if attr.path().is_ident("cfg_attr") {
            let attr_span = attr.path().segments.first().map(|s| s.ident.span());
            let mut ctx = CfgAttrCtx {
                state: &mut state,
                predicates: &mut predicates,
                path_attr: &mut path_attr,
                generated_gaps: &mut cfg_attr_generated_gaps,
                unresolved_gaps: &mut cfg_attr_unresolved_gaps,
                config,
                attr_span,
            };
            let mut index = 0usize;
            let mut cond: Option<(Tri, String)> = None;
            let parse_status = attr.parse_nested_meta(|meta| {
                if index == 0 {
                    let (tri, label) = eval_meta(&meta, ctx.config)?;
                    cond = Some((tri, label));
                    index += 1;
                    return Ok(());
                }
                index += 1;
                let Some((ref cond_tri, ref cond_label)) = cond else {
                    return Ok(());
                };
                ctx.eval_inner(&meta, cond_tri, cond_label, 0)
            });
            if parse_status.is_err() || cond.is_none() {
                cfg_attr_unresolved_gaps.push((
                    attr_span,
                    "unparsed #[cfg_attr(...)] attribute cannot be statically verified".to_owned(),
                ));
            }
        }
    }

    AttrOutcome {
        state,
        predicates,
        path_attr,
        cfg_attr_generated_gaps,
        cfg_attr_unresolved_gaps,
    }
}

const MAX_CFG_ATTR_DEPTH: usize = 16;

struct CfgAttrCtx<'a, 'b> {
    state: &'a mut CfgState,
    predicates: &'a mut Vec<String>,
    path_attr: &'a mut Option<String>,
    generated_gaps: &'a mut Vec<(Option<proc_macro2::Span>, String)>,
    unresolved_gaps: &'a mut Vec<(Option<proc_macro2::Span>, String)>,
    config: &'a ResolvedFeatureConfig<'b>,
    attr_span: Option<proc_macro2::Span>,
}

impl CfgAttrCtx<'_, '_> {
    fn eval_inner(
        &mut self,
        meta: &ParseNestedMeta<'_>,
        cond_tri: &Tri,
        cond_label: &str,
        depth: usize,
    ) -> syn::Result<()> {
        if *cond_tri == Tri::False {
            consume_nested_value(meta)?;
            return Ok(());
        }
        if depth >= MAX_CFG_ATTR_DEPTH {
            consume_nested_value(meta)?;
            self.unresolved_gaps.push((
                self.attr_span,
                format!(
                    "nested #[cfg_attr({cond_label}, ...)] exceeded maximum nesting depth of {MAX_CFG_ATTR_DEPTH}"
                ),
            ));
            return Ok(());
        }

        let inner_name = path_to_string(&meta.path);
        if meta.path.is_ident("cfg_attr") {
            let mut inner_index = 0usize;
            let mut nested_cond: Option<(Tri, String)> = None;
            meta.parse_nested_meta(|nested| {
                if inner_index == 0 {
                    let (t, l) = eval_meta(&nested, self.config)?;
                    let combined_tri = match (cond_tri, t) {
                        (Tri::False, _) | (_, Tri::False) => Tri::False,
                        (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                        (Tri::True, Tri::True) => Tri::True,
                    };
                    nested_cond = Some((combined_tri, format!("all({cond_label}, {l})")));
                    inner_index += 1;
                    return Ok(());
                }
                inner_index += 1;
                let Some((ref next_tri, ref next_label)) = nested_cond else {
                    return Ok(());
                };
                self.eval_inner(&nested, next_tri, next_label, depth + 1)
            })?;
            if nested_cond.is_none() {
                self.unresolved_gaps.push((
                    self.attr_span,
                    format!("unparsed nested #[cfg_attr({cond_label}, cfg_attr(...))]"),
                ));
            }
        } else if meta.path.is_ident("cfg") {
            let mut inner_tri = Tri::True;
            let mut inner_parts = Vec::new();
            meta.parse_nested_meta(|nested| {
                let (t, l) = eval_meta(&nested, self.config)?;
                inner_parts.push(l);
                inner_tri = match (inner_tri.clone(), t) {
                    (Tri::False, _) | (_, Tri::False) => Tri::False,
                    (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                    (Tri::True, Tri::True) => Tri::True,
                };
                Ok(())
            })?;
            let label = format!("cfg_attr({cond_label}, cfg({}))", inner_parts.join(", "));
            self.predicates.push(label.clone());
            match cond_tri {
                Tri::True => {
                    *self.state = self.state.combine(inner_tri.into_state());
                }
                Tri::Unknown => {
                    *self.state = self.state.combine(CfgState::Unknown);
                    self.unresolved_gaps.push((
                        self.attr_span,
                        format!("unresolved conditional attribute '{label}'"),
                    ));
                }
                Tri::False => {}
            }
        } else if meta.path.is_ident("path") {
            let value = meta.value()?;
            let lit: LitStr = value.parse()?;
            match cond_tri {
                Tri::True => {
                    *self.path_attr = Some(lit.value());
                }
                Tri::Unknown => {
                    self.unresolved_gaps.push((
                        self.attr_span,
                        format!(
                            "unresolved conditional module path '#[cfg_attr({cond_label}, path = \"{}\")]'",
                            lit.value()
                        ),
                    ));
                }
                Tri::False => {}
            }
        } else if meta.path.is_ident("derive") {
            let mut custom = Vec::new();
            meta.parse_nested_meta(|nested| {
                let d_name = path_to_string(&nested.path);
                if !is_builtin_derive(&d_name) {
                    custom.push(d_name);
                }
                Ok(())
            })?;
            if !custom.is_empty() {
                self.generated_gaps.push((
                    self.attr_span,
                    format!(
                        "conditional derive macro(s) '{}' in #[cfg_attr({cond_label}, ...)] may generate declarations",
                        custom.join(", ")
                    ),
                ));
            }
        } else {
            consume_nested_value(meta)?;
            if !is_builtin_attribute(&inner_name) {
                self.generated_gaps.push((
                    self.attr_span,
                    format!(
                        "conditional attribute macro '#[{inner_name}]' in #[cfg_attr({cond_label}, ...)] may transform or generate declarations"
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn consume_nested_value(meta: &ParseNestedMeta<'_>) -> syn::Result<()> {
    if meta.input.peek(syn::Token![=]) {
        let value = meta.value()?;
        let _expr: Expr = value.parse()?;
    } else if meta.input.peek(syn::token::Paren) {
        let _ = meta.parse_nested_meta(|nested| consume_nested_value(&nested));
    }
    Ok(())
}

fn extract_path_value(meta: &Meta) -> Option<String> {
    let Meta::NameValue(nv) = meta else {
        return None;
    };
    let Expr::Lit(ExprLit {
        lit: Lit::Str(lit), ..
    }) = &nv.value
    else {
        return None;
    };
    Some(lit.value())
}

fn eval_meta(
    meta: &ParseNestedMeta<'_>,
    config: &ResolvedFeatureConfig<'_>,
) -> syn::Result<(Tri, String)> {
    if meta.path.is_ident("all") {
        let mut acc = Tri::True;
        let mut parts = Vec::new();
        meta.parse_nested_meta(|nested| {
            let (tri, label) = eval_meta(&nested, config)?;
            parts.push(label);
            acc = match (acc.clone(), tri) {
                (Tri::False, _) | (_, Tri::False) => Tri::False,
                (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                (Tri::True, Tri::True) => Tri::True,
            };
            Ok(())
        })?;
        return Ok((acc, format!("all({})", parts.join(", "))));
    }

    if meta.path.is_ident("any") {
        let mut acc = Tri::False;
        let mut parts = Vec::new();
        meta.parse_nested_meta(|nested| {
            let (tri, label) = eval_meta(&nested, config)?;
            parts.push(label);
            acc = match (acc.clone(), tri) {
                (Tri::True, _) | (_, Tri::True) => Tri::True,
                (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                (Tri::False, Tri::False) => Tri::False,
            };
            Ok(())
        })?;
        return Ok((acc, format!("any({})", parts.join(", "))));
    }

    if meta.path.is_ident("not") {
        let mut inner = None;
        meta.parse_nested_meta(|nested| {
            let (tri, label) = eval_meta(&nested, config)?;
            inner = Some((tri.not(), format!("not({label})")));
            Ok(())
        })?;
        return Ok(inner.unwrap_or((Tri::Unknown, "not()".to_owned())));
    }

    let ident = meta
        .path
        .get_ident()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<path>".to_owned());

    if meta.input.peek(syn::Token![=]) {
        let value = meta.value()?;
        let lit: LitStr = value.parse()?;
        let val = lit.value();
        let label = format!("{ident} = \"{val}\"");
        if ident == "feature" {
            let tri = if config.is_feature_enabled(&val) {
                Tri::True
            } else {
                Tri::False
            };
            return Ok((tri, label));
        }
        let tri = match config.cfg_values().get(&ident) {
            Some(values) if values.contains(&val) => Tri::True,
            Some(_) => Tri::False,
            None => Tri::Unknown,
        };
        return Ok((tri, label));
    }

    let tri = if config.cfg_flags().contains(&ident) {
        Tri::True
    } else if ident == "test" {
        Tri::False
    } else {
        Tri::Unknown
    };
    Ok((tri, ident))
}

pub(super) fn path_to_string(path: &syn::Path) -> String {
    let mut out = String::new();
    if path.leading_colon.is_some() {
        out.push_str("::");
    }
    for (idx, seg) in path.segments.iter().enumerate() {
        if idx > 0 {
            out.push_str("::");
        }
        out.push_str(&seg.ident.to_string());
    }
    out
}

pub(super) fn is_builtin_derive(name: &str) -> bool {
    matches!(
        name,
        "Debug"
            | "Clone"
            | "Copy"
            | "PartialEq"
            | "Eq"
            | "PartialOrd"
            | "Ord"
            | "Hash"
            | "Default"
            | "std::fmt::Debug"
            | "core::fmt::Debug"
            | "std::clone::Clone"
            | "core::clone::Clone"
            | "std::marker::Copy"
            | "core::marker::Copy"
            | "std::cmp::PartialEq"
            | "core::cmp::PartialEq"
            | "std::cmp::Eq"
            | "core::cmp::Eq"
            | "std::cmp::PartialOrd"
            | "core::cmp::PartialOrd"
            | "std::cmp::Ord"
            | "core::cmp::Ord"
            | "std::hash::Hash"
            | "core::hash::Hash"
            | "std::default::Default"
            | "core::default::Default"
    )
}

pub(super) fn is_builtin_attribute(name: &str) -> bool {
    matches!(
        name,
        "cfg"
            | "cfg_attr"
            | "doc"
            | "allow"
            | "warn"
            | "deny"
            | "forbid"
            | "expect"
            | "must_use"
            | "non_exhaustive"
            | "repr"
            | "inline"
            | "cold"
            | "track_caller"
            | "deprecated"
            | "test"
            | "ignore"
            | "should_panic"
            | "path"
            | "no_mangle"
            | "export_name"
            | "link_section"
            | "macro_export"
            | "macro_use"
            | "automatically_derived"
            | "diagnostic::on_unimplemented"
            | "unsafe"
    )
}
