use std::collections::BTreeSet;

use syn::punctuated::Punctuated;
use syn::{Attribute, Expr, ExprLit, Lit, Meta, Token};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfgEval {
    Included,
    Excluded,
    Unsupported(String),
}

pub fn evaluate_attrs(attrs: &[Attribute], enabled_features: &BTreeSet<String>) -> CfgEval {
    let mut unsupported: Option<String> = None;
    for attr in attrs {
        if !attr.path().is_ident("cfg") {
            continue;
        }
        let Ok(meta) = attr.parse_args::<Meta>() else {
            unsupported.get_or_insert_with(|| "unparseable #[cfg(...)] predicate".to_owned());
            continue;
        };
        match evaluate_meta(&meta, enabled_features) {
            CfgEval::Included => {}
            CfgEval::Excluded => return CfgEval::Excluded,
            CfgEval::Unsupported(reason) => {
                unsupported.get_or_insert(reason);
            }
        }
    }
    match unsupported {
        Some(reason) => CfgEval::Unsupported(reason),
        None => CfgEval::Included,
    }
}

fn evaluate_meta(meta: &Meta, enabled_features: &BTreeSet<String>) -> CfgEval {
    match meta {
        Meta::Path(path) => {
            if path.is_ident("test") {
                CfgEval::Excluded
            } else {
                CfgEval::Unsupported(format!(
                    "unsupported cfg flag `{}`",
                    path_ident_string(path)
                ))
            }
        }
        Meta::NameValue(nv) => {
            if nv.path.is_ident("feature") {
                if let Expr::Lit(ExprLit {
                    lit: Lit::Str(feature_lit),
                    ..
                }) = &nv.value
                {
                    if enabled_features.contains(&feature_lit.value()) {
                        CfgEval::Included
                    } else {
                        CfgEval::Excluded
                    }
                } else {
                    CfgEval::Unsupported("non-string feature value in #[cfg]".to_owned())
                }
            } else {
                CfgEval::Unsupported(format!(
                    "unsupported cfg key `{}`",
                    path_ident_string(&nv.path)
                ))
            }
        }
        Meta::List(list) => {
            let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
            let Ok(nested) = list.parse_args_with(parser) else {
                return CfgEval::Unsupported("unparseable #[cfg(...)] list".to_owned());
            };
            if list.path.is_ident("all") {
                let mut unsupported = None;
                for item in &nested {
                    match evaluate_meta(item, enabled_features) {
                        CfgEval::Included => {}
                        CfgEval::Excluded => return CfgEval::Excluded,
                        CfgEval::Unsupported(reason) => {
                            unsupported.get_or_insert(reason);
                        }
                    }
                }
                match unsupported {
                    Some(reason) => CfgEval::Unsupported(reason),
                    None => CfgEval::Included,
                }
            } else if list.path.is_ident("any") {
                let mut unsupported = None;
                for item in &nested {
                    match evaluate_meta(item, enabled_features) {
                        CfgEval::Included => return CfgEval::Included,
                        CfgEval::Excluded => {}
                        CfgEval::Unsupported(reason) => {
                            unsupported.get_or_insert(reason);
                        }
                    }
                }
                match unsupported {
                    Some(reason) => CfgEval::Unsupported(reason),
                    None => CfgEval::Excluded,
                }
            } else if list.path.is_ident("not") {
                if nested.len() != 1 {
                    return CfgEval::Unsupported("cfg(not(...)) requires one predicate".to_owned());
                }
                match evaluate_meta(&nested[0], enabled_features) {
                    CfgEval::Included => CfgEval::Excluded,
                    CfgEval::Excluded => CfgEval::Included,
                    CfgEval::Unsupported(reason) => CfgEval::Unsupported(reason),
                }
            } else {
                CfgEval::Unsupported(format!(
                    "unsupported cfg combinator `{}`",
                    path_ident_string(&list.path)
                ))
            }
        }
    }
}

fn path_ident_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}
