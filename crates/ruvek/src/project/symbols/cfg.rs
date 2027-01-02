// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Evaluation of `#[cfg(...)]` attributes against a snapshot's [`FeatureConfig`].

use syn::meta::ParseNestedMeta;
use syn::{Attribute, LitStr};

use super::provenance::FeatureConfig;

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

/// Evaluates all `#[cfg(...)]` attributes on a syntax item against `config`,
/// returning both the combined [`CfgState`] and normalized predicate labels.
pub(super) fn evaluate_attrs(
    attrs: &[Attribute],
    config: &FeatureConfig,
) -> (CfgState, Vec<String>) {
    let mut state = CfgState::Active;
    let mut predicates = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident("cfg") {
            continue;
        }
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
    }
    (state, predicates)
}

fn eval_meta(meta: &ParseNestedMeta<'_>, config: &FeatureConfig) -> syn::Result<(Tri, String)> {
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
        // Default indexing treats `#[cfg(test)]` as inactive unless explicitly enabled.
        Tri::False
    } else {
        Tri::Unknown
    };
    Ok((tri, ident))
}
