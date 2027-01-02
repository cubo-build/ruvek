// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic Cargo Clippy invocation builder from metadata targets and feature requests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::RuleSelection;
use crate::check::tools::workspace::{CargoTarget, TargetIdentity, TargetRequest};

#[derive(Debug)]
pub(super) struct ClippyInvocation {
    pub(super) id: String,
    pub(super) expected_targets: BTreeMap<TargetIdentity, BTreeSet<String>>,
    pub(super) args: Vec<String>,
}

pub(super) fn build_invocations(
    root: &Path,
    required_targets: &BTreeSet<CargoTarget>,
    request: &TargetRequest,
    rules: &RuleSelection,
) -> Vec<ClippyInvocation> {
    let locked = request.use_locked(root);
    let has_feature_gated = required_targets
        .iter()
        .any(|target| !target.required_features.is_empty());
    let needs_explicit_targets = has_feature_gated
        || !request.packages.is_empty()
        || !request.target_names.is_empty()
        || !request.features.is_empty();

    if !needs_explicit_targets {
        let expected_targets = required_targets
            .iter()
            .map(|target| (target.identity(), BTreeSet::new()))
            .collect();
        return vec![ClippyInvocation {
            id: "clippy:0:workspace".to_owned(),
            expected_targets,
            args: base_clippy_args(locked, &request.features, &rules.extra_args, true),
        }];
    }

    let mut invocations = Vec::new();
    for target in required_targets {
        let Some(selector) = target.selector_args() else {
            continue;
        };
        let index = invocations.len();
        let mut args = vec![
            "clippy".to_owned(),
            "--message-format=json".to_owned(),
            "--package".to_owned(),
            target.package_name.clone(),
        ];
        args.extend(selector);
        let mut combined_features: BTreeSet<String> = match &target.available_features {
            Some(available) => request
                .features
                .iter()
                .filter(|feature| available.contains(*feature))
                .cloned()
                .collect(),
            None => request.features.clone(),
        };
        combined_features.extend(target.required_features.iter().cloned());
        let feature_csv = if combined_features.is_empty() {
            None
        } else {
            let csv = combined_features
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",");
            args.push("--features".to_owned());
            args.push(csv.clone());
            Some(csv)
        };
        args.push("--keep-going".to_owned());
        if locked {
            args.push("--locked".to_owned());
        }
        args.extend([
            "--quiet".to_owned(),
            "--color=never".to_owned(),
            "--manifest-path".to_owned(),
            "Cargo.toml".to_owned(),
        ]);
        if !rules.extra_args.is_empty() {
            args.push("--".to_owned());
            args.extend(rules.extra_args.iter().cloned());
        }
        let kinds = target.kinds.join("+");
        let id = match feature_csv {
            Some(csv) => format!(
                "clippy:{index}:pkg={}:target={}:kind={kinds}:features={csv}",
                target.package_name, target.name
            ),
            None => format!(
                "clippy:{index}:pkg={}:target={}:kind={kinds}",
                target.package_name, target.name
            ),
        };
        let mut expected_targets = BTreeMap::from([(target.identity(), combined_features.clone())]);
        for companion in required_targets {
            if companion.package_id == target.package_id && companion.selector_args().is_none() {
                expected_targets.insert(companion.identity(), combined_features.clone());
            }
        }
        invocations.push(ClippyInvocation {
            id,
            expected_targets,
            args,
        });
    }

    if invocations.is_empty() {
        let expected_targets = required_targets
            .iter()
            .map(|target| {
                let mut expected_features: BTreeSet<String> = match &target.available_features {
                    Some(available) => request
                        .features
                        .iter()
                        .filter(|feature| available.contains(*feature))
                        .cloned()
                        .collect(),
                    None => request.features.clone(),
                };
                expected_features.extend(target.required_features.iter().cloned());
                (target.identity(), expected_features)
            })
            .collect();
        invocations.push(ClippyInvocation {
            id: "clippy:0:workspace".to_owned(),
            expected_targets,
            args: base_clippy_args(locked, &request.features, &rules.extra_args, true),
        });
    }
    invocations
}

fn base_clippy_args(
    locked: bool,
    features: &BTreeSet<String>,
    extra_args: &[String],
    workspace_all_targets: bool,
) -> Vec<String> {
    let mut args = vec!["clippy".to_owned(), "--message-format=json".to_owned()];
    if workspace_all_targets {
        args.push("--workspace".to_owned());
        args.push("--all-targets".to_owned());
    }
    if !features.is_empty() {
        let csv = features.iter().cloned().collect::<Vec<_>>().join(",");
        args.push("--features".to_owned());
        args.push(csv);
    }
    args.push("--keep-going".to_owned());
    if locked {
        args.push("--locked".to_owned());
    }
    args.extend([
        "--quiet".to_owned(),
        "--color=never".to_owned(),
        "--manifest-path".to_owned(),
        "Cargo.toml".to_owned(),
    ]);
    if !extra_args.is_empty() {
        args.push("--".to_owned());
        args.extend(extra_args.iter().cloned());
    }
    args
}
