// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Extraction of workspace settings, inherited package fields, and declared features.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::toml_doc::{TomlTable, TomlValue};
use super::{
    DeclaredFeatures, ManifestIssue, ManifestIssueKind, MemberRecord, SourceRevision,
    WorkspaceMetadata,
};

const INHERITABLE_STRING_FIELDS: &[&str] = &[
    "version",
    "edition",
    "rust-version",
    "description",
    "license",
    "license-file",
    "homepage",
    "repository",
    "documentation",
];

pub(super) struct WorkspaceContext {
    pub(super) metadata: WorkspaceMetadata,
    pub(super) package_defaults: Option<TomlTable>,
    pub(super) dependency_names: BTreeSet<String>,
}

pub(super) fn extract_workspace_context(
    root_table: &TomlTable,
    issues: &mut Vec<ManifestIssue>,
) -> Option<WorkspaceContext> {
    let workspace = root_table.get_table("workspace")?;
    let members = extract_string_list(workspace.get("members"), "workspace.members", issues);
    let exclude = extract_string_list(workspace.get("exclude"), "workspace.exclude", issues);
    let default_members = extract_string_list(
        workspace.get("default-members"),
        "workspace.default-members",
        issues,
    );
    let resolver = match workspace.get("resolver") {
        None => None,
        Some(value) => match value.as_str() {
            Some(text) => Some(text.to_owned()),
            None => {
                issues.push(ManifestIssue::new(
                    PathBuf::from("Cargo.toml"),
                    ManifestIssueKind::InvalidManifest,
                    "workspace.resolver must be a string",
                ));
                None
            }
        },
    };
    let package_defaults = workspace.get_table("package").cloned();
    let dependency_names = workspace
        .get_table("dependencies")
        .map_or_else(BTreeSet::new, |deps| {
            deps.iter().map(|(name, _)| name.to_owned()).collect()
        });

    Some(WorkspaceContext {
        metadata: WorkspaceMetadata {
            resolver,
            declared_members: members,
            declared_excludes: exclude,
            default_members,
        },
        package_defaults,
        dependency_names,
    })
}

pub(super) fn extract_member_record(
    relative_dir: PathBuf,
    relative_manifest: PathBuf,
    table: &TomlTable,
    workspace: Option<&WorkspaceContext>,
    revision: &SourceRevision,
    issues: &mut Vec<ManifestIssue>,
) -> Option<MemberRecord> {
    let Some(package) = table.get_table("package") else {
        issues.push(ManifestIssue::new(
            relative_manifest,
            ManifestIssueKind::InvalidManifest,
            "missing required [package] table; refusing to infer package name from directory",
        ));
        return None;
    };

    let declared_name = match package.get("name").and_then(TomlValue::as_str) {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => {
            issues.push(ManifestIssue::new(
                relative_manifest,
                ManifestIssueKind::InvalidManifest,
                "missing or invalid package.name; refusing to infer package name from directory",
            ));
            return None;
        }
    };

    let mut inherited_fields = BTreeSet::new();
    let ws_package = workspace.and_then(|ctx| ctx.package_defaults.as_ref());

    let mut string_fields: BTreeMap<&'static str, Option<String>> = BTreeMap::new();
    for &field in INHERITABLE_STRING_FIELDS {
        let value = resolve_string_field(
            package,
            ws_package,
            field,
            &relative_manifest,
            &mut inherited_fields,
            issues,
        );
        string_fields.insert(field, value);
    }

    let authors = resolve_string_list_field(
        package,
        ws_package,
        "authors",
        &relative_manifest,
        &mut inherited_fields,
        issues,
    );
    let categories = resolve_string_list_field(
        package,
        ws_package,
        "categories",
        &relative_manifest,
        &mut inherited_fields,
        issues,
    );
    let keywords = resolve_string_list_field(
        package,
        ws_package,
        "keywords",
        &relative_manifest,
        &mut inherited_fields,
        issues,
    );
    let publish = resolve_publish_field(
        package,
        ws_package,
        &relative_manifest,
        &mut inherited_fields,
        issues,
    );

    validate_workspace_dependencies(table, workspace, &relative_manifest, issues);
    let declared_features = extract_declared_features(table, &relative_manifest, issues);

    let edition = string_fields
        .remove("edition")
        .flatten()
        .unwrap_or_else(|| "2015".to_owned());

    Some(MemberRecord {
        manifest_path: relative_manifest,
        package_dir: relative_dir,
        declared_name,
        version: string_fields.remove("version").flatten(),
        edition,
        rust_version: string_fields.remove("rust-version").flatten(),
        description: string_fields.remove("description").flatten(),
        license: string_fields.remove("license").flatten(),
        license_file: string_fields.remove("license-file").flatten(),
        homepage: string_fields.remove("homepage").flatten(),
        repository: string_fields.remove("repository").flatten(),
        documentation: string_fields.remove("documentation").flatten(),
        authors,
        categories,
        keywords,
        publish,
        inherited_fields,
        declared_features,
        revision: revision.clone(),
    })
}

fn resolve_string_field(
    package: &TomlTable,
    ws_package: Option<&TomlTable>,
    field: &str,
    manifest_path: &Path,
    inherited: &mut BTreeSet<String>,
    issues: &mut Vec<ManifestIssue>,
) -> Option<String> {
    let value = package.get(field)?;
    if let Some(text) = value.as_str() {
        return Some(text.to_owned());
    }
    if let Some(table) = value.as_table()
        && let Some(ws_flag) = table.get("workspace").and_then(TomlValue::as_bool)
    {
        if !ws_flag {
            issues.push(ManifestIssue::new(
                manifest_path.to_path_buf(),
                ManifestIssueKind::Inheritance,
                format!("package.{field}.workspace must be true when specified"),
            ));
            return None;
        }
        match ws_package
            .and_then(|ws| ws.get(field))
            .and_then(TomlValue::as_str)
        {
            Some(text) => {
                inherited.insert(field.to_owned());
                return Some(text.to_owned());
            }
            None => {
                issues.push(ManifestIssue::new(
                    manifest_path.to_path_buf(),
                    ManifestIssueKind::Inheritance,
                    format!("package.{field} requests workspace inheritance, but workspace.package.{field} is not defined"),
                ));
                return None;
            }
        }
    }
    issues.push(ManifestIssue::new(
        manifest_path.to_path_buf(),
        ManifestIssueKind::InvalidManifest,
        format!("package.{field} has an unsupported value type"),
    ));
    None
}

fn resolve_string_list_field(
    package: &TomlTable,
    ws_package: Option<&TomlTable>,
    field: &str,
    manifest_path: &Path,
    inherited: &mut BTreeSet<String>,
    issues: &mut Vec<ManifestIssue>,
) -> Vec<String> {
    let Some(value) = package.get(field) else {
        return Vec::new();
    };
    if let Some(items) = value.as_array() {
        return collect_array_strings(items, manifest_path, &format!("package.{field}"), issues);
    }
    if let Some(table) = value.as_table()
        && let Some(ws_flag) = table.get("workspace").and_then(TomlValue::as_bool)
    {
        if !ws_flag {
            issues.push(ManifestIssue::new(
                manifest_path.to_path_buf(),
                ManifestIssueKind::Inheritance,
                format!("package.{field}.workspace must be true when specified"),
            ));
            return Vec::new();
        }
        match ws_package
            .and_then(|ws| ws.get(field))
            .and_then(TomlValue::as_array)
        {
            Some(items) => {
                inherited.insert(field.to_owned());
                return collect_array_strings(
                    items,
                    manifest_path,
                    &format!("workspace.package.{field}"),
                    issues,
                );
            }
            None => {
                issues.push(ManifestIssue::new(
                    manifest_path.to_path_buf(),
                    ManifestIssueKind::Inheritance,
                    format!("package.{field} requests workspace inheritance, but workspace.package.{field} is not defined"),
                ));
                return Vec::new();
            }
        }
    }
    issues.push(ManifestIssue::new(
        manifest_path.to_path_buf(),
        ManifestIssueKind::InvalidManifest,
        format!("package.{field} must be an array of strings or workspace = true"),
    ));
    Vec::new()
}

fn resolve_publish_field(
    package: &TomlTable,
    ws_package: Option<&TomlTable>,
    manifest_path: &Path,
    inherited: &mut BTreeSet<String>,
    issues: &mut Vec<ManifestIssue>,
) -> Option<bool> {
    let value = package.get("publish")?;
    if let Some(flag) = value.as_bool() {
        return Some(flag);
    }
    if let Some(items) = value.as_array() {
        let _ = collect_array_strings(items, manifest_path, "package.publish", issues);
        return Some(!items.is_empty());
    }
    if let Some(table) = value.as_table()
        && let Some(ws_flag) = table.get("workspace").and_then(TomlValue::as_bool)
    {
        if !ws_flag {
            issues.push(ManifestIssue::new(
                manifest_path.to_path_buf(),
                ManifestIssueKind::Inheritance,
                "package.publish.workspace must be true when specified",
            ));
            return None;
        }
        match ws_package.and_then(|ws| ws.get("publish")) {
            Some(TomlValue::Bool(flag)) => {
                inherited.insert("publish".to_owned());
                return Some(*flag);
            }
            Some(TomlValue::Array(items)) => {
                inherited.insert("publish".to_owned());
                return Some(!items.is_empty());
            }
            _ => {
                issues.push(ManifestIssue::new(
                    manifest_path.to_path_buf(),
                    ManifestIssueKind::Inheritance,
                    "package.publish requests workspace inheritance, but workspace.package.publish is not defined",
                ));
                return None;
            }
        }
    }
    issues.push(ManifestIssue::new(
        manifest_path.to_path_buf(),
        ManifestIssueKind::InvalidManifest,
        "package.publish must be a boolean, string array, or workspace = true",
    ));
    None
}

fn validate_workspace_dependencies(
    table: &TomlTable,
    workspace: Option<&WorkspaceContext>,
    manifest_path: &Path,
    issues: &mut Vec<ManifestIssue>,
) {
    let mut dep_tables = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = table.get_table(section) {
            dep_tables.push(deps);
        }
    }
    if let Some(targets) = table.get_table("target") {
        for (_, target_cfg) in targets.iter() {
            if let Some(target_table) = target_cfg.as_table() {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(deps) = target_table.get_table(section) {
                        dep_tables.push(deps);
                    }
                }
            }
        }
    }

    for deps in dep_tables {
        for (name, spec) in deps.iter() {
            let Some(spec_table) = spec.as_table() else {
                continue;
            };
            if let Some(ws_flag) = spec_table.get("workspace").and_then(TomlValue::as_bool) {
                if !ws_flag {
                    issues.push(ManifestIssue::new(
                        manifest_path.to_path_buf(),
                        ManifestIssueKind::Inheritance,
                        format!("dependency '{name}' sets workspace = false"),
                    ));
                } else if workspace.is_none_or(|ctx| !ctx.dependency_names.contains(name)) {
                    issues.push(ManifestIssue::new(
                        manifest_path.to_path_buf(),
                        ManifestIssueKind::Inheritance,
                        format!(
                            "dependency '{name}' inherits from workspace.dependencies, which is not defined"
                        ),
                    ));
                }
            }
        }
    }
}

fn extract_declared_features(
    table: &TomlTable,
    manifest_path: &Path,
    issues: &mut Vec<ManifestIssue>,
) -> DeclaredFeatures {
    let mut explicit: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut hidden_optional: BTreeSet<String> = BTreeSet::new();

    if let Some(features) = table.get_table("features") {
        for (name, value) in features.iter() {
            match value.as_array() {
                Some(items) => {
                    let entries = collect_array_strings(
                        items,
                        manifest_path,
                        &format!("features.{name}"),
                        issues,
                    );
                    for entry in &entries {
                        if let Some(dep_name) = entry.strip_prefix("dep:") {
                            hidden_optional.insert(dep_name.to_owned());
                        }
                    }
                    explicit.insert(name.to_owned(), entries);
                }
                None => {
                    issues.push(ManifestIssue::new(
                        manifest_path.to_path_buf(),
                        ManifestIssueKind::InvalidManifest,
                        format!("features.{name} must be an array of strings"),
                    ));
                }
            }
        }
    }

    let mut optional_dependencies = BTreeSet::new();
    collect_optional_deps(table, &mut optional_dependencies);

    let implicit_features: BTreeSet<String> = optional_dependencies
        .iter()
        .filter(|dep| {
            !hidden_optional.contains(dep.as_str()) && !explicit.contains_key(dep.as_str())
        })
        .cloned()
        .collect();

    DeclaredFeatures {
        explicit,
        optional_dependencies,
        implicit_features,
    }
}

fn collect_optional_deps(table: &TomlTable, out: &mut BTreeSet<String>) {
    for section in ["dependencies", "build-dependencies"] {
        if let Some(deps) = table.get_table(section) {
            for (name, spec) in deps.iter() {
                if spec
                    .as_table()
                    .and_then(|t| t.get("optional"))
                    .and_then(TomlValue::as_bool)
                    == Some(true)
                {
                    out.insert(name.to_owned());
                }
            }
        }
    }
    if let Some(targets) = table.get_table("target") {
        for (_, target_cfg) in targets.iter() {
            if let Some(target_table) = target_cfg.as_table() {
                for section in ["dependencies", "build-dependencies"] {
                    if let Some(deps) = target_table.get_table(section) {
                        for (name, spec) in deps.iter() {
                            if spec
                                .as_table()
                                .and_then(|t| t.get("optional"))
                                .and_then(TomlValue::as_bool)
                                == Some(true)
                            {
                                out.insert(name.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }
}

fn extract_string_list(
    value: Option<&TomlValue>,
    field_name: &str,
    issues: &mut Vec<ManifestIssue>,
) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    match value.as_array() {
        Some(items) => collect_array_strings(items, Path::new("Cargo.toml"), field_name, issues),
        None => {
            issues.push(ManifestIssue::new(
                PathBuf::from("Cargo.toml"),
                ManifestIssueKind::InvalidManifest,
                format!("{field_name} must be an array of strings"),
            ));
            Vec::new()
        }
    }
}

fn collect_array_strings(
    items: &[TomlValue],
    manifest_path: &Path,
    field_name: &str,
    issues: &mut Vec<ManifestIssue>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item.as_str() {
            Some(text) => out.push(text.to_owned()),
            None => {
                issues.push(ManifestIssue::new(
                    manifest_path.to_path_buf(),
                    ManifestIssueKind::InvalidManifest,
                    format!("{field_name} contains a non-string entry"),
                ));
            }
        }
    }
    out
}
