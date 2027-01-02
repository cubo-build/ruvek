// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::config::{ParsedLine, ParsedLineKind, parse_document};
use super::{
    EffectiveConfig, InitError, InvocationOverrides, Module, Preset, ProjectConfig, load_project,
    resolve_effective,
};

/// Explicit confirmation gate required before persisting `ruvek.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// Preview only; do not write to disk.
    PreviewOnly,
    /// User or caller explicitly confirmed persisting the previewed change.
    Confirmed,
}

/// Outcome of applying an [`InitPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyOutcome {
    /// `ruvek.toml` already matched the requested configuration; nothing was written.
    Unchanged,
    /// `ruvek.toml` was created or updated with the previewed configuration.
    Written {
        /// Path that was written.
        path: PathBuf,
    },
}

/// Requested project configuration changes plus optional transient invocation overrides.
///
/// Requested `preset` and `modules` changes are proposed for `ruvek.toml` and
/// persisted only after [`Confirmation::Confirmed`]. Values in `overrides` affect
/// only [`InitPlan::effective`] and are never persisted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitRequest {
    preset: Option<Preset>,
    modules: BTreeMap<Module, bool>,
    overrides: InvocationOverrides,
}

impl InitRequest {
    /// Creates an empty initialization request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests persisting a framework preset in `ruvek.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if a different preset was
    /// already requested in this same call.
    pub fn with_preset(mut self, preset: Preset) -> Result<Self, InitError> {
        self.set_preset(preset)?;
        Ok(self)
    }

    /// Mutably requests persisting a framework preset in `ruvek.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if a different preset was
    /// already requested in this same call.
    pub fn set_preset(&mut self, preset: Preset) -> Result<(), InitError> {
        if let Some(existing) = self.preset
            && existing != preset
        {
            return Err(InitError::ConflictingOverride {
                setting: "preset".to_owned(),
            });
        }
        self.preset = Some(preset);
        Ok(())
    }

    /// Requests enabling `module` in `ruvek.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if the same module was
    /// already requested to be disabled.
    pub fn enable_module(mut self, module: Module) -> Result<Self, InitError> {
        self.set_module(module, true)?;
        Ok(self)
    }

    /// Requests disabling `module` in `ruvek.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if the same module was
    /// already requested to be enabled.
    pub fn disable_module(mut self, module: Module) -> Result<Self, InitError> {
        self.set_module(module, false)?;
        Ok(self)
    }

    /// Mutably requests setting `module` to `enabled` in `ruvek.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if the same module was
    /// already requested with the opposite state.
    pub fn set_module(&mut self, module: Module, enabled: bool) -> Result<(), InitError> {
        if let Some(&existing) = self.modules.get(&module)
            && existing != enabled
        {
            return Err(InitError::ConflictingOverride {
                setting: format!("modules.{module}"),
            });
        }
        self.modules.insert(module, enabled);
        Ok(())
    }

    /// Adds a transient invocation-only preset override (never persisted).
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if a different preset override
    /// was already set.
    pub fn with_override_preset(mut self, preset: Preset) -> Result<Self, InitError> {
        self.overrides.set_preset(preset)?;
        Ok(self)
    }

    /// Adds a transient invocation-only module override (never persisted).
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if the same module was already
    /// overridden to the opposite state.
    pub fn with_override_module(
        mut self,
        module: Module,
        enabled: bool,
    ) -> Result<Self, InitError> {
        self.overrides.set_module(module, enabled)?;
        Ok(self)
    }

    /// Replaces the invocation-only overrides attached to this request.
    #[must_use]
    pub fn with_overrides(mut self, overrides: InvocationOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// Mutable access to invocation-only overrides.
    pub fn overrides_mut(&mut self) -> &mut InvocationOverrides {
        &mut self.overrides
    }

    /// Invocation-only overrides attached to this request.
    #[must_use]
    pub const fn overrides(&self) -> &InvocationOverrides {
        &self.overrides
    }
}

/// One line of a minimal configuration diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffLine {
    /// Unchanged line preserved from the existing configuration.
    Context(String),
    /// Line removed from the existing configuration.
    Removed(String),
    /// Line added in the proposed configuration.
    Added(String),
}

/// Minimal line-level diff between the existing and proposed `ruvek.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigDiff {
    lines: Vec<DiffLine>,
}

impl ConfigDiff {
    /// Whether the proposed configuration makes no textual change.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self
            .lines
            .iter()
            .any(|line| matches!(line, DiffLine::Added(_) | DiffLine::Removed(_)))
    }

    /// Ordered diff lines.
    #[must_use]
    pub fn lines(&self) -> &[DiffLine] {
        &self.lines
    }

    /// Writes the diff in unified-like `+` / `-` / ` ` line notation.
    ///
    /// # Errors
    ///
    /// Propagates any write error from `out`.
    pub fn write_text(&self, out: &mut dyn Write) -> io::Result<()> {
        for line in &self.lines {
            match line {
                DiffLine::Context(text) => writeln!(out, " {text}")?,
                DiffLine::Removed(text) => writeln!(out, "-{text}")?,
                DiffLine::Added(text) => writeln!(out, "+{text}")?,
            }
        }
        Ok(())
    }
}

/// Idempotent preview of a project initialization or update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitPlan {
    path: PathBuf,
    existed: bool,
    original_text: Option<String>,
    proposed_text: String,
    current_project: Option<ProjectConfig>,
    proposed_project: ProjectConfig,
    effective: EffectiveConfig,
    diff: ConfigDiff,
}

impl InitPlan {
    /// Target `ruvek.toml` path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `ruvek.toml` already existed before planning.
    #[must_use]
    pub const fn existed(&self) -> bool {
        self.existed
    }

    /// Whether confirming this plan would make no change to `ruvek.toml`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.existed && self.diff.is_empty()
    }

    /// Minimal diff between the existing file and the proposed file.
    #[must_use]
    pub const fn diff(&self) -> &ConfigDiff {
        &self.diff
    }

    /// Existing project configuration before applying this plan, if `ruvek.toml` existed.
    #[must_use]
    pub fn current_project(&self) -> Option<&ProjectConfig> {
        self.current_project.as_ref()
    }

    /// Proposed persisted project configuration (never includes invocation overrides).
    #[must_use]
    pub const fn proposed_project(&self) -> &ProjectConfig {
        &self.proposed_project
    }

    /// Effective configuration for this invocation after resolving built-in
    /// defaults, framework preset, proposed project settings, and invocation overrides.
    #[must_use]
    pub const fn effective(&self) -> &EffectiveConfig {
        &self.effective
    }

    /// Proposed contents of `ruvek.toml`.
    #[must_use]
    pub fn proposed_text(&self) -> &str {
        &self.proposed_text
    }

    /// Writes a human-readable preview shared by CLI and SDK.
    ///
    /// # Errors
    ///
    /// Propagates any write error from `out`.
    pub fn write_preview(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.is_empty() {
            writeln!(
                out,
                "Preview: no changes to {} (already up to date).",
                self.path.display()
            )?;
        } else {
            writeln!(
                out,
                "Preview: proposed changes to {} (not written; confirm to persist):",
                self.path.display()
            )?;
            self.diff.write_text(out)?;
        }
        writeln!(out, "\nEffective configuration:")?;
        self.effective.write_text(out)
    }

    /// Persists the previewed change to `ruvek.toml` only when explicitly confirmed.
    ///
    /// Verifies that `ruvek.toml` has not changed on disk since [`plan_init`] ran.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConfirmationRequired`] when `confirmation` is not
    /// [`Confirmation::Confirmed`], [`InitError::StalePlan`] if the target file
    /// changed since preview, [`InitError::NotRegularFile`] if the target path
    /// is not a regular file, or an I/O error if reading or writing fails.
    pub fn apply(&self, confirmation: Confirmation) -> Result<ApplyOutcome, InitError> {
        if confirmation != Confirmation::Confirmed {
            return Err(InitError::ConfirmationRequired);
        }
        self.verify_disk_snapshot()?;
        if self.is_empty() {
            return Ok(ApplyOutcome::Unchanged);
        }
        fs::write(&self.path, &self.proposed_text).map_err(|source| InitError::Write {
            path: self.path.clone(),
            source,
        })?;
        Ok(ApplyOutcome::Written {
            path: self.path.clone(),
        })
    }

    fn verify_disk_snapshot(&self) -> Result<(), InitError> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if self.existed {
                    return Err(InitError::StalePlan {
                        path: self.path.clone(),
                    });
                }
                Ok(())
            }
            Err(source) => Err(InitError::Read {
                path: self.path.clone(),
                source,
            }),
            Ok(meta) if !meta.is_file() => Err(InitError::NotRegularFile(self.path.clone())),
            Ok(_) => {
                if !self.existed {
                    return Err(InitError::StalePlan {
                        path: self.path.clone(),
                    });
                }
                let current = fs::read_to_string(&self.path).map_err(|source| InitError::Read {
                    path: self.path.clone(),
                    source,
                })?;
                if self.original_text.as_deref() != Some(current.as_str()) {
                    return Err(InitError::StalePlan {
                        path: self.path.clone(),
                    });
                }
                Ok(())
            }
        }
    }
}

/// Reads the existing `ruvek.toml` (if any), resolves effective configuration,
/// and builds an idempotent preview without writing to disk.
///
/// # Errors
///
/// Returns an error if the existing `ruvek.toml` cannot be read, is not a
/// regular file, has an invalid schema version, contains unknown settings, or
/// has invalid syntax.
pub fn plan_init(root: impl AsRef<Path>, request: &InitRequest) -> Result<InitPlan, InitError> {
    let loaded = load_project(root)?;
    let existed = loaded.exists();
    let current_project = existed.then(|| loaded.config().clone());
    let mut proposed_project = loaded.config().clone();

    if let Some(preset) = request.preset {
        proposed_project.set_preset(preset);
    }
    for (&module, &enabled) in &request.modules {
        proposed_project.set_module(module, enabled);
    }

    let original_text = loaded.raw_text().map(str::to_owned);
    let proposed_text = match (&original_text, &current_project) {
        (Some(original), Some(current)) if current == &proposed_project => original.clone(),
        (Some(original), Some(current)) => {
            patch_existing(original, current, &proposed_project, loaded.path())?
        }
        _ => proposed_project.render_canonical(),
    };

    let diff = compute_diff(original_text.as_deref().unwrap_or(""), &proposed_text);
    let effective = resolve_effective(Some(&proposed_project), &request.overrides);

    Ok(InitPlan {
        path: loaded.path().to_path_buf(),
        existed,
        original_text,
        proposed_text,
        current_project,
        proposed_project,
        effective,
        diff,
    })
}

fn patch_existing(
    original: &str,
    current: &ProjectConfig,
    proposed: &ProjectConfig,
    path: &Path,
) -> Result<String, InitError> {
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let bom = if original.starts_with('\u{feff}') {
        "\u{feff}"
    } else {
        ""
    };
    let (_, mut lines) = parse_document(original)?;

    // Update or insert `preset` if changed, replacing only the value token.
    if proposed.preset() != current.preset()
        && let Some(preset) = proposed.preset()
    {
        let value = format!("\"{preset}\"");
        let mut updated = false;
        let mut version_idx = None;
        for (idx, line) in lines.iter_mut().enumerate() {
            match line.kind {
                ParsedLineKind::Version => version_idx = Some(idx),
                ParsedLineKind::Preset {
                    value_start,
                    value_end,
                } => {
                    line.body.replace_range(value_start..value_end, &value);
                    updated = true;
                    break;
                }
                _ => {}
            }
        }
        if !updated {
            let Some(ver_idx) = version_idx else {
                return Err(InitError::AmbiguousPatch {
                    path: path.to_path_buf(),
                });
            };
            if lines[ver_idx].eol.is_empty() {
                lines[ver_idx].eol = eol.to_owned();
            }
            lines.insert(
                ver_idx + 1,
                ParsedLine {
                    body: format!("preset = {value}"),
                    eol: eol.to_owned(),
                    kind: ParsedLineKind::BlankOrComment,
                },
            );
        }
    }

    // Update or insert changed module entries without reformatting unrelated text.
    let mut pending: BTreeMap<Module, bool> = proposed
        .modules()
        .iter()
        .filter_map(|(&module, &enabled)| {
            (current.module(module) != Some(enabled)).then_some((module, enabled))
        })
        .collect();

    if !pending.is_empty() {
        let mut modules_header_idx = None;
        let mut last_table_module_idx = None;
        let mut last_dotted_idx = None;
        let mut next_table_after_modules_idx = None;

        for (idx, line) in lines.iter_mut().enumerate() {
            match line.kind {
                ParsedLineKind::ModulesHeader => modules_header_idx = Some(idx),
                ParsedLineKind::OtherTableHeader
                    if modules_header_idx.is_some() && next_table_after_modules_idx.is_none() =>
                {
                    next_table_after_modules_idx = Some(idx);
                }
                ParsedLineKind::Module {
                    module,
                    dotted,
                    value_start,
                    value_end,
                } => {
                    if dotted {
                        last_dotted_idx = Some(idx);
                    } else {
                        last_table_module_idx = Some(idx);
                    }
                    if let Some(enabled) = pending.remove(&module) {
                        line.body
                            .replace_range(value_start..value_end, &enabled.to_string());
                    }
                }
                _ => {}
            }
        }

        if !pending.is_empty() {
            if let Some(header_idx) = modules_header_idx {
                let insert_at = if let Some(last_mod_idx) = last_table_module_idx {
                    last_mod_idx + 1
                } else {
                    let section_end = next_table_after_modules_idx.unwrap_or(lines.len());
                    let mut pos = section_end;
                    while pos > header_idx + 1 && lines[pos - 1].body.trim().is_empty() {
                        pos -= 1;
                    }
                    pos
                };
                if lines[insert_at - 1].eol.is_empty() {
                    lines[insert_at - 1].eol = eol.to_owned();
                }
                for (offset, (module, enabled)) in pending.into_iter().enumerate() {
                    lines.insert(
                        insert_at + offset,
                        ParsedLine {
                            body: format!("{module} = {enabled}"),
                            eol: eol.to_owned(),
                            kind: ParsedLineKind::BlankOrComment,
                        },
                    );
                }
            } else if let Some(last_idx) = last_dotted_idx {
                if lines[last_idx].eol.is_empty() {
                    lines[last_idx].eol = eol.to_owned();
                }
                for (offset, (module, enabled)) in pending.into_iter().enumerate() {
                    lines.insert(
                        last_idx + 1 + offset,
                        ParsedLine {
                            body: format!("modules.{module} = {enabled}"),
                            eol: eol.to_owned(),
                            kind: ParsedLineKind::BlankOrComment,
                        },
                    );
                }
            } else {
                if let Some(last) = lines.last_mut()
                    && last.eol.is_empty()
                {
                    last.eol = eol.to_owned();
                }
                if lines
                    .last()
                    .is_some_and(|line| !line.body.trim().is_empty())
                {
                    lines.push(ParsedLine {
                        body: String::new(),
                        eol: eol.to_owned(),
                        kind: ParsedLineKind::BlankOrComment,
                    });
                }
                lines.push(ParsedLine {
                    body: "[modules]".to_owned(),
                    eol: eol.to_owned(),
                    kind: ParsedLineKind::ModulesHeader,
                });
                for (module, enabled) in pending {
                    lines.push(ParsedLine {
                        body: format!("{module} = {enabled}"),
                        eol: eol.to_owned(),
                        kind: ParsedLineKind::BlankOrComment,
                    });
                }
            }
        }
    }

    let mut out = String::from(bom);
    for line in &lines {
        out.push_str(&line.body);
        out.push_str(&line.eol);
    }
    if ProjectConfig::parse(&out).ok().as_ref() != Some(proposed) {
        return Err(InitError::AmbiguousPatch {
            path: path.to_path_buf(),
        });
    }
    Ok(out)
}

fn compute_diff(before: &str, after: &str) -> ConfigDiff {
    if before == after {
        return ConfigDiff::default();
    }
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let rows = old.len();
    let cols = new.len();

    let mut table = vec![vec![0usize; cols + 1]; rows + 1];
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            table[i][j] = if old[i] == new[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }

    let mut lines = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while i < rows && j < cols {
        if old[i] == new[j] {
            lines.push(DiffLine::Context(old[i].to_owned()));
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            lines.push(DiffLine::Removed(old[i].to_owned()));
            i += 1;
        } else {
            lines.push(DiffLine::Added(new[j].to_owned()));
            j += 1;
        }
    }
    while i < rows {
        lines.push(DiffLine::Removed(old[i].to_owned()));
        i += 1;
    }
    while j < cols {
        lines.push(DiffLine::Added(new[j].to_owned()));
        j += 1;
    }
    ConfigDiff { lines }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::CONFIG_FILE_NAME;
    use super::{
        ApplyOutcome, Confirmation, DiffLine, InitError, InitRequest, Module, Preset, plan_init,
    };

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let base = std::env::temp_dir();
            let path = base.join(format!(
                "ruvek-init-unit-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn preview_does_not_write_and_confirmation_persists_idempotently() {
        let root = TempRoot::new("idempotent");
        let request = InitRequest::new()
            .with_preset(Preset::Recommended)
            .unwrap()
            .enable_module(Module::Check)
            .unwrap();

        let first = plan_init(&root.0, &request).unwrap();
        assert!(!first.existed());
        assert!(!first.is_empty());
        assert!(!root.0.join(CONFIG_FILE_NAME).exists());
        assert!(matches!(
            first.apply(Confirmation::PreviewOnly),
            Err(InitError::ConfirmationRequired)
        ));
        assert!(!root.0.join(CONFIG_FILE_NAME).exists());

        let outcome = first.apply(Confirmation::Confirmed).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Written { .. }));

        let second = plan_init(&root.0, &request).unwrap();
        assert!(second.existed());
        assert!(second.is_empty());
        assert!(second.diff().is_empty());
        assert_eq!(
            second.apply(Confirmation::Confirmed).unwrap(),
            ApplyOutcome::Unchanged
        );
    }

    #[test]
    fn preserves_disabled_modules_comments_and_unrelated_settings() {
        let root = TempRoot::new("preserve");
        let original =
            "# Keep this comment\nversion = 1\npreset = \"strict\"\n\n[modules]\nbench = false\n";
        fs::write(root.0.join(CONFIG_FILE_NAME), original).unwrap();

        let request = InitRequest::new().enable_module(Module::Check).unwrap();
        let plan = plan_init(&root.0, &request).unwrap();
        assert!(!plan.is_empty());
        assert!(plan.proposed_text().contains("# Keep this comment"));
        assert_eq!(plan.proposed_project().preset(), Some(Preset::Strict));
        assert_eq!(plan.proposed_project().module(Module::Bench), Some(false));
        assert_eq!(plan.proposed_project().module(Module::Check), Some(true));
        assert!(
            plan.diff()
                .lines()
                .contains(&DiffLine::Added("check = true".to_owned()))
        );
    }

    #[test]
    fn rejects_stale_plan_when_file_changes_before_confirmation() {
        let root = TempRoot::new("stale");
        fs::write(
            root.0.join(CONFIG_FILE_NAME),
            "version = 1\npreset = \"recommended\"\n",
        )
        .unwrap();

        let request = InitRequest::new().enable_module(Module::Check).unwrap();
        let plan = plan_init(&root.0, &request).unwrap();

        fs::write(
            root.0.join(CONFIG_FILE_NAME),
            "version = 1\npreset = \"strict\"\n",
        )
        .unwrap();

        assert!(matches!(
            plan.apply(Confirmation::Confirmed),
            Err(InitError::StalePlan { .. })
        ));
    }

    #[test]
    fn rejects_contradictory_module_requests() {
        let err = InitRequest::new()
            .enable_module(Module::Check)
            .unwrap()
            .disable_module(Module::Check)
            .unwrap_err();
        assert!(matches!(err, InitError::ConflictingOverride { .. }));
    }

    #[test]
    fn inserts_module_before_following_rules_table_and_preserves_rules_entries() {
        let root = TempRoot::new("modules-before-rules");
        let original = concat!(
            "version = 1\n\n",
            "[modules]\n",
            "check = true\n\n",
            "[rules]\n",
            "test-conditional-assertion = \"off\"\n",
        );
        fs::write(root.0.join(CONFIG_FILE_NAME), original).unwrap();

        let request = InitRequest::new().enable_module(Module::Bench).unwrap();
        let plan = plan_init(&root.0, &request).unwrap();
        assert_eq!(
            plan.proposed_text(),
            concat!(
                "version = 1\n\n",
                "[modules]\n",
                "check = true\n",
                "bench = true\n\n",
                "[rules]\n",
                "test-conditional-assertion = \"off\"\n",
            )
        );
        assert_eq!(plan.proposed_project().module(Module::Check), Some(true));
        assert_eq!(plan.proposed_project().module(Module::Bench), Some(true));
        assert_eq!(
            plan.proposed_project()
                .rules()
                .get("test-conditional-assertion")
                .map(String::as_str),
            Some("off")
        );

        // Also handles an empty `[modules]` header followed immediately by `[rules]`.
        let empty_modules =
            "version = 1\n\n[modules]\n\n[rules]\ntest-conditional-assertion = \"off\"\n";
        fs::write(root.0.join(CONFIG_FILE_NAME), empty_modules).unwrap();
        let empty_plan = plan_init(&root.0, &request).unwrap();
        assert_eq!(
            empty_plan.proposed_text(),
            "version = 1\n\n[modules]\nbench = true\n\n[rules]\ntest-conditional-assertion = \"off\"\n"
        );
    }
}
