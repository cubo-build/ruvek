// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Revision, working-tree change, and feature-configuration provenance for symbol snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Feature and conditional-compilation configuration recorded with a symbol snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct FeatureConfig {
    all_features: bool,
    no_default_features: bool,
    enabled_features: BTreeSet<String>,
    cfg_flags: BTreeSet<String>,
    cfg_values: BTreeMap<String, BTreeSet<String>>,
}

impl FeatureConfig {
    /// Creates a default feature configuration (no explicit extra features, default features on).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables a single Cargo feature name.
    #[must_use]
    pub fn with_feature(mut self, feature: impl Into<String>) -> Self {
        let name = feature.into();
        if !name.is_empty() {
            self.enabled_features.insert(name);
        }
        self
    }

    /// Enables multiple Cargo feature names.
    #[must_use]
    pub fn with_features<I, S>(mut self, features: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for feature in features {
            let name = feature.into();
            if !name.is_empty() {
                self.enabled_features.insert(name);
            }
        }
        self
    }

    /// Marks whether all declared workspace/package features are active.
    #[must_use]
    pub fn with_all_features(mut self, all_features: bool) -> Self {
        self.all_features = all_features;
        self
    }

    /// Marks whether default features are disabled (`--no-default-features`).
    #[must_use]
    pub fn without_default_features(mut self, no_default_features: bool) -> Self {
        self.no_default_features = no_default_features;
        self
    }

    /// Enables a bare `#[cfg(<flag>)]` flag (such as `test`, `unix`, `debug_assertions`).
    #[must_use]
    pub fn with_cfg_flag(mut self, flag: impl Into<String>) -> Self {
        let name = flag.into();
        if !name.is_empty() {
            self.cfg_flags.insert(name);
        }
        self
    }

    /// Enables a `#[cfg(<key> = "<value>")]` predicate (such as `target_os = "macos"`).
    #[must_use]
    pub fn with_cfg_value(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        let value = value.into();
        if !key.is_empty() {
            self.cfg_values.entry(key).or_default().insert(value);
        }
        self
    }

    /// Returns whether all features are enabled.
    #[must_use]
    pub fn all_features(&self) -> bool {
        self.all_features
    }

    /// Returns whether default features are disabled.
    #[must_use]
    pub fn no_default_features(&self) -> bool {
        self.no_default_features
    }

    /// Explicitly enabled Cargo features.
    #[must_use]
    pub fn enabled_features(&self) -> &BTreeSet<String> {
        &self.enabled_features
    }

    /// Explicitly enabled bare `cfg` flags.
    #[must_use]
    pub fn cfg_flags(&self) -> &BTreeSet<String> {
        &self.cfg_flags
    }

    /// Explicitly enabled `cfg` key-value predicates.
    #[must_use]
    pub fn cfg_values(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.cfg_values
    }

    /// Returns `true` if a Cargo feature is active under this configuration.
    #[must_use]
    pub fn is_feature_enabled(&self, feature: &str) -> bool {
        if self.all_features {
            return true;
        }
        if feature == "default" && !self.no_default_features {
            return true;
        }
        self.enabled_features.contains(feature)
    }

    /// Resolves transitive Cargo features for one package using its declared `[features]` table.
    pub(super) fn resolve_for_package<'a>(
        &'a self,
        declared: Option<&crate::project::manifests::DeclaredFeatures>,
    ) -> ResolvedFeatureConfig<'a> {
        let mut effective = BTreeSet::new();
        let has_manifest = declared.is_some();
        if let Some(declared) = declared {
            if self.all_features {
                effective.extend(declared.explicit().keys().cloned());
                effective.extend(declared.implicit_features().iter().cloned());
            } else {
                let mut queue: Vec<String> = Vec::new();
                if !self.no_default_features && declared.explicit().contains_key("default") {
                    effective.insert("default".to_owned());
                    queue.push("default".to_owned());
                }
                for feat in &self.enabled_features {
                    let is_declared = declared.explicit().contains_key(feat)
                        || declared.implicit_features().contains(feat);
                    if is_declared && effective.insert(feat.clone()) {
                        queue.push(feat.clone());
                    }
                }
                while let Some(current) = queue.pop() {
                    if let Some(deps) = declared.explicit().get(&current) {
                        for dep in deps {
                            if dep.starts_with("dep:") {
                                continue;
                            }
                            if let Some((prefix, _)) = dep.split_once('/') {
                                // `pkg/feat` enables implicit feature `pkg` if present, whereas
                                // `pkg?/feat` is weak and does not activate `pkg`.
                                if !prefix.ends_with('?')
                                    && declared.implicit_features().contains(prefix)
                                    && effective.insert(prefix.to_owned())
                                {
                                    queue.push(prefix.to_owned());
                                }
                                continue;
                            }
                            if effective.insert(dep.clone()) {
                                queue.push(dep.clone());
                            }
                        }
                    }
                }
            }
        } else {
            effective.extend(self.enabled_features.iter().cloned());
        }
        ResolvedFeatureConfig {
            base: self,
            effective_features: effective,
            has_manifest,
        }
    }

    /// Deterministic canonical representation used for snapshot fingerprints and comparisons.
    #[must_use]
    pub fn canonical_label(&self) -> String {
        let mut out = String::new();
        out.push_str(if self.all_features { "all" } else { "selected" });
        if self.no_default_features {
            out.push_str(",no-default");
        } else {
            out.push_str(",default");
        }
        if !self.enabled_features.is_empty() {
            out.push_str(",features=[");
            for (idx, feature) in self.enabled_features.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(feature);
            }
            out.push(']');
        }
        if !self.cfg_flags.is_empty() {
            out.push_str(",cfg=[");
            for (idx, flag) in self.cfg_flags.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(flag);
            }
            out.push(']');
        }
        if !self.cfg_values.is_empty() {
            out.push_str(",cfg_kv=[");
            let mut first = true;
            for (key, values) in &self.cfg_values {
                for value in values {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(key);
                    out.push('=');
                    out.push_str(value);
                }
            }
            out.push(']');
        }
        out
    }

    pub(super) fn hash_into(&self, hasher: &mut Sha256) {
        hasher.update(b"feature-config-v1\0");
        hasher.update(self.canonical_label().as_bytes());
        hasher.update(b"\0");
    }
}

/// Package-scoped feature configuration with transitive `[features]` closure resolved.
pub(super) struct ResolvedFeatureConfig<'a> {
    base: &'a FeatureConfig,
    effective_features: BTreeSet<String>,
    has_manifest: bool,
}

impl ResolvedFeatureConfig<'_> {
    pub(super) fn is_feature_enabled(&self, feature: &str) -> bool {
        if self.has_manifest {
            return self.effective_features.contains(feature);
        }
        if self.base.all_features {
            return true;
        }
        self.effective_features.contains(feature)
    }

    pub(super) fn cfg_flags(&self) -> &BTreeSet<String> {
        self.base.cfg_flags()
    }

    pub(super) fn cfg_values(&self) -> &BTreeMap<String, BTreeSet<String>> {
        self.base.cfg_values()
    }
}

/// Kind of local working-tree modification recorded with a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum WorkingChangeKind {
    Modified,
    Added,
    Removed,
    Untracked,
}

impl WorkingChangeKind {
    /// Stable lowercase label for structured reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Modified => "modified",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Untracked => "untracked",
        }
    }
}

/// A single local working-tree change observed or declared for a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkingChange {
    path: PathBuf,
    kind: WorkingChangeKind,
}

impl WorkingChange {
    /// Creates a working-tree change record for a relative workspace path.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, kind: WorkingChangeKind) -> Self {
        Self {
            path: path.into(),
            kind,
        }
    }

    /// Relative path affected in the working tree.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Kind of local change.
    #[must_use]
    pub fn kind(&self) -> WorkingChangeKind {
        self.kind
    }
}

/// Working-tree state captured alongside a symbol snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkingTreeState {
    changes: Vec<WorkingChange>,
    digest: String,
    status_known: bool,
}

impl WorkingTreeState {
    pub(super) fn from_changes(mut changes: Vec<WorkingChange>, status_known: bool) -> Self {
        changes.sort();
        changes.dedup();
        let mut hasher = Sha256::new();
        hasher.update(b"working-tree-v1\0");
        hasher.update(if status_known {
            b"known\0"
        } else {
            b"unknown\0"
        });
        for change in &changes {
            hasher.update(change.kind.as_str().as_bytes());
            hasher.update(b":");
            hasher.update(change.path.to_string_lossy().as_bytes());
            hasher.update(b"\0");
        }
        Self {
            changes,
            digest: hasher.finish_hex(),
            status_known,
        }
    }

    /// Returns `true` when working-tree status is known and no local changes were recorded.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.status_known && self.changes.is_empty()
    }

    /// Returns `true` when working-tree change tracking was explicitly supplied or observed.
    #[must_use]
    pub fn status_known(&self) -> bool {
        self.status_known
    }

    /// Recorded local working-tree changes in deterministic order.
    #[must_use]
    pub fn changes(&self) -> &[WorkingChange] {
        &self.changes
    }

    /// Deterministic SHA-256 hex digest of the recorded working-tree state.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Immutable provenance binding a symbol snapshot to exact source bytes,
/// manifest inventory, working-tree changes, and feature configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRevision {
    source_fingerprint: String,
    manifest_fingerprint: Option<String>,
    revision_label: Option<String>,
    working_tree: WorkingTreeState,
    feature_config: FeatureConfig,
}

impl SnapshotRevision {
    pub(super) fn new(
        source_fingerprint: String,
        manifest_fingerprint: Option<String>,
        revision_label: Option<String>,
        working_tree: WorkingTreeState,
        feature_config: FeatureConfig,
    ) -> Self {
        Self {
            source_fingerprint,
            manifest_fingerprint,
            revision_label,
            working_tree,
            feature_config,
        }
    }

    /// Deterministic SHA-256 hex digest over all discovered source files,
    /// discovery/read issues, manifest fingerprint, and working-tree state.
    #[must_use]
    pub fn source_fingerprint(&self) -> &str {
        &self.source_fingerprint
    }

    /// Manifest inventory fingerprint from `project::manifests`, when a Cargo manifest was present.
    #[must_use]
    pub fn manifest_fingerprint(&self) -> Option<&str> {
        self.manifest_fingerprint.as_deref()
    }

    /// Optional caller-supplied VCS commit SHA or snapshot label.
    #[must_use]
    pub fn revision_label(&self) -> Option<&str> {
        self.revision_label.as_deref()
    }

    /// Recorded local working-tree changes at snapshot time.
    #[must_use]
    pub fn working_tree(&self) -> &WorkingTreeState {
        &self.working_tree
    }

    /// Feature and `cfg` configuration active when the snapshot was built.
    #[must_use]
    pub fn feature_config(&self) -> &FeatureConfig {
        &self.feature_config
    }
}

impl fmt::Display for SnapshotRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(label) = &self.revision_label {
            write!(
                f,
                "{label}@{}",
                &self.source_fingerprint[..12.min(self.source_fingerprint.len())]
            )
        } else {
            write!(
                f,
                "{}",
                &self.source_fingerprint[..12.min(self.source_fingerprint.len())]
            )
        }
    }
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Minimal pure-`std` SHA-256 hasher for deterministic snapshot fingerprints.
pub(super) struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub(super) fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            if data.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&data[..need]);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    pub(super) fn finish_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_len = if self.buffer_len <= 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        let zeros = [0u8; 64];
        let mut remaining = pad_len;
        while remaining > 0 {
            let chunk = remaining.min(64);
            self.update(&zeros[..chunk]);
            remaining -= chunk;
        }
        self.update(&bit_len.to_be_bytes());
        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(hex, "{word:08x}");
        }
        hex
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
