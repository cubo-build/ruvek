// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unified library query and rendering for both structured and text symbol lookups.

use std::collections::BTreeSet;
use std::io::{self, Write};

use crate::check::wire_path;

use super::cfg::CfgState;
use super::external::{
    ExternalRecord, ExternalRejectionReason, RejectedExternalRecord, SupplementaryCoverage,
    SupplementaryFact, validate_provenance,
};
use super::extract::{CoverageGap, SymbolKind, SymbolRecord};
use super::provenance::SnapshotRevision;

/// Overall status of a symbol lookup against a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupStatus {
    /// One or more matching source symbols were found.
    Found,
    /// Indexing was complete for this snapshot and no matching symbol exists.
    NotFound,
    /// No matching symbol was found, and indexing coverage is incomplete (for example due
    /// to generated declarations, parse/read errors, or unresolved `cfg` predicates).
    NotFoundIncomplete,
    /// The snapshot is stale relative to the current workspace state; stale matches are withheld.
    Stale,
}

impl LookupStatus {
    /// Stable lowercase label for structured and text output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::NotFound => "not_found",
            Self::NotFoundIncomplete => "not_found_incomplete",
            Self::Stale => "stale",
        }
    }
}

/// Overall completeness of source indexing for a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoverageStatus {
    /// Every discovered source file was read and parsed cleanly without coverage gaps.
    Complete,
    /// At least one discovery, read, parse, generated-declaration, unresolved-cfg, or staleness gap occurred.
    Incomplete,
}

impl CoverageStatus {
    /// Stable lowercase label for structured and text output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Coverage accounting for a symbol snapshot or query result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexCoverage {
    status: CoverageStatus,
    discovered_files: usize,
    parsed_files: usize,
    indexed_symbols: usize,
    inactive_cfg_symbols: usize,
    gaps: Vec<CoverageGap>,
}

impl IndexCoverage {
    pub(super) fn new(
        discovered_files: usize,
        parsed_files: usize,
        walked_roots: usize,
        indexed_symbols: usize,
        inactive_cfg_symbols: usize,
        mut gaps: Vec<CoverageGap>,
    ) -> Self {
        gaps.sort();
        gaps.dedup();
        let status = if gaps.is_empty()
            && discovered_files > 0
            && parsed_files == discovered_files
            && walked_roots > 0
        {
            CoverageStatus::Complete
        } else {
            CoverageStatus::Incomplete
        };
        Self {
            status,
            discovered_files,
            parsed_files,
            indexed_symbols,
            inactive_cfg_symbols,
            gaps,
        }
    }

    pub(super) fn with_extra_gap(&self, gap: CoverageGap) -> Self {
        let mut gaps = self.gaps.clone();
        gaps.push(gap);
        gaps.sort();
        gaps.dedup();
        Self {
            status: CoverageStatus::Incomplete,
            discovered_files: self.discovered_files,
            parsed_files: self.parsed_files,
            indexed_symbols: self.indexed_symbols,
            inactive_cfg_symbols: self.inactive_cfg_symbols,
            gaps,
        }
    }

    /// Overall coverage status (`Complete` or `Incomplete`).
    #[must_use]
    pub fn status(&self) -> CoverageStatus {
        self.status
    }

    /// Returns `true` when coverage is complete with zero gaps.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.status == CoverageStatus::Complete
    }

    /// Number of Rust source files discovered.
    #[must_use]
    pub fn discovered_files(&self) -> usize {
        self.discovered_files
    }

    /// Number of discovered Rust source files parsed cleanly.
    #[must_use]
    pub fn parsed_files(&self) -> usize {
        self.parsed_files
    }

    /// Total number of declarations extracted across parsed files.
    #[must_use]
    pub fn indexed_symbols(&self) -> usize {
        self.indexed_symbols
    }

    /// Number of extracted declarations excluded by inactive `#[cfg(...)]` predicates.
    #[must_use]
    pub fn inactive_cfg_symbols(&self) -> usize {
        self.inactive_cfg_symbols
    }

    /// Explicit coverage gaps preventing complete certification.
    #[must_use]
    pub fn gaps(&self) -> &[CoverageGap] {
        &self.gaps
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NameMatcher {
    BareOrSuffix(String),
    ExactQualified(String),
}

/// Library query specification shared by structured and text symbol lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolQuery {
    matcher: NameMatcher,
    kind: Option<SymbolKind>,
    module_prefix: Option<String>,
    include_inactive_cfg: bool,
    external_records: Vec<ExternalRecord>,
}

impl SymbolQuery {
    /// Matches symbols by bare identifier (for example `"compute"`) or qualified suffix.
    #[must_use]
    pub fn by_name(name: impl Into<String>) -> Self {
        Self {
            matcher: NameMatcher::BareOrSuffix(name.into()),
            kind: None,
            module_prefix: None,
            include_inactive_cfg: false,
            external_records: Vec::new(),
        }
    }

    /// Matches symbols with an exact fully qualified path (for example `"demo::alpha::compute"`).
    #[must_use]
    pub fn by_qualified_name(qualified_name: impl Into<String>) -> Self {
        Self {
            matcher: NameMatcher::ExactQualified(qualified_name.into()),
            kind: None,
            module_prefix: None,
            include_inactive_cfg: false,
            external_records: Vec::new(),
        }
    }

    /// Restricts matches to a specific [`SymbolKind`].
    #[must_use]
    pub fn with_kind(mut self, kind: SymbolKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Restricts matches to symbols under the given module prefix.
    #[must_use]
    pub fn in_module(mut self, module_prefix: impl Into<String>) -> Self {
        self.module_prefix = Some(module_prefix.into());
        self
    }

    /// Controls whether symbols excluded by `#[cfg(...)]` are returned (default: `false`).
    #[must_use]
    pub fn include_inactive_cfg(mut self, include: bool) -> Self {
        self.include_inactive_cfg = include;
        self
    }

    /// Attaches optional external consumer records to be validated against snapshot provenance.
    #[must_use]
    pub fn with_external_records<I>(mut self, records: I) -> Self
    where
        I: IntoIterator<Item = ExternalRecord>,
    {
        self.external_records.extend(records);
        self
    }

    /// Text label of the queried symbol pattern.
    #[must_use]
    pub fn target(&self) -> &str {
        match &self.matcher {
            NameMatcher::BareOrSuffix(name) | NameMatcher::ExactQualified(name) => name,
        }
    }

    fn matches_symbol(&self, symbol: &SymbolRecord) -> bool {
        if !self.include_inactive_cfg && symbol.cfg_state() == CfgState::Inactive {
            return false;
        }
        if let Some(kind) = self.kind
            && symbol.kind() != kind
        {
            return false;
        }
        if let Some(prefix) = &self.module_prefix {
            let in_mod = symbol.module_path() == prefix
                || symbol
                    .module_path()
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with("::"));
            if !in_mod {
                return false;
            }
        }
        match &self.matcher {
            NameMatcher::ExactQualified(exact) => symbol.qualified_name() == exact,
            NameMatcher::BareOrSuffix(pattern) => {
                symbol.name() == pattern
                    || symbol.qualified_name() == pattern
                    || symbol
                        .qualified_name()
                        .strip_suffix(pattern.as_str())
                        .is_some_and(|head| head.ends_with("::"))
            }
        }
    }
}

/// One matched source symbol with any validated non-authoritative supplementary facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolMatch {
    symbol: SymbolRecord,
    supplementary: Vec<SupplementaryFact>,
}

impl SymbolMatch {
    /// Authoritative source-extracted symbol record.
    #[must_use]
    pub fn symbol(&self) -> &SymbolRecord {
        &self.symbol
    }

    /// Non-authoritative supplementary facts from matching external providers.
    #[must_use]
    pub fn supplementary(&self) -> &[SupplementaryFact] {
        &self.supplementary
    }
}

/// Structured result of a symbol query, also directly renderable as text or JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryResult {
    query_target: String,
    status: LookupStatus,
    matches: Vec<SymbolMatch>,
    revision: SnapshotRevision,
    index_coverage: IndexCoverage,
    supplementary_coverage: SupplementaryCoverage,
    rejected_external: Vec<RejectedExternalRecord>,
}

impl QueryResult {
    pub(super) fn stale(
        query: &SymbolQuery,
        revision: SnapshotRevision,
        index_coverage: IndexCoverage,
        stale_gap: CoverageGap,
    ) -> Self {
        Self {
            query_target: query.target().to_owned(),
            status: LookupStatus::Stale,
            matches: Vec::new(),
            revision,
            index_coverage: index_coverage.with_extra_gap(stale_gap),
            supplementary_coverage: SupplementaryCoverage::Unknown {
                reason: "snapshot is stale; supplementary records were not applied".to_owned(),
            },
            rejected_external: Vec::new(),
        }
    }

    pub(super) fn execute(
        query: &SymbolQuery,
        symbols: &[SymbolRecord],
        revision: &SnapshotRevision,
        index_coverage: &IndexCoverage,
    ) -> Self {
        let mut matched: Vec<SymbolMatch> = symbols
            .iter()
            .filter(|symbol| query.matches_symbol(symbol))
            .cloned()
            .map(|symbol| SymbolMatch {
                symbol,
                supplementary: Vec::new(),
            })
            .collect();

        matched.sort_by(|left, right| {
            left.symbol
                .qualified_name()
                .cmp(right.symbol.qualified_name())
                .then_with(|| left.symbol.location().cmp(right.symbol.location()))
                .then_with(|| left.symbol.signature().cmp(right.symbol.signature()))
        });

        let mut rejected_external = Vec::new();
        let mut accepted_providers = BTreeSet::new();
        let mut accepted_count = 0usize;

        for record in &query.external_records {
            if let Err(rejection) = validate_provenance(record, revision) {
                rejected_external.push(rejection);
                continue;
            }
            let name_matches: Vec<usize> = matched
                .iter()
                .enumerate()
                .filter(|(_, m)| m.symbol.qualified_name() == record.qualified_name())
                .map(|(idx, _)| idx)
                .collect();

            if name_matches.is_empty() {
                // Source evidence is authoritative: an external record cannot invent
                // a symbol that is absent from source.
                let exists_anywhere = symbols.iter().any(|s| {
                    s.qualified_name() == record.qualified_name()
                        && (query.include_inactive_cfg || s.cfg_state() != CfgState::Inactive)
                });
                if !exists_anywhere {
                    rejected_external.push(RejectedExternalRecord::new(
                        record.provider_id(),
                        record.qualified_name(),
                        ExternalRejectionReason::MissingInSource,
                        "external record cannot override absent source declaration",
                    ));
                }
                continue;
            }

            let mut target_matches: Vec<usize> = if let Some(loc_hint) = record.location_hint() {
                let expected_path = wire_path(loc_hint);
                let filtered: Vec<usize> = name_matches
                    .into_iter()
                    .filter(|&idx| {
                        wire_path(matched[idx].symbol.location().path()) == expected_path
                    })
                    .collect();
                if filtered.is_empty() {
                    rejected_external.push(RejectedExternalRecord::new(
                        record.provider_id(),
                        record.qualified_name(),
                        ExternalRejectionReason::SourceConflict,
                        format!(
                            "external location hint '{expected_path}' does not match any source location for '{}'",
                            record.qualified_name()
                        ),
                    ));
                    continue;
                }
                filtered
            } else {
                name_matches
            };

            if let Some(sig_hint) = record.signature_hint() {
                let filtered: Vec<usize> = target_matches
                    .into_iter()
                    .filter(|&idx| matched[idx].symbol.signature() == sig_hint)
                    .collect();
                if filtered.is_empty() {
                    rejected_external.push(RejectedExternalRecord::new(
                        record.provider_id(),
                        record.qualified_name(),
                        ExternalRejectionReason::SourceConflict,
                        format!(
                            "external signature hint '{sig_hint}' conflicts with source signature(s) for '{}'",
                            record.qualified_name()
                        ),
                    ));
                    continue;
                }
                target_matches = filtered;
            }

            if target_matches.len() > 1 {
                rejected_external.push(RejectedExternalRecord::new(
                    record.provider_id(),
                    record.qualified_name(),
                    ExternalRejectionReason::SourceConflict,
                    format!(
                        "external record is ambiguous across {} matching occurrences of '{}'; provide location_hint and/or signature_hint to disambiguate",
                        target_matches.len(),
                        record.qualified_name()
                    ),
                ));
                continue;
            }

            if let Some(&idx) = target_matches.first() {
                matched[idx]
                    .supplementary
                    .push(SupplementaryFact::from_record(record));
                accepted_providers.insert(record.provider_id().to_owned());
                accepted_count += 1;
            }
        }

        let supplementary_coverage = if query.external_records.is_empty() {
            SupplementaryCoverage::Unknown {
                reason: "no external provider records supplied".to_owned(),
            }
        } else if accepted_count == 0 {
            SupplementaryCoverage::Unknown {
                reason: format!(
                    "no external records matched this snapshot revision, features, and source evidence ({} rejected)",
                    rejected_external.len()
                ),
            }
        } else {
            SupplementaryCoverage::Available {
                providers: accepted_providers,
                accepted_records: accepted_count,
                rejected_records: rejected_external.len(),
            }
        };

        let status = if !matched.is_empty() {
            LookupStatus::Found
        } else if index_coverage.is_complete() && index_coverage.gaps().is_empty() {
            LookupStatus::NotFound
        } else {
            LookupStatus::NotFoundIncomplete
        };

        Self {
            query_target: query.target().to_owned(),
            status,
            matches: matched,
            revision: revision.clone(),
            index_coverage: index_coverage.clone(),
            supplementary_coverage,
            rejected_external,
        }
    }

    /// Queried symbol name or qualified path.
    #[must_use]
    pub fn query_target(&self) -> &str {
        &self.query_target
    }

    /// Overall lookup status (`Found`, `NotFound`, `NotFoundIncomplete`, or `Stale`).
    #[must_use]
    pub fn status(&self) -> LookupStatus {
        self.status
    }

    /// Matched source symbols in deterministic order.
    #[must_use]
    pub fn matches(&self) -> &[SymbolMatch] {
        &self.matches
    }

    /// Snapshot revision, working-tree state, and feature configuration.
    #[must_use]
    pub fn revision(&self) -> &SnapshotRevision {
        &self.revision
    }

    /// Source indexing coverage accounting.
    #[must_use]
    pub fn index_coverage(&self) -> &IndexCoverage {
        &self.index_coverage
    }

    /// Optional external provider coverage status.
    #[must_use]
    pub fn supplementary_coverage(&self) -> &SupplementaryCoverage {
        &self.supplementary_coverage
    }

    /// External records that were rejected due to provenance, scope, or source conflict.
    #[must_use]
    pub fn rejected_external(&self) -> &[RejectedExternalRecord] {
        &self.rejected_external
    }

    /// Renders a deterministic plain-text view directly from this structured query result.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut buf = Vec::new();
        let _ = self.write_text(&mut buf);
        String::from_utf8(buf).unwrap_or_default()
    }

    /// Writes a deterministic plain-text view directly from this structured query result.
    pub fn write_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "query: {} status={} coverage={} supplementary={} revision={} features={}",
            self.query_target,
            self.status.as_str(),
            self.index_coverage.status().as_str(),
            self.supplementary_coverage.as_str(),
            self.revision,
            self.revision.feature_config().canonical_label(),
        )?;
        for entry in &self.matches {
            let sym = entry.symbol();
            let loc = sym.location();
            writeln!(
                out,
                "match: {} [{}] {}:{}:{} | {}",
                sym.qualified_name(),
                sym.kind().as_str(),
                wire_path(loc.path()),
                loc.line(),
                loc.column(),
                sym.signature(),
            )?;
            for fact in entry.supplementary() {
                if !fact.notes().is_empty() {
                    writeln!(
                        out,
                        "  supplementary[{}]: {}",
                        fact.provider_id(),
                        fact.notes().join("; "),
                    )?;
                }
            }
        }
        for gap in self.index_coverage.gaps() {
            writeln!(
                out,
                "coverage-gap: [{}] {} — {}",
                gap.kind().as_str(),
                wire_path(gap.path()),
                gap.message(),
            )?;
        }
        for rejected in &self.rejected_external {
            writeln!(
                out,
                "rejected-external: [{}] {} ({}) — {}",
                rejected.reason().as_str(),
                rejected.provider_id(),
                rejected.qualified_name(),
                rejected.detail(),
            )?;
        }
        Ok(())
    }

    /// Writes a deterministic JSON representation directly from this structured query result.
    pub fn write_json(&self, out: &mut dyn Write) -> io::Result<()> {
        write!(
            out,
            "{{\"query\":{},\"status\":{},\"coverage\":{},\"supplementary_coverage\":{},\"revision\":{},\"features\":{},\"matches\":[",
            json_str(&self.query_target),
            json_str(self.status.as_str()),
            json_str(self.index_coverage.status().as_str()),
            json_str(self.supplementary_coverage.as_str()),
            json_str(self.revision.source_fingerprint()),
            json_str(&self.revision.feature_config().canonical_label()),
        )?;
        for (idx, entry) in self.matches.iter().enumerate() {
            if idx > 0 {
                out.write_all(b",")?;
            }
            let sym = entry.symbol();
            let loc = sym.location();
            write!(
                out,
                "{{\"qualified_name\":{},\"kind\":{},\"visibility\":{},\"signature\":{},\"path\":{},\"line\":{},\"column\":{},\"cfg_state\":{}}}",
                json_str(sym.qualified_name()),
                json_str(sym.kind().as_str()),
                json_str(sym.visibility().as_str()),
                json_str(sym.signature()),
                json_str(&wire_path(loc.path())),
                loc.line(),
                loc.column(),
                json_str(sym.cfg_state().as_str()),
            )?;
        }
        out.write_all(b"],\"gaps\":[")?;
        for (idx, gap) in self.index_coverage.gaps().iter().enumerate() {
            if idx > 0 {
                out.write_all(b",")?;
            }
            write!(
                out,
                "{{\"kind\":{},\"path\":{},\"message\":{}}}",
                json_str(gap.kind().as_str()),
                json_str(&wire_path(gap.path())),
                json_str(gap.message()),
            )?;
        }
        out.write_all(b"]}")
    }
}

fn json_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\u{1f}' => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(ch));
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}
