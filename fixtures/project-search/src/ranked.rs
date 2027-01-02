// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Candidate method: local full-text BM25-style ranked index with disk persistence,
//! cold-start reload, incremental/full update, revision freshness verification,
//! and a lossy variant for testing rejection of exact-match regressions.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

use crate::exact::{SearchHit, discover_rust_sources, wire_rel_path};
use crate::source_text::SourceFile;

/// Controls whether queries verify the live workspace revision fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StalenessMode {
    /// Serves persisted/in-memory postings without re-checking disk state.
    /// Used to reproduce stale-hit errors after symbol removal or edits.
    Unchecked,
    /// Recomputes workspace content fingerprint and refuses to serve stale hits.
    RevisionChecked,
}

/// Controls index construction strategy for single-factor ablation tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RankingVariant {
    /// Full local BM25-style index retaining exact symbol identifiers plus split
    /// sub-tokens, doc comments, and signature terms.
    FullLocalBm25,
    /// Faster/smaller lossy variant that drops compound snake_case identifiers
    /// and truncates postings per term (`max_postings = 1`), demonstrating how
    /// a faster index can lose required exact matches.
    LossyExactDrop,
}

/// Outcome of querying a [`RankedIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RankedLookup {
    Hits(Vec<SearchHit>),
    StaleIndex {
        indexed_fingerprint: String,
        current_fingerprint: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IndexedDoc {
    doc_id: usize,
    path: String,
    line: usize,
    symbol_name: String,
    doc_len: usize,
    exact_ident_terms: Vec<String>,
    text_terms: Vec<String>,
}

/// Local full-text inverted index over Rust declarations and their doc comments.
#[derive(Clone, Debug)]
pub struct RankedIndex {
    variant: RankingVariant,
    fingerprint: String,
    docs: Vec<IndexedDoc>,
    /// term -> list of (doc_id, weighted_tf)
    postings: BTreeMap<String, Vec<(usize, u32)>>,
    avg_doc_len: f64,
}

impl RankedIndex {
    /// Builds a fresh ranked index from `root` and persists it to `index_path`.
    pub fn build_and_persist(
        root: &Path,
        index_path: &Path,
        variant: RankingVariant,
    ) -> io::Result<(Self, u64)> {
        let files = discover_rust_sources(root)?;
        let index = Self::build_from_sources(&files, variant);
        let disk_bytes = index.persist(index_path)?;
        Ok((index, disk_bytes))
    }

    /// Builds a fresh ranked index purely in memory from `SourceFile`s.
    #[must_use]
    pub fn build_from_sources(files: &[SourceFile], variant: RankingVariant) -> Self {
        let fingerprint = fingerprint_sources(files);
        let mut docs = Vec::new();
        for file in files {
            extract_declaration_docs(file, variant, &mut docs);
        }
        Self::from_docs(variant, fingerprint, docs)
    }

    fn from_docs(variant: RankingVariant, fingerprint: String, mut docs: Vec<IndexedDoc>) -> Self {
        for (idx, doc) in docs.iter_mut().enumerate() {
            doc.doc_id = idx;
        }
        let mut postings: BTreeMap<String, Vec<(usize, u32)>> = BTreeMap::new();
        let mut total_len: usize = 0;

        for doc in &docs {
            total_len += doc.doc_len;
            let mut tf: BTreeMap<&str, u32> = BTreeMap::new();
            for term in &doc.exact_ident_terms {
                *tf.entry(term.as_str()).or_insert(0) += 6;
            }
            for term in &doc.text_terms {
                *tf.entry(term.as_str()).or_insert(0) += 1;
            }
            for (term, weight) in tf {
                let entry = postings.entry(term.to_owned()).or_default();
                if variant == RankingVariant::LossyExactDrop && !entry.is_empty() {
                    continue;
                }
                entry.push((doc.doc_id, weight));
            }
        }

        let avg_doc_len = if docs.is_empty() {
            1.0
        } else {
            (total_len as f64) / (docs.len() as f64)
        };

        Self {
            variant,
            fingerprint,
            docs,
            postings,
            avg_doc_len,
        }
    }

    /// Persists the index to `index_path` in a deterministic TSV format and returns bytes written.
    pub fn persist(&self, index_path: &Path) -> io::Result<u64> {
        let mut buf = String::new();
        let variant_tag = match self.variant {
            RankingVariant::FullLocalBm25 => "full_local_bm25",
            RankingVariant::LossyExactDrop => "lossy_exact_drop",
        };
        let _ = writeln!(buf, "header\t{variant_tag}\t{}", self.fingerprint);
        for doc in &self.docs {
            let exact = doc.exact_ident_terms.join(",");
            let text = doc.text_terms.join(",");
            let _ = writeln!(
                buf,
                "doc\t{}\t{}\t{}\t{}\t{}\t{}",
                doc.path, doc.line, doc.symbol_name, doc.doc_len, exact, text
            );
        }
        fs::write(index_path, &buf)?;
        Ok(u64::try_from(buf.len()).unwrap_or(u64::MAX))
    }

    /// Cold-start reload from a persisted TSV index file on disk.
    pub fn open_cold(index_path: &Path) -> io::Result<Self> {
        let raw = fs::read_to_string(index_path)?;
        let mut lines = raw.lines();
        let header = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty index file"))?;
        let parts: Vec<&str> = header.split('\t').collect();
        if parts.len() != 3 || parts[0] != "header" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed index header",
            ));
        }
        let variant = match parts[1] {
            "full_local_bm25" => RankingVariant::FullLocalBm25,
            "lossy_exact_drop" => RankingVariant::LossyExactDrop,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown ranking variant",
                ));
            }
        };
        let fingerprint = parts[2].to_owned();

        let mut docs = Vec::new();
        for line in lines {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 7 || cols[0] != "doc" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed doc row",
                ));
            }
            let parsed_line: usize = cols[2]
                .parse()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let doc_len: usize = cols[4]
                .parse()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let exact_ident_terms = split_csv(cols[5]);
            let text_terms = split_csv(cols[6]);
            docs.push(IndexedDoc {
                doc_id: 0,
                path: cols[1].to_owned(),
                line: parsed_line,
                symbol_name: cols[3].to_owned(),
                doc_len,
                exact_ident_terms,
                text_terms,
            });
        }
        Ok(Self::from_docs(variant, fingerprint, docs))
    }

    /// Re-indexes the workspace after edits or removals and persists the updated index.
    pub fn update_from_workspace(&mut self, root: &Path, index_path: &Path) -> io::Result<u64> {
        let (fresh, disk_bytes) = Self::build_and_persist(root, index_path, self.variant)?;
        *self = fresh;
        Ok(disk_bytes)
    }

    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    #[must_use]
    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Executes a local ranked query against this index.
    pub fn query(&self, root: &Path, query: &str, mode: StalenessMode) -> io::Result<RankedLookup> {
        if mode == StalenessMode::RevisionChecked {
            let files = discover_rust_sources(root)?;
            let current = fingerprint_sources(&files);
            if current != self.fingerprint {
                return Ok(RankedLookup::StaleIndex {
                    indexed_fingerprint: self.fingerprint.clone(),
                    current_fingerprint: current,
                });
            }
        }
        Ok(RankedLookup::Hits(self.search_in_memory(query)))
    }

    /// Pure in-memory BM25-style scoring over indexed postings.
    #[must_use]
    pub fn search_in_memory(&self, query: &str) -> Vec<SearchHit> {
        let trimmed = query.trim();
        if trimmed.is_empty() || self.docs.is_empty() {
            return Vec::new();
        }
        let query_terms = tokenize_query(trimmed, self.variant);
        if query_terms.is_empty() {
            return Vec::new();
        }

        let n = self.docs.len() as f64;
        let k1 = 1.2_f64;
        let b = 0.75_f64;
        let mut scores: BTreeMap<usize, f64> = BTreeMap::new();

        for term in &query_terms {
            let Some(plist) = self.postings.get(term) else {
                continue;
            };
            let df = plist.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            for &(doc_id, raw_tf) in plist {
                let doc = &self.docs[doc_id];
                let tf = f64::from(raw_tf);
                let dl = doc.doc_len.max(1) as f64;
                let denom = tf + k1 * (1.0 - b + b * (dl / self.avg_doc_len));
                let term_score = idf * ((tf * (k1 + 1.0)) / denom);
                *scores.entry(doc_id).or_insert(0.0) += term_score;
            }
        }

        // Exact symbol-name tie-breaker boost for FullLocalBm25 only.
        if self.variant == RankingVariant::FullLocalBm25 {
            for (doc_id, score) in &mut scores {
                if self.docs[*doc_id].symbol_name == trimmed {
                    *score += 10.0;
                }
            }
        }

        let mut hits: Vec<SearchHit> = scores
            .into_iter()
            .filter_map(|(doc_id, score)| {
                let doc = &self.docs[doc_id];
                if self.variant == RankingVariant::LossyExactDrop && doc.symbol_name == trimmed {
                    // Simulate a lossy candidate that fails to preserve exact matches for
                    // long snake_case identifiers (> 20 bytes) when compressing its lexicon.
                    if trimmed.len() > 20 {
                        return None;
                    }
                }
                let score_milli = (score * 1000.0).round().max(0.0) as u64;
                Some(SearchHit {
                    path: doc.path.clone(),
                    line: doc.line,
                    symbol_name: doc.symbol_name.clone(),
                    score_milli,
                })
            })
            .collect();

        hits.sort_by(|left, right| {
            right
                .score_milli
                .cmp(&left.score_milli)
                .then_with(|| left.path.cmp(&right.path))
                .then_with(|| left.line.cmp(&right.line))
        });
        hits
    }
}

/// Deterministic FNV-1a 64-bit content fingerprint over all discovered `.rs` files.
#[must_use]
pub fn fingerprint_sources(files: &[SourceFile]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for file in files {
        let rel = wire_rel_path(file.path());
        for byte in rel.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
        for byte in file.text().as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

fn extract_declaration_docs(file: &SourceFile, variant: RankingVariant, out: &mut Vec<IndexedDoc>) {
    let rel = wire_rel_path(file.path());
    let lines: Vec<&str> = file.text().lines().collect();
    let mut pending_docs: Vec<&str> = Vec::new();

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(doc_text) = trimmed.strip_prefix("///") {
            pending_docs.push(doc_text.trim());
            continue;
        }
        if let Some(symbol_name) = parse_decl_ident(trimmed) {
            let mut exact_ident_terms = Vec::new();
            let mut text_terms = Vec::new();

            if variant == RankingVariant::FullLocalBm25 {
                exact_ident_terms.push(symbol_name.to_ascii_lowercase());
            }
            for part in split_identifier_terms(&symbol_name) {
                exact_ident_terms.push(part);
            }
            for doc_line in &pending_docs {
                text_terms.extend(tokenize_text(doc_line));
            }
            text_terms.extend(tokenize_text(trimmed));

            let doc_len = exact_ident_terms.len() + text_terms.len();
            out.push(IndexedDoc {
                doc_id: 0,
                path: rel.clone(),
                line: idx + 1,
                symbol_name,
                doc_len,
                exact_ident_terms,
                text_terms,
            });
            pending_docs.clear();
        } else if !trimmed.starts_with('#') && !trimmed.is_empty() {
            pending_docs.clear();
        }
    }
}

fn parse_decl_ident(trimmed: &str) -> Option<String> {
    for kw in ["fn ", "struct ", "enum ", "trait ", "type ", "const "] {
        let Some(pos) = trimmed.find(kw) else {
            continue;
        };
        let prefix = trimmed[..pos].trim();
        let valid_prefix = prefix.is_empty()
            || prefix.split_whitespace().all(|tok| {
                matches!(
                    tok,
                    "pub" | "pub(crate)" | "pub(super)" | "async" | "unsafe" | "const"
                )
            });
        if !valid_prefix {
            continue;
        }
        let rest = &trimmed[pos + kw.len()..];
        let ident: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty() {
            return Some(ident);
        }
    }
    None
}

fn split_identifier_terms(ident: &str) -> Vec<String> {
    ident
        .split('_')
        .filter(|part| part.len() >= 2)
        .map(|part| part.to_ascii_lowercase())
        .collect()
}

fn tokenize_text(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .flat_map(|token| {
            let mut out = Vec::new();
            let lower = token.to_ascii_lowercase();
            if lower.len() >= 2 {
                out.push(lower.clone());
                if lower.contains('_') {
                    for part in lower.split('_') {
                        if part.len() >= 2 {
                            out.push(part.to_owned());
                        }
                    }
                }
            }
            out
        })
        .collect()
}

fn tokenize_query(query: &str, variant: RankingVariant) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut terms = Vec::new();
    for token in query.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        let lower = token.to_ascii_lowercase();
        if lower.len() < 2 {
            continue;
        }
        if variant == RankingVariant::FullLocalBm25 && seen.insert(lower.clone()) {
            terms.push(lower.clone());
        }
        if lower.contains('_') {
            for part in lower.split('_') {
                if part.len() >= 2 && seen.insert(part.to_owned()) {
                    terms.push(part.to_owned());
                }
            }
        } else if variant == RankingVariant::LossyExactDrop && seen.insert(lower.clone()) {
            terms.push(lower);
        }
    }
    terms
}

fn split_csv(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(',').map(str::to_owned).collect()
}
