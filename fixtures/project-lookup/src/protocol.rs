// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-`std` line-delimited IPC protocol between the test harness and `lookup_worker`.

use std::fmt;

/// One resolved symbol location returned by a worker query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLocation {
    pub qualified_name: String,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub signature: String,
}

/// Cache behavior observed during a single query execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheState {
    /// Fresh build with no persistent or retained index.
    Fresh,
    /// Warm hit from an existing disk cache matching the live workspace fingerprint.
    DiskHit,
    /// Cold miss or invalidation on disk; index rebuilt and persisted atomically.
    DiskRebuild,
    /// Corrupt or truncated disk cache rejected; index rebuilt and persisted atomically.
    DiskRecovered,
    /// Warm hit from retained in-memory snapshot matching the live workspace fingerprint.
    MemoryHit,
    /// Cold build or invalidation in memory; snapshot rebuilt in place.
    MemoryRebuild,
}

impl CacheState {
    /// Stable wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::DiskHit => "disk_hit",
            Self::DiskRebuild => "disk_rebuild",
            Self::DiskRecovered => "disk_recovered",
            Self::MemoryHit => "memory_hit",
            Self::MemoryRebuild => "memory_rebuild",
        }
    }

    /// Parses a wire label into a [`CacheState`].
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw {
            "fresh" => Ok(Self::Fresh),
            "disk_hit" => Ok(Self::DiskHit),
            "disk_rebuild" => Ok(Self::DiskRebuild),
            "disk_recovered" => Ok(Self::DiskRecovered),
            "memory_hit" => Ok(Self::MemoryHit),
            "memory_rebuild" => Ok(Self::MemoryRebuild),
            other => Err(ProtocolError::InvalidField(format!(
                "unknown cache state '{other}'"
            ))),
        }
    }
}

/// Wire response produced by `lookup_worker` for one query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerResponse {
    pub status: String,
    pub cache_state: CacheState,
    pub workspace_digest: String,
    pub build_us: u64,
    pub query_us: u64,
    pub matches: Vec<ResolvedLocation>,
}

/// Protocol encoding or decoding failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    EmptyLine,
    WorkerReported(String),
    InvalidField(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLine => f.write_str("empty response line from worker"),
            Self::WorkerReported(message) => write!(f, "worker error: {message}"),
            Self::InvalidField(detail) => write!(f, "invalid protocol field: {detail}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Escapes tabs, newlines, pipes, semicolons, and percent signs for single-line transport
/// while preserving valid multi-byte UTF-8 characters.
#[must_use]
pub fn escape_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '%' | '\t' | '\n' | '\r' | '|' | ';' => {
                let byte = ch as u8;
                out.push('%');
                let hi = HEX[(byte >> 4) as usize] as char;
                let lo = HEX[(byte & 0x0f) as usize] as char;
                out.push(hi);
                out.push(lo);
            }
            other => out.push(other),
        }
    }
    out
}

/// Reverses [`escape_field`].
pub fn unescape_field(input: &str) -> Result<String, ProtocolError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(ProtocolError::InvalidField(
                    "truncated percent escape".to_owned(),
                ));
            }
            let hi = decode_hex(bytes[idx + 1])?;
            let lo = decode_hex(bytes[idx + 2])?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|err| ProtocolError::InvalidField(format!("non-UTF-8 decoded field: {err}")))
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn decode_hex(byte: u8) -> Result<u8, ProtocolError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ProtocolError::InvalidField(format!(
            "invalid hex digit '{}'",
            byte as char
        ))),
    }
}

/// Encodes a `QUERY` request line.
#[must_use]
pub fn encode_query_request(workspace_root: &str, symbol_query: &str) -> String {
    format!(
        "QUERY\t{}\t{}",
        escape_field(workspace_root),
        escape_field(symbol_query)
    )
}

/// Decodes a `QUERY` request line into `(workspace_root, symbol_query)`.
pub fn decode_query_request(line: &str) -> Result<(String, String), ProtocolError> {
    let mut parts = line.trim_end_matches(['\r', '\n']).split('\t');
    let Some(tag) = parts.next() else {
        return Err(ProtocolError::EmptyLine);
    };
    if tag != "QUERY" {
        return Err(ProtocolError::InvalidField(format!(
            "expected QUERY tag, got '{tag}'"
        )));
    }
    let root = parts
        .next()
        .ok_or_else(|| ProtocolError::InvalidField("missing workspace root".to_owned()))?;
    let target = parts
        .next()
        .ok_or_else(|| ProtocolError::InvalidField("missing symbol query".to_owned()))?;
    if parts.next().is_some() {
        return Err(ProtocolError::InvalidField(
            "unexpected trailing fields in QUERY request".to_owned(),
        ));
    }
    Ok((unescape_field(root)?, unescape_field(target)?))
}

/// Encodes a [`WorkerResponse`] as a single tab-delimited line.
#[must_use]
pub fn encode_response(resp: &WorkerResponse) -> String {
    let encoded_matches: Vec<String> = resp
        .matches
        .iter()
        .map(|loc| {
            format!(
                "{}|{}|{}|{}|{}",
                escape_field(&loc.qualified_name),
                escape_field(&loc.path),
                loc.line,
                loc.column,
                escape_field(&loc.signature)
            )
        })
        .collect();
    format!(
        "OK\t{}\t{}\t{}\t{}\t{}\t{}",
        escape_field(&resp.status),
        resp.cache_state.as_str(),
        escape_field(&resp.workspace_digest),
        resp.build_us,
        resp.query_us,
        encoded_matches.join(";")
    )
}

/// Decodes a single response line from `lookup_worker`.
pub fn decode_response(line: &str) -> Result<WorkerResponse, ProtocolError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(ProtocolError::EmptyLine);
    }
    if let Some(err_payload) = trimmed.strip_prefix("ERR\t") {
        return Err(ProtocolError::WorkerReported(unescape_field(err_payload)?));
    }
    let parts: Vec<&str> = trimmed.split('\t').collect();
    if parts.len() != 7 || parts[0] != "OK" {
        return Err(ProtocolError::InvalidField(format!(
            "unexpected response shape: {trimmed}"
        )));
    }
    let status = unescape_field(parts[1])?;
    let cache_state = CacheState::parse(parts[2])?;
    let workspace_digest = unescape_field(parts[3])?;
    let build_us = parts[4]
        .parse::<u64>()
        .map_err(|err| ProtocolError::InvalidField(format!("invalid build_us: {err}")))?;
    let query_us = parts[5]
        .parse::<u64>()
        .map_err(|err| ProtocolError::InvalidField(format!("invalid query_us: {err}")))?;

    let mut matches = Vec::new();
    if !parts[6].is_empty() {
        for entry in parts[6].split(';') {
            let fields: Vec<&str> = entry.split('|').collect();
            if fields.len() != 5 {
                return Err(ProtocolError::InvalidField(format!(
                    "invalid match entry '{entry}'"
                )));
            }
            let line_num = fields[2]
                .parse::<usize>()
                .map_err(|err| ProtocolError::InvalidField(format!("invalid line: {err}")))?;
            let col_num = fields[3]
                .parse::<usize>()
                .map_err(|err| ProtocolError::InvalidField(format!("invalid column: {err}")))?;
            matches.push(ResolvedLocation {
                qualified_name: unescape_field(fields[0])?,
                path: unescape_field(fields[1])?,
                line: line_num,
                column: col_num,
                signature: unescape_field(fields[4])?,
            });
        }
    }

    Ok(WorkerResponse {
        status,
        cache_state,
        workspace_digest,
        build_us,
        query_us,
        matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_response_with_special_characters() {
        let resp = WorkerResponse {
            status: "found".to_owned(),
            cache_state: CacheState::DiskHit,
            workspace_digest: "abc123".to_owned(),
            build_us: 42,
            query_us: 7,
            matches: vec![ResolvedLocation {
                qualified_name: "demo_crate::engine::compute_score".to_owned(),
                path: "src/engine.rs".to_owned(),
                line: 9,
                column: 1,
                signature: "pub fn compute_score(value: u64, weight: u64) -> u64".to_owned(),
            }],
        };
        let encoded = encode_response(&resp);
        let decoded = decode_response(&encoded).expect("decode response");
        assert_eq!(decoded, resp);
    }

    #[test]
    fn preserves_utf8_characters_through_escape_round_trip() {
        let original = "café/módulo.rs\tpub fn cálculo_αβγ(v: u64) -> u64; 100%|ok";
        let escaped = escape_field(original);
        assert!(!escaped.contains('\t'));
        assert!(!escaped.contains('|'));
        assert!(!escaped.contains(';'));
        let decoded = unescape_field(&escaped).expect("unescape utf-8");
        assert_eq!(decoded, original);
    }
}
