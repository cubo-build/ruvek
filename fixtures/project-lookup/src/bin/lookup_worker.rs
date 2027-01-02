// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Short-lived symbol lookup worker supporting `fresh`, `disk`, and `memory` modes.

use std::env;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ruvek::project::symbols::{IndexOptions, SymbolQuery, SymbolSnapshot};

use ruvek_project_lookup_fixture::disk_cache::{
    CacheLoad, CachedIndex, compute_workspace_digest, load_cache, normalize_display_path,
    write_cache_atomic,
};
use ruvek_project_lookup_fixture::protocol::{
    CacheState, ResolvedLocation, WorkerResponse, decode_query_request, encode_response,
    escape_field,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut mode: Option<String> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut query: Option<String> = None;
    let mut cache_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--mode" => {
                idx += 1;
                mode = args.get(idx).cloned();
            }
            "--workspace" => {
                idx += 1;
                workspace = args.get(idx).map(PathBuf::from);
            }
            "--query" => {
                idx += 1;
                query = args.get(idx).cloned();
            }
            "--cache-dir" => {
                idx += 1;
                cache_dir = args.get(idx).map(PathBuf::from);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        idx += 1;
    }

    match mode.as_deref() {
        Some("fresh") => {
            let root = workspace.ok_or_else(|| "missing --workspace for fresh mode".to_owned())?;
            let target = query.ok_or_else(|| "missing --query for fresh mode".to_owned())?;
            let resp = execute_fresh(&root, &target)?;
            println!("{}", encode_response(&resp));
            Ok(())
        }
        Some("disk") => {
            let root = workspace.ok_or_else(|| "missing --workspace for disk mode".to_owned())?;
            let target = query.ok_or_else(|| "missing --query for disk mode".to_owned())?;
            let cache = cache_dir.ok_or_else(|| "missing --cache-dir for disk mode".to_owned())?;
            let resp = execute_disk(&root, &cache, &target)?;
            println!("{}", encode_response(&resp));
            Ok(())
        }
        Some("memory") => run_memory_loop(),
        Some(other) => Err(format!("unsupported mode '{other}'")),
        None => Err("missing --mode <fresh|disk|memory>".to_owned()),
    }
}

fn execute_fresh(root: &Path, target: &str) -> Result<WorkerResponse, String> {
    let build_start = Instant::now();
    let snapshot = SymbolSnapshot::build(root, &IndexOptions::new());
    let build_us = duration_to_us(build_start.elapsed());

    let query_start = Instant::now();
    let result = snapshot.query(&SymbolQuery::by_name(target));
    let query_us = duration_to_us(query_start.elapsed());

    let matches = result
        .matches()
        .iter()
        .map(|entry| {
            let sym = entry.symbol();
            ResolvedLocation {
                qualified_name: sym.qualified_name().to_owned(),
                path: normalize_display_path(sym.location().path()),
                line: sym.location().line(),
                column: sym.location().column(),
                signature: sym.signature().to_owned(),
            }
        })
        .collect();

    let digest = compute_workspace_digest(root)
        .map_err(|err| format!("failed to fingerprint workspace: {err}"))?;

    Ok(WorkerResponse {
        status: result.status().as_str().to_owned(),
        cache_state: CacheState::Fresh,
        workspace_digest: digest,
        build_us,
        query_us,
        matches,
    })
}

fn execute_disk(root: &Path, cache_dir: &Path, target: &str) -> Result<WorkerResponse, String> {
    let digest = compute_workspace_digest(root)
        .map_err(|err| format!("failed to fingerprint workspace: {err}"))?;

    let (index, cache_state, build_us) = match load_cache(cache_dir, &digest) {
        CacheLoad::Hit(cached) => (cached, CacheState::DiskHit, 0),
        CacheLoad::Miss | CacheLoad::Stale => {
            let build_start = Instant::now();
            let snapshot = SymbolSnapshot::build(root, &IndexOptions::new());
            let cached = CachedIndex::from_snapshot(digest.clone(), &snapshot);
            write_cache_atomic(cache_dir, &cached)
                .map_err(|err| format!("failed to persist disk cache: {err}"))?;
            (
                cached,
                CacheState::DiskRebuild,
                duration_to_us(build_start.elapsed()),
            )
        }
        CacheLoad::Corrupt(_) => {
            let build_start = Instant::now();
            let snapshot = SymbolSnapshot::build(root, &IndexOptions::new());
            let cached = CachedIndex::from_snapshot(digest.clone(), &snapshot);
            write_cache_atomic(cache_dir, &cached)
                .map_err(|err| format!("failed to recover disk cache: {err}"))?;
            (
                cached,
                CacheState::DiskRecovered,
                duration_to_us(build_start.elapsed()),
            )
        }
    };

    let query_start = Instant::now();
    let (status, matches) = index.query_by_name(target);
    let query_us = duration_to_us(query_start.elapsed());

    Ok(WorkerResponse {
        status,
        cache_state,
        workspace_digest: digest,
        build_us,
        query_us,
        matches,
    })
}

fn run_memory_loop() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut retained: Option<(PathBuf, CachedIndex)> = None;

    for line_result in stdin.lock().lines() {
        let line = line_result.map_err(|err| format!("failed reading stdin: {err}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "PING" {
            writeln!(stdout, "PONG").map_err(|err| format!("failed writing PONG: {err}"))?;
            stdout
                .flush()
                .map_err(|err| format!("failed flushing PONG: {err}"))?;
            continue;
        }
        if trimmed == "QUIT" {
            break;
        }

        let response_line = match decode_query_request(trimmed) {
            Ok((root_str, target)) => {
                let root = PathBuf::from(root_str);
                match execute_memory(&root, &target, &mut retained) {
                    Ok(resp) => encode_response(&resp),
                    Err(err) => format!("ERR\t{}", escape_field(&err)),
                }
            }
            Err(err) => format!("ERR\t{}", escape_field(&err.to_string())),
        };

        writeln!(stdout, "{response_line}")
            .map_err(|err| format!("failed writing response: {err}"))?;
        stdout
            .flush()
            .map_err(|err| format!("failed flushing response: {err}"))?;
    }

    Ok(())
}

fn execute_memory(
    root: &Path,
    target: &str,
    retained: &mut Option<(PathBuf, CachedIndex)>,
) -> Result<WorkerResponse, String> {
    let digest = compute_workspace_digest(root)
        .map_err(|err| format!("failed to fingerprint workspace: {err}"))?;

    let hit = retained
        .as_ref()
        .is_some_and(|(saved_root, idx)| saved_root == root && idx.workspace_digest == digest);

    let (cache_state, build_us) = if hit {
        (CacheState::MemoryHit, 0)
    } else {
        let build_start = Instant::now();
        let snapshot = SymbolSnapshot::build(root, &IndexOptions::new());
        let cached = CachedIndex::from_snapshot(digest.clone(), &snapshot);
        *retained = Some((root.to_path_buf(), cached));
        (
            CacheState::MemoryRebuild,
            duration_to_us(build_start.elapsed()),
        )
    };

    let Some((_, index)) = retained.as_ref() else {
        return Err("in-memory index unexpectedly empty".to_owned());
    };

    let query_start = Instant::now();
    let (status, matches) = index.query_by_name(target);
    let query_us = duration_to_us(query_start.elapsed());

    Ok(WorkerResponse {
        status,
        cache_state,
        workspace_digest: digest,
        build_us,
        query_us,
        matches,
    })
}

fn duration_to_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
