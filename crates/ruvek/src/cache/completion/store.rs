// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Atomic persistence for complete invocation receipts.
//!
//! Receipts are written to a unique sibling temporary file, synced to disk, and
//! atomically renamed into place so a fresh reader never observes a partial or
//! in-progress write. Files missing the terminal `END` marker are rejected as
//! truncated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::build::process::{DescendantState, TerminationProof};

use super::receipt::{Receipt, TestCaseId};
use super::{
    ArtifactRecord, CompletionReceipt, HarnessKind, InvocationId, TargetId, TargetKind,
    TargetReceipt, TargetReceiptInit,
};

const LEGACY_V1_FORMAT_HEADER: &str = "ruvek-completion-receipt-v1";
const FORMAT_HEADER: &str = "ruvek-completion-receipt-v2";
const FORMAT_END: &str = "END";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiptFormatVersion {
    V1Legacy,
    V2,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Error returned when reading or publishing a receipt in [`ReceiptStore`].
#[derive(Debug)]
pub enum StoreError {
    /// Underlying filesystem I/O failure.
    Io(io::Error),
    /// Stored receipt file was truncated before its terminal marker.
    TruncatedReceipt { path: PathBuf },
    /// Stored receipt file could not be decoded as a valid complete receipt.
    CorruptReceipt { path: PathBuf, detail: String },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "receipt store I/O error: {error}"),
            Self::TruncatedReceipt { path } => {
                write!(f, "truncated receipt at '{}'", path.display())
            }
            Self::CorruptReceipt { path, detail } => {
                write!(f, "corrupt receipt at '{}': {detail}", path.display())
            }
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::TruncatedReceipt { .. } | Self::CorruptReceipt { .. } => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Directory-backed atomic store for complete [`CompletionReceipt`] records.
#[derive(Clone, Debug)]
pub struct ReceiptStore {
    root: PathBuf,
}

impl ReceiptStore {
    /// Creates a store rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory where committed receipts are stored.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Canonical file path for `invocation`.
    #[must_use]
    pub fn receipt_path(&self, invocation: &InvocationId) -> PathBuf {
        self.root.join(format!(
            "{}.receipt",
            encode_hex(invocation.as_str().as_bytes())
        ))
    }

    /// Atomically publishes `receipt` into the store and returns its final path.
    ///
    /// # Errors
    /// Returns [`StoreError::Io`] if directory creation, temp-file writing,
    /// syncing, or atomic rename fails.
    pub fn publish(&self, receipt: &CompletionReceipt) -> Result<PathBuf, StoreError> {
        fs::create_dir_all(&self.root)?;
        let final_path = self.receipt_path(receipt.invocation());
        let encoded = encode_receipt(receipt);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = self.root.join(format!(
            ".tmp-{}-{}-{seq}",
            encode_hex(receipt.invocation().as_str().as_bytes()),
            std::process::id()
        ));

        let write_result = (|| -> io::Result<()> {
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp_path, &final_path)?;
            Ok(())
        })();

        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(StoreError::Io(error));
        }

        Ok(final_path)
    }

    /// Reads the committed receipt for `invocation`, if one exists.
    ///
    /// Returns `Ok(None)` when no receipt has been published for `invocation`.
    /// Returns [`StoreError::TruncatedReceipt`] or [`StoreError::CorruptReceipt`]
    /// if an existing file is incomplete or malformed.
    ///
    /// # Errors
    /// Returns [`StoreError`] on I/O failure or invalid/truncated content.
    pub fn read(&self, invocation: &InvocationId) -> Result<Option<CompletionReceipt>, StoreError> {
        let path = self.receipt_path(invocation);
        let content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StoreError::Io(error)),
        };
        let receipt = decode_receipt(&path, &content)?;
        if receipt.invocation() != invocation {
            return Err(StoreError::CorruptReceipt {
                path,
                detail: format!(
                    "invocation mismatch: expected '{}', found '{}'",
                    invocation.as_str(),
                    receipt.invocation().as_str()
                ),
            });
        }
        Ok(Some(receipt))
    }
}

fn encode_receipt(receipt: &CompletionReceipt) -> String {
    let mut out = String::new();
    out.push_str(FORMAT_HEADER);
    out.push('\n');
    out.push_str("invocation\t");
    out.push_str(&encode_hex(receipt.invocation().as_str().as_bytes()));
    out.push('\n');
    out.push_str(&format!(
        "summary\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        receipt.summary().listed,
        receipt.summary().picked,
        receipt.summary().executed,
        receipt.summary().passed,
        receipt.summary().failed,
        receipt.summary().skipped,
        receipt.summary().cached,
    ));
    out.push_str(&format!("target_count\t{}\n", receipt.targets().len()));

    for target_receipt in receipt.targets().values() {
        let target = target_receipt.target();
        out.push_str(&format!(
            "target\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            encode_hex(target.package().as_bytes()),
            encode_target_kind(target.kind()),
            encode_hex(target.name().as_bytes()),
            target_receipt.exit_code(),
            target_receipt.receipt().listed,
            target_receipt.receipt().picked,
            target_receipt.receipt().executed,
            target_receipt.receipt().passed,
            target_receipt.receipt().failed,
            target_receipt.receipt().skipped,
            target_receipt.receipt().cached,
        ));
        out.push_str(&format!(
            "target_req\t{}\t{}\t{}\t{}\t{}\n",
            u8::from(target_receipt.requires_artifact()),
            target_receipt.completed_cases().len(),
            target_receipt.ignored_cases().len(),
            target_receipt.expected_tests().len(),
            target_receipt.batch_targets().len(),
        ));
        out.push_str(&format!(
            "harness\t{}\n",
            encode_harness_kind(target_receipt.harness_kind()),
        ));
        if let Some(artifact) = target_receipt.artifact() {
            let exe = artifact.executable().map_or_else(String::new, |path| {
                encode_hex(path.to_string_lossy().as_bytes())
            });
            out.push_str(&format!(
                "artifact\t{exe}\t{}\t{}\n",
                u8::from(artifact.is_fresh()),
                u8::from(artifact.has_doctests()),
            ));
        }
        for label in target_receipt.batch_targets() {
            out.push_str("batch_target\t");
            out.push_str(&encode_hex(label.as_bytes()));
            out.push('\n');
        }
        for name in target_receipt.expected_tests() {
            out.push_str("expected\t");
            out.push_str(&encode_hex(name.as_bytes()));
            out.push('\n');
        }
        for case in target_receipt.completed_cases() {
            out.push_str("passed\t");
            out.push_str(&encode_hex(case.target.as_bytes()));
            out.push('\t');
            out.push_str(&encode_hex(case.name.as_bytes()));
            out.push('\n');
        }
        for case in target_receipt.ignored_cases() {
            out.push_str("ignored\t");
            out.push_str(&encode_hex(case.target.as_bytes()));
            out.push('\t');
            out.push_str(&encode_hex(case.name.as_bytes()));
            out.push('\n');
        }
        for case in target_receipt.failed_cases() {
            out.push_str("failed\t");
            out.push_str(&encode_hex(case.target.as_bytes()));
            out.push('\t');
            out.push_str(&encode_hex(case.name.as_bytes()));
            out.push('\n');
        }
    }

    out.push_str(FORMAT_END);
    out.push('\n');
    out
}

fn decode_receipt(path: &Path, content: &str) -> Result<CompletionReceipt, StoreError> {
    let mut lines = content.lines();
    let Some(header) = lines.next() else {
        return Err(StoreError::TruncatedReceipt {
            path: path.to_path_buf(),
        });
    };
    let version = match header {
        FORMAT_HEADER => ReceiptFormatVersion::V2,
        LEGACY_V1_FORMAT_HEADER => ReceiptFormatVersion::V1Legacy,
        _ => {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!("unexpected format header '{header}'"),
            });
        }
    };

    let mut invocation: Option<InvocationId> = None;
    let mut summary: Option<Receipt> = None;
    let mut expected_targets: Option<usize> = None;
    let mut targets: BTreeMap<TargetId, TargetReceipt> = BTreeMap::new();
    let mut current: Option<TargetBuilder> = None;
    let mut saw_end = false;

    for line in lines {
        if saw_end {
            if !line.trim().is_empty() {
                return Err(StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: format!("unexpected trailing content after {FORMAT_END}: '{line}'"),
                });
            }
            continue;
        }
        if line == FORMAT_END {
            if let Some(builder) = current.take() {
                let target_receipt = builder.finish(path, version)?;
                insert_unique_target(path, &mut targets, target_receipt)?;
            }
            saw_end = true;
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["invocation", hex] => {
                if invocation.is_some() {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: "duplicate invocation field".to_owned(),
                    });
                }
                let raw = decode_hex_string(path, hex)?;
                invocation =
                    Some(
                        InvocationId::new(raw).ok_or_else(|| StoreError::CorruptReceipt {
                            path: path.to_path_buf(),
                            detail: "empty invocation id".to_owned(),
                        })?,
                    );
            }
            [
                "summary",
                listed,
                picked,
                executed,
                passed,
                failed,
                skipped,
                cached,
            ] => {
                if summary.is_some() {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: "duplicate summary field".to_owned(),
                    });
                }
                summary = Some(parse_receipt_counts(
                    path,
                    [
                        *listed, *picked, *executed, *passed, *failed, *skipped, *cached,
                    ],
                )?);
            }
            ["target_count", count] => {
                if expected_targets.is_some() {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: "duplicate target_count field".to_owned(),
                    });
                }
                let count = count
                    .parse::<usize>()
                    .map_err(|_| StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!("invalid target_count '{count}'"),
                    })?;
                expected_targets = Some(count);
            }
            [
                "target",
                pkg_hex,
                kind_str,
                name_hex,
                exit_code,
                listed,
                picked,
                executed,
                passed,
                failed,
                skipped,
                cached,
            ] => {
                if let Some(builder) = current.take() {
                    let target_receipt = builder.finish(path, version)?;
                    insert_unique_target(path, &mut targets, target_receipt)?;
                }
                let inv = invocation
                    .clone()
                    .ok_or_else(|| StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: "target appeared before invocation".to_owned(),
                    })?;
                let package = decode_hex_string(path, pkg_hex)?;
                let kind = decode_target_kind(path, kind_str)?;
                let name = decode_hex_string(path, name_hex)?;
                let exit_code =
                    exit_code
                        .parse::<i32>()
                        .map_err(|_| StoreError::CorruptReceipt {
                            path: path.to_path_buf(),
                            detail: format!("invalid exit_code '{exit_code}'"),
                        })?;
                let receipt = parse_receipt_counts(
                    path,
                    [
                        *listed, *picked, *executed, *passed, *failed, *skipped, *cached,
                    ],
                )?;
                current = Some(TargetBuilder {
                    target: TargetId::new(package, kind, name),
                    invocation: inv,
                    harness_kind: None,
                    artifact: None,
                    requirements: None,
                    expected_tests: BTreeSet::new(),
                    batch_targets: BTreeSet::new(),
                    receipt,
                    exit_code,
                    completed_cases: BTreeSet::new(),
                    ignored_cases: BTreeSet::new(),
                    failed_cases: BTreeSet::new(),
                    completed_tests: BTreeSet::new(),
                    ignored_tests: BTreeSet::new(),
                    failed_tests: BTreeSet::new(),
                });
            }
            [
                "target_req",
                require_artifact,
                named_passed,
                named_ignored,
                expected_count,
                batch_target_count,
            ] => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "target_req appeared outside a target block".to_owned(),
                })?;
                if builder.requirements.is_some() {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!("duplicate target_req for target '{}'", builder.target),
                    });
                }
                let require_artifact = parse_bool_flag(path, require_artifact)?;
                let named_passed =
                    named_passed
                        .parse::<usize>()
                        .map_err(|_| StoreError::CorruptReceipt {
                            path: path.to_path_buf(),
                            detail: format!("invalid named_passed '{named_passed}'"),
                        })?;
                let named_ignored =
                    named_ignored
                        .parse::<usize>()
                        .map_err(|_| StoreError::CorruptReceipt {
                            path: path.to_path_buf(),
                            detail: format!("invalid named_ignored '{named_ignored}'"),
                        })?;
                let expected_count =
                    expected_count
                        .parse::<usize>()
                        .map_err(|_| StoreError::CorruptReceipt {
                            path: path.to_path_buf(),
                            detail: format!("invalid expected_count '{expected_count}'"),
                        })?;
                let batch_target_count = batch_target_count.parse::<usize>().map_err(|_| {
                    StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!("invalid batch_target_count '{batch_target_count}'"),
                    }
                })?;
                builder.requirements = Some(TargetRequirements {
                    require_artifact,
                    named_passed,
                    named_ignored,
                    expected_count,
                    batch_target_count,
                });
            }
            ["harness", raw_kind] if version == ReceiptFormatVersion::V2 => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "harness appeared outside a target block".to_owned(),
                })?;
                if builder.harness_kind.is_some() {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!("duplicate harness for target '{}'", builder.target),
                    });
                }
                builder.harness_kind = Some(decode_harness_kind(path, raw_kind)?);
            }
            ["batch_target", hex] => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "batch_target appeared outside a target block".to_owned(),
                })?;
                let label = decode_hex_string(path, hex)?;
                if !builder.batch_targets.insert(label.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate batch_target '{label}' in target '{}'",
                            builder.target
                        ),
                    });
                }
            }
            ["expected", hex] => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "expected test appeared outside a target block".to_owned(),
                })?;
                let name = decode_hex_string(path, hex)?;
                if !builder.expected_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate expected test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
            }
            ["artifact", exe_hex, fresh, has_doctests] => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "artifact appeared outside a target block".to_owned(),
                })?;
                if builder.artifact.is_some() {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!("duplicate artifact for target '{}'", builder.target),
                    });
                }
                let executable = if exe_hex.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(decode_hex_string(path, exe_hex)?))
                };
                let fresh = parse_bool_flag(path, fresh)?;
                let has_doctests = parse_bool_flag(path, has_doctests)?;
                builder.artifact = Some(ArtifactRecord::new(
                    builder.target.clone(),
                    executable,
                    fresh,
                    has_doctests,
                ));
            }
            ["passed", target_hex, hex] if version == ReceiptFormatVersion::V2 => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "passed test appeared outside a target block".to_owned(),
                })?;
                let case_target = decode_hex_string(path, target_hex)?;
                let name = decode_hex_string(path, hex)?;
                if !builder.completed_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate passed test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
                builder.completed_cases.insert(TestCaseId {
                    target: case_target,
                    name,
                });
            }
            ["passed", hex] if version == ReceiptFormatVersion::V1Legacy => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "passed test appeared outside a target block".to_owned(),
                })?;
                let name = decode_hex_string(path, hex)?;
                if !builder.completed_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate passed test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
                builder.completed_cases.insert(TestCaseId {
                    target: builder.target.to_string(),
                    name,
                });
            }
            ["ignored", target_hex, hex] if version == ReceiptFormatVersion::V2 => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "ignored test appeared outside a target block".to_owned(),
                })?;
                let case_target = decode_hex_string(path, target_hex)?;
                let name = decode_hex_string(path, hex)?;
                if !builder.ignored_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate ignored test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
                builder.ignored_cases.insert(TestCaseId {
                    target: case_target,
                    name,
                });
            }
            ["ignored", hex] if version == ReceiptFormatVersion::V1Legacy => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "ignored test appeared outside a target block".to_owned(),
                })?;
                let name = decode_hex_string(path, hex)?;
                if !builder.ignored_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate ignored test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
                builder.ignored_cases.insert(TestCaseId {
                    target: builder.target.to_string(),
                    name,
                });
            }
            ["failed", target_hex, hex] if version == ReceiptFormatVersion::V2 => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "failed test appeared outside a target block".to_owned(),
                })?;
                let case_target = decode_hex_string(path, target_hex)?;
                let name = decode_hex_string(path, hex)?;
                if !builder.failed_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate failed test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
                builder.failed_cases.insert(TestCaseId {
                    target: case_target,
                    name,
                });
            }
            ["failed", hex] if version == ReceiptFormatVersion::V1Legacy => {
                let builder = current.as_mut().ok_or_else(|| StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: "failed test appeared outside a target block".to_owned(),
                })?;
                let name = decode_hex_string(path, hex)?;
                if !builder.failed_tests.insert(name.clone()) {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "duplicate failed test '{name}' in target '{}'",
                            builder.target
                        ),
                    });
                }
                builder.failed_cases.insert(TestCaseId {
                    target: builder.target.to_string(),
                    name,
                });
            }
            _ => {
                return Err(StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: format!("unrecognized record line '{line}'"),
                });
            }
        }
    }

    if !saw_end {
        return Err(StoreError::TruncatedReceipt {
            path: path.to_path_buf(),
        });
    }

    let invocation = invocation.ok_or_else(|| StoreError::CorruptReceipt {
        path: path.to_path_buf(),
        detail: "missing invocation field".to_owned(),
    })?;
    let summary = summary.ok_or_else(|| StoreError::CorruptReceipt {
        path: path.to_path_buf(),
        detail: "missing summary field".to_owned(),
    })?;
    let expected_targets = expected_targets.ok_or_else(|| StoreError::CorruptReceipt {
        path: path.to_path_buf(),
        detail: "missing target_count field".to_owned(),
    })?;
    if expected_targets == 0 || targets.is_empty() {
        return Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: "committed receipt must contain at least one target".to_owned(),
        });
    }
    if targets.len() != expected_targets {
        return Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: format!(
                "expected {expected_targets} targets, decoded {}",
                targets.len()
            ),
        });
    }

    let mut recomputed = Receipt::default();
    for target_receipt in targets.values() {
        recomputed.accumulate(target_receipt.receipt());
    }
    if recomputed != summary {
        return Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: format!(
                "summary ({summary}) does not match sum of target receipts ({recomputed})"
            ),
        });
    }

    Ok(CompletionReceipt::from_parts(invocation, targets, summary))
}

fn insert_unique_target(
    path: &Path,
    targets: &mut BTreeMap<TargetId, TargetReceipt>,
    target_receipt: TargetReceipt,
) -> Result<(), StoreError> {
    let key = target_receipt.target().clone();
    if targets.contains_key(&key) {
        return Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: format!("duplicate target '{key}' in receipt"),
        });
    }
    targets.insert(key, target_receipt);
    Ok(())
}

struct TargetRequirements {
    require_artifact: bool,
    named_passed: usize,
    named_ignored: usize,
    expected_count: usize,
    batch_target_count: usize,
}

struct TargetBuilder {
    target: TargetId,
    invocation: InvocationId,
    harness_kind: Option<Option<HarnessKind>>,
    artifact: Option<ArtifactRecord>,
    requirements: Option<TargetRequirements>,
    expected_tests: BTreeSet<String>,
    batch_targets: BTreeSet<String>,
    receipt: Receipt,
    exit_code: i32,
    completed_cases: BTreeSet<TestCaseId>,
    ignored_cases: BTreeSet<TestCaseId>,
    failed_cases: BTreeSet<TestCaseId>,
    completed_tests: BTreeSet<String>,
    ignored_tests: BTreeSet<String>,
    failed_tests: BTreeSet<String>,
}

impl TargetBuilder {
    fn finish(
        self,
        path: &Path,
        version: ReceiptFormatVersion,
    ) -> Result<TargetReceipt, StoreError> {
        let requirements = self
            .requirements
            .ok_or_else(|| StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!("committed target '{}' missing target_req line", self.target),
            })?;
        // Legacy v1 receipts recorded no harness backend; leave `harness_kind` as `None`
        // so reading succeeds without silently inferring Cargo libtest or Nextest.
        let harness_kind = match version {
            ReceiptFormatVersion::V2 => {
                self.harness_kind
                    .ok_or_else(|| StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!("committed target '{}' missing harness line", self.target),
                    })?
            }
            ReceiptFormatVersion::V1Legacy => None,
        };
        if self.batch_targets.len() != requirements.batch_target_count {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' missing batch_target lines: expected {}, decoded {}",
                    self.target,
                    requirements.batch_target_count,
                    self.batch_targets.len()
                ),
            });
        }
        match (version, harness_kind) {
            (ReceiptFormatVersion::V2, None) => {
                if self.receipt != Receipt::default()
                    || !self.batch_targets.is_empty()
                    || !self.expected_tests.is_empty()
                    || !self.completed_cases.is_empty()
                    || !self.ignored_cases.is_empty()
                    || !self.failed_cases.is_empty()
                {
                    return Err(StoreError::CorruptReceipt {
                        path: path.to_path_buf(),
                        detail: format!(
                            "committed supervisor-only target '{}' cannot persist harness counts or cases",
                            self.target
                        ),
                    });
                }
            }
            (ReceiptFormatVersion::V2, Some(HarnessKind::Nextest))
                if self.target.kind() == TargetKind::Doctest =>
            {
                return Err(StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: format!(
                        "committed doctest target '{}' cannot record nextest harness origin",
                        self.target
                    ),
                });
            }
            (ReceiptFormatVersion::V2, Some(HarnessKind::Libtest | HarnessKind::Nextest))
            | (ReceiptFormatVersion::V1Legacy, _) => {}
        }
        if (self.receipt.executed > 0 || self.receipt.picked > 0) && self.batch_targets.is_empty() {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' missing originating batch_target identity",
                    self.target
                ),
            });
        }
        let expected_label = self.target.to_string();
        for label in &self.batch_targets {
            if label != &expected_label {
                return Err(StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: format!(
                        "committed target '{}' has mismatched batch_target '{label}'",
                        self.target
                    ),
                });
            }
        }
        for case in self
            .completed_cases
            .iter()
            .chain(&self.ignored_cases)
            .chain(&self.failed_cases)
        {
            if case.target != expected_label {
                return Err(StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: format!(
                        "committed target '{}' has case '{}' bound to mismatched target '{}'",
                        self.target, case.name, case.target
                    ),
                });
            }
        }
        if requirements.require_artifact && self.artifact.is_none() {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' missing required artifact line",
                    self.target
                ),
            });
        }
        if self
            .artifact
            .as_ref()
            .and_then(ArtifactRecord::executable)
            .is_some_and(|exe| exe.as_os_str().is_empty())
        {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' has empty artifact executable path",
                    self.target
                ),
            });
        }
        if self.completed_tests.len() != requirements.named_passed {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' missing required passed lines: expected {}, decoded {}",
                    self.target,
                    requirements.named_passed,
                    self.completed_tests.len()
                ),
            });
        }
        if self.ignored_tests.len() != requirements.named_ignored {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' missing required ignored lines: expected {}, decoded {}",
                    self.target,
                    requirements.named_ignored,
                    self.ignored_tests.len()
                ),
            });
        }
        if self.expected_tests.len() != requirements.expected_count {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' missing expected test lines: expected {}, decoded {}",
                    self.target,
                    requirements.expected_count,
                    self.expected_tests.len()
                ),
            });
        }
        for name in &self.expected_tests {
            if !self.completed_tests.contains(name) && !self.ignored_tests.contains(name) {
                return Err(StoreError::CorruptReceipt {
                    path: path.to_path_buf(),
                    detail: format!(
                        "committed target '{}' missing required expected test '{name}' in passed/ignored lines",
                        self.target
                    ),
                });
            }
        }
        if self.exit_code != 0 {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!("committed target had non-zero exit code {}", self.exit_code),
            });
        }
        if self.receipt.failed != 0 || !self.failed_tests.is_empty() {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!("committed target '{}' recorded failed tests", self.target),
            });
        }
        if self.receipt.cached != 0 {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' had non-zero cached count {}",
                    self.target, self.receipt.cached
                ),
            });
        }
        if self.receipt.passed.checked_add(self.receipt.failed) != Some(self.receipt.executed) {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' has inconsistent executed/passed counts ({})",
                    self.target, self.receipt
                ),
            });
        }
        let accounted = self.receipt.executed.checked_add(self.receipt.skipped);
        if accounted.is_none_or(|n| n > self.receipt.picked)
            || self.receipt.picked > self.receipt.listed
        {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' has inconsistent listed/picked counts ({})",
                    self.target, self.receipt
                ),
            });
        }
        if (harness_kind == Some(HarnessKind::Nextest) || !self.completed_tests.is_empty())
            && self.completed_tests.len() as u64 != self.receipt.passed
        {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' has {} named passed tests but receipt.passed={}",
                    self.target,
                    self.completed_tests.len(),
                    self.receipt.passed
                ),
            });
        }
        if (harness_kind == Some(HarnessKind::Nextest)
            && self.ignored_tests.len() as u64 != self.receipt.skipped)
            || self.ignored_tests.len() as u64 > self.receipt.skipped
        {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' has {} named ignored tests mismatching receipt.skipped={}",
                    self.target,
                    self.ignored_tests.len(),
                    self.receipt.skipped
                ),
            });
        }
        if self
            .completed_tests
            .intersection(&self.ignored_tests)
            .next()
            .is_some()
        {
            return Err(StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!(
                    "committed target '{}' lists the same test as both passed and ignored",
                    self.target
                ),
            });
        }
        Ok(TargetReceipt::from_parts(TargetReceiptInit {
            run_id: None,
            target: self.target,
            invocation: self.invocation,
            harness_kind,
            artifact: self.artifact,
            require_artifact: requirements.require_artifact,
            expected_tests: self.expected_tests,
            batch_targets: self.batch_targets,
            receipt: self.receipt,
            completed_cases: self.completed_cases,
            ignored_cases: self.ignored_cases,
            failed_cases: self.failed_cases,
            completed_tests: self.completed_tests,
            ignored_tests: self.ignored_tests,
            failed_tests: self.failed_tests,
            exit_code: self.exit_code,
            proof: TerminationProof::Complete,
            descendant_state: DescendantState::AccountedFor,
        }))
    }
}

fn parse_receipt_counts(path: &Path, raw: [&str; 7]) -> Result<Receipt, StoreError> {
    let mut vals = [0u64; 7];
    for (idx, part) in raw.iter().enumerate() {
        vals[idx] = part
            .parse::<u64>()
            .map_err(|_| StoreError::CorruptReceipt {
                path: path.to_path_buf(),
                detail: format!("invalid count '{part}'"),
            })?;
    }
    Ok(Receipt {
        listed: vals[0],
        picked: vals[1],
        executed: vals[2],
        passed: vals[3],
        failed: vals[4],
        skipped: vals[5],
        cached: vals[6],
    })
}

fn parse_bool_flag(path: &Path, raw: &str) -> Result<bool, StoreError> {
    match raw {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: format!("invalid boolean flag '{raw}'"),
        }),
    }
}

fn encode_harness_kind(kind: Option<HarnessKind>) -> &'static str {
    match kind {
        None => "none",
        Some(HarnessKind::Libtest) => "libtest",
        Some(HarnessKind::Nextest) => "nextest",
    }
}

fn decode_harness_kind(path: &Path, raw: &str) -> Result<Option<HarnessKind>, StoreError> {
    match raw {
        "none" => Ok(None),
        "libtest" => Ok(Some(HarnessKind::Libtest)),
        "nextest" => Ok(Some(HarnessKind::Nextest)),
        _ => Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: format!("unknown harness kind '{raw}'"),
        }),
    }
}

fn encode_target_kind(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Lib => "lib",
        TargetKind::Bin => "bin",
        TargetKind::IntegrationTest => "test",
        TargetKind::Example => "example",
        TargetKind::Bench => "bench",
        TargetKind::Doctest => "doctest",
        TargetKind::CustomHarness => "custom",
    }
}

fn decode_target_kind(path: &Path, raw: &str) -> Result<TargetKind, StoreError> {
    match raw {
        "lib" => Ok(TargetKind::Lib),
        "bin" => Ok(TargetKind::Bin),
        "test" => Ok(TargetKind::IntegrationTest),
        "example" => Ok(TargetKind::Example),
        "bench" => Ok(TargetKind::Bench),
        "doctest" => Ok(TargetKind::Doctest),
        "custom" => Ok(TargetKind::CustomHarness),
        _ => Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: format!("unknown target kind '{raw}'"),
        }),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_string(path: &Path, hex: &str) -> Result<String, StoreError> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: "odd hex length".to_owned(),
        });
    }
    let mut bytes = Vec::with_capacity(chunks.len());
    for &[hi_byte, lo_byte] in chunks {
        let hi = hex_nibble(hi_byte).ok_or_else(|| StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: "invalid hex digit".to_owned(),
        })?;
        let lo = hex_nibble(lo_byte).ok_or_else(|| StoreError::CorruptReceipt {
            path: path.to_path_buf(),
            detail: "invalid hex digit".to_owned(),
        })?;
        bytes.push((hi << 4) | lo);
    }
    String::from_utf8(bytes).map_err(|_| StoreError::CorruptReceipt {
        path: path.to_path_buf(),
        detail: "invalid UTF-8 in receipt field".to_owned(),
    })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
