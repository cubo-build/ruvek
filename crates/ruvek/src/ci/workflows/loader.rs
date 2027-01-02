// Bounded, non-blocking repository file discovery and reading.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

const WORKFLOW_EXTENSIONS: [&str; 2] = ["yml", "yaml"];
const ACTION_FILES: [&str; 2] = ["action.yml", "action.yaml"];

#[derive(Debug)]
pub(crate) enum ReadOutcome {
    Text(String),
    TooLarge,
    NotRegularFile,
    Io(io::Error),
}

pub(crate) fn discover_workflows(root: &Path) -> Result<Vec<PathBuf>, io::Error> {
    let workflows_dir = root.join(".github").join("workflows");
    if !workflows_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&workflows_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| WORKFLOW_EXTENSIONS.contains(&ext))
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

pub(crate) fn resolve_local_action(root: &Path, reference: &str) -> Option<PathBuf> {
    let rel = normalize_local_reference(reference)?;
    let dir = root.join(rel);
    for name in ACTION_FILES {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn resolve_local_workflow(root: &Path, reference: &str) -> Option<PathBuf> {
    let rel = normalize_local_reference(reference)?;
    if rel.parent() != Some(Path::new(".github/workflows")) {
        return None;
    }
    if !rel
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            WORKFLOW_EXTENSIONS
                .iter()
                .any(|allowed| ext.eq_ignore_ascii_case(allowed))
        })
    {
        return None;
    }
    let candidate = root.join(rel);
    candidate.is_file().then_some(candidate)
}

pub(crate) fn normalize_local_reference(reference: &str) -> Option<PathBuf> {
    let stripped = reference
        .strip_prefix("./")
        .or_else(|| reference.strip_prefix("$/"))?;
    let mut normalized = PathBuf::new();
    for part in Path::new(stripped).components() {
        match part {
            Component::Normal(name) => normalized.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    (!normalized.as_os_str().is_empty()).then_some(normalized)
}

pub(crate) fn read_bounded(path: &Path, max_bytes: usize) -> ReadOutcome {
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let file = match open_without_blocking(path) {
        Ok(file) => file,
        Err(error) => return ReadOutcome::Io(error),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return ReadOutcome::Io(error),
    };
    if !metadata.is_file() {
        return ReadOutcome::NotRegularFile;
    }
    let mut bytes = Vec::new();
    if let Err(error) = file.take(limit.saturating_add(1)).read_to_end(&mut bytes) {
        return ReadOutcome::Io(error);
    }
    if bytes.len() > max_bytes {
        return ReadOutcome::TooLarge;
    }
    match String::from_utf8(bytes) {
        Ok(text) => ReadOutcome::Text(text),
        Err(error) => ReadOutcome::Io(io::Error::new(io::ErrorKind::InvalidData, error)),
    }
}

#[cfg(unix)]
fn open_without_blocking(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: i32 = if cfg!(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6"
    )) {
        0x80
    } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
        0x4000
    } else {
        0o4000
    };
    #[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "openbsd"))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    const O_NONBLOCK: i32 = 0;

    OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_without_blocking(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).open(path)
}
