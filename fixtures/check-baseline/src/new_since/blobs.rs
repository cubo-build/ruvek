use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use crate::Host;

const GITLINK: &[u8] = b"160000";
const SYMLINK: &[u8] = b"120000";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Entry {
    mode: Vec<u8>,
    oid: String,
    path: Vec<u8>,
}

impl Entry {
    pub(super) fn is_gitlink(&self) -> bool {
        self.mode == GITLINK
    }

    pub(super) fn path(&self) -> Option<PathBuf> {
        os_path(&self.path)
    }
}

pub(super) fn parse_tree(listing: &[u8]) -> Vec<Entry> {
    listing.split(|byte| *byte == 0).filter_map(entry).collect()
}

fn entry(record: &[u8]) -> Option<Entry> {
    let tab = record.iter().position(|byte| *byte == b'\t')?;
    let (meta, path) = record.split_at(tab);
    let mut fields = meta.split(|byte| *byte == b' ');
    let mode = fields.next()?.to_vec();
    let oid = String::from_utf8(fields.nth(1)?.to_vec()).ok()?;
    Some(Entry {
        mode,
        oid,
        path: path.get(1..)?.to_vec(),
    })
}

pub(super) fn parse_gitlinks(listing: &[u8]) -> Vec<PathBuf> {
    listing
        .split(|byte| *byte == 0)
        .filter(|record| record.starts_with(GITLINK))
        .filter_map(|record| {
            let tab = record.iter().position(|byte| *byte == b'\t')?;
            os_path(record.get(tab + 1..)?)
        })
        .collect()
}

pub(super) fn parse_renames(listing: &[u8]) -> BTreeMap<PathBuf, PathBuf> {
    let mut fields = listing
        .split(|byte| *byte == 0)
        .filter(|field| !field.is_empty());
    let mut renames = BTreeMap::new();
    while let Some(status) = fields.next() {
        let first = fields.next();
        if status.starts_with(b"R") {
            let pair = first.and_then(os_path).zip(fields.next().and_then(os_path));
            if let Some((from, to)) = pair {
                renames.insert(from, to);
            }
        } else if status.starts_with(b"C") {
            fields.next();
        }
    }
    renames
}

#[cfg(unix)]
fn os_path(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    (!bytes.is_empty()).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn os_path(bytes: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(bytes).ok().map(PathBuf::from)
}

pub(super) fn write_blobs(
    mut command: Command,
    entries: &[Entry],
    dir: &Path,
    host: &Host,
) -> Result<(), String> {
    let mut blobs: Vec<&Entry> = entries.iter().filter(|entry| !entry.is_gitlink()).collect();
    blobs.sort_by_key(|entry| entry.mode == SYMLINK);
    check_paths(&blobs, is_case_insensitive(dir, host)?)?;
    let mut child = command
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot run git: {error}"))?;
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err("cannot talk to git cat-file".to_owned());
    };
    let written = thread::scope(|scope| {
        scope.spawn(|| {
            for entry in &blobs {
                if writeln!(input, "{}", entry.oid).is_err() {
                    break;
                }
            }
            drop(input);
        });
        let mut output = BufReader::new(output);
        blobs
            .iter()
            .try_for_each(|entry| write_blob(&mut output, entry, dir, host))
    });
    let status = child.wait().map_err(|error| error.to_string())?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("git cat-file failed with {status}"))
    }
}

fn write_blob(
    output: &mut impl BufRead,
    entry: &Entry,
    dir: &Path,
    host: &Host,
) -> Result<(), String> {
    let mut header = String::new();
    output
        .read_line(&mut header)
        .map_err(|error| format!("cannot read git cat-file: {error}"))?;
    let size = header
        .split_whitespace()
        .nth(2)
        .and_then(|size| size.parse::<usize>().ok())
        .ok_or_else(|| format!("unexpected git cat-file header `{}`", header.trim()))?;
    let mut content = vec![0; size];
    let mut newline = [0; 1];
    output
        .read_exact(&mut content)
        .and_then(|()| output.read_exact(&mut newline))
        .map_err(|error| format!("cannot read git cat-file: {error}"))?;
    let Some(relative) = entry.path().filter(|path| is_plain(path)) else {
        return Ok(());
    };
    match place(dir, &relative, &content, entry.mode == SYMLINK, host) {
        Err(_) if relative.to_str().is_none() => Ok(()),
        Err(error) => Err(format!("cannot write `{}`: {error}", relative.display())),
        Ok(()) => Ok(()),
    }
}

fn is_plain(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

fn place(
    root: &Path,
    relative: &Path,
    content: &[u8],
    symlink: bool,
    host: &Host,
) -> io::Result<()> {
    let mut directory = root.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            directory.push(component);
            make_directory(&directory, host)?;
        }
    }
    let destination = root.join(relative);
    if symlink {
        return link(&destination, content, host);
    }
    let mut options = OpenOptions::new();
    let mut file = host.open_with(options.write(true).create_new(true), &destination)?;
    file.write_all(content)
}

fn make_directory(path: &Path, host: &Host) -> io::Result<()> {
    match host.symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::other(format!(
            "`{}` is not a directory",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => host.create_dir(path),
        Err(error) => Err(error),
    }
}

fn is_case_insensitive(dir: &Path, host: &Host) -> Result<bool, String> {
    let probe = dir.join("RUVEK-CASE-PROBE");
    let failed = |error: io::Error| format!("cannot probe the filesystem: {error}");
    host.write(&probe, b"").map_err(failed)?;
    let insensitive = host.symlink_metadata(dir.join("ruvek-case-probe")).is_ok();
    host.remove_file(&probe).map_err(failed)?;
    Ok(insensitive)
}

fn check_paths(entries: &[&Entry], case_insensitive: bool) -> Result<(), String> {
    if !case_insensitive {
        return Ok(());
    }
    let mut seen: BTreeMap<String, &[u8]> = BTreeMap::new();
    for path in entries.iter().flat_map(|entry| prefixes(&entry.path)) {
        let first = *seen
            .entry(String::from_utf8_lossy(path).to_lowercase())
            .or_insert(path);
        if first != path {
            return Err(format!(
                "`{}` and `{}` name the same path on this case-insensitive filesystem",
                String::from_utf8_lossy(first),
                String::from_utf8_lossy(path)
            ));
        }
    }
    Ok(())
}

fn prefixes(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let ends = path.iter().enumerate().filter(|(_, byte)| **byte == b'/');
    ends.map(|(end, _)| end)
        .chain([path.len()])
        .filter_map(|end| path.get(..end))
}

#[cfg(unix)]
fn link(destination: &Path, target: &[u8], host: &Host) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    host.symlink(Path::new(std::ffi::OsStr::from_bytes(target)), destination)
}

#[cfg(not(unix))]
fn link(_destination: &Path, _target: &[u8], _host: &Host) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{check_paths, parse_gitlinks, parse_renames, parse_tree, place};

    #[test]
    fn reads_renames_and_skips_other_changes() {
        let listing = b"M\0src/lib.rs\0R087\0src/a.rs\0src/b.rs\0C100\0x\0y\0D\0gone\xff.rs\0";
        let renames = parse_renames(listing);
        assert_eq!(
            renames.into_iter().collect::<Vec<_>>(),
            [(PathBuf::from("src/a.rs"), PathBuf::from("src/b.rs"))]
        );
    }

    #[test]
    fn reads_tree_entries_and_gitlinks() {
        let tree = b"100644 blob abc\tsrc/lib.rs\x00160000 commit def\tvendor/sub\0";
        let entries = parse_tree(tree);
        assert_eq!(entries.len(), 2);
        assert!(!entries[0].is_gitlink() && entries[1].is_gitlink());
        assert_eq!(entries[0].path(), Some(PathBuf::from("src/lib.rs")));
        let index = b"100644 abc 0\tsrc/lib.rs\x00160000 def 0\tvendor/sub\0";
        assert_eq!(parse_gitlinks(index), [PathBuf::from("vendor/sub")]);
    }

    #[test]
    fn case_aliases_are_refused_only_on_a_case_insensitive_filesystem() {
        let tree = b"100644 blob a\tsrc/Mod/a.rs\x00100644 blob b\tsrc/lib.rs\x00100644 blob c\tsrc/mod/b.rs\0";
        let entries = parse_tree(tree);
        let entries: Vec<_> = entries.iter().collect();
        assert_eq!(check_paths(&entries, false), Ok(()));
        let error = check_paths(&entries, true).unwrap_err();
        assert!(
            error.starts_with("`src/Mod` and `src/mod` name the same path"),
            "{error}"
        );
        assert_eq!(check_paths(&entries[..2], true), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn a_blob_is_never_written_through_a_symlink() {
        let workspace = crate::temp_dir::TempDir::new("place").unwrap();
        let root = workspace.path().join("root");
        let outside = workspace.path().join("outside");
        crate::test_host().create_dir(&root).unwrap();
        crate::test_host().create_dir(&outside).unwrap();
        crate::test_host()
            .symlink(&outside, root.join("src"))
            .unwrap();
        let host = crate::test_host();
        let through = place(
            &root,
            std::path::Path::new("src/lib.rs"),
            b"x",
            false,
            &host,
        );
        crate::test_host()
            .symlink(outside.join("file"), root.join("link"))
            .unwrap();
        let over = place(&root, std::path::Path::new("link"), b"x", false, &host);
        let escaped = crate::test_host().read_dir(&outside).unwrap().count();
        assert!(through.is_err() && over.is_err());
        assert_eq!(escaped, 0);
    }
}
