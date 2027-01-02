#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::Host;

const PREFIX: &str = "ruvek-baseline-";
const OWNER: &str = ".ruvek-owner";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    owner: u32,
}

#[derive(Debug)]
pub(super) struct Scratch {
    dir: PathBuf,
    identity: Identity,
    host: Host,
}

impl Scratch {
    pub(super) fn create(host: Host) -> Result<Self, String> {
        Self::create_in(&host.temp_dir().map_err(|error| error.to_string())?, host)
    }

    fn create_in(temp: &Path, host: Host) -> Result<Self, String> {
        let nanos = host
            .wall_time()
            .map_err(|error| error.to_string())?
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        let pid = host.pid().map_err(|error| error.to_string())?;
        let dir = temp.join(format!("{PREFIX}{pid}-{nanos}"));
        let failed = |error: io::Error| format!("cannot create a temporary directory: {error}");
        make_private_dir(&dir, &host).map_err(failed)?;
        let identity = mark(&dir, pid, &host).map_err(failed)?;
        sweep(temp, identity.owner, &host);
        Ok(Self {
            dir,
            identity,
            host,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if identity(&self.dir, &self.host) == Some(self.identity) {
            drop(self.host.remove_dir_all(&self.dir));
        }
    }
}

fn mark(dir: &Path, pid: u32, host: &Host) -> io::Result<Identity> {
    let identity = identity(dir, host).ok_or_else(|| io::Error::other("not a directory"))?;
    let mut options = OpenOptions::new();
    let mut owner = host.open_with(options.write(true).create_new(true), dir.join(OWNER))?;
    writeln!(owner, "{pid} {} {}", identity.device, identity.inode)?;
    Ok(identity)
}

fn sweep(temp: &Path, owner: u32, host: &Host) {
    let (Ok(entries), Ok(current)) = (host.read_dir(temp), host.pid()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(owning_pid) else {
            continue;
        };
        let dir = temp.join(&name);
        if pid != current && is_stale(&dir, pid, owner, host) {
            drop(host.remove_dir_all(&dir));
        }
    }
}

fn owning_pid(name: &str) -> Option<u32> {
    let (pid, _) = name.strip_prefix(PREFIX)?.split_once('-')?;
    pid.parse().ok()
}

fn is_stale(dir: &Path, pid: u32, owner: u32, host: &Host) -> bool {
    let Some(found) = identity(dir, host).filter(|found| found.owner == owner) else {
        return false;
    };
    let marker = dir.join(OWNER);
    let is_file = host
        .symlink_metadata(&marker)
        .is_ok_and(|metadata| metadata.is_file());
    let expected = format!("{pid} {} {}\n", found.device, found.inode);
    is_file
        && host.read_text(&marker).is_ok_and(|text| text == expected)
        && !is_alive(pid, host)
        && identity(dir, host) == Some(found)
}

#[cfg(unix)]
fn make_private_dir(dir: &Path, host: &Host) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    host.make_dir(std::fs::DirBuilder::new().mode(0o700), dir)
}

#[cfg(not(unix))]
fn make_private_dir(dir: &Path, host: &Host) -> io::Result<()> {
    host.create_dir(dir)
}

#[cfg(unix)]
fn identity(dir: &Path, host: &Host) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = host.symlink_metadata(dir).ok()?;
    metadata.is_dir().then(|| Identity {
        device: metadata.dev(),
        inode: metadata.ino(),
        owner: metadata.uid(),
    })
}

#[cfg(not(unix))]
fn identity(dir: &Path, host: &Host) -> Option<Identity> {
    let metadata = host.symlink_metadata(dir).ok()?;
    metadata.is_dir().then_some(Identity {
        device: 0,
        inode: 0,
        owner: 0,
    })
}

#[cfg(unix)]
fn is_alive(pid: u32, host: &Host) -> bool {
    let Ok(mut command) = host.command(OsStr::new("kill")) else {
        return true;
    };
    command
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .map_or(true, |status| status.success())
}

#[cfg(not(unix))]
const fn is_alive(_pid: u32, _host: &Host) -> bool {
    true
}

#[cfg(test)]
#[cfg(unix)]
mod tests {

    use std::path::{Path, PathBuf};

    use super::{PREFIX, Scratch, identity, mark, sweep};
    use crate::temp_dir::TempDir;

    fn dead_pid() -> u32 {
        let mut child = crate::test_host().command("true").unwrap().spawn().unwrap();
        child.wait().unwrap();
        child.id()
    }

    fn stale(root: &Path, pid: u32, suffix: &str) -> PathBuf {
        let dir = root.join(format!("{PREFIX}{pid}-{suffix}"));
        crate::test_host().create_dir(&dir).unwrap();
        mark(&dir, pid, &crate::test_host()).unwrap();
        crate::test_host().write(dir.join("left.rs"), "").unwrap();
        dir
    }

    #[test]
    fn a_replaced_scratch_path_is_left_alone() {
        let workspace = TempDir::new("replaced").unwrap();
        let root = workspace.path();
        let scratch = Scratch::create_in(root, crate::test_host()).unwrap();
        let moved = root.join("moved");
        crate::test_host().rename(scratch.path(), &moved).unwrap();
        crate::test_host().create_dir(scratch.path()).unwrap();
        crate::test_host()
            .write(scratch.path().join("keep"), "")
            .unwrap();
        let replacement = scratch.path().join("keep");
        drop(scratch);
        let kept = crate::test_host().exists(replacement);
        assert!(kept, "the replacement was removed");
    }

    #[test]
    fn the_owned_scratch_directory_is_removed_on_drop() {
        let workspace = TempDir::new("dropped").unwrap();
        let root = workspace.path();
        let scratch = Scratch::create_in(root, crate::test_host()).unwrap();
        let dir = scratch.path().to_path_buf();
        drop(scratch);
        let gone = !crate::test_host().exists(dir);
        assert!(gone);
    }

    #[test]
    fn the_sweep_removes_only_verified_leftovers_of_dead_processes() {
        let workspace = TempDir::new("sweep").unwrap();
        let root = workspace.path();
        let dead = dead_pid();
        let leftover = stale(root, dead, "1");
        let live = stale(root, std::os::unix::process::parent_id(), "2");
        let forged = stale(root, dead, "3");
        crate::test_host()
            .write(forged.join(".ruvek-owner"), format!("{dead} 0 0\n"))
            .unwrap();
        let unmarked = root.join(format!("{PREFIX}{dead}-4"));
        crate::test_host().create_dir(&unmarked).unwrap();
        let target = stale(root, dead, "5");
        let linked = root.join(format!("{PREFIX}{dead}-6"));
        crate::test_host().symlink(&target, &linked).unwrap();
        crate::test_host()
            .rename(&target, root.join("elsewhere"))
            .unwrap();
        crate::test_host()
            .symlink(root.join("elsewhere"), &target)
            .unwrap();

        let host = crate::test_host();
        sweep(root, identity(root, &host).unwrap().owner, &host);

        let survivors = [&live, &forged, &unmarked, &linked, &target]
            .map(|path| crate::test_host().exists(path));
        let removed = !crate::test_host().exists(leftover);
        let elsewhere = crate::test_host().exists(root.join("elsewhere/left.rs"));
        assert!(removed, "the stale leftover was kept");
        assert_eq!(survivors, [true; 5]);
        assert!(elsewhere, "the sweep followed a symlink");
    }
}
