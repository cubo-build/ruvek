//! A private scratch directory that only this process uses.
//!
//! The directory is created exclusively (it never reuses one that already
//! exists) with mode `0o700`, so no other user can create, replace, or open
//! anything inside it. Everything the probes write lives in such a
//! directory, and dropping the guard removes the directory and its
//! contents, so nothing outside it is ever touched.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// How many names to try before giving up on a crowded parent.
const ATTEMPTS: u32 = 16;

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A directory created for this process alone, removed on drop.
#[derive(Debug)]
pub(super) struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    /// Creates a fresh `0o700` directory inside `parent`. Never creates
    /// `parent` itself.
    pub(super) fn create(parent: &Path) -> io::Result<Self> {
        let mut builder = DirBuilder::new();
        restrict(&mut builder);
        for _ in 0..ATTEMPTS {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".ruvek-doctor-{}-{id}", std::process::id()));
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    /// Creates a new file called `name` inside the directory, failing if
    /// anything already has that name.
    pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(self.path.join(name))
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // Only this process can write inside a 0o700 directory it created
        // exclusively, and `remove_dir_all` does not follow symlinks.
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn restrict(builder: &mut DirBuilder) {
    use std::os::unix::fs::DirBuilderExt;

    builder.mode(0o700);
}

#[cfg(not(unix))]
fn restrict(_: &mut DirBuilder) {}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;

    use super::PrivateDir;

    #[test]
    fn directories_are_private_unique_and_removed() {
        let parent = PrivateDir::create(&env::temp_dir()).unwrap();
        let first = PrivateDir::create(parent.path()).unwrap();
        let second = PrivateDir::create(parent.path()).unwrap();
        assert_ne!(first.path(), second.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(first.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        first.create_file("out").unwrap();
        assert!(first.create_file("out").is_err(), "names are never reused");
        drop(first);
        drop(second);
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_parent_is_never_created() {
        let parent = PrivateDir::create(&env::temp_dir()).unwrap();
        let missing = parent.path().join("missing");
        assert!(PrivateDir::create(&missing).is_err());
        assert!(!missing.exists());
    }
}
