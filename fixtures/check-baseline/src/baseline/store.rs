use std::collections::BTreeMap;

use super::BaselineError;

/// One stored baseline file: its `<rule>/<name>.toml` path and its text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryFile {
    path: String,
    text: String,
}

impl EntryFile {
    /// Creates a file from its path below the baseline directory and its text.
    pub fn new(path: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            text: text.into(),
        }
    }

    /// The path below the baseline directory, with `/` between its two parts.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The text of the file.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Where baseline files live.
///
/// Implement it to keep a baseline somewhere other than the local filesystem. A
/// [`Baseline`](super::Baseline) parses and validates the files itself, so a store only
/// moves text.
pub trait BaselineStore {
    /// Lists every stored file, sorted by path.
    ///
    /// # Errors
    ///
    /// When the store cannot be read or holds something that is not an entry file.
    fn load(&self) -> Result<Vec<EntryFile>, BaselineError>;

    /// Creates or replaces the file at `path`.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    fn write(&mut self, path: &str, text: &str) -> Result<(), BaselineError>;

    /// Deletes the file at `path`.
    ///
    /// # Errors
    ///
    /// When the file cannot be removed.
    fn remove(&mut self, path: &str) -> Result<(), BaselineError>;
}

/// A [`BaselineStore`] that keeps its files in memory, for tests.
///
/// ```
/// use ruvek_baseline_fixture::baseline::{BaselineStore, InMemoryBaselineStore};
///
/// let mut store = InMemoryBaselineStore::new();
/// store.write("safety-no-panic/a.toml", "count = 1\n")?;
/// assert_eq!(store.text("safety-no-panic/a.toml"), Some("count = 1\n"));
/// # Ok::<(), ruvek_baseline_fixture::baseline::BaselineError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemoryBaselineStore {
    files: BTreeMap<String, String>,
}

impl InMemoryBaselineStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a file.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<String>, text: impl Into<String>) -> Self {
        self.files.insert(path.into(), text.into());
        self
    }

    /// The paths of the stored files, sorted.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// The text of the file at `path`.
    #[must_use]
    pub fn text(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(String::as_str)
    }
}

impl BaselineStore for InMemoryBaselineStore {
    fn load(&self) -> Result<Vec<EntryFile>, BaselineError> {
        let files = self.files.iter();
        Ok(files
            .map(|(path, text)| EntryFile::new(path, text))
            .collect())
    }

    fn write(&mut self, path: &str, text: &str) -> Result<(), BaselineError> {
        self.files.insert(path.to_owned(), text.to_owned());
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<(), BaselineError> {
        self.files.remove(path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{BaselineStore, EntryFile, InMemoryBaselineStore};

    #[test]
    fn lists_files_sorted_and_forgets_removed_ones() {
        let mut store = InMemoryBaselineStore::new().with_file("b/x.toml", "2");
        store.write("a/y.toml", "1").unwrap();
        assert_eq!(
            store.load().unwrap(),
            [
                EntryFile::new("a/y.toml", "1"),
                EntryFile::new("b/x.toml", "2")
            ]
        );

        store.remove("a/y.toml").unwrap();
        assert_eq!(store.paths().collect::<Vec<_>>(), ["b/x.toml"]);
        assert_eq!(store.text("a/y.toml"), None);
    }
}
