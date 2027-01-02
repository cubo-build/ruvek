use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// The path and full text of one file, before it is parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile(Arc<SourceText>);

#[derive(Debug)]
struct SourceText {
    path: PathBuf,
    text: String,
    // INVARIANT: cloned sources share indexes built by concurrent checks.
    indexes: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl Eq for SourceText {}

impl PartialEq for SourceText {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.text == other.text
    }
}

impl SourceFile {
    /// Creates a source file from its path and text.
    pub fn new(path: impl Into<PathBuf>, text: impl Into<String>) -> Self {
        Self(Arc::new(SourceText {
            path: path.into(),
            text: text.into(),
            indexes: Mutex::default(),
        }))
    }

    /// The path, as it appears in findings.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// The full text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0.text
    }

    pub(crate) fn into_text(self) -> (PathBuf, String) {
        Arc::try_unwrap(self.0).map_or_else(
            |shared| (shared.path.clone(), shared.text.clone()),
            |source| (source.path, source.text),
        )
    }

    /// Shares the first stored index for each concrete type across checks of this file.
    pub fn index<T: Any + Send + Sync>(&self, build: impl FnOnce() -> T) -> Option<Arc<T>> {
        let kind = TypeId::of::<T>();
        let cached = self
            .0
            .indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&kind)
            .cloned();
        if let Some(index) = cached {
            return index.downcast().ok();
        }

        let candidate: Arc<dyn Any + Send + Sync> = Arc::new(build());
        let index = self
            .0
            .indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(kind)
            .or_insert_with(|| Arc::clone(&candidate))
            .clone();
        index.downcast().ok()
    }
}

pub(crate) fn is_rust(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "rs")
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Duration;

    use super::SourceFile;

    #[test]
    fn exposes_path_and_text() {
        let source = SourceFile::new("Cargo.toml", "[package]\n");
        assert_eq!(source.path(), Path::new("Cargo.toml"));
        assert_eq!(source.text(), "[package]\n");
    }

    #[test]
    fn a_nested_index_can_seed_the_cache() {
        let (send, receive) = mpsc::channel();
        let worker = thread::spawn(move || {
            let source = SourceFile::new("input.rs", "");
            let selected = source
                .index(|| {
                    assert_eq!(*source.index(|| 41_u32).unwrap(), 41);
                    42_u32
                })
                .unwrap();
            let cached = source.index(|| 99_u32).unwrap();
            send.send((selected, cached)).unwrap();
        });

        let (selected, cached) = receive.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(*selected, 41);
        assert!(Arc::ptr_eq(&selected, &cached));
        worker.join().unwrap();
    }
}
