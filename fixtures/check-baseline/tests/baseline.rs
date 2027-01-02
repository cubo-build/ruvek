#[path = "baseline/evaluation.rs"]
mod evaluation;

use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use ruvek_baseline_fixture::baseline::{
    BASELINE_DIR, Baseline, BaselineEntry, BaselineError, BaselineStore, EntryFile,
    FsBaselineStore, InMemoryBaselineStore,
};
use ruvek_baseline_fixture::{Finding, Location, Preset, RuleMetadata, Severity};

const NO_PANIC: RuleMetadata = RuleMetadata::new(
    "no-panic",
    "Return errors.",
    Severity::Error,
    Preset::Recommended,
);
const BOOL_SOUP: RuleMetadata = RuleMetadata::new(
    "bool-soup",
    "Use an enum.",
    Severity::Warning,
    Preset::Recommended,
);
const ODD_ID: RuleMetadata = RuleMetadata::new(
    "../escape",
    "Not a directory name.",
    Severity::Error,
    Preset::Recommended,
);

fn panics(path: &str, lines: &[u32]) -> Vec<Finding> {
    let finding = |line: &u32| Finding::new(&NO_PANIC, Location::new(path, *line, 1), "`unwrap`");
    lines.iter().map(finding).collect()
}

fn soup(path: &str) -> Finding {
    Finding::new(&BOOL_SOUP, Location::new(path, 1, 1), "three bools")
}

fn file_of(rule: &str, key: &str) -> String {
    BaselineEntry::new(rule, key, 1).file_name()
}

fn entry_text(rule: &str, key: &str, count: usize) -> String {
    format!("rule = \"{rule}\"\nkey = \"{key}\"\ncount = {count}\n")
}

fn frozen(findings: &[Finding]) -> Result<Baseline<InMemoryBaselineStore>, BaselineError> {
    Baseline::initialize(InMemoryBaselineStore::new(), findings)
}

fn rendered<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

fn workspace(name: &str) -> io::Result<PathBuf> {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("baseline-{name}"));
    if ruvek_baseline_fixture::test_host().metadata(&root).is_ok() {
        ruvek_baseline_fixture::test_host().remove_dir_all(&root)?;
    }
    ruvek_baseline_fixture::test_host().create_dir_all(&root)?;
    Ok(root)
}

#[derive(Debug)]
struct ReadOnlyStore(InMemoryBaselineStore);

impl BaselineStore for ReadOnlyStore {
    fn load(&self) -> Result<Vec<EntryFile>, BaselineError> {
        self.0.load()
    }

    fn write(&mut self, path: &str, _text: &str) -> Result<(), BaselineError> {
        Err(BaselineError::Io {
            path: path.into(),
            source: io::Error::other("read-only"),
        })
    }

    fn remove(&mut self, path: &str) -> Result<(), BaselineError> {
        self.write(path, "")
    }
}

#[derive(Clone, Debug, Default)]
struct SharedStore(Rc<RefCell<InMemoryBaselineStore>>);

impl BaselineStore for SharedStore {
    fn load(&self) -> Result<Vec<EntryFile>, BaselineError> {
        self.0.borrow().load()
    }

    fn write(&mut self, path: &str, text: &str) -> Result<(), BaselineError> {
        self.0.borrow_mut().write(path, text)
    }

    fn remove(&mut self, path: &str) -> Result<(), BaselineError> {
        self.0.borrow_mut().remove(path)
    }
}

fn two_handles(
    findings: &[Finding],
) -> Result<(Baseline<SharedStore>, Baseline<SharedStore>), BaselineError> {
    let store = SharedStore::default();
    let first = Baseline::initialize(store.clone(), findings)?;
    let second = Baseline::load(store)?;
    Ok((first, second))
}

#[test]
fn update_lowers_counts_and_deletes_zeroed_entries() {
    let debt = [panics("src/a.rs", &[1, 2, 3]), panics("src/b.rs", &[5])].concat();
    let mut baseline = frozen(&debt).unwrap();

    let lowered = baseline
        .update_monotonic(&panics("src/a.rs", &[2]))
        .unwrap();

    assert_eq!(
        rendered(&lowered),
        ["no-panic `src/a.rs`: 3 -> 1", "no-panic `src/b.rs`: 1 -> 0"]
    );
    assert_eq!(
        baseline.entries(),
        [BaselineEntry::new("no-panic", "src/a.rs", 1)]
    );
    let store = baseline.store();
    assert_eq!(
        store.paths().collect::<Vec<_>>(),
        [file_of("no-panic", "src/a.rs")]
    );
    assert_eq!(
        store.text(&file_of("no-panic", "src/a.rs")),
        Some(entry_text("no-panic", "src/a.rs", 1).as_str())
    );
    assert_eq!(
        Baseline::load(store.clone()).unwrap().entries(),
        baseline.entries()
    );
}

#[test]
fn update_never_raises_a_count_or_adopts_new_debt() {
    let mut baseline = frozen(&panics("src/a.rs", &[1, 2])).unwrap();
    let before = baseline.store().clone();
    let worse = [
        panics("src/a.rs", &[1, 2, 3, 4]),
        panics("src/new.rs", &[1]),
        vec![soup("src/a.rs")],
    ]
    .concat();

    assert!(baseline.update_monotonic(&worse).unwrap().is_empty());

    assert_eq!(baseline.store(), &before);
    assert_eq!(
        baseline.entries(),
        [BaselineEntry::new("no-panic", "src/a.rs", 2)]
    );
    assert!(!baseline.evaluate(worse).unwrap().passes());
}

#[test]
fn update_lowers_one_entry_while_another_is_over_budget() {
    let debt = [panics("src/a.rs", &[1, 2]), panics("src/b.rs", &[1, 2])].concat();
    let mut baseline = frozen(&debt).unwrap();
    let now = [panics("src/a.rs", &[1, 2, 3]), panics("src/b.rs", &[1])].concat();

    let lowered = baseline.update_monotonic(&now).unwrap();

    assert_eq!(rendered(&lowered), ["no-panic `src/b.rs`: 2 -> 1"]);
    assert_eq!(
        baseline.entries(),
        [
            BaselineEntry::new("no-panic", "src/a.rs", 2),
            BaselineEntry::new("no-panic", "src/b.rs", 1),
        ]
    );
}

#[test]
fn a_ratchet_never_turns_back() {
    let mut baseline = frozen(&panics("src/a.rs", &[1, 2, 3])).unwrap();
    baseline
        .update_monotonic(&panics("src/a.rs", &[1]))
        .unwrap();
    baseline
        .update_monotonic(&panics("src/a.rs", &[1, 2, 3]))
        .unwrap();

    assert_eq!(
        baseline.entries(),
        [BaselineEntry::new("no-panic", "src/a.rs", 1)]
    );
    assert!(
        !baseline
            .evaluate(panics("src/a.rs", &[1, 2]))
            .unwrap()
            .passes()
    );
}

#[test]
fn initialize_refuses_a_baseline_that_has_entries() {
    let baseline = frozen(&panics("src/a.rs", &[1])).unwrap();
    let store = baseline.store().clone();

    let error = Baseline::initialize(store, &panics("src/b.rs", &[1])).unwrap_err();

    assert!(matches!(error, BaselineError::AlreadyInitialized));
}

#[test]
fn initialize_writes_nothing_for_a_rule_id_that_cannot_name_a_directory() {
    let odd = Finding::new(&ODD_ID, Location::new("src/a.rs", 1, 1), "x");
    let findings = [panics("src/a.rs", &[1]), vec![odd]].concat();
    let root = workspace("odd-id").unwrap();

    let store = FsBaselineStore::in_workspace(&root, ruvek_baseline_fixture::test_host());
    let error = Baseline::initialize(store, &findings).unwrap_err();

    assert!(matches!(error, BaselineError::InvalidRuleId(id) if id == "../escape"));
    assert!(!ruvek_baseline_fixture::test_host().exists(root.join(".ruvek")));
}

#[test]
fn entry_files_have_deterministic_names() {
    let debt = [panics("src/a.rs", &[1, 2]), vec![soup("src/deep/b.rs")]].concat();
    let forward = frozen(&debt).unwrap();
    let reversed: Vec<Finding> = debt.iter().rev().cloned().collect();

    assert_eq!(forward.store(), frozen(&reversed).unwrap().store());
    assert_eq!(
        forward.store().paths().collect::<Vec<_>>(),
        [
            "bool-soup/src+deep+b.rs-56f6a949e346bc76.toml",
            "no-panic/src+a.rs-d1e1ab149cef02d2.toml",
        ]
    );
}

#[test]
fn a_malformed_entry_fails_closed() {
    let path = file_of("no-panic", "src/a.rs");
    let path = path.as_str();
    let cases = [
        (path, String::new()),
        (path, "count = 2\n".to_owned()),
        (path, entry_text("no-panic", "src/a.rs", 0)),
        (path, "[no-panic]\n\"src/a.rs\" = 2\n".to_owned()),
        (path, entry_text("no-panic", "src/other.rs", 2)),
        (path, entry_text("bool-soup", "src/a.rs", 2)),
        (path, entry_text("No Panic", "src/a.rs", 2)),
        (
            "no-panic/renamed.toml",
            entry_text("no-panic", "src/a.rs", 2),
        ),
    ];
    for (path, text) in cases {
        let store = InMemoryBaselineStore::new()
            .with_file(
                file_of("no-panic", "src/ok.rs"),
                entry_text("no-panic", "src/ok.rs", 1),
            )
            .with_file(path, &text);

        let error = Baseline::load(store.clone()).unwrap_err();
        assert!(matches!(error, BaselineError::Malformed { .. }), "{text:?}");
        assert!(Baseline::initialize(store, &[]).is_err(), "{text:?}");
    }
}

#[test]
fn a_malformed_entry_names_its_file_and_the_right_one() {
    let store = InMemoryBaselineStore::new().with_file(
        "no-panic/renamed.toml",
        entry_text("no-panic", "src/a.rs", 2),
    );

    let error = Baseline::load(store).unwrap_err();

    assert_eq!(
        error.to_string(),
        format!(
            "malformed baseline entry `no-panic/renamed.toml`: this entry belongs in `{}`",
            file_of("no-panic", "src/a.rs")
        )
    );
}

#[test]
fn a_store_that_lists_an_entry_twice_fails_closed() {
    #[derive(Debug)]
    struct Twice;

    impl BaselineStore for Twice {
        fn load(&self) -> Result<Vec<EntryFile>, BaselineError> {
            let file = EntryFile::new(
                file_of("no-panic", "src/a.rs"),
                entry_text("no-panic", "src/a.rs", 1),
            );
            Ok(vec![file.clone(), file])
        }

        fn write(&mut self, _path: &str, _text: &str) -> Result<(), BaselineError> {
            Ok(())
        }

        fn remove(&mut self, _path: &str) -> Result<(), BaselineError> {
            Ok(())
        }
    }

    assert!(matches!(
        Baseline::load(Twice),
        Err(BaselineError::Malformed { .. })
    ));
}

#[test]
fn a_failed_write_surfaces_and_leaves_the_entry_as_it_was() {
    let frozen = frozen(&panics("src/a.rs", &[1, 2])).unwrap();
    let mut baseline = Baseline::load(ReadOnlyStore(frozen.store().clone())).unwrap();

    let lowered = baseline.update_monotonic(&panics("src/a.rs", &[1]));
    assert!(matches!(lowered, Err(BaselineError::Io { .. })));
    let removed = baseline.update_monotonic(&[]);
    assert!(matches!(removed, Err(BaselineError::Io { .. })));

    assert_eq!(
        baseline.entries(),
        [BaselineEntry::new("no-panic", "src/a.rs", 2)]
    );
}

#[test]
fn the_filesystem_store_keeps_one_file_per_entry() {
    let root = workspace("layout").unwrap();
    let debt = [panics("src/a.rs", &[1, 2]), vec![soup("src/b.rs")]].concat();

    let store = FsBaselineStore::in_workspace(&root, ruvek_baseline_fixture::test_host());
    assert_eq!(store.dir(), root.join(BASELINE_DIR));
    assert!(Baseline::load(store.clone()).unwrap().entries().is_empty());
    let baseline = Baseline::initialize(store.clone(), &debt).unwrap();

    let file = root
        .join(BASELINE_DIR)
        .join(file_of("no-panic", "src/a.rs"));
    assert_eq!(
        ruvek_baseline_fixture::test_host().read_text(file).unwrap(),
        entry_text("no-panic", "src/a.rs", 2)
    );
    let reloaded = Baseline::load(store).unwrap();
    assert_eq!(reloaded.entries(), baseline.entries());
    assert!(reloaded.evaluate(debt).unwrap().passes());
}

#[test]
fn the_filesystem_store_deletes_zeroed_entries_and_empty_rule_directories() {
    let root = workspace("zeroed").unwrap();
    let debt = [
        panics("src/a.rs", &[1, 2]),
        panics("src/b.rs", &[1]),
        vec![soup("src/b.rs")],
    ]
    .concat();
    let store = FsBaselineStore::in_workspace(&root, ruvek_baseline_fixture::test_host());
    let mut baseline = Baseline::initialize(store.clone(), &debt).unwrap();

    baseline
        .update_monotonic(&panics("src/a.rs", &[1]))
        .unwrap();

    let dir = root.join(BASELINE_DIR);
    assert!(!ruvek_baseline_fixture::test_host().exists(dir.join("bool-soup")));
    assert!(!ruvek_baseline_fixture::test_host().exists(dir.join(file_of("no-panic", "src/b.rs"))));
    assert_eq!(
        Baseline::load(store).unwrap().entries(),
        [BaselineEntry::new("no-panic", "src/a.rs", 1)]
    );
}

#[test]
fn the_filesystem_store_fails_closed_on_anything_unexpected() {
    let stray = [
        "notes.md",
        "no-panic/notes.md",
        "no-panic/nested.toml/entry.toml",
    ];
    for (index, path) in stray.iter().enumerate() {
        let root = workspace(&format!("stray-{index}")).unwrap();
        let host = ruvek_baseline_fixture::test_host();
        let store = FsBaselineStore::in_workspace(&root, host.clone());
        Baseline::initialize(store.clone(), &panics("src/a.rs", &[1])).unwrap();
        let path = root.join(BASELINE_DIR).join(path);
        host.create_dir_all(path.parent().unwrap()).unwrap();
        host.write(path, "").unwrap();

        let error = Baseline::load(store).unwrap_err();
        assert!(matches!(error, BaselineError::Malformed { .. }), "{error}");
    }
}

#[test]
fn the_filesystem_store_fails_closed_on_a_hand_edited_entry() {
    let root = workspace("edited").unwrap();
    let store = FsBaselineStore::in_workspace(&root, ruvek_baseline_fixture::test_host());
    Baseline::initialize(store.clone(), &panics("src/a.rs", &[1])).unwrap();
    let file = root
        .join(BASELINE_DIR)
        .join(file_of("no-panic", "src/a.rs"));
    ruvek_baseline_fixture::test_host()
        .write(
            &file,
            "rule = \"no-panic\"\nkey = \"src/a.rs\"\ncount = lots\n",
        )
        .unwrap();

    assert!(matches!(
        Baseline::load(store.clone()),
        Err(BaselineError::Malformed { .. })
    ));

    ruvek_baseline_fixture::test_host()
        .write(&file, [0xff, 0xfe])
        .unwrap();
    assert!(matches!(
        Baseline::load(store),
        Err(BaselineError::Io { .. })
    ));
}

#[test]
fn the_filesystem_store_refuses_paths_outside_its_layout() {
    let root = workspace("escape").unwrap();
    let mut store = FsBaselineStore::in_workspace(&root, ruvek_baseline_fixture::test_host());

    for path in [
        "../../evil.toml",
        "../evil/a.toml",
        "no-panic/../../a.toml",
        "/etc/a.toml",
        "no-panic/a.txt",
        "a.toml",
        "no-panic\\a.toml",
    ] {
        assert!(store.write(path, "x").is_err(), "{path}");
        assert!(store.remove(path).is_err(), "{path}");
    }
    assert!(!ruvek_baseline_fixture::test_host().exists(root.join(".ruvek")));
    assert!(matches!(
        store.remove("no-panic/missing.toml"),
        Err(BaselineError::Io { .. })
    ));
}

#[test]
fn a_stale_handle_cannot_raise_a_count_another_handle_lowered() {
    let (mut first, mut stale) = two_handles(&panics("src/a.rs", &[1, 2, 3, 4, 5])).unwrap();

    first.update_monotonic(&panics("src/a.rs", &[1])).unwrap();
    let lowered = stale
        .update_monotonic(&panics("src/a.rs", &[1, 2, 3]))
        .unwrap();

    assert!(lowered.is_empty());
    let one = [BaselineEntry::new("no-panic", "src/a.rs", 1)];
    assert_eq!(stale.entries(), one);
    assert_eq!(
        Baseline::load(stale.store().clone()).unwrap().entries(),
        one
    );
    assert_eq!(
        stale
            .store()
            .0
            .borrow()
            .text(&file_of("no-panic", "src/a.rs")),
        Some(entry_text("no-panic", "src/a.rs", 1).as_str())
    );
}

#[test]
fn a_stale_handle_cannot_resurrect_an_entry_another_handle_deleted() {
    let (mut first, mut stale) = two_handles(&panics("src/a.rs", &[1, 2, 3, 4, 5])).unwrap();

    first.update_monotonic(&[]).unwrap();
    let lowered = stale
        .update_monotonic(&panics("src/a.rs", &[1, 2]))
        .unwrap();

    assert!(lowered.is_empty());
    assert!(stale.entries().is_empty());
    assert_eq!(stale.store().0.borrow().paths().count(), 0);
    assert!(
        !stale
            .evaluate(panics("src/a.rs", &[1, 2]))
            .unwrap()
            .passes()
    );
}

#[test]
fn stale_filesystem_handles_never_raise_or_resurrect() {
    let root = workspace("stale-handles").unwrap();
    let store = FsBaselineStore::in_workspace(&root, ruvek_baseline_fixture::test_host());
    let debt = [
        panics("src/a.rs", &[1, 2, 3, 4, 5]),
        panics("src/b.rs", &[1, 2, 3, 4, 5]),
    ]
    .concat();
    let mut first = Baseline::initialize(store.clone(), &debt).unwrap();
    let mut stale = Baseline::load(store.clone()).unwrap();

    first.update_monotonic(&panics("src/a.rs", &[1])).unwrap();
    let now = [panics("src/a.rs", &[1, 2, 3]), panics("src/b.rs", &[1, 2])].concat();
    assert!(stale.update_monotonic(&now).unwrap().is_empty());

    let removed = root
        .join(BASELINE_DIR)
        .join(file_of("no-panic", "src/b.rs"));
    assert!(!ruvek_baseline_fixture::test_host().exists(removed));
    assert_eq!(
        Baseline::load(store).unwrap().entries(),
        [BaselineEntry::new("no-panic", "src/a.rs", 1)]
    );
}

#[test]
fn update_fails_closed_when_the_store_became_malformed() {
    let (_first, mut stale) = two_handles(&panics("src/a.rs", &[1, 2])).unwrap();
    stale
        .store()
        .0
        .borrow_mut()
        .write("no-panic/stray.toml", "count = 9\n")
        .unwrap();

    let error = stale
        .update_monotonic(&panics("src/a.rs", &[1]))
        .unwrap_err();

    assert!(matches!(error, BaselineError::Malformed { .. }));
    assert_eq!(
        stale
            .store()
            .0
            .borrow()
            .text(&file_of("no-panic", "src/a.rs")),
        Some(entry_text("no-panic", "src/a.rs", 2).as_str())
    );
}

#[cfg(unix)]
#[test]
fn findings_in_paths_that_are_not_utf8_fail_closed() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let odd = |name: &[u8]| {
        let path = PathBuf::from(OsStr::from_bytes(name));
        Finding::new(&NO_PANIC, Location::new(path, 1, 1), "`unwrap`")
    };
    let pair = [odd(b"src/\xff.rs"), odd(b"src/\xfe.rs")];

    let adopted = Baseline::initialize(InMemoryBaselineStore::new(), &pair);
    assert!(matches!(adopted, Err(BaselineError::NonUtf8Path(_))));

    let mut baseline = frozen(&panics("src/\u{fffd}.rs", &[1, 2])).unwrap();
    let before = baseline.store().clone();
    let outcome = baseline.evaluate(pair.to_vec());
    assert!(matches!(outcome, Err(BaselineError::NonUtf8Path(_))));
    let lowered = baseline.update_monotonic(&pair[..1]);
    assert!(matches!(lowered, Err(BaselineError::NonUtf8Path(_))));
    assert_eq!(baseline.store(), &before);
}
