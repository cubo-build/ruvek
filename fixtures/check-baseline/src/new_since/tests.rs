use std::io;
use std::path::{Path, PathBuf};

use super::syntax::ItemTree;
use super::{BaseLayout, Comparison, FindingStatus, ScannedTree};
use crate::temp_dir::TempDir;
use crate::{Finding, Location, Preset, RuleAliases, RuleMetadata, ScanError, Severity};

const PANIC: RuleMetadata = RuleMetadata::new(
    "no-panic",
    "Return errors.",
    Severity::Error,
    Preset::Recommended,
);
const LONG_FILE: RuleMetadata = RuleMetadata::new(
    "long-file",
    "Split long files.",
    Severity::Error,
    Preset::Recommended,
)
.file_scoped();

struct TempTree {
    directory: TempDir,
}

impl TempTree {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let root = TempDir::new(name).unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            crate::test_host()
                .create_dir_all(path.parent().unwrap())
                .unwrap();
            crate::test_host().write(path, text).unwrap();
        }
        Self { directory: root }
    }
}

fn at(path: &str, line: u32, column: u32) -> Finding {
    Finding::new(&PANIC, Location::new(path, line, column), "`unwrap` call")
}

fn statuses(
    (base, base_findings): (&TempTree, Vec<Finding>),
    (head, head_findings): (&TempTree, Vec<Finding>),
) -> Vec<FindingStatus> {
    let comparison = Comparison::between(
        &BaseLayout::new("base"),
        ScannedTree::new(base.directory.path(), base_findings),
        ScannedTree::new(head.directory.path(), head_findings),
        &RuleAliases::default(),
        crate::test_host(),
    );
    comparison
        .findings()
        .iter()
        .map(|(_, status)| *status)
        .collect()
}

const MANIFEST: (&str, &str) = ("Cargo.toml", "[package]\nname = \"demo\"\n");
const LIB: (&str, &str) = ("src/lib.rs", "mod a;\nmod b;\n");
const WORK: &str = "pub fn work() {\n    x.unwrap();\n}\n";
const CLEAN_WORK: &str = "pub fn work() {\n    x;\n}\n";

#[test]
fn later_occurrences_past_the_base_count_are_new() {
    let base = TempTree::new(
        "once",
        &[("src/lib.rs", "fn run() {\n    a.unwrap();\n}\n")],
    );
    let two = "fn run() {\n    a.unwrap();\n    b.unwrap();\n}\n";
    let head = TempTree::new("twice", &[("src/lib.rs", two)]);
    let found = statuses(
        (&base, vec![at("src/lib.rs", 2, 5)]),
        (&head, vec![at("src/lib.rs", 2, 5), at("src/lib.rs", 3, 5)]),
    );
    assert_eq!(found, [FindingStatus::Existing, FindingStatus::New]);
}

#[test]
fn an_item_moved_to_a_new_module_keeps_its_findings() {
    let item = "impl Queue {\n    fn push(&self) {\n        a.unwrap();\n    }\n}\n";
    let base = TempTree::new(
        "moved-from",
        &[MANIFEST, ("src/lib.rs", "mod a;\n"), ("src/a.rs", item)],
    );
    let shifted = format!("struct Queue;\n\n{item}");
    let head = TempTree::new(
        "moved-to",
        &[
            MANIFEST,
            ("src/lib.rs", "mod b;\n"),
            ("src/b.rs", "mod queue;\n"),
            ("src/b/queue.rs", &shifted),
        ],
    );
    let found = statuses(
        (&base, vec![at("src/a.rs", 3, 9)]),
        (&head, vec![at("src/b/queue.rs", 5, 9)]),
    );
    assert_eq!(found, [FindingStatus::Existing]);
}

#[test]
fn fixing_one_item_does_not_pay_for_a_new_item_with_the_same_name() {
    let base = TempTree::new(
        "fix-a",
        &[MANIFEST, LIB, ("src/a.rs", WORK), ("src/b.rs", CLEAN_WORK)],
    );
    let head = TempTree::new(
        "break-b",
        &[MANIFEST, LIB, ("src/a.rs", CLEAN_WORK), ("src/b.rs", WORK)],
    );
    let found = statuses(
        (&base, vec![at("src/a.rs", 2, 5)]),
        (&head, vec![at("src/b.rs", 2, 5)]),
    );
    assert_eq!(found, [FindingStatus::New]);
}

const WRAPPERS: &str = "impl Wrapper<u8> {\n    pub fn work() {\n        BODY_U8\n    }\n}\n\
    impl Wrapper<u16> {\n    pub fn work() {\n        BODY_U16\n    }\n}\n";

const FROMS: &str = "impl From<u8> for Id {\n    fn from(x: u8) -> Self {\n        BODY_U8\n    }\n}\n\
    impl From<u16> for Id {\n    fn from(x: u16) -> Self {\n        BODY_U16\n    }\n}\n";

fn broken(template: &str, broken: &str, body: (&str, &str)) -> String {
    let (dirty, clean) = body;
    let pick = |ty| if ty == broken { dirty } else { clean };
    template
        .replace("BODY_U8", pick("u8"))
        .replace("BODY_U16", pick("u16"))
}

fn fix_one_break_another(name: &str, template: &str, body: (&str, &str)) -> Vec<FindingStatus> {
    let base = TempTree::new(
        &format!("{name}-u8"),
        &[MANIFEST, ("src/lib.rs", &broken(template, "u8", body))],
    );
    let head = TempTree::new(
        &format!("{name}-u16"),
        &[MANIFEST, ("src/lib.rs", &broken(template, "u16", body))],
    );
    statuses(
        (&base, vec![at("src/lib.rs", 3, 9)]),
        (&head, vec![at("src/lib.rs", 8, 9)]),
    )
}

#[test]
fn fixing_one_generic_impl_does_not_pay_for_another_instantiation() {
    let found = fix_one_break_another("wrapper", WRAPPERS, ("x.unwrap();", "x;"));
    assert_eq!(found, [FindingStatus::New]);
}

#[test]
fn fixing_one_generic_trait_impl_does_not_pay_for_another() {
    let found = fix_one_break_another("from", FROMS, ("x.unwrap()", "x"));
    assert_eq!(found, [FindingStatus::New]);
}

#[test]
fn a_finding_moved_to_another_function_on_the_same_line_is_new() {
    let base = TempTree::new(
        "line-a",
        &[("src/lib.rs", "fn a() { x.unwrap(); } fn b() { y; }\n")],
    );
    let head = TempTree::new(
        "line-b",
        &[("src/lib.rs", "fn a() { x; } fn b() { y.unwrap(); }\n")],
    );
    let found = statuses(
        (&base, vec![at("src/lib.rs", 1, 12)]),
        (&head, vec![at("src/lib.rs", 1, 26)]),
    );
    assert_eq!(found, [FindingStatus::New]);
}

#[test]
fn lib_and_bin_targets_do_not_share_debt() {
    let lib = ("src/lib.rs", WORK);
    let main = ("src/main.rs", "fn main() {}\n");
    let base = TempTree::new("targets-base", &[MANIFEST, lib, main]);
    let fixed = ("src/lib.rs", CLEAN_WORK);
    let broken = (
        "src/main.rs",
        "fn main() {}\npub fn work() {\n    x.unwrap();\n}\n",
    );
    let head = TempTree::new("targets-head", &[MANIFEST, fixed, broken]);
    let found = statuses(
        (&base, vec![at("src/lib.rs", 2, 5)]),
        (&head, vec![at("src/main.rs", 3, 5)]),
    );
    assert_eq!(found, [FindingStatus::New]);
}

#[test]
fn a_file_scoped_finding_keeps_its_key_when_a_first_item_is_added() {
    let long =
        |path: &str| Finding::new(&LONG_FILE, Location::new(path, 1, 1), "file has 301 lines");
    let base = TempTree::new("file-base", &[("src/lib.rs", "// header\n")]);
    let head = TempTree::new("file-head", &[("src/lib.rs", "fn first() {}\n// header\n")]);
    let found = statuses(
        (&base, vec![long("src/lib.rs")]),
        (&head, vec![long("src/lib.rs")]),
    );
    assert_eq!(found, [FindingStatus::Existing]);
}

#[test]
fn a_base_scan_failure_is_a_new_error() {
    let root = Path::new("/tmp/base");
    let empty = || ScannedTree::new(root, Vec::new());
    let layout = BaseLayout::new("base");
    let mut comparison = Comparison::between(
        &layout,
        empty(),
        empty(),
        &RuleAliases::default(),
        crate::test_host(),
    );
    let error = ScanError::new("/tmp/base/config", io::Error::other("denied"));
    comparison.record_base_failure(root, &error);
    let (finding, status) = &comparison.findings()[0];
    assert_eq!(*status, FindingStatus::New);
    assert_eq!(finding.rule_id(), "core-new-since-base-error");
    assert_eq!(finding.location().path(), Path::new("config"));
    assert!(
        finding
            .message()
            .starts_with("cannot scan the base tree `base`: ")
    );
}

#[test]
fn findings_under_excluded_paths_are_left_out() {
    let base = TempTree::new("excluded-base", &[]);
    let head = TempTree::new("excluded-head", &[]);
    let comparison = Comparison::between(
        &BaseLayout::new("base").excluding(vec![PathBuf::from("vendor/sub")]),
        ScannedTree::new(base.directory.path(), Vec::new()),
        ScannedTree::new(
            head.directory.path(),
            vec![at("vendor/sub/src/lib.rs", 1, 1), at("src/lib.rs", 1, 1)],
        ),
        &RuleAliases::default(),
        crate::test_host(),
    );
    let paths: Vec<_> = comparison
        .findings()
        .iter()
        .map(|(finding, _)| finding.location().path())
        .collect();
    assert_eq!(paths, [Path::new("src/lib.rs")]);
}

#[test]
fn locates_the_innermost_item_by_line_and_column() {
    let source = "use std::fmt;\n\
        pub struct Queue;\n\
        impl Queue {\n    /// Pushes.\n    pub fn push(&self) {\n        let _ = 1;\n    }\n}\n\
        impl fmt::Debug for Queue {\n    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { Ok(()) }\n}\n\
        mod inner {\n    fn deep() {}\n}\n\
        fn a() {} fn b() {}\n";
    let tree = ItemTree::parse(source).unwrap();
    let at = |line, column| {
        let located = tree.locate(line, column);
        format!("{}|{}", located.modules.join("::"), located.item.join("::"))
    };
    assert_eq!(at(1, 1), "|");
    assert_eq!(at(2, 12), "|Queue");
    assert_eq!(at(3, 1), "|Queue");
    assert_eq!(at(4, 5), "|Queue::push");
    assert_eq!(at(6, 9), "|Queue::push");
    assert_eq!(at(10, 30), "|<Queue as fmt::Debug>::fmt");
    assert_eq!(at(13, 5), "inner|deep");
    assert_eq!(at(15, 3), "|a");
    assert_eq!(at(15, 13), "|b");
    assert_eq!(at(15, 10), "|");
}
