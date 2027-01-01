use ruvek_baseline_fixture::{Finding, Location, Preset, RuleMetadata, Severity};

use super::{Baseline, InMemoryBaselineStore, frozen, panics, rendered, soup};

#[test]
fn an_empty_baseline_blocks_every_finding() {
    let baseline = Baseline::load(InMemoryBaselineStore::new()).unwrap();
    let outcome = baseline.evaluate(panics("src/a.rs", &[1, 2])).unwrap();

    assert!(!outcome.passes());
    assert!(outcome.accepted().is_empty());
    assert_eq!(outcome.blocking().len(), 2);
    assert_eq!(
        rendered(outcome.exceeded()),
        ["no-panic `src/a.rs`: 0 -> 2"]
    );
    assert!(outcome.stale().is_empty());
}

#[test]
fn baselined_debt_is_accepted() {
    let debt = [panics("src/a.rs", &[1, 2]), vec![soup("src/b.rs")]].concat();
    let outcome = frozen(&debt).unwrap().evaluate(debt.clone()).unwrap();

    assert!(outcome.passes());
    assert_eq!(outcome.accepted(), debt);
    assert!(outcome.exceeded().is_empty());
    assert!(outcome.stale().is_empty());
}

#[test]
fn a_file_read_diagnostic_cannot_be_baselined() {
    let metadata = RuleMetadata::new(
        "core-file-read-error",
        "Make the file readable.",
        Severity::Warning,
        Preset::Recommended,
    );
    let findings = [Finding::new(
        &metadata,
        Location::new("src/a.rs", 1, 1),
        "cannot read file: permission denied",
    )];
    let baseline = frozen(&findings).unwrap();
    assert!(baseline.entries().is_empty());
    let outcome = baseline.evaluate(findings.to_vec()).unwrap();
    assert_eq!(outcome.blocking(), findings);
    assert!(outcome.accepted().is_empty());
}

#[test]
fn unreadable_paths_keep_their_baseline_entries() {
    let metadata = RuleMetadata::new(
        "core-file-read-error",
        "Make the file readable.",
        Severity::Warning,
        Preset::Recommended,
    );
    let unreadable = Finding::new(
        &metadata,
        Location::new("src/a.rs", 1, 1),
        "cannot read file: permission denied",
    );
    let debt = [panics("src/a.rs", &[1]), panics("src/b.rs", &[1])].concat();
    let mut baseline = frozen(&debt).unwrap();
    let outcome = baseline.evaluate(vec![unreadable.clone()]).unwrap();
    assert_eq!(outcome.blocking(), std::slice::from_ref(&unreadable));
    assert_eq!(rendered(outcome.stale()), ["no-panic `src/b.rs`: 1 -> 0"]);
    let updated = baseline.update_monotonic(&[unreadable]).unwrap();
    assert_eq!(updated, outcome.stale());
    assert_eq!(baseline.entries()[0].key(), "src/a.rs");
}

#[test]
fn debt_may_move_within_its_file() {
    let baseline = frozen(&panics("src/a.rs", &[1, 2])).unwrap();
    assert!(
        baseline
            .evaluate(panics("src/a.rs", &[40, 90]))
            .unwrap()
            .passes()
    );
}

#[test]
fn new_debt_in_an_unbaselined_file_blocks_alone() {
    let baseline = frozen(&panics("src/a.rs", &[1, 2])).unwrap();
    let findings = [panics("src/a.rs", &[1, 2]), panics("src/new.rs", &[7])].concat();
    let outcome = baseline.evaluate(findings).unwrap();

    assert!(!outcome.passes());
    assert_eq!(outcome.accepted(), panics("src/a.rs", &[1, 2]));
    assert_eq!(outcome.blocking(), panics("src/new.rs", &[7]));
    assert_eq!(
        rendered(outcome.exceeded()),
        ["no-panic `src/new.rs`: 0 -> 1"]
    );
}

#[test]
fn increased_debt_blocks_every_finding_of_its_key() {
    let baseline = frozen(&panics("src/a.rs", &[1, 2])).unwrap();
    let outcome = baseline.evaluate(panics("src/a.rs", &[1, 2, 3])).unwrap();

    assert!(!outcome.passes());
    assert!(outcome.accepted().is_empty());
    assert_eq!(outcome.blocking().len(), 3);
    assert_eq!(
        rendered(outcome.exceeded()),
        ["no-panic `src/a.rs`: 2 -> 3"]
    );
}

#[test]
fn a_budget_belongs_to_one_rule_and_one_file() {
    let baseline = frozen(&panics("src/a.rs", &[1, 2])).unwrap();

    assert!(!baseline.evaluate(vec![soup("src/a.rs")]).unwrap().passes());
    assert!(
        !baseline
            .evaluate(panics("src/b.rs", &[1]))
            .unwrap()
            .passes()
    );
}

#[test]
fn reduced_debt_passes_and_is_reported_stale() {
    let debt = [panics("src/a.rs", &[1, 2, 3]), panics("src/b.rs", &[5])].concat();
    let outcome = frozen(&debt)
        .unwrap()
        .evaluate(panics("src/a.rs", &[1]))
        .unwrap();

    assert!(outcome.passes());
    assert_eq!(outcome.accepted(), panics("src/a.rs", &[1]));
    assert_eq!(
        rendered(outcome.stale()),
        ["no-panic `src/a.rs`: 3 -> 1", "no-panic `src/b.rs`: 1 -> 0"]
    );
}
