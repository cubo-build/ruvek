use crate::Policy;

#[derive(Clone, Copy, Debug)]
pub struct Scenario {
    pub id: &'static str,
    pub factor_varied: &'static str,
    pub source: &'static str,
}

#[must_use]
pub fn investigation_policy() -> Policy {
    Policy::default().with_extra_types(["external_locks::FairMutex", "pool::Semaphore"])
}

#[must_use]
pub fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            id: "01-control-justified-lock-field",
            factor_varied: "Control: justified std::sync::Mutex field",
            source: r#"
struct State {
    // INVARIANT: shared across worker threads.
    lock: std::sync::Mutex<u8>,
}
"#,
        },
        Scenario {
            id: "02-control-lookalike-tuple-ctor",
            factor_varied: "Control: homonymous local tuple struct Mutex(u8) constructor",
            source: r#"
struct Mutex(u8);

fn build() -> Mutex {
    Mutex(0)
}
"#,
        },
        Scenario {
            id: "03-control-external-lookalike-tuple-ctor",
            factor_varied: "Control: homonymous local tuple struct matching configured external type",
            source: r#"
struct FairMutex(u8);

fn build() -> FairMutex {
    FairMutex(0)
}
"#,
        },
        Scenario {
            id: "04-control-unrelated-imported-type",
            factor_varied: "Control: unrelated crate::unrelated::Mutex import",
            source: r#"
use crate::unrelated::Mutex;

struct Data {
    value: Mutex<u8>,
}
"#,
        },
        Scenario {
            id: "05-control-phantom-and-fn-ptr",
            factor_varied: "Control: PhantomData<Mutex<u8>> and fn() -> Mutex<u8>",
            source: r#"
use std::marker::PhantomData;
use std::sync::Mutex;

struct Marker {
    factory: fn() -> Mutex<u8>,
    marker: PhantomData<Mutex<u8>>,
}
"#,
        },
        Scenario {
            id: "06-negative-unjustified-std-field",
            factor_varied: "Negative: std::sync::Mutex field without justification",
            source: r#"
struct State {
    lock: std::sync::Mutex<u8>,
}
"#,
        },
        Scenario {
            id: "07-negative-configured-external-field",
            factor_varied: "Negative: configured external_locks::FairMutex field without justification",
            source: r#"
struct Pool {
    guard: external_locks::FairMutex<u8>,
}
"#,
        },
        Scenario {
            id: "08-control-configured-external-justified",
            factor_varied: "Control: configured external_locks::FairMutex field with adjacent justification",
            source: r#"
struct Pool {
    // INVARIANT: serializes exclusive pool rebalancing.
    guard: external_locks::FairMutex<u8>,
}
"#,
        },
        Scenario {
            id: "09-negative-blank-line-gap",
            factor_varied: "Justification adjacency: blank line breaks justification",
            source: r#"
struct Pool {
    // INVARIANT: serializes exclusive pool rebalancing.

    guard: external_locks::FairMutex<u8>,
}
"#,
        },
        Scenario {
            id: "10-negative-block-and-trailing-comments",
            factor_varied: "Justification adjacency: block comment, trailing comment, and string literal rejected",
            source: r#"
const DOC: &str = "
// INVARIANT: inside string literal
";
struct Pool {
    /* INVARIANT: block comment is not accepted */
    guard: external_locks::FairMutex<u8>, // INVARIANT: trailing comment is not accepted
}
"#,
        },
        Scenario {
            id: "11-negative-empty-tag-comment",
            factor_varied: "Justification adjacency: empty or punctuation-only tag rejected",
            source: r#"
struct Pool {
    // INVARIANT: !
    guard: external_locks::FairMutex<u8>,
}
"#,
        },
        Scenario {
            id: "12-regression-use-alias-type-pos",
            factor_varied: "Regression: configured external guard imported under rename alias in type position",
            source: r#"
use external_locks::FairMutex as Guard;

struct Pool {
    guard: Guard<u8>,
}
"#,
        },
        Scenario {
            id: "13-regression-use-alias-qualified-call",
            factor_varied: "Regression: configured external guard constructed via alias::new",
            source: r#"
use external_locks::FairMutex as Guard;

fn create() {
    let _g = Guard::new(0);
}
"#,
        },
        Scenario {
            id: "14-regression-module-alias-qualified-call",
            factor_varied: "Regression: module alias + qualified call ext::FairMutex::new",
            source: r#"
use external_locks as ext;

fn create() {
    let _g = ext::FairMutex::new(0);
}
"#,
        },
        Scenario {
            id: "15-control-aliased-qualified-call-justified",
            factor_varied: "Control: aliased qualified call with exact adjacent justification",
            source: r#"
use external_locks::FairMutex as Guard;

fn create() {
    // INVARIANT: coordinates fair access across workers.
    let _g = Guard::new(0);
}
"#,
        },
        Scenario {
            id: "16-regression-unknown-glob-import",
            factor_varied: "Unknown resolution: glob import stays Inconclusive (never confident violation)",
            source: r#"
use external_locks::*;

fn create() {
    let _g = FairMutex::new(0);
}
"#,
        },
        Scenario {
            id: "17-regression-unknown-unimported-ident",
            factor_varied: "Unknown resolution: unimported identifier stays Inconclusive",
            source: r#"
fn create() {
    let _g = FairMutex::new(0);
}
"#,
        },
        Scenario {
            id: "18-regression-external-struct-literal",
            factor_varied: "Unknown resolution: cross-crate struct literal stays Inconclusive",
            source: r#"
use std::sync::Mutex;

fn create() {
    let _s = other_crate::Store {
        lock: Mutex::new(0),
    };
}
"#,
        },
        Scenario {
            id: "19-control-local-struct-literal-justified-field",
            factor_varied: "Control: local Self struct literal inherits field declaration justification",
            source: r#"
use std::sync::Mutex;

struct Store {
    // INVARIANT: protects shared cache map across tasks.
    lock: Mutex<u8>,
}

impl Store {
    fn build() -> Self {
        Self {
            lock: Mutex::new(0),
        }
    }
}
"#,
        },
        Scenario {
            id: "20-control-suspension-separation",
            factor_varied: "Boundary: justified lock held across .await remains clean under #63 (separate from #12)",
            source: r#"
use std::sync::Mutex;

async fn work() {
    // INVARIANT: state is owned by this task group.
    let lock = Mutex::new(0);
    let _guard = lock.lock();
    yield_now().await;
}

async fn yield_now() {}
"#,
        },
        Scenario {
            id: "21-regression-child-mod-glob-vs-parent-alias",
            factor_varied: "Module boundary: parent Guard alias does not propagate over child use other::*",
            source: r#"
use external_locks::FairMutex as Guard;

mod child {
    use other::*;

    fn create() {
        let _g = Guard::new(0);
    }
}
"#,
        },
        Scenario {
            id: "22-regression-closure-distant-ctor-not-justified-by-outer-let",
            factor_varied: "Justification locality: outer let justification does not cover distant constructor inside closure",
            source: r#"
use std::sync::Mutex;

fn build() {
    // INVARIANT: documents only the outer closure binding.
    let make = || {
        let _lock = Mutex::new(0);
    };
    let _ = make;
}
"#,
        },
        Scenario {
            id: "23-regression-lex-parse-error-fail-closed",
            factor_varied: "Fail-closed parse: unclosed delimiter never yields Clean in either analyzer",
            source: r#"
fn broken( {
    let _lock = std::sync::Mutex::new(0);
"#,
        },
        Scenario {
            id: "24-regression-syntax-parse-error-fail-closed",
            factor_varied: "Fail-closed parse: balanced-token syntax error yields ParseError in candidate",
            source: r#"
fn broken(a: ) {
    let _lock = std::sync::Mutex::new(0);
}
"#,
        },
        Scenario {
            id: "25-regression-fn-glob-ambiguity-over-module-alias",
            factor_varied: "Function-scope glob: use other::* inside fn preserves ambiguity over module Guard alias",
            source: r#"
use external_locks::FairMutex as Guard;

fn create() {
    use other::*;
    let _g = Guard::new(0);
}
"#,
        },
        Scenario {
            id: "26-regression-single-line-closure-outer-justification",
            factor_varied: "Justification locality: outer let justification on same line does not cover || Mutex::new(0)",
            source: r#"
use std::sync::Mutex;

fn build() {
    // INVARIANT: documents only the outer closure binding.
    let make = || Mutex::new(0);
    let _ = make;
}
"#,
        },
        Scenario {
            id: "27-regression-fn-glob-qualified-external-path",
            factor_varied: "Function-scope glob: external_locks::FairMutex::new(0) with use other::* stays Inconclusive, never Clean",
            source: r#"
fn create() {
    use other::*;
    let _g = external_locks::FairMutex::new(0);
}
"#,
        },
        Scenario {
            id: "28-regression-single-line-block-closure-inner-let",
            factor_varied: "Justification locality: inner let inside single-line closure does not recover suppressed outer site line",
            source: r#"
use std::sync::Mutex;

fn build() {
    // INVARIANT: documents only the outer closure binding.
    let make = || { let x = Mutex::new(0); x };
    let _ = make;
}
"#,
        },
    ]
}
