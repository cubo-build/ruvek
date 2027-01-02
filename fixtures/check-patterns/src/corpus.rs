#[derive(Clone, Copy, Debug)]
pub struct Scenario {
    pub id: &'static str,
    pub pair_group: &'static str,
    pub description: &'static str,
    pub needs_external_crate: bool,
    pub source: &'static str,
}

pub const SCENARIOS: &[Scenario] = &[
    // Pair A: Direct guard lifetime & identifier spelling independence
    Scenario {
        id: "01-direct-guard-held",
        pair_group: "A-direct",
        description: "Direct std::sync::MutexGuard live across .await",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let guard = m.lock().unwrap();
    let _ = *guard;
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "02-direct-guard-renamed-ident",
        pair_group: "A-direct",
        description: "Direct std::sync::MutexGuard with neutral binding name `slot_val`",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let slot_val = m.lock().unwrap();
    let _ = *slot_val;
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "03-direct-guard-dropped",
        pair_group: "A-direct",
        description: "Control: direct std::sync::MutexGuard explicitly dropped before .await",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let guard = m.lock().unwrap();
    let _ = *guard;
    drop(guard);
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "04-direct-guard-scope-exit",
        pair_group: "A-direct",
        description: "Control: direct std::sync::MutexGuard released by block scope exit before .await",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    {
        let guard = m.lock().unwrap();
        let _ = *guard;
    }
    yield_now().await;
}
"#,
    },
    // Pair B: Tuple constructor syntax boundary
    Scenario {
        id: "05-tuple-constructor-lock",
        pair_group: "B-tuple",
        description: "Control: tuple struct constructor `Lock(1)` bound to `guard`",
        needs_external_crate: false,
        source: r#"
pub struct Lock(pub i32);
pub async fn case() {
    let guard = Lock(1);
    let _ = guard.0;
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "06-tuple-constructor-mutex",
        pair_group: "B-tuple",
        description: "Control: local tuple struct literally named `Mutex(1)` bound to `guard`",
        needs_external_crate: false,
        source: r#"
pub struct Mutex(pub i32);
pub async fn case() {
    let guard = Mutex(1);
    let _ = guard.0;
    yield_now().await;
}
"#,
    },
    // Pair C: Option<MutexGuard> paired controls (Issue #12 additional paired control)
    Scenario {
        id: "07-option-some-held",
        pair_group: "C-option",
        description: "Guard stored in Some(...) live across .await (neutral name `holder`)",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let holder = Some(m.lock().unwrap());
    yield_now().await;
    drop(holder);
}
"#,
    },
    Scenario {
        id: "08-option-ok-held",
        pair_group: "C-option",
        description: "Guard stored via m.lock().ok() live across .await (neutral name `holder`)",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let holder = m.lock().ok();
    yield_now().await;
    drop(holder);
}
"#,
    },
    Scenario {
        id: "09-option-removed-and-dropped",
        pair_group: "C-option",
        description: "Control: guard removed from Option via .take() and dropped before .await",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let mut holder = Some(m.lock().unwrap());
    if let Some(taken) = holder.take() {
        let _ = *taken;
        drop(taken);
    }
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "10-option-empty",
        pair_group: "C-option",
        description: "Control: empty Option<MutexGuard> across .await",
        needs_external_crate: false,
        source: r#"
use std::sync::MutexGuard;
pub async fn case() {
    let holder: Option<MutexGuard<'_, i32>> = None;
    yield_now().await;
    drop(holder);
}
"#,
    },
    // Pair D: Shadowing
    Scenario {
        id: "11-shadowing-outer-live",
        pair_group: "D-shadow",
        description: "Outer guard shadowed by String and inner dropped; outer still live across .await",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let item = m.lock().unwrap();
    let _ = *item;
    let item = String::new();
    drop(item);
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "12-shadowing-outer-dropped",
        pair_group: "D-shadow",
        description: "Control: outer guard explicitly dropped before shadowing with String",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex;
pub async fn case(m: &Mutex<i32>) {
    let item = m.lock().unwrap();
    drop(item);
    let item = String::new();
    drop(item);
    yield_now().await;
}
"#,
    },
    // Pair E: Imported & renamed locks (known std vs unknown external)
    Scenario {
        id: "13-renamed-std-mutex-held",
        pair_group: "E-rename-std",
        description: "Renamed `use std::sync::Mutex as Gate` held across .await via Gate::lock",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex as Gate;
pub async fn case(m: &Gate<i32>) {
    let token = Gate::lock(m).unwrap();
    let _ = *token;
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "14-renamed-std-mutex-dropped",
        pair_group: "E-rename-std",
        description: "Control: renamed `use std::sync::Mutex as Gate` dropped before .await",
        needs_external_crate: false,
        source: r#"
use std::sync::Mutex as Gate;
pub async fn case(m: &Gate<i32>) {
    let token = Gate::lock(m).unwrap();
    let _ = *token;
    drop(token);
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "15-renamed-external-acquire",
        pair_group: "F-rename-ext",
        description: "Regression: renamed external lock `external_sync::Gate as Vault` via .acquire()",
        needs_external_crate: true,
        source: r#"
use external_sync::Gate as Vault;
pub async fn case(v: &Vault<i32>) {
    let ticket = v.acquire();
    let _ = ticket.value();
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "16-renamed-external-lock",
        pair_group: "F-rename-ext",
        description: "Regression: renamed external lock `external_sync::CustomMutex as Vault` via .lock()",
        needs_external_crate: true,
        source: r#"
use external_sync::CustomMutex as Vault;
pub async fn case(v: &Vault<i32>) {
    let ticket = v.lock();
    let _ = ticket.value();
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "17-renamed-external-dropped",
        pair_group: "F-rename-ext",
        description: "Control: renamed external lock `external_sync::CustomMutex as Vault` dropped before .await",
        needs_external_crate: true,
        source: r#"
use external_sync::CustomMutex as Vault;
pub async fn case(v: &Vault<i32>) {
    let ticket = v.lock();
    let _ = ticket.value();
    drop(ticket);
    yield_now().await;
}
"#,
    },
    Scenario {
        id: "18-renamed-external-lock-as-arc",
        pair_group: "F-rename-ext",
        description: "Regression: same external lock `external_sync::CustomMutex` renamed to `Arc` must stay Inconclusive, not Clean",
        needs_external_crate: true,
        source: r#"
use external_sync::CustomMutex as Arc;
pub async fn case(v: &Arc<i32>) {
    let ticket = v.lock();
    let _ = ticket.value();
    yield_now().await;
}
"#,
    },
];

pub fn by_id(id: &str) -> &'static Scenario {
    SCENARIOS
        .iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("unknown scenario id: {id}"))
}
