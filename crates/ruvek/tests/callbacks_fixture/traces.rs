// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Instrumented runtime trace oracle for deferred Rust execution patterns.
//!
//! Each scenario runs with both a passing assertion (`predicate = true`) and a
//! failing assertion (`predicate = false`) so the trace independently records
//! whether the callback ran, whether the assertion evaluated/panicked, and
//! whether the test boundary observed the failure.

use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TraceOutcome {
    pub(super) callback_invocations: usize,
    pub(super) assertion_evaluations: usize,
    pub(super) assertion_panicked: bool,
    pub(super) failure_observed_by_test: bool,
}

#[derive(Clone)]
pub(super) struct Probe {
    callback_invocations: Arc<AtomicUsize>,
    assertion_evaluations: Arc<AtomicUsize>,
    assertion_panicked: Arc<AtomicBool>,
    predicate: bool,
}

impl Probe {
    fn new(predicate: bool) -> Self {
        Self {
            callback_invocations: Arc::new(AtomicUsize::new(0)),
            assertion_evaluations: Arc::new(AtomicUsize::new(0)),
            assertion_panicked: Arc::new(AtomicBool::new(false)),
            predicate,
        }
    }

    pub(super) fn enter_callback_only(&self) {
        self.callback_invocations.fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn enter_and_assert(&self) {
        self.callback_invocations.fetch_add(1, Ordering::SeqCst);
        self.assertion_evaluations.fetch_add(1, Ordering::SeqCst);
        if !self.predicate {
            self.assertion_panicked.store(true, Ordering::SeqCst);
            panic!("instrumented assertion failure");
        }
    }

    fn finish(&self, failure_observed_by_test: bool) -> TraceOutcome {
        TraceOutcome {
            callback_invocations: self.callback_invocations.load(Ordering::SeqCst),
            assertion_evaluations: self.assertion_evaluations.load(Ordering::SeqCst),
            assertion_panicked: self.assertion_panicked.load(Ordering::SeqCst),
            failure_observed_by_test,
        }
    }
}

pub(super) fn trace_scenario(
    predicate: bool,
    run: impl FnOnce(Probe) + panic::UnwindSafe,
) -> TraceOutcome {
    let probe = Probe::new(predicate);
    let cloned = probe.clone();
    let result = panic::catch_unwind(AssertUnwindSafe(move || run(cloned)));
    probe.finish(result.is_err())
}

pub(super) fn trace_inline_spawn_join_unwrap(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        thread::spawn(move || {
            probe.enter_and_assert();
        })
        .join()
        .unwrap();
    })
}

pub(super) fn trace_inline_spawn_join_ignored(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let _ = thread::spawn(move || {
            probe.enter_and_assert();
        })
        .join();
    })
}

pub(super) fn trace_split_join_unwrap(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let handle = thread::spawn(move || {
            probe.enter_and_assert();
        });
        handle.join().unwrap();
    })
}

pub(super) fn trace_split_join_ignored(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let handle = thread::spawn(move || {
            probe.enter_and_assert();
        });
        let _ = handle.join();
    })
}

pub(super) fn trace_spawn_nested_uncalled_closure(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        thread::spawn(move || {
            probe.enter_callback_only();
            let _unused = move || {
                probe.enter_and_assert();
            };
        })
        .join()
        .unwrap();
    })
}

pub(super) fn trace_thread_scope_auto_join(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        thread::scope(|scope| {
            scope.spawn(move || {
                probe.enter_and_assert();
            });
        });
    })
}

pub(super) fn trace_thread_scope_swallowed_join(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        thread::scope(|scope| {
            let handle = scope.spawn(move || {
                probe.enter_and_assert();
            });
            let _ = handle.join();
        });
    })
}

pub(super) fn trace_thread_scope_named_ignored_join(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        thread::scope(|scope| {
            let handle = scope.spawn(move || {
                probe.enter_and_assert();
            });
            let _result = handle.join();
        });
    })
}

#[expect(
    clippy::needless_for_each,
    reason = "fixture intentionally exercises Iterator::for_each callback semantics"
)]
pub(super) fn trace_non_empty_for_each(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        [1, 2].iter().for_each(|_| {
            probe.enter_and_assert();
        });
    })
}

#[expect(
    clippy::needless_for_each,
    reason = "fixture intentionally exercises Iterator::for_each callback semantics"
)]
pub(super) fn trace_empty_for_each(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let empty: [i32; 0] = [];
        empty.iter().for_each(|_| {
            probe.enter_and_assert();
        });
    })
}

#[expect(
    clippy::needless_for_each,
    reason = "fixture intentionally exercises Iterator::for_each callback semantics"
)]
pub(super) fn trace_runtime_length_for_each(predicate: bool, non_empty: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let values: &[i32] = if non_empty { &[1, 2] } else { &[] };
        values.iter().for_each(|_| {
            probe.enter_and_assert();
        });
    })
}

pub(super) fn trace_lazy_map_unconsumed(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let _lazy = [1, 2].iter().map(|value| {
            probe.enter_and_assert();
            *value
        });
    })
}

pub(super) fn trace_uncalled_closure(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let _unused = || {
            probe.enter_and_assert();
        };
    })
}

pub(super) fn trace_called_closure(predicate: bool) -> TraceOutcome {
    trace_scenario(predicate, |probe| {
        let check = || {
            probe.enter_and_assert();
        };
        check();
    })
}

pub(super) fn trace_dynamic_dispatch_ref(predicate: bool, invoke: bool) -> TraceOutcome {
    fn dispatch(callback: &dyn Fn(), invoke: bool) {
        if invoke {
            callback();
        }
    }
    trace_scenario(predicate, |probe| {
        let callback: &dyn Fn() = &|| {
            probe.enter_and_assert();
        };
        dispatch(callback, invoke);
    })
}

pub(super) fn trace_dynamic_dispatch_box(predicate: bool, invoke: bool) -> TraceOutcome {
    fn dispatch_boxed(callback: Box<dyn FnOnce()>, invoke: bool) {
        if invoke {
            callback();
        }
    }
    trace_scenario(predicate, |probe| {
        let callback: Box<dyn FnOnce()> = Box::new(move || {
            probe.enter_and_assert();
        });
        dispatch_boxed(callback, invoke);
    })
}
