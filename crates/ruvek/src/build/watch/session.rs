// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded local watch loop coordinating fingerprinting, coalescing, and supervised reruns.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime};

use crate::build::process::{
    CancellationToken, DescendantState, ProcessOutcome, ProcessPolicy, TerminalRecord,
    TerminationProof, TerminationReason,
};

use super::coalesce::{Coalescer, EventChannel, PendingGeneration, SettledScan, WatchEventSender};
use super::fingerprint::{WorkspaceFingerprint, WorkspaceSnapshot};
use super::runner::{BuildExecution, WatchRunner};
use super::{
    GenerationRecord, GenerationStatus, RestartTrigger, WatchError, WatchNotification, WatchPolicy,
    WatchReport,
};

type ObserverSlot = Arc<Mutex<Option<Box<dyn FnMut(WatchNotification) + Send + 'static>>>>;

/// Bounded local watch session that coalesces edits into supervised ordinary Cargo reruns.
pub struct WatchSession<R: WatchRunner> {
    root: PathBuf,
    policy: WatchPolicy,
    runner: Option<R>,
    channel: Arc<EventChannel>,
    observer: ObserverSlot,
}

impl<R: WatchRunner> WatchSession<R> {
    /// Create a watch session for `root` and return its bounded [`WatchEventSender`].
    pub fn new(
        root: impl Into<PathBuf>,
        policy: WatchPolicy,
        runner: R,
    ) -> Result<(WatchEventSender, Self), WatchError> {
        if policy.max_event_queue() == 0 {
            return Err(WatchError::InvalidPolicy(
                "max_event_queue must be at least 1".into(),
            ));
        }
        let root_path = root.into();
        let canonical = root_path.canonicalize().map_err(|error| {
            WatchError::InvalidRoot(format!(
                "cannot resolve watch root `{}`: {error}",
                root_path.display()
            ))
        })?;
        if !canonical.is_dir() {
            return Err(WatchError::InvalidRoot(format!(
                "watch root `{}` is not a directory",
                canonical.display()
            )));
        }
        let (sender, channel) = WatchEventSender::new(policy.max_event_queue());
        let session = Self {
            root: canonical,
            policy,
            runner: Some(runner),
            channel,
            observer: Arc::new(Mutex::new(None)),
        };
        Ok((sender, session))
    }

    /// Attach a lifecycle observer invoked on generation start, build finish, reap, and shutdown.
    pub fn with_observer<F>(self, observer: F) -> Self
    where
        F: FnMut(WatchNotification) + Send + 'static,
    {
        let mut guard = self
            .observer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(Box::new(observer));
        drop(guard);
        self
    }

    /// Run the bounded watch loop until [`WatchEventSender::shutdown`] is requested and any
    /// active supervised process tree is cleanly reaped.
    pub fn run(mut self) -> Result<WatchReport, WatchError> {
        let mut snapshot = WorkspaceSnapshot::scan(&self.root, self.policy.fingerprint())?;
        let mut coalescer = Coalescer::new(self.policy.debounce(), self.policy.max_event_queue());
        let mut generations: Vec<GenerationRecord> = Vec::new();
        let mut overflow_rescans: usize = 0;
        let mut next_generation: u64 = 1;
        let mut shutting_down = false;
        let mut last_reaped: Option<ReapedContext> = None;

        let initial = PendingGeneration {
            fingerprint: snapshot.fingerprint(),
            trigger: RestartTrigger::Initial,
        };
        let mut active: Option<ActiveRun<R>> =
            Some(self.spawn_generation(next_generation, initial, last_reaped)?);
        let mut last_launched_fingerprint = initial.fingerprint;
        next_generation += 1;

        loop {
            let deadline = if shutting_down {
                None
            } else {
                coalescer.debounce_deadline()
            };
            let inbox = self.channel.drain_or_wait(deadline);

            if inbox.shutdown {
                shutting_down = true;
                coalescer.clear_pending_for_shutdown();
                if let Some(current) = active.as_ref() {
                    current.cancel.cancel();
                }
            }

            if !shutting_down && inbox.has_change_signal() {
                coalescer.record_inbox(&inbox, Instant::now());
            }

            if inbox.active_done
                && let Some(current) = active.take()
            {
                let (runner, outcome) = match join_active(current) {
                    Ok(pair) => pair,
                    Err(error) => {
                        self.channel.close();
                        return Err(error);
                    }
                };
                self.runner = Some(runner);
                let record = outcome.into_record(shutting_down);
                let reaped_cleanly = record.is_reaped_cleanly();
                let reap_proof = record.reap_proof();
                let gen_num = record.generation();
                let run_pid = record.run_pid();
                let status = record.status();
                self.emit(WatchNotification::GenerationFinished {
                    generation: gen_num,
                    status,
                    run_pid,
                    proof: reap_proof,
                });
                generations.push(record);
                if !reaped_cleanly {
                    self.channel.close();
                    return Err(WatchError::IncompleteReap {
                        generation: gen_num,
                        proof: reap_proof,
                    });
                }
                last_reaped = Some(ReapedContext {
                    generation: gen_num,
                    run_pid,
                    proof: reap_proof.unwrap_or(TerminationProof::Complete),
                });
            }

            if !shutting_down && let Some(scan_kind) = coalescer.take_settled(Instant::now()) {
                let scan_result = match scan_kind {
                    SettledScan::FullRescan => {
                        overflow_rescans += 1;
                        WorkspaceSnapshot::scan(&self.root, self.policy.fingerprint()).map(
                            |rescanned| {
                                let changed = rescanned.fingerprint() != last_launched_fingerprint
                                    || coalescer.has_pending();
                                self.emit(WatchNotification::OverflowRescan {
                                    fingerprint: rescanned.fingerprint(),
                                    changed,
                                });
                                (rescanned, RestartTrigger::OverflowRescan)
                            },
                        )
                    }
                    SettledScan::Incremental(paths) => {
                        match snapshot.refresh_paths(&self.root, &paths, self.policy.fingerprint())
                        {
                            Ok(updated) => Ok((updated, RestartTrigger::SourceChange)),
                            Err(WatchError::Io(error))
                                if error.kind() == io::ErrorKind::NotADirectory =>
                            {
                                WorkspaceSnapshot::scan(&self.root, self.policy.fingerprint())
                                    .map(|rescanned| (rescanned, RestartTrigger::SourceChange))
                            }
                            Err(error) => Err(error),
                        }
                    }
                };
                let (new_snapshot, trigger) = match scan_result {
                    Ok(pair) => pair,
                    Err(error) => {
                        let reap_check = stop_and_reap_active(&mut active);
                        self.channel.close();
                        reap_check?;
                        return Err(error);
                    }
                };
                snapshot = new_snapshot;
                let fp = snapshot.fingerprint();
                if fp != last_launched_fingerprint || coalescer.has_pending() {
                    coalescer.set_pending(PendingGeneration {
                        fingerprint: fp,
                        trigger,
                    });
                    if let Some(current) = active.as_ref() {
                        current.cancel.cancel();
                    }
                }
            }

            if self.channel.is_shutdown() {
                shutting_down = true;
                coalescer.clear_pending_for_shutdown();
                if let Some(current) = active.as_ref() {
                    current.cancel.cancel();
                }
            }

            if shutting_down {
                if active.is_none() {
                    break;
                }
                continue;
            }

            if active.is_none()
                && coalescer.debounce_deadline().is_none()
                && let Some(pending) = coalescer.take_pending()
            {
                active = Some(self.spawn_generation(next_generation, pending, last_reaped)?);
                last_launched_fingerprint = pending.fingerprint;
                next_generation += 1;
            } else if active.is_some()
                && coalescer.has_pending()
                && let Some(current) = active.as_ref()
            {
                current.cancel.cancel();
            }
        }

        self.channel.close();
        self.emit(WatchNotification::ShutdownComplete {
            generations: generations.len(),
        });

        Ok(WatchReport::new(
            generations,
            overflow_rescans,
            coalescer.coalesced_events(),
            coalescer.superseded_pending(),
            coalescer.max_pending_observed(),
        ))
    }

    fn spawn_generation(
        &mut self,
        generation: u64,
        pending: PendingGeneration,
        previous: Option<ReapedContext>,
    ) -> Result<ActiveRun<R>, WatchError> {
        let mut runner = self.runner.take().ok_or_else(|| {
            WatchError::InvalidPolicy("watch runner unavailable while starting generation".into())
        })?;
        let cancel = CancellationToken::new();
        let cancel_worker = cancel.clone();
        let build_policy = self.policy.build_policy();
        let run_policy = self.policy.run_policy();
        let channel = Arc::clone(&self.channel);
        let observer = Arc::clone(&self.observer);
        let started_at = SystemTime::now();

        let (start_tx, start_rx) = mpsc::sync_channel::<()>(1);
        let handle = thread::Builder::new()
            .name(format!("ruvek-watch-gen-{generation}"))
            .spawn(move || {
                let _done_guard = ActiveDoneGuard { channel };
                if start_rx.recv().is_err() {
                    return (
                        runner,
                        Err(WatchError::InvalidPolicy(
                            "watch generation aborted before start".into(),
                        )),
                    );
                }
                let execution = execute_generation(
                    &mut runner,
                    generation,
                    pending,
                    previous,
                    started_at,
                    &build_policy,
                    &run_policy,
                    &cancel_worker,
                    &observer,
                );
                (runner, execution)
            })
            .map_err(WatchError::Io)?;

        let active = ActiveRun {
            cancel,
            handle: Some(handle),
        };
        // Declared after `active` so if `emit` unwinds, `gate` drops first, waking the worker
        // with `Err` before `ActiveRun::drop` joins the thread.
        let gate = start_tx;
        self.emit(WatchNotification::GenerationStarted {
            generation,
            trigger: pending.trigger,
            fingerprint: pending.fingerprint,
        });
        let _ = gate.send(());

        Ok(active)
    }

    fn emit(&self, notification: WatchNotification) {
        emit_to(&self.observer, notification);
    }
}

fn emit_to(slot: &ObserverSlot, notification: WatchNotification) {
    let mut guard = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(observer) = guard.as_mut() {
        observer(notification);
    }
}

#[derive(Clone, Copy, Debug)]
struct ReapedContext {
    generation: u64,
    run_pid: Option<u32>,
    proof: TerminationProof,
}

struct ActiveDoneGuard {
    channel: Arc<EventChannel>,
}

impl Drop for ActiveDoneGuard {
    fn drop(&mut self) {
        self.channel.mark_active_done();
    }
}

struct ActiveRun<R: WatchRunner> {
    cancel: CancellationToken,
    handle: Option<JoinHandle<(R, Result<ExecutedGeneration, WatchError>)>>,
}

impl<R: WatchRunner> Drop for ActiveRun<R> {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn stop_and_reap_active<R: WatchRunner>(
    active: &mut Option<ActiveRun<R>>,
) -> Result<(), WatchError> {
    if let Some(current) = active.take() {
        current.cancel.cancel();
        let (_, outcome) = join_active(current)?;
        let record = outcome.into_record(true);
        if !record.is_reaped_cleanly() {
            return Err(WatchError::IncompleteReap {
                generation: record.generation(),
                proof: record.reap_proof(),
            });
        }
    }
    Ok(())
}

fn join_active<R: WatchRunner>(
    mut active: ActiveRun<R>,
) -> Result<(R, ExecutedGeneration), WatchError> {
    let handle = active.handle.take().ok_or_else(|| {
        WatchError::InvalidPolicy("watch generation worker thread already joined".into())
    })?;
    let (runner, result) = handle
        .join()
        .map_err(|_| WatchError::InvalidPolicy("watch generation worker thread panicked".into()))?;
    Ok((runner, result?))
}

struct ExecutedGeneration {
    generation: u64,
    trigger: RestartTrigger,
    fingerprint: WorkspaceFingerprint,
    build: BuildExecution,
    run: Option<ProcessOutcome>,
    previous: Option<ReapedContext>,
    started_at: SystemTime,
    finished_at: SystemTime,
    cancelled_before_finish: bool,
}

impl ExecutedGeneration {
    fn into_record(self, shutting_down: bool) -> GenerationRecord {
        let build_terminal = self.build.terminal_record();
        let run_terminal = self.run.as_ref().map(ProcessOutcome::terminal_record);

        let build_reaped = terminal_reaped_cleanly(build_terminal);
        let run_reaped = run_terminal.is_none_or(terminal_reaped_cleanly);

        let status = if !build_reaped || !run_reaped {
            GenerationStatus::IncompleteProof
        } else if self.cancelled_before_finish
            || build_terminal.reason() == TerminationReason::Cancelled
            || run_terminal.is_some_and(|t| t.reason() == TerminationReason::Cancelled)
        {
            if shutting_down {
                GenerationStatus::Shutdown
            } else {
                GenerationStatus::Superseded
            }
        } else if !self.build.succeeded() {
            GenerationStatus::BuildFailed {
                exit_code: self.build.exit_code(),
            }
        } else if let Some(run_outcome) = self.run.as_ref()
            && !run_outcome.is_success()
        {
            GenerationStatus::RunFailed {
                exit_code: run_outcome.exit_code(),
            }
        } else {
            GenerationStatus::Succeeded
        };

        GenerationRecord::new(
            self.generation,
            self.trigger,
            self.fingerprint,
            Some(build_terminal),
            run_terminal,
            self.previous.map(|prev| prev.generation),
            self.previous.and_then(|prev| prev.run_pid),
            self.previous.is_some(),
            self.previous.map(|prev| prev.proof),
            self.started_at,
            self.finished_at,
            status,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_generation<R: WatchRunner>(
    runner: &mut R,
    generation: u64,
    pending: PendingGeneration,
    previous: Option<ReapedContext>,
    started_at: SystemTime,
    build_policy: &ProcessPolicy,
    run_policy: &ProcessPolicy,
    cancel: &CancellationToken,
    observer: &ObserverSlot,
) -> Result<ExecutedGeneration, WatchError> {
    let build = runner.build(generation, pending.fingerprint, build_policy, cancel)?;
    emit_to(
        observer,
        WatchNotification::BuildFinished {
            generation,
            build_pid: build.pid(),
            succeeded: build.succeeded(),
        },
    );

    let run = if build.succeeded() && !cancel.is_cancelled() {
        runner.run(generation, pending.fingerprint, run_policy, cancel)?
    } else {
        None
    };

    let finished_at = SystemTime::now();
    let cancelled_before_finish = cancel.is_cancelled();

    Ok(ExecutedGeneration {
        generation,
        trigger: pending.trigger,
        fingerprint: pending.fingerprint,
        build,
        run,
        previous,
        started_at,
        finished_at,
        cancelled_before_finish,
    })
}

pub(crate) fn terminal_reaped_cleanly(record: TerminalRecord) -> bool {
    record.proof() == TerminationProof::Complete
        && record.descendant_state() == DescendantState::AccountedFor
}
