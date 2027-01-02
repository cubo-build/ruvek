// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ruvek::test::readiness` types and channel mechanics.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::channel::PollEvent;
use super::{
    ProcessGeneration, PublishStatus, ReadinessChannel, ReadinessEvent, ReadinessPolicy,
    ReadinessReason, SupervisedFixture,
};
use crate::build::process::{CancellationToken, DescendantState, ProcessPolicy, TerminationProof};

#[test]
fn process_generation_rejects_zero_and_allocates_monotonically() {
    assert_eq!(ProcessGeneration::from_raw(0), None);
    let explicit = ProcessGeneration::from_raw(42).unwrap();
    assert_eq!(explicit.raw(), 42);
    assert_eq!(explicit.to_string(), "gen#42");

    let first = ProcessGeneration::allocate();
    let second = ProcessGeneration::allocate();
    assert!(second > first);
}

#[test]
fn readiness_policy_clamps_poll_interval_and_preserves_deadline() {
    let process_policy = ProcessPolicy::new().with_grace_period(Duration::from_millis(120));
    let policy = ReadinessPolicy::new(Duration::from_secs(3))
        .with_poll_interval(Duration::ZERO)
        .with_process_policy(process_policy);
    assert_eq!(policy.deadline(), Duration::from_secs(3));
    assert_eq!(policy.poll_interval(), Duration::from_millis(1));
    assert_eq!(
        policy.process_policy().grace_period(),
        Duration::from_millis(120)
    );

    let clamped_high =
        ReadinessPolicy::new(Duration::from_secs(1)).with_poll_interval(Duration::from_secs(5));
    assert_eq!(clamped_high.poll_interval(), Duration::from_millis(50));
}

#[test]
fn channel_delivers_early_event_and_ignores_stale_generations() {
    let channel = ReadinessChannel::new();
    let stale_gen = ProcessGeneration::from_raw(10).unwrap();
    let current_gen = ProcessGeneration::from_raw(11).unwrap();

    assert_eq!(
        channel.publish(ReadinessEvent::new(stale_gen).with_detail("old")),
        PublishStatus::Delivered
    );
    assert_eq!(
        channel.publish(ReadinessEvent::new(current_gen).with_detail("ready")),
        PublishStatus::Delivered
    );

    let mut cursor = 0;
    let mut stale_ignored = 0;
    let before = Instant::now();
    match channel.poll_now(current_gen, &mut cursor, &mut stale_ignored) {
        PollEvent::Ready {
            event,
            published_at,
        } => {
            assert_eq!(event.generation(), current_gen);
            assert_eq!(event.detail(), Some("ready"));
            assert!(published_at <= before);
        }
        PollEvent::Closed | PollEvent::Pending => panic!("expected matching readiness event"),
    }
    assert_eq!(stale_ignored, 1);
    assert_eq!(channel.active_waiters(), 0);
}

#[test]
fn channel_records_explicit_publication_timestamp_for_late_detection() {
    let channel = ReadinessChannel::new();
    let target = ProcessGeneration::from_raw(99).unwrap();
    let deadline_at = Instant::now();
    let late_ts = deadline_at + Duration::from_millis(25);

    assert_eq!(
        channel.publish_with_timestamp(ReadinessEvent::new(target).with_detail("late"), late_ts),
        PublishStatus::Delivered
    );

    let mut cursor = 0;
    let mut stale_ignored = 0;
    match channel.poll_now(target, &mut cursor, &mut stale_ignored) {
        PollEvent::Ready {
            event,
            published_at,
        } => {
            assert_eq!(event.detail(), Some("late"));
            assert!(published_at > deadline_at);
        }
        PollEvent::Closed | PollEvent::Pending => panic!("expected queued event"),
    }
}

#[test]
fn channel_close_wakes_blocked_waiter_and_rejects_further_publishes() {
    let channel = ReadinessChannel::new();
    let target_gen = ProcessGeneration::from_raw(77).unwrap();
    let waiting = Arc::new(AtomicBool::new(false));

    let ch = channel.clone();
    let waiting_flag = Arc::clone(&waiting);
    let waiter = thread::spawn(move || {
        let _guard = ch.enter_wait();
        waiting_flag.store(true, Ordering::SeqCst);
        let mut cursor = 0;
        let mut stale = 0;
        let started = Instant::now();
        let result =
            ch.wait_for_update(target_gen, &mut cursor, &mut stale, Duration::from_secs(5));
        (matches!(result, PollEvent::Closed), started.elapsed())
    });

    let spin_deadline = Instant::now() + Duration::from_secs(2);
    while !waiting.load(Ordering::SeqCst) || channel.active_waiters() == 0 {
        assert!(
            Instant::now() < spin_deadline,
            "waiter thread never entered wait"
        );
        thread::sleep(Duration::from_millis(2));
    }

    channel.close();
    let (was_closed, elapsed) = waiter.join().unwrap();
    assert!(was_closed);
    assert!(elapsed < Duration::from_secs(1));
    assert!(channel.is_closed());
    assert_eq!(channel.active_waiters(), 0);
    assert_eq!(
        channel.publish(ReadinessEvent::new(target_gen)),
        PublishStatus::Closed
    );
}

#[test]
fn pre_cancelled_fixture_never_spawns_and_reports_cancelled_cleanly() {
    let stale_gen = ProcessGeneration::allocate();
    let cancel = CancellationToken::new();
    cancel.cancel();

    // Nonexistent executable proves `spawn` fails closed as pre-cancelled without spawning.
    let command = std::process::Command::new("/nonexistent/ruvek-readiness-never-run");
    let policy = ReadinessPolicy::new(Duration::from_secs(1));
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();
    assert!(fixture.generation() > stale_gen);

    let channel = ReadinessChannel::new();
    channel.publish(ReadinessEvent::new(stale_gen));

    let outcome = fixture.wait_ready(&channel).unwrap();
    assert!(!outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::Cancelled);
    assert_eq!(outcome.generation(), fixture.generation());
    assert_eq!(outcome.stale_events_ignored(), 1);
    assert_eq!(channel.active_waiters(), 0);

    let cleanup = outcome.cleanup().expect("cleanup outcome");
    assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(cleanup.proof(), TerminationProof::Complete);

    let shutdown = fixture.shutdown();
    assert_eq!(shutdown.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(shutdown.proof(), TerminationProof::Complete);
}

#[test]
fn remaining_policy_slice_avoids_zero_wait_slice_on_duration_max() {
    use crate::build::process::handle::remaining_policy_slice;

    let started = Instant::now();
    let now = started + Duration::from_millis(5);
    let policy = ProcessPolicy::new()
        .with_idle_deadline(Duration::MAX)
        .with_total_deadline(Duration::MAX);

    let remaining = remaining_policy_slice(&policy, started, started, now)
        .expect("configured policy deadlines should yield remaining duration");
    assert!(
        remaining > Duration::from_secs(1),
        "Duration::MAX deadlines must not collapse to zero, got {remaining:?}"
    );

    let poll_interval = Duration::from_millis(5);
    let deadline_at = now + Duration::from_secs(1);
    let slice = super::compute_wait_slice(poll_interval, deadline_at, Some(remaining), now);
    assert_eq!(slice, poll_interval);

    let expired_policy = ProcessPolicy::new().with_idle_deadline(Duration::from_millis(5));
    assert_eq!(
        remaining_policy_slice(&expired_policy, started, started, now),
        Some(Duration::ZERO)
    );
}

const UNIT_HOLD_ADDR_ENV: &str = "RUVEK_TEST_READINESS_UNIT_HOLD_ADDR";

#[test]
fn unit_fixture_entrypoint() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let Ok(address) = std::env::var(UNIT_HOLD_ADDR_ENV) else {
        return;
    };
    let code = match TcpStream::connect(&address) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if stream.write_all(b"u").is_err() {
                3
            } else {
                let mut buf = [0_u8; 1];
                let _ = stream.read_exact(&mut buf);
                0
            }
        }
        Err(_) => 2,
    };
    std::process::exit(code);
}

fn spawn_unit_hold_fixture() -> (SupervisedFixture, std::net::TcpStream) {
    use std::io::Read;
    use std::net::TcpListener;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let exe = std::env::current_exe().expect("unit test binary path");
    let mut command = std::process::Command::new(exe);
    command
        .args([
            "--exact",
            "test::readiness::tests::unit_fixture_entrypoint",
            "--nocapture",
        ])
        .env(UNIT_HOLD_ADDR_ENV, &address);

    let process_policy = ProcessPolicy::new()
        .with_grace_period(Duration::from_millis(120))
        .with_reap_grace(Duration::from_secs(2));
    let policy = ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(process_policy);
    let fixture = SupervisedFixture::spawn(command, policy, CancellationToken::new()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                break stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "unit fixture did not connect");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    };
    let mut tag = [0_u8; 1];
    stream.read_exact(&mut tag).unwrap();
    assert_eq!(&tag, b"u");
    (fixture, stream)
}

fn assert_unit_stream_disconnected(mut stream: std::net::TcpStream) {
    use std::io::Read;

    match stream.read(&mut [0_u8; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected unit fixture socket to disconnect, got {other:?}"),
    }
}

fn assert_unit_control_passes() {
    let (mut fixture, stream) = spawn_unit_hold_fixture();
    let channel = ReadinessChannel::new();
    channel.publish(ReadinessEvent::new(fixture.generation()).with_detail("unit-control"));

    let outcome = fixture.wait_ready(&channel).unwrap();
    assert!(outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::Ready);
    assert_eq!(channel.active_waiters(), 0);

    let shutdown = fixture.shutdown();
    assert_eq!(shutdown.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(shutdown.proof(), TerminationProof::Complete);
    assert_unit_stream_disconnected(stream);
}

#[test]
fn finalize_closed_propagates_try_wait_error_after_reap_and_stays_consistent() {
    use std::io;

    assert_unit_control_passes();

    // 1. Pre-closed channel (`poll_now` -> `PollEvent::Closed` -> `finalize_closed`):
    //    first `try_wait` succeeds (loop entry), second `try_wait` (inside `finalize_closed`) fails.
    {
        let (mut fixture, stream) = spawn_unit_hold_fixture();
        let channel = ReadinessChannel::new();
        channel.close();

        let mut calls = 0_usize;
        let err = fixture
            .wait_ready_with(&channel, |handle| {
                calls += 1;
                if calls == 1 {
                    handle.try_wait()
                } else {
                    Err(io::Error::other(
                        "injected try_wait failure on poll_now close",
                    ))
                }
            })
            .unwrap_err();
        assert_eq!(calls, 2);
        assert!(err.to_string().contains("injected try_wait failure"));
        assert_eq!(channel.active_waiters(), 0);
        assert_unit_stream_disconnected(stream);

        // Repeated wait_ready preserves the recorded Cancelled reason and clean reap proof.
        let repeat = fixture.wait_ready(&channel).unwrap();
        assert!(!repeat.is_ready());
        assert_eq!(repeat.reason(), ReadinessReason::Cancelled);
        let cleanup = repeat.cleanup().expect("cleanup outcome preserved");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
    }

    // 2. Channel closed while blocked (`wait_for_update` -> `PollEvent::Closed` -> `finalize_closed`):
    //    fail `try_wait` inside `finalize_closed` once the channel is closed.
    {
        let (mut fixture, stream) = spawn_unit_hold_fixture();
        let channel = ReadinessChannel::new();
        let closer_channel = channel.clone();
        let closer = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while closer_channel.active_waiters() == 0 {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(2));
            }
            closer_channel.close();
        });

        let check_channel = channel.clone();
        let err = fixture
            .wait_ready_with(&channel, |handle| {
                if check_channel.is_closed() {
                    Err(io::Error::other(
                        "injected try_wait failure on wait_for_update close",
                    ))
                } else {
                    handle.try_wait()
                }
            })
            .unwrap_err();
        closer.join().unwrap();
        assert!(err.to_string().contains("injected try_wait failure"));
        assert_eq!(channel.active_waiters(), 0);
        assert_unit_stream_disconnected(stream);

        let repeat = fixture.wait_ready(&channel).unwrap();
        assert!(!repeat.is_ready());
        assert_eq!(repeat.reason(), ReadinessReason::Cancelled);
        let cleanup = repeat.cleanup().expect("cleanup outcome preserved");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
    }

    assert_unit_control_passes();
}
