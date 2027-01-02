// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `ruvek::test::readiness` using isolated self-invoking synthetic processes.

#![cfg(feature = "build")]

use std::env;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ruvek::build::process::{
    CancellationToken, DescendantState, ProcessPolicy, TerminationProof, TerminationReason,
};
use ruvek::test::readiness::{
    ProcessGeneration, ReadinessChannel, ReadinessEvent, ReadinessPolicy, ReadinessReason,
    SupervisedFixture,
};

const FIXTURE_MODE_ENV: &str = "RUVEK_TEST_READINESS_FIXTURE_MODE";
const FIXTURE_ADDR_ENV: &str = "RUVEK_TEST_READINESS_FIXTURE_ADDR";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

fn fixture_command(mode: &str) -> Command {
    let exe = env::current_exe().expect("test binary path");
    let mut command = Command::new(exe);
    command
        .args(["--exact", "fixture_entrypoint", "--nocapture"])
        .env(FIXTURE_MODE_ENV, mode)
        .env_remove(FIXTURE_ADDR_ENV);
    command
}

#[test]
fn fixture_entrypoint() {
    let Ok(mode) = env::var(FIXTURE_MODE_ENV) else {
        return;
    };
    let code = run_fixture(&mode);
    std::process::exit(code);
}

fn run_fixture(mode: &str) -> i32 {
    match mode {
        "hold-open" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            let mut buf = [0_u8; 1];
            match stream.read_exact(&mut buf) {
                Ok(()) if buf[0] == b'q' => 0,
                _ => 0,
            }
        }
        "delayed-ready" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            thread::sleep(Duration::from_millis(80));
            if stream.write_all(b"R").is_err() {
                return 4;
            }
            let mut buf = [0_u8; 1];
            let _ = stream.read_exact(&mut buf);
            0
        }
        "exit-zero" => 0,
        "exit-nonzero" => 9,
        "spawn-grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            let mut grandchild = fixture_command("grandchild");
            grandchild
                .env(FIXTURE_ADDR_ENV, &address)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if grandchild.spawn().is_err() {
                return 4;
            }
            let mut buf = [0_u8; 1];
            let _ = stream.read_exact(&mut buf);
            0
        }
        "grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"g").is_err() {
                return 3;
            }
            let mut buf = [0_u8; 1];
            let _ = stream.read_exact(&mut buf);
            0
        }
        "flood-stdout-grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            let mut grandchild = fixture_command("grandchild");
            grandchild
                .env(FIXTURE_ADDR_ENV, &address)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if grandchild.spawn().is_err() {
                return 4;
            }
            let flood = vec![b'F'; 32 * 1024];
            let _ = io::stdout().write_all(&flood);
            let _ = io::stdout().flush();
            let mut buf = [0_u8; 1];
            let _ = stream.read_exact(&mut buf);
            0
        }
        "heartbeat-grandchild" => {
            let Ok(address) = env::var(FIXTURE_ADDR_ENV) else {
                return 2;
            };
            let Ok(mut stream) = TcpStream::connect(&address) else {
                return 3;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(b"c").is_err() {
                return 3;
            }
            let mut grandchild = fixture_command("grandchild");
            grandchild
                .env(FIXTURE_ADDR_ENV, &address)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if grandchild.spawn().is_err() {
                return 4;
            }
            for tick in 0..400_u32 {
                let _ = writeln!(io::stdout(), "hb-{tick}");
                let _ = io::stdout().flush();
                thread::sleep(Duration::from_millis(20));
            }
            0
        }
        _ => 99,
    }
}

fn accept_stream(listener: &TcpListener) -> io::Result<TcpStream> {
    let deadline = Instant::now() + ACCEPT_DEADLINE;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
                stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
                return Ok(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "fixture did not connect before deadline",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn accept_pair(listener: &TcpListener) -> io::Result<(TcpStream, TcpStream)> {
    let mut child = None;
    let mut grandchild = None;
    for _ in 0..2 {
        let mut stream = accept_stream(listener)?;
        let mut tag = [0_u8; 1];
        stream.read_exact(&mut tag)?;
        match tag[0] {
            b'c' => child = Some(stream),
            b'g' => grandchild = Some(stream),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected fixture role tag: {other}"),
                ));
            }
        }
    }
    match (child, grandchild) {
        (Some(child), Some(grandchild)) => Ok((child, grandchild)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing child or grandchild connection",
        )),
    }
}

fn assert_disconnected(mut stream: TcpStream) {
    match stream.read(&mut [0_u8; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("expected supervised descendant socket to disconnect, got {other:?}"),
    }
}

fn fast_process_policy() -> ProcessPolicy {
    ProcessPolicy::new()
        .with_grace_period(Duration::from_millis(150))
        .with_reap_grace(Duration::from_secs(2))
}

fn assert_control_early_event_passes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("hold-open");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy =
        ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(fast_process_policy());
    let cancel = CancellationToken::new();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

    let mut child_stream = accept_stream(&listener).unwrap();
    let mut tag = [0_u8; 1];
    child_stream.read_exact(&mut tag).unwrap();
    assert_eq!(&tag, b"c");

    let channel = ReadinessChannel::new();
    channel.publish(ReadinessEvent::new(fixture.generation()).with_detail("early-ready"));

    let outcome = fixture.wait_ready(&channel).unwrap();
    assert!(outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::Ready);
    assert_eq!(outcome.generation(), fixture.generation());
    assert_eq!(
        outcome.event().and_then(ReadinessEvent::detail),
        Some("early-ready")
    );
    assert_eq!(outcome.stale_events_ignored(), 0);
    assert!(
        outcome.elapsed() < Duration::from_millis(500),
        "early event should release waiter immediately, got {:?}",
        outcome.elapsed()
    );
    assert!(outcome.cleanup().is_none());
    assert_eq!(channel.active_waiters(), 0);

    let shutdown = fixture.shutdown();
    assert_eq!(shutdown.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(shutdown.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
}

#[test]
fn control_early_and_delayed_valid_events_succeed_within_budget() {
    assert_control_early_event_passes();

    // Delayed valid event emitted by the synthetic child after startup delay.
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("delayed-ready");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy =
        ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(fast_process_policy());
    let cancel = CancellationToken::new();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();
    let generation = fixture.generation();

    let mut child_stream = accept_stream(&listener).unwrap();
    let mut tag = [0_u8; 1];
    child_stream.read_exact(&mut tag).unwrap();
    assert_eq!(&tag, b"c");

    let channel = ReadinessChannel::new();
    let bridge_channel = channel.clone();
    let bridge = thread::spawn(move || {
        let mut ready = [0_u8; 1];
        child_stream.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"R");
        bridge_channel.publish(ReadinessEvent::new(generation).with_detail("delayed-ready"));
        child_stream
    });

    let outcome = fixture.wait_ready(&channel).unwrap();
    let child_stream = bridge.join().unwrap();

    assert!(outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::Ready);
    assert_eq!(outcome.generation(), generation);
    assert_eq!(
        outcome.event().and_then(ReadinessEvent::detail),
        Some("delayed-ready")
    );
    assert_eq!(outcome.stale_events_ignored(), 0);
    assert!(
        outcome.elapsed() < Duration::from_secs(3),
        "delayed event should release well before the 5s deadline, got {:?}",
        outcome.elapsed()
    );
    assert_eq!(channel.active_waiters(), 0);

    let shutdown = fixture.shutdown();
    assert_eq!(shutdown.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(shutdown.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
}

#[test]
fn negative_child_exiting_before_readiness_cannot_pass() {
    for (mode, expected_code) in [("exit-zero", 0), ("exit-nonzero", 9)] {
        let policy =
            ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(fast_process_policy());
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(fixture_command(mode), policy, cancel).unwrap();

        let channel = ReadinessChannel::new();
        let outcome = fixture.wait_ready(&channel).unwrap();

        assert!(!outcome.is_ready());
        assert_eq!(
            outcome.reason(),
            ReadinessReason::ChildExited {
                exit_code: Some(expected_code),
            }
        );
        assert!(outcome.event().is_none());
        assert_eq!(channel.active_waiters(), 0);

        let cleanup = outcome.cleanup().expect("cleanup outcome on early exit");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
    }

    assert_control_early_event_passes();
}

#[test]
fn negative_deadline_without_valid_event_fails_and_reaps_descendants() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy =
        ReadinessPolicy::new(Duration::from_millis(150)).with_process_policy(fast_process_policy());
    let cancel = CancellationToken::new();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

    let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

    let channel = ReadinessChannel::new();
    let outcome = fixture.wait_ready(&channel).unwrap();

    assert!(!outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::DeadlineExceeded);
    assert!(
        outcome.elapsed() >= Duration::from_millis(120),
        "deadline wait ended prematurely: {:?}",
        outcome.elapsed()
    );
    assert!(outcome.event().is_none());
    assert_eq!(channel.active_waiters(), 0);

    let cleanup = outcome.cleanup().expect("cleanup outcome on deadline");
    assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(cleanup.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
    assert_disconnected(grandchild_stream);

    assert_control_early_event_passes();
}

#[test]
fn regression_stale_generation_and_simultaneous_cancellation_reap_tree_and_waiters() {
    // Capture a real prior generation ID from an earlier fixture lifecycle.
    let prior_policy =
        ReadinessPolicy::new(Duration::from_secs(1)).with_process_policy(fast_process_policy());
    let prior_cancel = CancellationToken::new();
    prior_cancel.cancel();
    let prior_fixture =
        SupervisedFixture::spawn(fixture_command("exit-zero"), prior_policy, prior_cancel).unwrap();
    let stale_generation = prior_fixture.generation();
    let _ = prior_fixture.shutdown();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy =
        ReadinessPolicy::new(Duration::from_secs(10)).with_process_policy(fast_process_policy());
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();
    assert!(fixture.generation() > stale_generation);

    let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

    let channel = ReadinessChannel::new();
    // Replay a stale event before the wait starts.
    channel.publish(ReadinessEvent::new(stale_generation).with_detail("stale-before-wait"));

    let trigger_channel = channel.clone();
    let trigger = thread::spawn(move || {
        let spin_deadline = Instant::now() + Duration::from_secs(3);
        while trigger_channel.active_waiters() == 0 {
            assert!(
                Instant::now() < spin_deadline,
                "readiness waiter never registered"
            );
            thread::sleep(Duration::from_millis(2));
        }
        // Replay a second stale event simultaneously with cancellation.
        trigger_channel
            .publish(ReadinessEvent::new(stale_generation).with_detail("stale-at-cancel"));
        cancel_trigger.cancel();
    });

    let outcome = fixture.wait_ready(&channel).unwrap();
    trigger.join().unwrap();

    assert!(!outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::Cancelled);
    assert!(outcome.event().is_none());
    assert!(
        outcome.stale_events_ignored() >= 1,
        "expected stale generation event to be recorded as ignored, got {}",
        outcome.stale_events_ignored()
    );
    assert_eq!(channel.active_waiters(), 0);

    let cleanup = outcome.cleanup().expect("cleanup outcome on cancel");
    assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(cleanup.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
    assert_disconnected(grandchild_stream);

    // Repeat the control after failure to detect leaked state.
    assert_control_early_event_passes();
}

#[test]
fn regression_channel_close_and_drop_teardown_reap_descendants_and_waiters() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("spawn-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy =
        ReadinessPolicy::new(Duration::from_secs(10)).with_process_policy(fast_process_policy());
    let cancel = CancellationToken::new();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

    let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

    let channel = ReadinessChannel::new();
    let closer_channel = channel.clone();
    let closer = thread::spawn(move || {
        let spin_deadline = Instant::now() + Duration::from_secs(3);
        while closer_channel.active_waiters() == 0 {
            assert!(
                Instant::now() < spin_deadline,
                "readiness waiter never registered"
            );
            thread::sleep(Duration::from_millis(2));
        }
        closer_channel.close();
    });

    let outcome = fixture.wait_ready(&channel).unwrap();
    closer.join().unwrap();

    assert!(!outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::ChannelClosed);
    assert_eq!(channel.active_waiters(), 0);
    let cleanup = outcome.cleanup().expect("cleanup outcome on channel close");
    assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(cleanup.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
    assert_disconnected(grandchild_stream);

    // Dropping a live fixture without explicit shutdown also reaps the entire tree.
    let drop_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    drop_listener.set_nonblocking(true).unwrap();
    let drop_address = drop_listener.local_addr().unwrap().to_string();

    let mut drop_cmd = fixture_command("spawn-grandchild");
    drop_cmd.env(FIXTURE_ADDR_ENV, &drop_address);
    let drop_fixture = SupervisedFixture::spawn(
        drop_cmd,
        ReadinessPolicy::new(Duration::from_secs(10)).with_process_policy(fast_process_policy()),
        CancellationToken::new(),
    )
    .unwrap();
    let (drop_child, drop_grandchild) = accept_pair(&drop_listener).unwrap();
    drop(drop_fixture);
    assert_disconnected(drop_child);
    assert_disconnected(drop_grandchild);

    assert_control_early_event_passes();
}

#[test]
fn regression_invalid_deadlines_reject_even_with_prepopulated_matching_event() {
    assert_control_early_event_passes();

    for invalid_deadline in [Duration::ZERO, Duration::MAX] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("hold-open");
        command.env(FIXTURE_ADDR_ENV, &address);

        let policy =
            ReadinessPolicy::new(invalid_deadline).with_process_policy(fast_process_policy());
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

        let mut child_stream = accept_stream(&listener).unwrap();
        let mut tag = [0_u8; 1];
        child_stream.read_exact(&mut tag).unwrap();
        assert_eq!(&tag, b"c");

        let channel = ReadinessChannel::new();
        // Fill channel with stale events plus a matching-generation event before wait_ready.
        let stale = ProcessGeneration::from_raw(u64::MAX).unwrap();
        for _ in 0..8 {
            channel.publish(ReadinessEvent::new(stale));
        }
        channel.publish(ReadinessEvent::new(fixture.generation()).with_detail("pre-queued"));

        let outcome = fixture.wait_ready(&channel).unwrap();
        assert!(!outcome.is_ready());
        assert_eq!(outcome.reason(), ReadinessReason::DeadlineExceeded);
        assert!(outcome.event().is_none());
        assert_eq!(channel.active_waiters(), 0);

        let cleanup = outcome
            .cleanup()
            .expect("cleanup outcome on invalid deadline");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
        assert_disconnected(child_stream);
    }

    assert_control_early_event_passes();
}

#[test]
fn regression_late_event_published_after_deadline_never_passes_as_ready() {
    assert_control_early_event_passes();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("hold-open");
    command.env(FIXTURE_ADDR_ENV, &address);

    let policy =
        ReadinessPolicy::new(Duration::from_millis(80)).with_process_policy(fast_process_policy());
    let cancel = CancellationToken::new();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();
    let generation = fixture.generation();

    let mut child_stream = accept_stream(&listener).unwrap();
    let mut tag = [0_u8; 1];
    child_stream.read_exact(&mut tag).unwrap();
    assert_eq!(&tag, b"c");

    let channel = ReadinessChannel::new();
    let late_channel = channel.clone();
    let publisher = thread::spawn(move || {
        thread::sleep(Duration::from_millis(140));
        late_channel.publish(ReadinessEvent::new(generation).with_detail("too-late"));
    });

    let outcome = fixture.wait_ready(&channel).unwrap();
    publisher.join().unwrap();

    assert!(!outcome.is_ready());
    assert_eq!(outcome.reason(), ReadinessReason::DeadlineExceeded);
    assert!(outcome.event().is_none());
    assert_eq!(channel.active_waiters(), 0);

    let cleanup = outcome.cleanup().expect("cleanup outcome on late event");
    assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(cleanup.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);

    assert_control_early_event_passes();
}

#[test]
fn regression_process_policy_output_limit_fails_readiness_and_reaps_tree() {
    assert_control_early_event_passes();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let mut command = fixture_command("flood-stdout-grandchild");
    command.env(FIXTURE_ADDR_ENV, &address);

    let process_policy = fast_process_policy().with_max_stdout_bytes(256);
    let policy = ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(process_policy);
    let cancel = CancellationToken::new();
    let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

    let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

    let channel = ReadinessChannel::new();
    let outcome = fixture.wait_ready(&channel).unwrap();

    assert!(!outcome.is_ready());
    assert_eq!(
        outcome.reason(),
        ReadinessReason::ProcessPolicyViolated {
            reason: TerminationReason::OutputLimitExceeded,
        }
    );
    assert!(outcome.event().is_none());
    assert_eq!(channel.active_waiters(), 0);

    let cleanup = outcome.cleanup().expect("cleanup outcome on output limit");
    assert_eq!(cleanup.reason(), TerminationReason::OutputLimitExceeded);
    assert!(cleanup.stdout().truncated());
    assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
    assert_eq!(cleanup.proof(), TerminationProof::Complete);
    assert_disconnected(child_stream);
    assert_disconnected(grandchild_stream);

    assert_control_early_event_passes();
}

#[test]
fn regression_process_policy_total_and_idle_deadlines_fail_readiness_and_reap_tree() {
    assert_control_early_event_passes();

    // 1. ProcessPolicy total_deadline fires while child keeps writing heartbeats.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("heartbeat-grandchild");
        command.env(FIXTURE_ADDR_ENV, &address);

        let process_policy = fast_process_policy()
            .with_total_deadline(Duration::from_millis(160))
            .with_idle_deadline(Duration::from_secs(5));
        let policy =
            ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(process_policy);
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

        let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

        let channel = ReadinessChannel::new();
        let outcome = fixture.wait_ready(&channel).unwrap();

        assert!(!outcome.is_ready());
        assert_eq!(
            outcome.reason(),
            ReadinessReason::ProcessPolicyViolated {
                reason: TerminationReason::TotalDeadline,
            }
        );
        assert!(outcome.event().is_none());
        assert_eq!(channel.active_waiters(), 0);

        let cleanup = outcome
            .cleanup()
            .expect("cleanup outcome on total deadline");
        assert_eq!(cleanup.reason(), TerminationReason::TotalDeadline);
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
        assert_disconnected(child_stream);
        assert_disconnected(grandchild_stream);
    }

    // 2. ProcessPolicy idle_deadline fires when child stays silent on stdout/stderr.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("spawn-grandchild");
        command.env(FIXTURE_ADDR_ENV, &address);

        let process_policy = fast_process_policy()
            .with_total_deadline(Duration::from_secs(10))
            .with_idle_deadline(Duration::from_millis(160));
        let policy =
            ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(process_policy);
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

        let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

        let channel = ReadinessChannel::new();
        let outcome = fixture.wait_ready(&channel).unwrap();

        assert!(!outcome.is_ready());
        assert_eq!(
            outcome.reason(),
            ReadinessReason::ProcessPolicyViolated {
                reason: TerminationReason::IdleDeadline,
            }
        );
        assert!(outcome.event().is_none());
        assert_eq!(channel.active_waiters(), 0);

        let cleanup = outcome.cleanup().expect("cleanup outcome on idle deadline");
        assert_eq!(cleanup.reason(), TerminationReason::IdleDeadline);
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
        assert_disconnected(child_stream);
        assert_disconnected(grandchild_stream);
    }

    assert_control_early_event_passes();
}

#[test]
fn regression_repeated_wait_ready_preserves_terminal_reason() {
    assert_control_early_event_passes();

    // 1. DeadlineExceeded must stay DeadlineExceeded on repeated wait_ready calls.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("hold-open");
        command.env(FIXTURE_ADDR_ENV, &address);

        let policy = ReadinessPolicy::new(Duration::from_millis(60))
            .with_process_policy(fast_process_policy());
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

        let mut child_stream = accept_stream(&listener).unwrap();
        let mut tag = [0_u8; 1];
        child_stream.read_exact(&mut tag).unwrap();
        assert_eq!(&tag, b"c");

        let channel = ReadinessChannel::new();
        let first = fixture.wait_ready(&channel).unwrap();
        assert_eq!(first.reason(), ReadinessReason::DeadlineExceeded);
        assert_disconnected(child_stream);

        let second = fixture.wait_ready(&channel).unwrap();
        assert!(!second.is_ready());
        assert_eq!(second.reason(), ReadinessReason::DeadlineExceeded);
        assert_eq!(channel.active_waiters(), 0);
        let cleanup = second.cleanup().expect("cleanup preserved on repeat");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
    }

    // 2. ChannelClosed must stay ChannelClosed on repeated wait_ready calls.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("hold-open");
        command.env(FIXTURE_ADDR_ENV, &address);

        let policy =
            ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(fast_process_policy());
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

        let mut child_stream = accept_stream(&listener).unwrap();
        let mut tag = [0_u8; 1];
        child_stream.read_exact(&mut tag).unwrap();
        assert_eq!(&tag, b"c");

        let channel = ReadinessChannel::new();
        channel.close();

        let first = fixture.wait_ready(&channel).unwrap();
        assert_eq!(first.reason(), ReadinessReason::ChannelClosed);
        assert_disconnected(child_stream);

        let second = fixture.wait_ready(&channel).unwrap();
        assert!(!second.is_ready());
        assert_eq!(second.reason(), ReadinessReason::ChannelClosed);
        assert_eq!(channel.active_waiters(), 0);
        let cleanup = second.cleanup().expect("cleanup preserved on repeat");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
    }

    assert_control_early_event_passes();
}

#[test]
fn regression_duration_max_idle_deadline_waits_cleanly_until_event_or_cancel() {
    assert_control_early_event_passes();

    let max_idle_policy = fast_process_policy()
        .with_idle_deadline(Duration::MAX)
        .with_total_deadline(Duration::MAX);

    // 1. Delayed valid event succeeds cleanly without premature timeout or spin.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("delayed-ready");
        command.env(FIXTURE_ADDR_ENV, &address);

        let policy =
            ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(max_idle_policy);
        let cancel = CancellationToken::new();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();
        let generation = fixture.generation();

        let mut child_stream = accept_stream(&listener).unwrap();
        let mut tag = [0_u8; 1];
        child_stream.read_exact(&mut tag).unwrap();
        assert_eq!(&tag, b"c");

        let channel = ReadinessChannel::new();
        let bridge_channel = channel.clone();
        let bridge = thread::spawn(move || {
            let mut ready = [0_u8; 1];
            child_stream.read_exact(&mut ready).unwrap();
            assert_eq!(&ready, b"R");
            bridge_channel.publish(ReadinessEvent::new(generation).with_detail("max-idle-ok"));
            child_stream
        });

        let outcome = fixture.wait_ready(&channel).unwrap();
        let child_stream = bridge.join().unwrap();
        assert!(outcome.is_ready());
        assert_eq!(outcome.reason(), ReadinessReason::Ready);
        assert_eq!(channel.active_waiters(), 0);

        let shutdown = fixture.shutdown();
        assert_eq!(shutdown.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(shutdown.proof(), TerminationProof::Complete);
        assert_disconnected(child_stream);
    }

    // 2. Cancellation with Duration::MAX idle deadline still reaps child and grandchild cleanly.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let mut command = fixture_command("spawn-grandchild");
        command.env(FIXTURE_ADDR_ENV, &address);

        let policy =
            ReadinessPolicy::new(Duration::from_secs(5)).with_process_policy(max_idle_policy);
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let mut fixture = SupervisedFixture::spawn(command, policy, cancel).unwrap();

        let (child_stream, grandchild_stream) = accept_pair(&listener).unwrap();

        let channel = ReadinessChannel::new();
        let trigger_channel = channel.clone();
        let trigger = thread::spawn(move || {
            let spin_deadline = Instant::now() + Duration::from_secs(3);
            while trigger_channel.active_waiters() == 0 {
                assert!(Instant::now() < spin_deadline);
                thread::sleep(Duration::from_millis(2));
            }
            cancel_trigger.cancel();
        });

        let outcome = fixture.wait_ready(&channel).unwrap();
        trigger.join().unwrap();

        assert!(!outcome.is_ready());
        assert_eq!(outcome.reason(), ReadinessReason::Cancelled);
        assert_eq!(channel.active_waiters(), 0);
        let cleanup = outcome.cleanup().expect("cleanup outcome on cancel");
        assert_eq!(cleanup.descendant_state(), DescendantState::AccountedFor);
        assert_eq!(cleanup.proof(), TerminationProof::Complete);
        assert_disconnected(child_stream);
        assert_disconnected(grandchild_stream);
    }

    assert_control_early_event_passes();
}
