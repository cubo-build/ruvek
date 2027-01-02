use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::task::{Context, Poll, Waker};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeOwnershipProof {
    pub held_at_pending: bool,
    pub unlocked_after_drop: bool,
}

struct SuspendOnce(bool);

impl Future for SuspendOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

async fn yield_now() {
    SuspendOnce(false).await;
}

fn probe_future<F: Future<Output = ()>>(mutex: &Mutex<i32>, future: F) -> RuntimeOwnershipProof {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    let held_at_pending = {
        let mut pinned = pin!(future);
        let poll = pinned.as_mut().poll(&mut cx);
        assert!(
            matches!(poll, Poll::Pending),
            "future must suspend at Poll::Pending before ownership probe"
        );
        match mutex.try_lock() {
            Err(TryLockError::WouldBlock) => true,
            Ok(guard) => {
                drop(guard);
                false
            }
            Err(TryLockError::Poisoned(_)) => panic!("unexpected poisoned mutex"),
        }
    };

    let unlocked_after_drop = match mutex.try_lock() {
        Ok(guard) => {
            drop(guard);
            true
        }
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Poisoned(_)) => panic!("unexpected poisoned mutex"),
    };

    RuntimeOwnershipProof {
        held_at_pending,
        unlocked_after_drop,
    }
}

/// Independently proves actual `std::sync::Mutex` ownership at `Poll::Pending`
/// and release after dropping the suspended future for scenarios `07`–`12`.
#[allow(clippy::await_holding_lock)]
pub fn prove_scenario(id: &str) -> Option<RuntimeOwnershipProof> {
    let mutex = Mutex::new(0_i32);
    match id {
        "07-option-some-held" => Some(probe_future(&mutex, async {
            let holder = Some(mutex.lock().unwrap());
            yield_now().await;
            drop(holder);
        })),
        "08-option-ok-held" => Some(probe_future(&mutex, async {
            let holder = mutex.lock().ok();
            yield_now().await;
            drop(holder);
        })),
        "09-option-removed-and-dropped" => Some(probe_future(&mutex, async {
            let mut holder = Some(mutex.lock().unwrap());
            if let Some(taken) = holder.take() {
                let _ = *taken;
                drop(taken);
            }
            yield_now().await;
        })),
        "10-option-empty" => Some(probe_future(&mutex, async {
            let holder: Option<MutexGuard<'_, i32>> = None;
            yield_now().await;
            drop(holder);
        })),
        "11-shadowing-outer-live" => Some(probe_future(&mutex, async {
            let item = mutex.lock().unwrap();
            let _ = *item;
            let item = String::new();
            drop(item);
            yield_now().await;
        })),
        "12-shadowing-outer-dropped" => Some(probe_future(&mutex, async {
            let item = mutex.lock().unwrap();
            drop(item);
            let item = String::new();
            drop(item);
            yield_now().await;
        })),
        _ => None,
    }
}
