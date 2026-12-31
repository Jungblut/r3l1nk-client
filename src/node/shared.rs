//! State shared between tasks, which can wait for it to change.

use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::poll_fn;
use core::task::{Poll, Waker};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

pub(super) struct Shared<S> {
    state: Mutex<CriticalSectionRawMutex, RefCell<(S, Vec<Waker>)>>,
}

impl<S> Shared<S> {
    pub fn new(state: S) -> Self {
        Self {
            state: Mutex::new(RefCell::new((state, Vec::new()))),
        }
    }

    /// Access the state without waking anyone.
    pub fn with<R>(&self, f: impl FnOnce(&mut S) -> R) -> R {
        self.state.lock(|cell| f(&mut cell.borrow_mut().0))
    }

    /// Change the state and wake all waiting tasks.
    pub fn update<R>(&self, f: impl FnOnce(&mut S) -> R) -> R {
        self.state.lock(|cell| {
            let (state, wakers) = &mut *cell.borrow_mut();
            let result = f(state);
            wakers.drain(..).for_each(Waker::wake);
            result
        })
    }

    /// Wait until `f` returns something. It is called again after every update.
    pub async fn wait_for<R>(&self, mut f: impl FnMut(&mut S) -> Option<R>) -> R {
        poll_fn(|cx| {
            self.state.lock(|cell| {
                let (state, wakers) = &mut *cell.borrow_mut();
                match f(state) {
                    Some(result) => Poll::Ready(result),
                    None => {
                        // Unlike embassy's types, this has no limit above which tasks
                        // would keep waking each other
                        if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
                            wakers.push(cx.waker().clone());
                        }
                        Poll::Pending
                    }
                }
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn many_waiting_tasks_do_not_keep_each_other_busy() {
        static CHECKS: AtomicU32 = AtomicU32::new(0);
        let shared = alloc::sync::Arc::new(Shared::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..20 {
            let shared = shared.clone();
            tasks.spawn(async move {
                let done = |n: &mut i32| {
                    CHECKS.fetch_add(1, Ordering::SeqCst);
                    (*n > i).then_some(())
                };
                shared.wait_for(done).await
            });
        }
        tokio::time::sleep(core::time::Duration::from_millis(50)).await;
        assert_eq!(CHECKS.load(Ordering::SeqCst), 20, "one check per task");
        for _ in 0..20 {
            shared.update(|n| *n += 1);
        }
        assert_eq!(tasks.join_all().await.len(), 20);
    }
}
