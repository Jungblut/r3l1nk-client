//! State shared between tasks, which can wait for it to change.

use core::cell::RefCell;
use core::future::poll_fn;
use core::task::Poll;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::waitqueue::MultiWakerRegistration;

/// Tasks that can wait at the same time without waking each other needlessly.
const WAITERS: usize = 4;

pub(super) struct Shared<S> {
    state: Mutex<CriticalSectionRawMutex, RefCell<(S, MultiWakerRegistration<WAITERS>)>>,
}

impl<S> Shared<S> {
    pub fn new(state: S) -> Self {
        Self {
            state: Mutex::new(RefCell::new((state, MultiWakerRegistration::new()))),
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
            wakers.wake();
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
                        wakers.register(cx.waker());
                        Poll::Pending
                    }
                }
            })
        })
        .await
    }
}
