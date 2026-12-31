//! Bookkeeping for messages that are sent until the receiver confirms them.

use alloc::sync::Arc;
use alloc::vec::Vec;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::Duration;

use super::shared::Shared;
use crate::message::MessageId;
use crate::transport::PeerAddress;

/// Longest time to keep sending a message, whatever the configuration says.
pub(super) const MAX_SEND_TIME: Duration = Duration::from_secs(20);
/// How long to recognise duplicates (in milliseconds). Longer than senders keep trying.
const DUPLICATE_WINDOW_MS: u64 = 30_000;
/// Messages remembered to recognise duplicates, from all peers together.
const REMEMBERED: usize = 64;

/// Configuration of [`MeshNode::send_reliable`](super::MeshNode::send_reliable).
#[derive(Debug, Clone, Copy)]
pub struct ReliableConfig {
    /// Send a message again if it isn't confirmed after this time (in milliseconds).
    /// Doubles with every attempt, up to 16 times this.
    pub ack_timeout_ms: u64,
    /// Give up after sending a message this often, or after 20 seconds.
    pub max_attempts: u8,
}

impl Default for ReliableConfig {
    /// Gives up after about 3 seconds.
    fn default() -> Self {
        Self {
            ack_timeout_ms: 100,
            max_attempts: 5,
        }
    }
}

impl ReliableConfig {
    /// How long to wait for a confirmation after an attempt (counted from 0).
    pub(super) fn timeout(&self, attempt: u8) -> Duration {
        Duration::from_millis(self.ack_timeout_ms.saturating_mul(1 << attempt.min(4)))
            .min(MAX_SEND_TIME)
    }
}

type Confirmed = Arc<Signal<CriticalSectionRawMutex, ()>>;

/// Our messages that wait for confirmation.
pub(super) struct Unconfirmed(Shared<Vec<(PeerAddress, MessageId, Confirmed)>>);

impl Unconfirmed {
    pub fn new() -> Self {
        Self(Shared::new(Vec::new()))
    }

    pub fn add(&self, peer: PeerAddress, id: MessageId) -> Waiting<'_> {
        let confirmed = Confirmed::default();
        self.0
            .with(|waiting| waiting.push((peer, id, confirmed.clone())));
        Waiting {
            all: self,
            confirmed,
        }
    }

    pub fn confirm(&self, peer: PeerAddress, id: MessageId) {
        self.0.with(|waiting| {
            if let Some((_, _, confirmed)) = waiting.iter().find(|(p, i, _)| (*p, *i) == (peer, id))
            {
                confirmed.signal(());
            }
        });
    }
}

/// Forgets the message when dropped, e.g. because the application gave up.
pub(super) struct Waiting<'a> {
    all: &'a Unconfirmed,
    confirmed: Confirmed,
}

impl Waiting<'_> {
    pub async fn confirmed(&self) {
        self.confirmed.wait().await
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.all
            .0
            .with(|waiting| waiting.retain(|(_, _, c)| !Arc::ptr_eq(c, &self.confirmed)));
    }
}

#[derive(PartialEq)]
struct Key {
    source: PeerAddress,
    id: MessageId,
    /// A rebooted sender can use an ID again, for a different message.
    digest: u64,
}

/// Reliable messages we have accepted, oldest first.
#[derive(Default)]
pub(super) struct Accepted(heapless::Vec<(Key, u64), REMEMBERED>);

impl Accepted {
    /// Accept a message if it isn't a duplicate and `accept` agrees.
    ///
    /// Returns whether it should be confirmed.
    pub fn check(
        &mut self,
        (source, id, payload): (PeerAddress, MessageId, &[u8]),
        now: u64,
        accept: impl FnOnce() -> bool,
    ) -> bool {
        self.0
            .retain(|(_, at)| now.saturating_sub(*at) < DUPLICATE_WINDOW_MS);
        let digest = fnv1a(payload);
        let key = Key { source, id, digest };
        if self.0.iter().any(|(known, _)| *known == key) {
            return true; // Our confirmation got lost
        }
        if !accept() {
            return false;
        }
        if self.0.is_full() {
            self.0.remove(0);
        }
        let _ = self.0.push((key, now)); // Has room, see above
        true
    }
}

/// A hash to tell messages apart. Not secure, but peers can only fool themselves.
fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ *byte as u64).wrapping_mul(0x100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_are_recognised_for_a_while() {
        let source = PeerAddress::new(&[1; 6]).unwrap();
        let mut accepted = Accepted::default();
        let mut count = 0;
        let mut check = |id, payload: &[u8], now| {
            let before = count;
            assert!(accepted.check((source, id, payload), now, || {
                count += 1;
                true
            }));
            count > before
        };
        assert!(check(1, b"a", 0));
        assert!(!check(1, b"a", 29_999));
        assert!(check(1, b"b", 29_999), "reused ID");
        assert!(check(1, b"a", 30_000));
    }

    #[test]
    fn refused_messages_can_be_accepted_later() {
        let message = (PeerAddress::default(), 1, &b"a"[..]);
        let mut accepted = Accepted::default();
        assert!(!accepted.check(message, 0, || false));
        assert!(accepted.check(message, 0, || true));
        assert!(accepted.check(message, 0, || unreachable!()));
    }

    #[test]
    fn retries_slow_down() {
        let config = ReliableConfig::default();
        let ms: Vec<_> = (0..6).map(|i| config.timeout(i).as_millis()).collect();
        assert_eq!(ms, [100, 200, 400, 800, 1600, 1600]);
    }
}
