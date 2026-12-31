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

    pub fn is_confirmed(&self) -> bool {
        self.confirmed.signaled()
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.all
            .0
            .with(|waiting| waiting.retain(|(_, _, c)| !Arc::ptr_eq(c, &self.confirmed)));
    }
}

/// A reliable message that we have accepted.
struct Known {
    source: PeerAddress,
    id: MessageId,
    accepted_at: u64,
    /// One per fragment. A rebooted sender can use an ID again, for a different message.
    digests: Vec<u32>,
}

/// Reliable messages we have accepted, oldest first.
#[derive(Default)]
pub(super) struct Accepted(heapless::Vec<Known, REMEMBERED>);

impl Accepted {
    /// Whether a fragment belongs to a message that we already have.
    ///
    /// Works for single fragments, so that a lost confirmation can be repeated without
    /// receiving the complete message again.
    pub fn contains(
        &mut self,
        (source, id): (PeerAddress, MessageId),
        (index, total): (u8, u8),
        data: &[u8],
        now: u64,
    ) -> bool {
        self.0
            .retain(|k| now.saturating_sub(k.accepted_at) < DUPLICATE_WINDOW_MS);
        let Some(i) = self.0.iter().position(|k| (k.source, k.id) == (source, id)) else {
            return false;
        };
        let digests = &self.0[i].digests;
        let same =
            digests.len() == total as usize && digests.get(index as usize) == Some(&digest(data));
        if !same {
            self.0.remove(i);
        }
        same
    }

    /// Remember a message of `total` fragments with `chunk` bytes each, except the last one.
    pub fn add(
        &mut self,
        (source, id): (PeerAddress, MessageId),
        (total, chunk): (u8, usize),
        payload: &[u8],
        now: u64,
    ) {
        let digests = if payload.is_empty() {
            alloc::vec![digest(&[])]
        } else {
            let chunks = payload.chunks(chunk.max(1)).take(total as usize);
            chunks.map(digest).collect()
        };
        if self.0.is_full() {
            self.0.remove(0);
        }
        // Has room, see above
        let _ = self.0.push(Known {
            source,
            id,
            accepted_at: now,
            digests,
        });
    }
}

/// An FNV-1a hash to tell messages apart. Not secure, but peers can only fool themselves.
fn digest(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ *byte as u32).wrapping_mul(0x0100_0193)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_fragments_are_recognised_for_a_while() {
        let message = (PeerAddress::new(&[1; 6]).unwrap(), 1);
        let mut accepted = Accepted::default();
        assert!(!accepted.contains(message, (0, 2), b"ab", 0));
        accepted.add(message, (2, 2), b"abc", 0);
        assert!(accepted.contains(message, (0, 2), b"ab", 0));
        assert!(accepted.contains(message, (1, 2), b"c", 29_999));
        assert!(!accepted.contains((message.0, 2), (0, 2), b"ab", 0));
        assert!(!accepted.contains(message, (0, 2), b"ab", 30_000));

        accepted.add((message.0, 3), (1, 0), b"", 0);
        assert!(accepted.contains((message.0, 3), (0, 1), b"", 0));
    }

    #[test]
    fn reused_id_is_a_new_message() {
        let message = (PeerAddress::default(), 1);
        for (part, data) in [((0, 2), &b"xx"[..]), ((0, 3), b"ab"), ((2, 2), b"")] {
            let mut accepted = Accepted::default();
            accepted.add(message, (2, 2), b"abc", 0);
            assert!(!accepted.contains(message, part, data, 0));
            assert!(!accepted.contains(message, (0, 2), b"ab", 0), "forgotten");
        }
    }

    #[test]
    fn retries_slow_down() {
        let config = ReliableConfig::default();
        let ms: Vec<_> = (0..6).map(|i| config.timeout(i).as_millis()).collect();
        assert_eq!(ms, [100, 200, 400, 800, 1600, 1600]);
    }
}
