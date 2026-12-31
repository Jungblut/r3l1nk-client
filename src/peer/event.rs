//! Notifications about peers.

use heapless::Vec as HeaplessVec;

use crate::error::SecurityError;
use crate::transport::PeerAddress;

/// Events kept until the application reads them.
const CAPACITY: usize = 32;

/// Something happened to a peer. See [`MeshNode::next_event`](crate::node::MeshNode::next_event).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerEvent {
    /// A peer that isn't in the registry was heard for the first time.
    ///
    /// With security enabled this comes after [`Authenticated`](Self::Authenticated), since
    /// nothing a peer sends before that is trusted.
    Discovered(PeerAddress),
    /// An offline peer was heard again.
    Online(PeerAddress),
    /// A peer was silent for `max_missed_heartbeats` heartbeat intervals.
    Offline(PeerAddress),
    /// Messages can now be exchanged with a peer. Not repeated when keys are renewed.
    Authenticated(PeerAddress),
    /// Messages can no longer be exchanged with a peer, because its certificate expired or
    /// was revoked, its keys were not renewed in time, or it had to make room for another one.
    SessionEnded(PeerAddress),
    /// We rejected a peer. The peer isn't told.
    ///
    /// Anyone in range can cause this for any address, so only use it for diagnosis.
    AuthenticationFailed {
        /// The address that the peer claims to have.
        peer: PeerAddress,
        /// Why it was rejected.
        reason: SecurityError,
    },
}

impl PeerEvent {
    /// Whether somebody without a certificate can cause this event.
    fn is_untrusted(&self) -> bool {
        matches!(self, Self::AuthenticationFailed { .. })
    }
}

/// The most recent events, oldest first.
#[derive(Default)]
pub(crate) struct EventQueue {
    events: HeaplessVec<PeerEvent, CAPACITY>,
    missed: u32,
}

impl EventQueue {
    pub fn push(&mut self, event: PeerEvent) {
        // A flood of failed attempts must not displace what really happened
        if event.is_untrusted() && self.events.contains(&event) {
            return;
        }
        if self.events.is_full() {
            self.missed = self.missed.wrapping_add(1);
            match self.events.iter().position(PeerEvent::is_untrusted) {
                Some(i) => drop(self.events.remove(i)),
                None if event.is_untrusted() => return,
                None => drop(self.events.remove(0)),
            }
        }
        let _ = self.events.push(event); // Has room, see above
    }

    pub fn pop(&mut self) -> Option<PeerEvent> {
        (!self.events.is_empty()).then(|| self.events.remove(0))
    }

    pub fn missed(&self) -> u32 {
        self.missed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> PeerAddress {
        PeerAddress::new(&[n; 6]).unwrap()
    }

    fn failure(n: u8) -> PeerEvent {
        PeerEvent::AuthenticationFailed {
            peer: addr(n),
            reason: SecurityError::HandshakeFailed,
        }
    }

    #[test]
    fn oldest_events_are_dropped() {
        let mut queue = EventQueue::default();
        for n in 0..40 {
            queue.push(PeerEvent::Online(addr(n)));
        }
        assert_eq!(queue.missed(), 8);
        assert_eq!(queue.pop(), Some(PeerEvent::Online(addr(8))));
    }

    #[test]
    fn failed_attempts_do_not_displace_other_events() {
        let mut queue = EventQueue::default();
        queue.push(PeerEvent::Offline(addr(0)));
        for n in 0..200 {
            queue.push(failure(n));
            queue.push(failure(n));
        }
        assert_eq!(queue.pop(), Some(PeerEvent::Offline(addr(0))));
        assert_eq!(queue.pop(), Some(failure(169)));

        let mut queue = EventQueue::default();
        for n in 0..32 {
            queue.push(PeerEvent::Online(addr(n)));
        }
        queue.push(failure(1));
        assert_eq!(queue.pop(), Some(PeerEvent::Online(addr(0))));
    }
}
