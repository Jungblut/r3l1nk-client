//! Received messages waiting for the application.

use embassy_time::{Duration, Instant};
use heapless::Vec as HeaplessVec;

use super::mesh_node::ReceivedMessage;
use crate::message::{Channel, Priority};

/// Messages kept per priority.
const NORMAL_CAPACITY: usize = 16;
const HIGH_CAPACITY: usize = 8;

struct Entry {
    message: ReceivedMessage,
    received_at: Instant,
    /// The sender was, or will be, told that we have this message, so we must not drop it.
    reliable: bool,
}

/// Messages of one priority, oldest first.
struct Lane<const N: usize>(HeaplessVec<Entry, N>);

impl<const N: usize> Lane<N> {
    /// Returns the message that had to be dropped, which may be the new one.
    fn push(&mut self, entry: Entry) -> Option<Entry> {
        let mut dropped = None;
        if self.0.is_full() {
            match self.0.iter().position(|e| !e.reliable) {
                Some(oldest) => dropped = Some(self.0.remove(oldest)),
                None => return Some(entry),
            }
        }
        let _ = self.0.push(entry); // Has room, see above
        dropped
    }

    fn pop(&mut self, channel: Option<Channel>) -> Option<ReceivedMessage> {
        let wanted = |e: &Entry| channel.is_none_or(|c| c == e.message.channel);
        let i = self.0.iter().position(wanted)?;
        Some(self.0.remove(i).message)
    }

    /// Returns the number of messages dropped.
    fn expire(&mut self, max_age: Duration) -> u32 {
        let before = self.0.len();
        self.0
            .retain(|e| e.reliable || e.received_at.elapsed() < max_age);
        (before - self.0.len()) as u32
    }
}

/// A queue that prefers new messages to old ones, and urgent messages to others.
///
/// Each priority has its own space, so a flood of normal messages can't displace urgent ones.
pub(super) struct Inbox {
    high: Lane<HIGH_CAPACITY>,
    normal: Lane<NORMAL_CAPACITY>,
    max_age: Option<Duration>,
    dropped: u32,
}

impl Inbox {
    pub fn new(max_age_ms: Option<u64>) -> Self {
        Self {
            high: Lane(HeaplessVec::new()),
            normal: Lane(HeaplessVec::new()),
            max_age: max_age_ms.map(Duration::from_millis),
            dropped: 0,
        }
    }

    /// Returns false if there is no room for the message.
    ///
    /// The sender of a reliable message then tries again, so that isn't counted as dropped.
    pub fn push(&mut self, message: ReceivedMessage, reliable: bool) -> bool {
        let priority = message.priority;
        let entry = Entry {
            message,
            received_at: Instant::now(),
            reliable,
        };
        let dropped = match priority {
            Priority::High => self.high.push(entry),
            Priority::Normal => self.normal.push(entry),
        };
        let refused = dropped.as_ref().is_some_and(|e| e.reliable);
        if dropped.is_some() && !refused {
            self.dropped = self.dropped.wrapping_add(1);
        }
        !refused
    }

    /// Take the next message, of one channel or of any.
    pub fn pop(&mut self, channel: Option<Channel>) -> Option<ReceivedMessage> {
        if let Some(max_age) = self.max_age {
            let expired = self.high.expire(max_age) + self.normal.expire(max_age);
            self.dropped = self.dropped.wrapping_add(expired);
        }
        self.high.pop(channel).or_else(|| self.normal.pop(channel))
    }

    pub fn dropped(&self) -> u32 {
        self.dropped
    }
}
