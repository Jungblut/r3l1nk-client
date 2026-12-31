//! Received messages waiting for the application.

use embassy_time::{Duration, Instant};
use heapless::Vec as HeaplessVec;

use super::mesh_node::ReceivedMessage;
use crate::message::Priority;

/// Messages kept per priority.
const NORMAL_CAPACITY: usize = 16;
const HIGH_CAPACITY: usize = 8;

struct Entry {
    message: ReceivedMessage,
    received_at: Instant,
}

/// Messages of one priority, oldest first.
struct Lane<const N: usize>(HeaplessVec<Entry, N>);

impl<const N: usize> Lane<N> {
    /// Returns the number of messages dropped to make room.
    fn push(&mut self, entry: Entry) -> u32 {
        let full = self.0.is_full();
        if full {
            self.0.remove(0);
        }
        let _ = self.0.push(entry); // Has room, see above
        full as u32
    }

    fn pop(&mut self) -> Option<ReceivedMessage> {
        (!self.0.is_empty()).then(|| self.0.remove(0).message)
    }

    /// Returns the number of messages dropped.
    fn expire(&mut self, max_age: Duration) -> u32 {
        let before = self.0.len();
        self.0.retain(|e| e.received_at.elapsed() < max_age);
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

    pub fn push(&mut self, message: ReceivedMessage) {
        let priority = message.priority;
        let entry = Entry {
            message,
            received_at: Instant::now(),
        };
        let dropped = match priority {
            Priority::High => self.high.push(entry),
            Priority::Normal => self.normal.push(entry),
        };
        self.dropped = self.dropped.wrapping_add(dropped);
    }

    pub fn pop(&mut self) -> Option<ReceivedMessage> {
        if let Some(max_age) = self.max_age {
            let expired = self.high.expire(max_age) + self.normal.expire(max_age);
            self.dropped = self.dropped.wrapping_add(expired);
        }
        self.high.pop().or_else(|| self.normal.pop())
    }

    pub fn dropped(&self) -> u32 {
        self.dropped
    }
}
