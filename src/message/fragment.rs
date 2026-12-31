//! Message fragmentation and reassembly.
//!
//! Handles splitting large messages into MTU-sized fragments
//! and reassembling them on the receiving end.

extern crate alloc;

use alloc::vec::Vec;

use heapless::Vec as HeaplessVec;

use super::types::{Envelope, MAX_FRAGMENT_DATA, MessageId, MessageKind};
use crate::error::{FragmentationError, Result};
use crate::transport::PeerAddress;

/// Fragments a message into MTU-sized chunks.
pub struct Fragmenter {
    /// Maximum fragment data size (derived from MTU minus envelope overhead).
    max_fragment_size: usize,
}

impl Fragmenter {
    /// Create a new fragmenter with the given MTU.
    ///
    /// The fragmenter will calculate the maximum fragment data size
    /// based on the envelope overhead.
    pub fn new(mtu: usize) -> Self {
        // Reserve space for envelope overhead (version, addresses, message ID, fragment metadata)
        // Conservatively estimate ~30 bytes overhead
        let max_fragment_size = mtu.saturating_sub(30).min(MAX_FRAGMENT_DATA);
        Self { max_fragment_size }
    }

    /// Check if a message needs fragmentation.
    pub fn needs_fragmentation(&self, payload_len: usize) -> bool {
        payload_len > self.max_fragment_size
    }

    /// Fragment a message into envelopes ready for transmission.
    ///
    /// Returns a vector of envelopes, each containing a fragment.
    /// If the message fits in a single packet, returns one complete envelope.
    pub fn fragment(
        &self,
        source: PeerAddress,
        message_id: MessageId,
        kind: MessageKind,
        payload: &[u8],
    ) -> Result<Vec<Envelope>> {
        if self.max_fragment_size == 0 {
            return Err(FragmentationError::MtuTooSmall.into());
        }
        if payload.len() > self.max_fragment_size {
            // Fragments don't carry a kind; receivers treat them as data.
            if kind != MessageKind::Data {
                return Err(FragmentationError::MessageTooLarge.into());
            }
            self.fragment_large(source, message_id, payload)
        } else {
            // Fits in a single packet
            let envelope = Envelope::complete(source, message_id, kind, payload)
                .ok_or(FragmentationError::MessageTooLarge)?;
            Ok(alloc::vec![envelope])
        }
    }

    fn fragment_large(
        &self,
        source: PeerAddress,
        message_id: MessageId,
        payload: &[u8],
    ) -> Result<Vec<Envelope>> {
        let chunks: Vec<&[u8]> = payload.chunks(self.max_fragment_size).collect();
        let total = chunks.len();

        if total > MAX_FRAGMENTS_PER_MESSAGE {
            return Err(FragmentationError::MessageTooLarge.into());
        }

        let mut envelopes = Vec::with_capacity(total);
        for (index, chunk) in chunks.into_iter().enumerate() {
            let envelope = Envelope::fragment(source, message_id, index as u8, total as u8, chunk)
                .ok_or(FragmentationError::MessageTooLarge)?;
            envelopes.push(envelope);
        }

        Ok(envelopes)
    }

    /// Largest payload that can be sent as one message.
    pub fn max_message_size(&self) -> usize {
        self.max_fragment_size * MAX_FRAGMENTS_PER_MESSAGE
    }

    /// Get the maximum fragment data size.
    pub fn max_fragment_size(&self) -> usize {
        self.max_fragment_size
    }
}

impl Default for Fragmenter {
    fn default() -> Self {
        Self::new(250) // ESP-NOW default
    }
}

/// Maximum number of fragments per message, enforced by sender and receiver.
/// With 220 bytes per fragment, 16 fragments = ~3.5 KB payload max.
const MAX_FRAGMENTS_PER_MESSAGE: usize = 16;

/// Maximum concurrent reassembly buffers.
/// Bounds heap usage to 4 messages × ~3.5 KB = ~14 KB.
const MAX_REASSEMBLY_BUFFERS: usize = 4;

/// Tracks fragments for a single message being reassembled.
#[derive(Debug)]
pub struct ReassemblyBuffer {
    /// The message ID being reassembled.
    pub message_id: MessageId,
    /// Source address of the message.
    pub source: PeerAddress,
    /// Total number of expected fragments.
    total: u8,
    /// Received fragments (indexed by fragment number).
    fragments: Vec<Option<Vec<u8>>>,
    /// Number of fragments received.
    received_count: u8,
    /// Time (ms) when the first fragment was received (for timeout).
    pub started_at: u64,
}

impl ReassemblyBuffer {
    /// Create a new reassembly buffer.
    pub fn new(message_id: MessageId, source: PeerAddress, total: u8, started_at: u64) -> Self {
        Self {
            message_id,
            source,
            total,
            fragments: alloc::vec![None; total as usize],
            received_count: 0,
            started_at,
        }
    }

    /// Add a fragment to the buffer.
    ///
    /// Returns `true` if all fragments have been received.
    pub fn add_fragment(&mut self, index: u8, data: &[u8]) -> Result<bool> {
        if index >= self.total {
            return Err(FragmentationError::InvalidSequence.into());
        }

        let idx = index as usize;
        if self
            .fragments
            .get(idx)
            .map(|f| f.is_some())
            .unwrap_or(false)
        {
            // Already received this fragment
            return Ok(self.is_complete());
        }

        if let Some(slot) = self.fragments.get_mut(idx) {
            *slot = Some(data.to_vec());
            self.received_count += 1;
        }

        Ok(self.is_complete())
    }

    /// Whether a fragment can belong to this message.
    ///
    /// A different total, or different data for a fragment we already hold, means
    /// the sender restarted and is reusing the message ID.
    fn matches(&self, index: u8, total: u8, data: &[u8]) -> bool {
        self.total == total
            && match self.fragments.get(index as usize) {
                Some(Some(existing)) => existing.as_slice() == data,
                _ => true,
            }
    }

    /// Check if all fragments have been received.
    pub fn is_complete(&self) -> bool {
        self.received_count >= self.total
    }

    /// Reassemble the complete message.
    ///
    /// Returns `None` if not all fragments have been received.
    pub fn reassemble(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }

        let mut result = Vec::new();
        for fragment in &self.fragments {
            if let Some(data) = fragment {
                result.extend_from_slice(data);
            } else {
                return None;
            }
        }
        Some(result)
    }

    /// Get the number of fragments received so far.
    pub fn received_count(&self) -> u8 {
        self.received_count
    }

    /// Get the total expected fragment count.
    pub fn total(&self) -> u8 {
        self.total
    }
}

/// Manages reassembly of multiple messages.
pub struct Reassembler {
    /// Active reassembly buffers.
    buffers: HeaplessVec<ReassemblyBuffer, MAX_REASSEMBLY_BUFFERS>,
    /// Timeout for incomplete reassembly (in milliseconds).
    timeout_ms: u64,
}

impl Reassembler {
    /// Create a new reassembler with the given timeout.
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            buffers: HeaplessVec::new(),
            timeout_ms,
        }
    }

    /// Process a received fragment.
    ///
    /// Returns the complete reassembled payload if all fragments are received.
    pub fn process_fragment(
        &mut self,
        source: PeerAddress,
        message_id: MessageId,
        index: u8,
        total: u8,
        data: &[u8],
        current_ms: u64,
    ) -> Result<Option<Vec<u8>>> {
        // Validate before allocating a buffer for it
        if total as usize > MAX_FRAGMENTS_PER_MESSAGE {
            return Err(FragmentationError::MessageTooLarge.into());
        }
        if index >= total {
            return Err(FragmentationError::InvalidSequence.into());
        }

        // Clean up timed-out buffers
        self.cleanup_expired(current_ms);

        // Find or create buffer
        let buffer_idx = self.find_or_create_buffer(source, message_id, total, current_ms);
        if !self.buffers[buffer_idx].matches(index, total, data) {
            self.buffers[buffer_idx] = ReassemblyBuffer::new(message_id, source, total, current_ms);
        }

        // Add fragment
        let buffer = &mut self.buffers[buffer_idx];
        let complete = buffer.add_fragment(index, data)?;

        if complete {
            let result = buffer.reassemble();
            // Remove completed buffer
            self.buffers.swap_remove(buffer_idx);
            Ok(result)
        } else {
            Ok(None)
        }
    }

    fn find_or_create_buffer(
        &mut self,
        source: PeerAddress,
        message_id: MessageId,
        total: u8,
        current_ms: u64,
    ) -> usize {
        // Look for existing buffer
        for (i, buffer) in self.buffers.iter().enumerate() {
            if buffer.message_id == message_id && buffer.source == source {
                return i;
            }
        }

        // Out of buffers: the oldest message has most likely lost a fragment
        if self.buffers.is_full() {
            let oldest = self
                .buffers
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| b.started_at)
                .map(|(i, _)| i);
            if let Some(i) = oldest {
                self.buffers.swap_remove(i);
            }
        }

        // Create new buffer
        let buffer = ReassemblyBuffer::new(message_id, source, total, current_ms);
        let _ = self.buffers.push(buffer); // Has room, see above
        self.buffers.len() - 1
    }

    fn cleanup_expired(&mut self, current_ms: u64) {
        let timeout = self.timeout_ms;
        self.buffers
            .retain(|buf| current_ms.saturating_sub(buf.started_at) < timeout);
    }

    /// Get the number of active reassembly buffers.
    pub fn active_buffers(&self) -> usize {
        self.buffers.len()
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(5000) // 5 second timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::EnvelopeContent;

    #[test]
    fn fragmenter_small_message() {
        let fragmenter = Fragmenter::default();
        let source = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();

        let envelopes = fragmenter
            .fragment(source, 1, MessageKind::Data, b"hello")
            .unwrap();

        assert_eq!(envelopes.len(), 1);
        match &envelopes[0].content {
            EnvelopeContent::Complete { payload, .. } => {
                assert_eq!(payload.as_slice(), b"hello");
            }
            _ => panic!("Expected complete message"),
        }
    }

    #[test]
    fn fragmenter_large_message() {
        let fragmenter = Fragmenter::new(50); // Small MTU for testing
        let source = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let payload = [0u8; 100]; // Larger than fragment size

        let envelopes = fragmenter
            .fragment(source, 1, MessageKind::Data, &payload)
            .unwrap();

        assert!(envelopes.len() > 1);
        for envelope in &envelopes {
            match &envelope.content {
                EnvelopeContent::Fragment { .. } => {}
                _ => panic!("Expected fragment"),
            }
        }
    }

    #[test]
    fn reassembler_complete() {
        let mut reassembler = Reassembler::default();
        let source = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();

        // Simulate receiving 3 fragments
        let result1 = reassembler
            .process_fragment(source, 1, 0, 3, b"aaa", 0)
            .unwrap();
        assert!(result1.is_none());

        let result2 = reassembler
            .process_fragment(source, 1, 2, 3, b"ccc", 1)
            .unwrap();
        assert!(result2.is_none());

        let result3 = reassembler
            .process_fragment(source, 1, 1, 3, b"bbb", 2)
            .unwrap();

        assert!(result3.is_some());
        assert_eq!(result3.unwrap(), b"aaabbbccc");
    }

    #[test]
    fn fragment_and_reassemble_roundtrip() {
        let fragmenter = Fragmenter::new(50);
        let mut reassembler = Reassembler::default();
        let source = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();

        let original = b"This is a longer message that needs fragmentation!";
        let envelopes = fragmenter
            .fragment(source, 42, MessageKind::Data, original)
            .unwrap();

        let mut result = None;
        for (tick, envelope) in envelopes.iter().enumerate() {
            if let EnvelopeContent::Fragment { index, total, data } = &envelope.content {
                result = reassembler
                    .process_fragment(source, 42, *index, *total, data, tick as u64)
                    .unwrap();
            }
        }

        assert!(result.is_some());
        assert_eq!(result.unwrap(), original.to_vec());
    }
}
