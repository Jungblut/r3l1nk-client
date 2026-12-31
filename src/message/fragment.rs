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
        if payload.len() > self.max_fragment_size {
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

        if total > 255 {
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

/// Maximum number of fragments per message (limits stack usage).
/// With 220 bytes per fragment, 16 fragments = ~3.5 KB payload max.
const MAX_FRAGMENTS_PER_MESSAGE: usize = 16;

/// Maximum concurrent reassembly buffers (limits stack usage).
/// 4 concurrent fragmentedMessages × ~3.5 KB = ~14 KB total.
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
    fragments: HeaplessVec<Option<HeaplessVec<u8, MAX_FRAGMENT_DATA>>, MAX_FRAGMENTS_PER_MESSAGE>,
    /// Number of fragments received.
    received_count: u8,
    /// Tick when the first fragment was received (for timeout).
    pub started_at: u64,
}

impl ReassemblyBuffer {
    /// Create a new reassembly buffer.
    pub fn new(message_id: MessageId, source: PeerAddress, total: u8, started_at: u64) -> Self {
        let mut fragments = HeaplessVec::new();
        for _ in 0..total {
            let _ = fragments.push(None);
        }
        Self {
            message_id,
            source,
            total,
            fragments,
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

        let mut fragment_data = HeaplessVec::new();
        fragment_data
            .extend_from_slice(data)
            .map_err(|_| FragmentationError::MessageTooLarge)?;

        if let Some(slot) = self.fragments.get_mut(idx) {
            *slot = Some(fragment_data);
            self.received_count += 1;
        }

        Ok(self.is_complete())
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
    /// Timeout for incomplete reassembly (in ticks).
    timeout_ticks: u64,
}

impl Reassembler {
    /// Create a new reassembler with the given timeout.
    pub fn new(timeout_ticks: u64) -> Self {
        Self {
            buffers: HeaplessVec::new(),
            timeout_ticks,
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
        current_tick: u64,
    ) -> Result<Option<Vec<u8>>> {
        // Clean up timed-out buffers
        self.cleanup_expired(current_tick);

        // Find or create buffer
        let buffer_idx = self.find_or_create_buffer(source, message_id, total, current_tick)?;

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
        current_tick: u64,
    ) -> Result<usize> {
        // Look for existing buffer
        for (i, buffer) in self.buffers.iter().enumerate() {
            if buffer.message_id == message_id && buffer.source == source {
                return Ok(i);
            }
        }

        // Create new buffer
        let buffer = ReassemblyBuffer::new(message_id, source, total, current_tick);
        self.buffers
            .push(buffer)
            .map_err(|_| FragmentationError::MessageTooLarge)?;
        Ok(self.buffers.len() - 1)
    }

    fn cleanup_expired(&mut self, current_tick: u64) {
        let timeout = self.timeout_ticks;
        self.buffers
            .retain(|buf| current_tick.saturating_sub(buf.started_at) < timeout);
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
