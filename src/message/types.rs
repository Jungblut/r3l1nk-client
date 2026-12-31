//! Core message types for mesh communication.

use heapless::Vec as HeaplessVec;
use serde::{Deserialize, Serialize};

use crate::transport::PeerAddress;

/// Maximum payload size for user data (conservative for fragmentation overhead).
pub const MAX_PAYLOAD_SIZE: usize = 4096;

/// Maximum size for a single fragment's data.
pub const MAX_FRAGMENT_DATA: usize = 220;

/// Unique identifier for a message (for deduplication and fragmentation).
pub type MessageId = u32;

/// The kind of message being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageKind {
    /// User application data.
    Data = 0,
    /// System-level message (heartbeat, discovery, etc.).
    System = 1,
    /// Acknowledgment of received message.
    Ack = 2,
    /// Fragment of a larger message.
    Fragment = 3,
}

/// How urgent a message is for its receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Priority {
    /// Received in order of arrival.
    #[default]
    Normal,
    /// Received before all messages of normal priority, and never displaced by them. For
    /// rare messages like an emergency stop.
    High,
}

/// System-level messages for mesh network management.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum SystemMessage {
    /// Heartbeat ping to announce presence.
    Heartbeat {
        /// Sequence number for this heartbeat.
        sequence: u32,
        /// Unix timestamp (if available).
        timestamp: Option<u64>,
    },
    /// Response to a heartbeat.
    HeartbeatAck {
        /// The sequence number being acknowledged.
        sequence: u32,
    },
    /// Peer discovery announcement.
    Discovery {
        /// Human-readable name of this peer.
        name: HeaplessVec<u8, 32>,
        /// Capabilities flags.
        capabilities: u32,
    },
    /// Request peer information.
    PeerRequest,
    /// Response with peer list.
    PeerList {
        /// Known peer addresses.
        peers: HeaplessVec<PeerAddress, 20>,
    },
}

/// A mesh network message with payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshMessage {
    /// Unique message identifier.
    pub id: MessageId,
    /// The kind of message.
    pub kind: MessageKind,
    /// The message payload.
    pub payload: HeaplessVec<u8, MAX_PAYLOAD_SIZE>,
}

impl MeshMessage {
    /// Create a new data message.
    pub fn data(id: MessageId, payload: &[u8]) -> Option<Self> {
        let mut p = HeaplessVec::new();
        p.extend_from_slice(payload).ok()?;
        Some(Self {
            id,
            kind: MessageKind::Data,
            payload: p,
        })
    }

    /// Create a new system message.
    pub fn system(id: MessageId, msg: &SystemMessage) -> Option<Self> {
        let payload = postcard::to_allocvec(msg).ok()?;
        let mut p = HeaplessVec::new();
        p.extend_from_slice(&payload).ok()?;
        Some(Self {
            id,
            kind: MessageKind::System,
            payload: p,
        })
    }

    /// Parse a system message from the payload.
    pub fn as_system_message(&self) -> Option<SystemMessage> {
        if self.kind != MessageKind::System {
            return None;
        }
        postcard::from_bytes(&self.payload).ok()
    }

    /// Get the payload as bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Wire-format envelope for all mesh messages.
///
/// This is the actual structure that gets serialized and sent over the wire.
/// It includes routing information and handles both complete messages and fragments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Protocol version for forward compatibility.
    pub version: u8,
    /// Source address of the sender.
    pub source: PeerAddress,
    /// Message ID for deduplication.
    pub message_id: MessageId,
    /// The envelope content.
    pub content: EnvelopeContent,
}

/// Content of an envelope - either a complete message or a fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvelopeContent {
    /// A complete message that fits in one packet.
    Complete {
        kind: MessageKind,
        payload: HeaplessVec<u8, MAX_FRAGMENT_DATA>,
    },
    /// A fragment of a larger message.
    Fragment {
        /// Which fragment this is (0-indexed).
        index: u8,
        /// Total number of fragments.
        total: u8,
        /// Fragment payload.
        data: HeaplessVec<u8, MAX_FRAGMENT_DATA>,
    },
    /// Acknowledgment of a reliable message. ID 0 only confirms a handshake.
    Ack {
        /// Message ID being acknowledged.
        acked_id: MessageId,
    },
    /// Unauthenticated sign of presence, which leads to a handshake.
    Hello {
        /// The sender has no session with the receiver.
        needs_session: bool,
    },
    /// A fragment of an authentication handshake message.
    Handshake {
        /// Random ID of the handshake.
        handshake: u32,
        /// Which handshake message this is (1 to 3).
        message: u8,
        /// Which fragment this is (0-indexed).
        index: u8,
        /// Total number of fragments.
        total: u8,
        /// Fragment payload.
        data: HeaplessVec<u8, MAX_FRAGMENT_DATA>,
    },
    /// Acknowledges fragments of a handshake message.
    HandshakeAck {
        /// ID of the handshake.
        handshake: u32,
        /// Which handshake message this is about.
        message: u8,
        /// Bitmap of received fragments.
        received: u64,
    },
    /// Encrypted message ID and content of any kind except the handshake ones.
    Sealed {
        /// Which keys were used.
        session: u32,
        /// Packet number, used once per session and direction.
        counter: u32,
        /// Ciphertext and authentication tag.
        data: HeaplessVec<u8, MAX_FRAGMENT_DATA>,
    },
    /// A data message with delivery options, or a fragment of one. Nodes built before this
    /// existed ignore it.
    Data {
        /// Combination of the `OPTION_` constants. Packets with unknown options are ignored.
        options: u8,
        /// Index of this fragment in the upper 4 bits, total number of fragments minus one in
        /// the lower 4. This keeps the packet as small as [`Fragment`](Self::Fragment).
        part: u8,
        /// Fragment payload.
        data: HeaplessVec<u8, MAX_FRAGMENT_DATA>,
    },
}

impl EnvelopeContent {
    /// The message has [`Priority::High`].
    pub const OPTION_HIGH_PRIORITY: u8 = 1;
    /// The sender wants an [`Ack`](Self::Ack) once the complete message is accepted.
    pub const OPTION_RELIABLE: u8 = 2;

    /// Add delivery options to a data message or a fragment of one.
    pub(crate) fn with_options(self, options: u8) -> Self {
        match self {
            Self::Complete {
                kind: MessageKind::Data,
                payload,
            } if options != 0 => Self::Data {
                options,
                part: 0,
                data: payload,
            },
            // The fragmenter creates between 2 and 16 fragments
            Self::Fragment { index, total, data } if options != 0 => Self::Data {
                options,
                part: index << 4 | (total - 1),
                data,
            },
            other => other,
        }
    }
}

impl Envelope {
    /// Current protocol version.
    pub const VERSION: u8 = 1;

    /// Create a new envelope for a complete message.
    pub fn complete(
        source: PeerAddress,
        message_id: MessageId,
        kind: MessageKind,
        payload: &[u8],
    ) -> Option<Self> {
        let mut p = HeaplessVec::new();
        p.extend_from_slice(payload).ok()?;
        Some(Self {
            version: Self::VERSION,
            source,
            message_id,
            content: EnvelopeContent::Complete { kind, payload: p },
        })
    }

    /// Create a fragment envelope.
    pub fn fragment(
        source: PeerAddress,
        message_id: MessageId,
        index: u8,
        total: u8,
        data: &[u8],
    ) -> Option<Self> {
        let mut d = HeaplessVec::new();
        d.extend_from_slice(data).ok()?;
        Some(Self {
            version: Self::VERSION,
            source,
            message_id,
            content: EnvelopeContent::Fragment {
                index,
                total,
                data: d,
            },
        })
    }

    /// Create an acknowledgment envelope.
    pub fn ack(source: PeerAddress, message_id: MessageId, acked_id: MessageId) -> Self {
        Self {
            version: Self::VERSION,
            source,
            message_id,
            content: EnvelopeContent::Ack { acked_id },
        }
    }

    /// Serialize this envelope to bytes.
    pub fn to_bytes(&self) -> Option<HeaplessVec<u8, 250>> {
        let bytes = postcard::to_allocvec(self).ok()?;
        let mut result = HeaplessVec::new();
        result.extend_from_slice(&bytes).ok()?;
        Some(result)
    }

    /// Deserialize an envelope from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_roundtrip() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let envelope = Envelope::complete(addr, 42, MessageKind::Data, b"hello").unwrap();

        let bytes = envelope.to_bytes().unwrap();
        let decoded = Envelope::from_bytes(&bytes).unwrap();

        assert_eq!(envelope, decoded);
    }

    #[test]
    fn system_message_serialization() {
        let msg = SystemMessage::Heartbeat {
            sequence: 123,
            timestamp: Some(1234567890),
        };
        let mesh_msg = MeshMessage::system(1, &msg).unwrap();
        let decoded = mesh_msg.as_system_message().unwrap();

        assert_eq!(msg, decoded);
    }
}
