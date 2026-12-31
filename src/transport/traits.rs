//! Core transport traits for network abstraction.

use core::future::Future;

use heapless::Vec as HeaplessVec;
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Maximum address length in bytes (6 bytes for MAC, expandable for other protocols).
pub const MAX_ADDRESS_LEN: usize = 16;

/// A peer address that can represent different addressing schemes.
///
/// This is protocol-agnostic - it could be a MAC address for ESP-NOW,
/// an IP:port for gRPC, or a BLE device ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawPeerAddress")]
pub struct PeerAddress {
    /// Raw address bytes.
    bytes: [u8; MAX_ADDRESS_LEN],
    /// Actual length of the address.
    len: u8,
}

/// Unvalidated wire form of [`PeerAddress`]; the length comes from the network.
#[derive(Deserialize)]
struct RawPeerAddress {
    bytes: [u8; MAX_ADDRESS_LEN],
    len: u8,
}

impl TryFrom<RawPeerAddress> for PeerAddress {
    type Error = &'static str;

    fn try_from(raw: RawPeerAddress) -> core::result::Result<Self, Self::Error> {
        // Going through `new` also zeroes the padding, which equality relies on.
        raw.bytes
            .get(..raw.len as usize)
            .and_then(PeerAddress::new)
            .ok_or("peer address length out of range")
    }
}

impl PeerAddress {
    /// Create a new peer address from bytes.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_ADDRESS_LEN {
            return None;
        }
        let mut addr = Self {
            bytes: [0u8; MAX_ADDRESS_LEN],
            len: bytes.len() as u8,
        };
        addr.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(addr)
    }

    /// Create a broadcast address (all 0xFF).
    pub fn broadcast() -> Self {
        let mut bytes = [0u8; MAX_ADDRESS_LEN];
        bytes[..6].fill(0xFF); // Standard broadcast for most protocols
        Self { bytes, len: 6 }
    }

    /// Get the address bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Check if this is a broadcast address.
    pub fn is_broadcast(&self) -> bool {
        self.len > 0 && self.as_bytes().iter().all(|&b| b == 0xFF)
    }
}

impl Default for PeerAddress {
    fn default() -> Self {
        Self {
            bytes: [0u8; MAX_ADDRESS_LEN],
            len: 0,
        }
    }
}

/// Received data from the transport layer.
#[derive(Debug, Clone)]
pub struct ReceivedData<const N: usize = 250> {
    /// The source address of the sender.
    pub source: PeerAddress,
    /// The raw payload data.
    pub payload: HeaplessVec<u8, N>,
    /// Received signal strength indicator (if available).
    pub rssi: Option<i8>,
}

/// Transport capabilities describing protocol-specific limits.
#[derive(Debug, Clone, Copy)]
pub struct TransportCapabilities {
    /// Maximum transmission unit - max bytes per packet.
    pub mtu: usize,
    /// Maximum number of peers that can be tracked.
    pub max_peers: usize,
    /// Whether the transport supports broadcast.
    pub supports_broadcast: bool,
    /// Whether the transport provides delivery confirmation.
    pub supports_ack: bool,
}

impl Default for TransportCapabilities {
    fn default() -> Self {
        Self {
            mtu: 250, // ESP-NOW default
            max_peers: 20,
            supports_broadcast: true,
            supports_ack: true,
        }
    }
}

/// The core transport trait that all network backends must implement.
///
/// This trait is async and designed for Embassy.
/// Implementations should handle protocol-specific details internally.
pub trait Transport: Send + Sync {
    /// The error type for this transport.
    type Error: Into<crate::error::Error> + Send;

    /// Get the capabilities of this transport.
    fn capabilities(&self) -> TransportCapabilities;

    /// Get the local address of this node.
    fn local_address(&self) -> PeerAddress;

    /// Send data to a specific peer.
    ///
    /// `data` never exceeds the MTU; fragmentation happens above the transport.
    fn send(
        &self,
        destination: PeerAddress,
        data: &[u8],
    ) -> impl Future<Output = Result<()>> + Send;

    /// Broadcast data to all peers.
    ///
    /// Note: Broadcasts typically don't receive acknowledgments.
    fn broadcast(&self, data: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Receive the next available data packet.
    ///
    /// This will wait until data is available.
    fn receive(&self) -> impl Future<Output = Result<ReceivedData>> + Send;

    /// Try to receive data without blocking.
    ///
    /// Returns `None` if no data is immediately available.
    fn try_receive(&self) -> Option<ReceivedData>;

    /// Register a peer address for direct communication.
    ///
    /// Some protocols (like ESP-NOW) require peer registration before sending.
    fn register_peer(&self, address: PeerAddress) -> impl Future<Output = Result<()>> + Send;

    /// Unregister a peer address.
    fn unregister_peer(&self, address: PeerAddress) -> impl Future<Output = Result<()>> + Send;

    /// Check if a peer is registered.
    fn is_peer_registered(&self, address: PeerAddress) -> bool;
}

/// Extension trait for transports that support connection state.
pub trait ConnectedTransport: Transport {
    /// Check if the transport is currently connected/ready.
    fn is_connected(&self) -> bool;

    /// Wait for the transport to become connected.
    fn wait_connected(&self) -> impl Future<Output = Result<()>> + Send;
}

/// Factory trait for creating transport instances.
///
/// This allows dependency injection and easier testing.
pub trait TransportFactory {
    /// The transport type this factory creates.
    type Transport: Transport;

    /// Configuration type for this transport.
    type Config;

    /// Create a new transport instance.
    fn create(config: Self::Config) -> Result<Self::Transport>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_address_new() {
        let addr = PeerAddress::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]).unwrap();
        assert_eq!(addr.as_bytes(), &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    }

    #[test]
    fn peer_address_broadcast() {
        let addr = PeerAddress::broadcast();
        assert!(addr.is_broadcast());
    }

    #[test]
    fn peer_address_too_long() {
        let long_addr = [0u8; MAX_ADDRESS_LEN + 1];
        assert!(PeerAddress::new(&long_addr).is_none());
    }
}
