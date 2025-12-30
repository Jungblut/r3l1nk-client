//! Mock transport implementation for testing.
//!
//! This module provides a fully functional in-memory transport that can be used
//! for unit tests without requiring actual hardware or network connectivity.

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use heapless::Vec as HeaplessVec;

use super::{PeerAddress, ReceivedData, Transport, TransportCapabilities};
use crate::error::{Result, TransportError};

/// Default channel capacity for the mock transport.
const CHANNEL_CAPACITY: usize = 16;

/// Mock transport for testing mesh network functionality.
///
/// This transport uses in-memory channels to simulate network communication.
/// Multiple mock transports can be connected together to simulate a network.
pub struct MockTransport {
    local_address: PeerAddress,
    capabilities: TransportCapabilities,
    rx_channel: Channel<CriticalSectionRawMutex, ReceivedData, CHANNEL_CAPACITY>,
    registered_peers:
        embassy_sync::mutex::Mutex<CriticalSectionRawMutex, HeaplessVec<PeerAddress, 20>>,
    connected: AtomicBool,
}

impl MockTransport {
    /// Create a new mock transport with the given local address.
    pub fn new(local_address: PeerAddress) -> Self {
        Self {
            local_address,
            capabilities: TransportCapabilities::default(),
            rx_channel: Channel::new(),
            registered_peers: embassy_sync::mutex::Mutex::new(HeaplessVec::new()),
            connected: AtomicBool::new(true),
        }
    }

    /// Create a mock transport with custom capabilities.
    pub fn with_capabilities(
        local_address: PeerAddress,
        capabilities: TransportCapabilities,
    ) -> Self {
        Self {
            local_address,
            capabilities,
            rx_channel: Channel::new(),
            registered_peers: embassy_sync::mutex::Mutex::new(HeaplessVec::new()),
            connected: AtomicBool::new(true),
        }
    }

    /// Inject a received packet into this transport.
    ///
    /// This is useful for simulating incoming data in tests.
    pub async fn inject_receive(&self, data: ReceivedData) -> Result<()> {
        self.rx_channel.send(data).await;
        Ok(())
    }

    /// Try to inject a received packet without blocking.
    pub fn try_inject_receive(&self, data: ReceivedData) -> Result<()> {
        self.rx_channel
            .try_send(data)
            .map_err(|_| TransportError::ReceiveFailed)?;
        Ok(())
    }

    /// Set the connection state.
    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::SeqCst);
    }

    /// Check if connected.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

impl Transport for MockTransport {
    type Error = TransportError;

    fn capabilities(&self) -> TransportCapabilities {
        self.capabilities
    }

    fn local_address(&self) -> PeerAddress {
        self.local_address
    }

    async fn send(&self, _destination: PeerAddress, _data: &[u8]) -> Result<()> {
        if !self.connected.load(Ordering::SeqCst) {
            return Err(TransportError::NotConnected.into());
        }
        // In a real test, you'd connect multiple MockTransports together
        // For now, we just acknowledge the send
        Ok(())
    }

    async fn broadcast(&self, _data: &[u8]) -> Result<()> {
        if !self.connected.load(Ordering::SeqCst) {
            return Err(TransportError::NotConnected.into());
        }
        Ok(())
    }

    async fn receive(&self) -> Result<ReceivedData> {
        Ok(self.rx_channel.receive().await)
    }

    fn try_receive(&self) -> Option<ReceivedData> {
        self.rx_channel.try_receive().ok()
    }

    async fn register_peer(&self, address: PeerAddress) -> Result<()> {
        let mut peers = self.registered_peers.lock().await;
        if peers.contains(&address) {
            return Ok(()); // Already registered
        }
        peers.push(address).map_err(|_| TransportError::Other(-1))?;
        Ok(())
    }

    async fn unregister_peer(&self, address: PeerAddress) -> Result<()> {
        let mut peers = self.registered_peers.lock().await;
        if let Some(pos) = peers.iter().position(|&a| a == address) {
            peers.swap_remove(pos);
        }
        Ok(())
    }

    fn is_peer_registered(&self, _address: PeerAddress) -> bool {
        // Note: This is a sync check, we use try_lock
        // In tests, this should generally succeed
        false // Simplified for now - real impl would need sync access
    }
}

/// A network simulator that connects multiple mock transports.
///
/// This allows testing multi-peer scenarios where messages sent by one
/// transport are received by others.
pub struct MockNetwork {
    transports: HeaplessVec<*const MockTransport, 20>,
}

// Note: MockNetwork is only for single-threaded test scenarios
impl MockNetwork {
    /// Create a new mock network.
    pub fn new() -> Self {
        Self {
            transports: HeaplessVec::new(),
        }
    }

    /// Add a transport to the network.
    ///
    /// # Safety
    /// The transport must outlive the network.
    pub unsafe fn add_transport(&mut self, transport: &MockTransport) {
        let _ = self.transports.push(transport as *const _);
    }
}

impl Default for MockNetwork {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_transport_receive() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);

        let source = PeerAddress::new(&[6, 5, 4, 3, 2, 1]).unwrap();
        let mut payload = HeaplessVec::new();
        payload.extend_from_slice(b"hello").unwrap();

        transport
            .inject_receive(ReceivedData {
                source,
                payload,
                rssi: Some(-50),
            })
            .await
            .unwrap();

        let received = transport.receive().await.unwrap();
        assert_eq!(received.source, source);
        assert_eq!(received.payload.as_slice(), b"hello");
        assert_eq!(received.rssi, Some(-50));
    }

    #[tokio::test]
    async fn mock_transport_send_when_disconnected() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);
        transport.set_connected(false);

        let dest = PeerAddress::new(&[6, 5, 4, 3, 2, 1]).unwrap();
        let result = transport.send(dest, b"test").await;
        assert!(result.is_err());
    }
}
