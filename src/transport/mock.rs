//! Mock transport implementation for testing.
//!
//! [`MockNetwork`] connects any number of [`MockTransport`]s in memory, and can lose
//! or delay packets. A transport created with [`MockTransport::new`] is on
//! its own: what it sends goes nowhere, and packets are injected by the test.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;

use super::{PeerAddress, ReceivedData, Transport, TransportCapabilities};
use crate::error::{Result, TransportError};

/// Packets a mock transport can buffer; more are lost, as on a real radio.
const CHANNEL_CAPACITY: usize = 64;

/// Signal strength reported for packets delivered by [`MockNetwork`].
pub const MOCK_RSSI: i8 = -50;

type Shared<T> = Mutex<CriticalSectionRawMutex, RefCell<T>>;

/// The receiving side of a transport, shared with the network.
struct Endpoint {
    address: PeerAddress,
    rx_channel: Channel<CriticalSectionRawMutex, ReceivedData, CHANNEL_CAPACITY>,
    connected: AtomicBool,
}

/// Mock transport for testing peer-to-peer communication.
///
/// Like ESP-NOW, it requires peers to be registered before sending to them.
pub struct MockTransport {
    endpoint: Arc<Endpoint>,
    network: Option<MockNetwork>,
    capabilities: TransportCapabilities,
    registered_peers: Shared<Vec<PeerAddress>>,
}

impl MockTransport {
    /// Create a new mock transport with the given local address.
    pub fn new(local_address: PeerAddress) -> Self {
        Self::with_capabilities(local_address, TransportCapabilities::default())
    }

    /// Create a mock transport with custom capabilities.
    pub fn with_capabilities(
        local_address: PeerAddress,
        capabilities: TransportCapabilities,
    ) -> Self {
        Self {
            endpoint: Arc::new(Endpoint {
                address: local_address,
                rx_channel: Channel::new(),
                connected: AtomicBool::new(true),
            }),
            network: None,
            capabilities,
            registered_peers: Mutex::new(RefCell::new(Vec::new())),
        }
    }

    /// Inject a received packet into this transport.
    ///
    /// This is useful for simulating incoming data in tests.
    pub async fn inject_receive(&self, data: ReceivedData) -> Result<()> {
        self.endpoint.rx_channel.send(data).await;
        Ok(())
    }

    /// Try to inject a received packet without blocking.
    pub fn try_inject_receive(&self, data: ReceivedData) -> Result<()> {
        self.endpoint
            .rx_channel
            .try_send(data)
            .map_err(|_| TransportError::ReceiveFailed)?;
        Ok(())
    }

    /// Set the connection state. A disconnected transport neither sends nor receives.
    pub fn set_connected(&self, connected: bool) {
        self.endpoint.connected.store(connected, Ordering::SeqCst);
    }

    /// Check if connected.
    pub fn is_connected(&self) -> bool {
        self.endpoint.connected.load(Ordering::SeqCst)
    }

    /// Checks shared by unicast and broadcast.
    fn check_send(&self, data: &[u8]) -> Result<()> {
        if !self.is_connected() {
            return Err(TransportError::NotConnected.into());
        }
        if data.len() > self.capabilities.mtu {
            return Err(TransportError::SendFailed.into());
        }
        Ok(())
    }
}

impl Transport for MockTransport {
    type Error = TransportError;

    fn capabilities(&self) -> TransportCapabilities {
        self.capabilities
    }

    fn local_address(&self) -> PeerAddress {
        self.endpoint.address
    }

    async fn send(&self, destination: PeerAddress, data: &[u8]) -> Result<()> {
        self.check_send(data)?;
        if !self.is_peer_registered(destination) {
            return Err(TransportError::InvalidAddress.into());
        }
        match &self.network {
            Some(network) => network.transmit(self.endpoint.address, Some(destination), data),
            None => Ok(()),
        }
    }

    async fn broadcast(&self, data: &[u8]) -> Result<()> {
        self.check_send(data)?;
        match &self.network {
            Some(network) => network.transmit(self.endpoint.address, None, data),
            None => Ok(()),
        }
    }

    async fn receive(&self) -> Result<ReceivedData> {
        Ok(self.endpoint.rx_channel.receive().await)
    }

    fn try_receive(&self) -> Option<ReceivedData> {
        self.endpoint.rx_channel.try_receive().ok()
    }

    async fn register_peer(&self, address: PeerAddress) -> Result<()> {
        self.registered_peers.lock(|peers| {
            let mut peers = peers.borrow_mut();
            if peers.contains(&address) {
                return Ok(());
            }
            if peers.len() >= self.capabilities.max_peers {
                return Err(TransportError::Other(-1).into());
            }
            peers.push(address);
            Ok(())
        })
    }

    async fn unregister_peer(&self, address: PeerAddress) -> Result<()> {
        self.registered_peers
            .lock(|peers| peers.borrow_mut().retain(|a| *a != address));
        Ok(())
    }

    fn is_peer_registered(&self, address: PeerAddress) -> bool {
        self.registered_peers
            .lock(|peers| peers.borrow().contains(&address))
    }
}

/// A packet on its way to one receiver. A broadcast is one packet per receiver.
#[derive(Debug, Clone)]
pub struct MockPacket {
    /// Sender of the packet.
    pub from: PeerAddress,
    /// Receiver of the packet.
    pub to: PeerAddress,
    /// Raw packet contents.
    pub data: Vec<u8>,
}

/// What the network does with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Deliver immediately.
    Deliver,
    /// Lose the packet. The sender is not told.
    Drop,
    /// Hold back until [`MockNetwork::release_delayed`], so later packets overtake it.
    Delay,
}

type Filter = Box<dyn FnMut(&MockPacket) -> Fate + Send>;

#[derive(Default)]
struct NetworkState {
    endpoints: Vec<Arc<Endpoint>>,
    filter: Option<Filter>,
    delayed: Vec<MockPacket>,
}

impl NetworkState {
    fn deliver(&self, packet: MockPacket) {
        let endpoint = self.endpoints.iter().find(|e| e.address == packet.to);
        if let Some(endpoint) = endpoint
            && endpoint.connected.load(Ordering::SeqCst)
        {
            let _ = endpoint.rx_channel.try_send(ReceivedData {
                source: packet.from,
                payload: packet.data,
                rssi: Some(MOCK_RSSI),
            });
        }
    }
}

/// An in-memory network where every transport is in direct range of all others.
///
/// Clones refer to the same network.
#[derive(Clone)]
pub struct MockNetwork {
    state: Arc<Shared<NetworkState>>,
}

impl Default for MockNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl MockNetwork {
    /// Create a new, lossless network.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(RefCell::new(NetworkState::default()))),
        }
    }

    /// Create a transport connected to this network.
    ///
    /// Joining with an address already in use replaces the old transport, like a
    /// robot that rebooted.
    pub fn join(&self, address: PeerAddress) -> MockTransport {
        self.join_with_capabilities(address, TransportCapabilities::default())
    }

    /// Like [`join`](Self::join), with custom capabilities.
    pub fn join_with_capabilities(
        &self,
        address: PeerAddress,
        capabilities: TransportCapabilities,
    ) -> MockTransport {
        let mut transport = MockTransport::with_capabilities(address, capabilities);
        transport.network = Some(self.clone());
        self.state.lock(|state| {
            let endpoints = &mut state.borrow_mut().endpoints;
            endpoints.retain(|e| e.address != address);
            endpoints.push(transport.endpoint.clone());
        });
        transport
    }

    /// Take the transport with this address out of range. Sending to it fails from now on.
    pub fn leave(&self, address: PeerAddress) {
        self.state.lock(|state| {
            state
                .borrow_mut()
                .endpoints
                .retain(|e| e.address != address)
        });
    }

    /// Decide the fate of every packet from now on. The filter must not use the network.
    pub fn set_filter(&self, filter: impl FnMut(&MockPacket) -> Fate + Send + 'static) {
        self.state
            .lock(|state| state.borrow_mut().filter = Some(Box::new(filter)));
    }

    /// Deliver all packets again.
    pub fn clear_filter(&self) {
        self.state.lock(|state| state.borrow_mut().filter = None);
    }

    /// Deliver all packets held back by [`Fate::Delay`], in the order they were sent.
    pub fn release_delayed(&self) {
        self.state.lock(|state| {
            let delayed = core::mem::take(&mut state.borrow_mut().delayed);
            for packet in delayed {
                state.borrow().deliver(packet);
            }
        });
    }

    fn transmit(&self, from: PeerAddress, to: Option<PeerAddress>, data: &[u8]) -> Result<()> {
        self.state.lock(|state| {
            let state = &mut *state.borrow_mut();
            let receivers: Vec<PeerAddress> = state
                .endpoints
                .iter()
                .map(|e| e.address)
                .filter(|a| *a != from && to.is_none_or(|to| *a == to))
                .collect();
            if to.is_some() && receivers.is_empty() {
                return Err(TransportError::SendFailed.into());
            }
            for to in receivers {
                let packet = MockPacket {
                    from,
                    to,
                    data: data.to_vec(),
                };
                match state.filter.as_mut().map_or(Fate::Deliver, |f| f(&packet)) {
                    Fate::Deliver => state.deliver(packet),
                    Fate::Drop => {}
                    Fate::Delay => state.delayed.push(packet),
                }
            }
            Ok(())
        })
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
        let payload = b"hello".to_vec();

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
