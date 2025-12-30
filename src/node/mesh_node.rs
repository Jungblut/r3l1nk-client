//! Main mesh node implementation.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use heapless::Vec as HeaplessVec;

use super::config::MeshNodeConfig;
use crate::error::{Result, SerializationError};
use crate::message::{
    Envelope, EnvelopeContent, Fragmenter, MessageId, MessageKind, Reassembler, SystemMessage,
};
use crate::peer::{PeerInfo, PeerRegistry};
use crate::transport::{PeerAddress, ReceivedData, Transport, TransportCapabilities};

/// Channel capacity for received messages.
const RX_CHANNEL_CAPACITY: usize = 16;

/// A received message from the mesh network.
#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    /// Source address of the sender.
    pub source: PeerAddress,
    /// The message ID.
    pub id: MessageId,
    /// The message kind.
    pub kind: MessageKind,
    /// The message payload.
    pub payload: Vec<u8>,
    /// Signal strength (if available).
    pub rssi: Option<i8>,
}

/// High-level mesh network node.
///
/// The `MeshNode` provides a simple async API for mesh communication,
/// handling all the complexity of fragmentation, heartbeats, and peer tracking.
pub struct MeshNode<T: Transport> {
    transport: T,
    config: MeshNodeConfig,
    registry: PeerRegistry,
    fragmenter: Fragmenter,
    reassembler: embassy_sync::mutex::Mutex<CriticalSectionRawMutex, Reassembler>,
    message_id_counter: AtomicU32,
    running: AtomicBool,
    stop_signal: Signal<CriticalSectionRawMutex, ()>,
    rx_channel: Channel<CriticalSectionRawMutex, ReceivedMessage, RX_CHANNEL_CAPACITY>,
}

impl<T: Transport> MeshNode<T> {
    /// Create a new mesh node with the given transport and configuration.
    pub fn new(transport: T, config: MeshNodeConfig) -> Self {
        let capabilities = transport.capabilities();
        let fragmenter = Fragmenter::new(capabilities.mtu);
        let reassembler = Reassembler::new(config.reassembly_timeout_ms);

        Self {
            transport,
            config: config.clone(),
            registry: PeerRegistry::new(config.max_missed_heartbeats, config.max_peers),
            fragmenter,
            reassembler: embassy_sync::mutex::Mutex::new(reassembler),
            message_id_counter: AtomicU32::new(0),
            running: AtomicBool::new(false),
            stop_signal: Signal::new(),
            rx_channel: Channel::new(),
        }
    }

    /// Get the local address of this node.
    pub fn local_address(&self) -> PeerAddress {
        self.transport.local_address()
    }

    /// Get the transport capabilities.
    pub fn capabilities(&self) -> TransportCapabilities {
        self.transport.capabilities()
    }

    /// Get the peer registry.
    pub fn registry(&self) -> &PeerRegistry {
        &self.registry
    }

    /// Get the node configuration.
    pub fn config(&self) -> &MeshNodeConfig {
        &self.config
    }

    /// Generate a new unique message ID.
    pub fn next_message_id(&self) -> MessageId {
        self.message_id_counter.fetch_add(1, Ordering::SeqCst)
    }

    /// Broadcast data to all peers.
    ///
    /// Large messages are automatically fragmented.
    pub async fn broadcast(&self, data: &[u8]) -> Result<MessageId> {
        let message_id = self.next_message_id();
        let envelopes =
            self.fragmenter
                .fragment(self.local_address(), message_id, MessageKind::Data, data)?;

        for envelope in envelopes {
            let bytes = envelope
                .to_bytes()
                .ok_or(SerializationError::BufferTooSmall)?;
            self.transport.broadcast(&bytes).await?;
        }

        Ok(message_id)
    }

    /// Send data to a specific peer.
    ///
    /// Large messages are automatically fragmented.
    pub async fn send(&self, destination: PeerAddress, data: &[u8]) -> Result<MessageId> {
        // Ensure peer is registered
        if !self.transport.is_peer_registered(destination) {
            self.transport.register_peer(destination).await?;
        }

        let message_id = self.next_message_id();
        let envelopes =
            self.fragmenter
                .fragment(self.local_address(), message_id, MessageKind::Data, data)?;

        for envelope in envelopes {
            let bytes = envelope
                .to_bytes()
                .ok_or(SerializationError::BufferTooSmall)?;
            self.transport.send(destination, &bytes).await?;
        }

        Ok(message_id)
    }

    /// Receive the next message.
    ///
    /// This will wait until a complete message is available.
    /// Fragmented messages are automatically reassembled.
    pub async fn receive(&self) -> Result<ReceivedMessage> {
        Ok(self.rx_channel.receive().await)
    }

    /// Try to receive a message without blocking.
    pub fn try_receive(&self) -> Option<ReceivedMessage> {
        self.rx_channel.try_receive().ok()
    }

    /// Get all active peers.
    pub async fn active_peers(&self) -> HeaplessVec<PeerInfo, 32> {
        self.registry.active_peers().await
    }

    /// Get all known peers.
    pub async fn all_peers(&self) -> HeaplessVec<PeerInfo, 32> {
        self.registry.all_peers().await
    }

    /// Process a received transport packet.
    ///
    /// This handles deserialization, reassembly, and routing.
    pub async fn process_received(
        &self,
        received: ReceivedData,
        current_tick: u64,
    ) -> Result<Option<ReceivedMessage>> {
        let envelope = match Envelope::from_bytes(&received.payload) {
            Some(e) => e,
            None => {
                log::debug!("Failed to deserialize envelope");
                return Ok(None);
            }
        };

        // Update peer registry
        self.registry
            .upsert(envelope.source, current_tick, received.rssi)
            .await?;

        match envelope.content {
            EnvelopeContent::Complete { kind, payload } => {
                self.handle_complete_message(
                    envelope.source,
                    envelope.message_id,
                    kind,
                    &payload,
                    received.rssi,
                )
                .await
            }
            EnvelopeContent::Fragment { index, total, data } => {
                self.handle_fragment(
                    envelope.source,
                    envelope.message_id,
                    index,
                    total,
                    &data,
                    current_tick,
                    received.rssi,
                )
                .await
            }
            EnvelopeContent::Ack { acked_id } => {
                log::debug!("Received ACK for message {}", acked_id);
                Ok(None)
            }
        }
    }

    async fn handle_complete_message(
        &self,
        source: PeerAddress,
        message_id: MessageId,
        kind: MessageKind,
        payload: &[u8],
        rssi: Option<i8>,
    ) -> Result<Option<ReceivedMessage>> {
        // Handle system messages internally
        if kind == MessageKind::System {
            self.handle_system_message(source, message_id, payload)
                .await?;
            return Ok(None);
        }

        let msg = ReceivedMessage {
            source,
            id: message_id,
            kind,
            payload: payload.to_vec(),
            rssi,
        };

        // Try to send to channel, drop if full
        let _ = self.rx_channel.try_send(msg.clone());
        Ok(Some(msg))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_fragment(
        &self,
        source: PeerAddress,
        message_id: MessageId,
        index: u8,
        total: u8,
        data: &[u8],
        current_tick: u64,
        rssi: Option<i8>,
    ) -> Result<Option<ReceivedMessage>> {
        let mut reassembler = self.reassembler.lock().await;
        let complete =
            reassembler.process_fragment(source, message_id, index, total, data, current_tick)?;

        if let Some(payload) = complete {
            // Reassembly complete - determine message kind from first byte
            // For now, assume data messages (system messages are small enough to not fragment)
            let msg = ReceivedMessage {
                source,
                id: message_id,
                kind: MessageKind::Data,
                payload,
                rssi,
            };

            let _ = self.rx_channel.try_send(msg.clone());
            Ok(Some(msg))
        } else {
            Ok(None)
        }
    }

    async fn handle_system_message(
        &self,
        source: PeerAddress,
        _message_id: MessageId,
        payload: &[u8],
    ) -> Result<()> {
        let sys_msg: SystemMessage = match postcard::from_bytes(payload) {
            Ok(m) => m,
            Err(_) => {
                log::debug!("Failed to deserialize system message");
                return Ok(());
            }
        };

        match sys_msg {
            SystemMessage::Heartbeat {
                sequence,
                timestamp: _,
            } => {
                log::debug!("Received heartbeat {} from {:?}", sequence, source);

                // Respond with ack if configured
                if self.config.heartbeat.respond_to_heartbeats {
                    let ack = SystemMessage::HeartbeatAck { sequence };
                    let ack_payload = postcard::to_allocvec(&ack)
                        .map_err(|_| SerializationError::SerializeFailed)?;

                    let envelope = Envelope::complete(
                        self.local_address(),
                        self.next_message_id(),
                        MessageKind::System,
                        &ack_payload,
                    )
                    .ok_or(SerializationError::BufferTooSmall)?;

                    let bytes = envelope
                        .to_bytes()
                        .ok_or(SerializationError::BufferTooSmall)?;

                    // Make sure peer is registered before sending
                    if !self.transport.is_peer_registered(source) {
                        self.transport.register_peer(source).await?;
                    }
                    self.transport.send(source, &bytes).await?;
                }
            }
            SystemMessage::HeartbeatAck { sequence } => {
                log::debug!("Received heartbeat ack {} from {:?}", sequence, source);
                // TODO: Calculate RTT and update registry
            }
            SystemMessage::Discovery {
                name,
                capabilities: _,
            } => {
                log::debug!("Received discovery from {:?}: {:?}", source, name);
                let _ = self.registry.set_name(&source, &name).await;
            }
            SystemMessage::PeerRequest => {
                log::debug!("Received peer request from {:?}", source);
                // TODO: Send peer list
            }
            SystemMessage::PeerList { peers } => {
                log::debug!("Received peer list with {} peers", peers.len());
                // TODO: Process peer list
            }
        }

        Ok(())
    }

    /// Run the main receive loop.
    ///
    /// This should be spawned as a background task.
    pub async fn run_receive_loop(&self) {
        self.running.store(true, Ordering::SeqCst);
        let mut tick: u64 = 0;

        loop {
            if !self.running.load(Ordering::SeqCst) {
                break;
            }

            // Wait for next packet or stop signal
            let received =
                embassy_futures::select::select(self.transport.receive(), self.stop_signal.wait())
                    .await;

            match received {
                embassy_futures::select::Either::First(Ok(data)) => {
                    tick = tick.wrapping_add(1);
                    if let Err(e) = self.process_received(data, tick).await {
                        log::warn!("Error processing received data: {}", e);
                    }
                }
                embassy_futures::select::Either::First(Err(e)) => {
                    log::warn!("Transport receive error: {}", e);
                }
                embassy_futures::select::Either::Second(_) => {
                    // Stop signal received
                    break;
                }
            }
        }
    }

    /// Stop the mesh node.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        self.stop_signal.signal(());
    }

    /// Check if the node is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Send a discovery announcement.
    pub async fn announce(&self) -> Result<MessageId> {
        let mut name = HeaplessVec::new();
        if let Some(n) = self.config.name {
            let _ = name.extend_from_slice(n.as_bytes());
        }

        let msg = SystemMessage::Discovery {
            name,
            capabilities: 0, // TODO: Define capability flags
        };

        let payload =
            postcard::to_allocvec(&msg).map_err(|_| SerializationError::SerializeFailed)?;

        let message_id = self.next_message_id();
        let envelope = Envelope::complete(
            self.local_address(),
            message_id,
            MessageKind::System,
            &payload,
        )
        .ok_or(SerializationError::BufferTooSmall)?;

        let bytes = envelope
            .to_bytes()
            .ok_or(SerializationError::BufferTooSmall)?;
        self.transport.broadcast(&bytes).await?;

        Ok(message_id)
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;
    use crate::transport::mock::MockTransport;

    fn make_node() -> MeshNode<MockTransport> {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);
        MeshNode::new(transport, MeshNodeConfig::default())
    }

    #[tokio::test]
    async fn node_message_id_increments() {
        let node = make_node();
        assert_eq!(node.next_message_id(), 0);
        assert_eq!(node.next_message_id(), 1);
        assert_eq!(node.next_message_id(), 2);
    }

    #[tokio::test]
    async fn node_broadcast() {
        let node = make_node();
        let msg_id = node.broadcast(b"hello").await.unwrap();
        assert_eq!(msg_id, 0);
    }

    #[tokio::test]
    async fn node_process_complete_message() {
        let node = make_node();
        let source = PeerAddress::new(&[6, 5, 4, 3, 2, 1]).unwrap();

        let envelope = Envelope::complete(source, 42, MessageKind::Data, b"test").unwrap();
        let bytes = envelope.to_bytes().unwrap();

        let mut payload = HeaplessVec::new();
        payload.extend_from_slice(&bytes).unwrap();

        let received = ReceivedData {
            source,
            payload,
            rssi: Some(-60),
        };

        let msg = node.process_received(received, 1).await.unwrap();
        assert!(msg.is_some());

        let msg = msg.unwrap();
        assert_eq!(msg.source, source);
        assert_eq!(msg.id, 42);
        assert_eq!(msg.payload, b"test");

        // Peer should be in registry
        let peer = node.registry().get(&source).await;
        assert!(peer.is_some());
    }

    #[tokio::test]
    async fn node_announce() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);
        let config = MeshNodeConfig::with_name("test-robot");
        let node = MeshNode::new(transport, config);

        let msg_id = node.announce().await.unwrap();
        assert_eq!(msg_id, 0);
    }
}
