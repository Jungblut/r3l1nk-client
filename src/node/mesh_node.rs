//! Main mesh node implementation.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer, with_timeout};
use heapless::Vec as HeaplessVec;

use super::config::MeshNodeConfig;
use super::inbox::Inbox;
use super::reliable::{Accepted, MAX_SEND_TIME, Unconfirmed};
use super::shared::Shared;
use crate::error::{Error, FragmentationError, Result, SecurityError, SerializationError};
use crate::message::{
    Channel, Envelope, EnvelopeContent, Fragmenter, Message, MessageId, MessageKind, Priority,
    Reassembler, Received, SendOptions, SystemMessage, decode,
};
use crate::peer::{EventQueue, PeerEvent, PeerInfo, PeerRegistry};
use crate::security::{Output, Security, SecurityConfig};
use crate::transport::{PeerAddress, ReceivedData, Transport, TransportCapabilities};

/// Pause after a transport receive error, so a broken transport can't starve other tasks.
const RECEIVE_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// How often to retransmit handshake packets.
const SECURITY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Bytes added to every packet by encryption.
const SECURITY_OVERHEAD: usize = 28;

/// The `OPTION_` constants for these options.
fn option_bits(options: SendOptions) -> u8 {
    let priority = match options.priority {
        Priority::Normal => 0,
        Priority::High => EnvelopeContent::OPTION_HIGH_PRIORITY,
    };
    let channel = match options.channel {
        0 => 0,
        _ => EnvelopeContent::OPTION_CHANNEL,
    };
    priority | channel
}

fn encode<M: Message>(message: &M) -> Result<Vec<u8>> {
    postcard::to_allocvec(message).map_err(|_| SerializationError::SerializeFailed.into())
}

/// Clears the running flag even if the `run` future is dropped.
struct RunningGuard<'a>(&'a AtomicBool);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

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
    /// How urgent the sender considers the message.
    pub priority: Priority,
    /// What kind of message it is. 0 unless the sender has set it.
    pub channel: Channel,
    /// Signal strength of the last packet of the message in dBm, if the transport can measure
    /// it. See [`PeerInfo::rssi`].
    pub rssi: Option<i8>,
}

impl ReceivedMessage {
    /// Decode a message that was sent with [`MeshNode::send_typed`] or its siblings.
    ///
    /// Fails with [`SerializationError::WrongChannel`] if it is of another type.
    pub fn decode<M: Message>(&self) -> Result<M> {
        if self.channel != M::CHANNEL {
            return Err(SerializationError::WrongChannel.into());
        }
        decode(&self.payload)
    }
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
    heartbeat_sequence: AtomicU32,
    /// Sequence and send time (ms) of our latest heartbeat, for RTT.
    last_heartbeat: embassy_sync::mutex::Mutex<CriticalSectionRawMutex, Option<(u32, u64)>>,
    /// Without this, everyone in range is trusted.
    security: Option<embassy_sync::mutex::Mutex<CriticalSectionRawMutex, Security>>,
    running: AtomicBool,
    stop_signal: Signal<CriticalSectionRawMutex, ()>,
    inbox: Shared<Inbox>,
    unconfirmed: Unconfirmed,
    accepted: Shared<Accepted>,
    events: Shared<EventQueue>,
}

impl<T: Transport> MeshNode<T> {
    /// Create a node that authenticates its peers and encrypts everything it sends.
    ///
    /// Messages are only exchanged with peers that have a valid certificate; see
    /// [`security`](crate::security). A broadcast is encrypted and sent to each
    /// authenticated peer separately. Handshakes run in the background, so
    /// [`run`](Self::run) must be running.
    pub fn new(transport: T, config: MeshNodeConfig, security: SecurityConfig) -> Result<Self> {
        let mtu = transport.capabilities().mtu;
        let mut node = Self::new_insecure(transport, config);
        if node.config.initial_message_id == 0 {
            let mut id = [0; 4];
            (security.fill_random)(&mut id);
            node.message_id_counter = AtomicU32::new(u32::from_le_bytes(id));
        }
        let stale_ms = node
            .config
            .heartbeat
            .interval_ms
            .saturating_mul(node.config.max_missed_heartbeats.max(1) as u64);
        node.security = Some(embassy_sync::mutex::Mutex::new(Security::new(
            security,
            node.local_address(),
            mtu,
            node.registry.max_size(),
            stale_ms,
        )?));
        node.fragmenter = Fragmenter::new(mtu - SECURITY_OVERHEAD);
        Ok(node)
    }

    /// Create a node without authentication or encryption.
    ///
    /// Anyone in range can read, forge and replay its messages. Outside of tests, use
    /// [`new`](Self::new).
    pub fn new_insecure(transport: T, config: MeshNodeConfig) -> Self {
        let capabilities = transport.capabilities();
        let fragmenter = Fragmenter::new(capabilities.mtu);
        let reassembler = Reassembler::new(config.reassembly_timeout_ms);

        Self {
            transport,
            config: config.clone(),
            registry: PeerRegistry::new(
                config.max_missed_heartbeats,
                config.max_peers.min(capabilities.max_peers),
            ),
            fragmenter,
            reassembler: embassy_sync::mutex::Mutex::new(reassembler),
            message_id_counter: AtomicU32::new(config.initial_message_id),
            heartbeat_sequence: AtomicU32::new(0),
            last_heartbeat: embassy_sync::mutex::Mutex::new(None),
            security: None,
            running: AtomicBool::new(false),
            stop_signal: Signal::new(),
            inbox: Shared::new(Inbox::new(config.max_message_age_ms)),
            unconfirmed: Unconfirmed::new(),
            accepted: Shared::new(Accepted::default()),
            events: Shared::new(EventQueue::default()),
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

    /// Get the underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Largest payload accepted by [`send`](Self::send) and [`broadcast`](Self::broadcast).
    /// Messages on a channel other than 0, including all typed ones, can have one byte less.
    pub fn max_message_size(&self) -> usize {
        self.fragmenter.max_message_size()
    }

    /// Number of received messages dropped because [`receive`](Self::receive) was
    /// not called often enough: displaced by newer ones, or older than
    /// [`max_message_age_ms`](MeshNodeConfig::max_message_age_ms).
    pub fn dropped_messages(&self) -> u32 {
        self.inbox.with(|inbox| inbox.dropped())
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

    /// Whether messages can be exchanged with a peer securely.
    ///
    /// Always false for nodes created without security.
    pub async fn is_authenticated(&self, peer: &PeerAddress) -> bool {
        match &self.security {
            Some(security) => security.lock().await.is_authenticated(peer),
            None => false,
        }
    }

    /// Replace the list of revoked certificates (serial numbers as big-endian bytes).
    ///
    /// Sessions with peers that are now revoked end immediately.
    pub async fn set_revoked_serials(&self, serials: Vec<Vec<u8>>) {
        if let Some(security) = &self.security {
            let output = security.lock().await.set_revoked(serials);
            self.apply(output).await;
        }
    }

    /// Broadcast data to all peers.
    ///
    /// Large messages are automatically fragmented. With security enabled, this
    /// reaches the peers that are authenticated at this time.
    pub async fn broadcast(&self, data: &[u8]) -> Result<MessageId> {
        self.send_data(None, data, SendOptions::new()).await
    }

    /// Like [`broadcast`](Self::broadcast), with options.
    pub async fn broadcast_with(&self, data: &[u8], options: SendOptions) -> Result<MessageId> {
        self.send_data(None, data, options).await
    }

    /// Like [`broadcast`](Self::broadcast), for a [`Message`].
    pub async fn broadcast_typed<M: Message>(&self, message: &M) -> Result<MessageId> {
        self.broadcast_with(&encode(message)?, SendOptions::of::<M>())
            .await
    }

    /// Send data to a specific peer.
    ///
    /// Large messages are automatically fragmented. With security enabled, this fails with
    /// [`SecurityError::NotAuthenticated`] until the handshake with the peer has finished.
    /// The first call starts it, if hearing from the peer hasn't already.
    pub async fn send(&self, destination: PeerAddress, data: &[u8]) -> Result<MessageId> {
        self.send_with(destination, data, SendOptions::new()).await
    }

    /// Like [`send`](Self::send), with options.
    pub async fn send_with(
        &self,
        destination: PeerAddress,
        data: &[u8],
        options: SendOptions,
    ) -> Result<MessageId> {
        self.require_session(destination).await?;
        self.send_data(Some(destination), data, options).await
    }

    /// Like [`send`](Self::send), for a [`Message`].
    pub async fn send_typed<M: Message>(
        &self,
        destination: PeerAddress,
        message: &M,
    ) -> Result<MessageId> {
        self.send_with(destination, &encode(message)?, SendOptions::of::<M>())
            .await
    }

    /// Send data to a specific peer, and wait until it confirms that it has the message.
    ///
    /// Lost packets are sent again as configured in [`MeshNodeConfig::reliable`]. On success,
    /// the message is waiting for the peer's application, or was read by it already, and it
    /// is delivered only once. While the peer's receive queue is full of reliable messages,
    /// it doesn't accept more.
    ///
    /// Fails with [`Error::Timeout`] if there is no confirmation; the message may have arrived
    /// nevertheless. Like [`send`](Self::send), this fails at once if the peer is not
    /// authenticated. Messages sent at the same time can arrive in any order.
    ///
    /// Nodes without security need a random [`MeshNodeConfig::initial_message_id`]. Otherwise,
    /// peers can mistake messages sent soon after a reboot for repetitions of older ones.
    ///
    /// [`run`](Self::run) must be running, to receive the confirmation.
    pub async fn send_reliable(&self, destination: PeerAddress, data: &[u8]) -> Result<MessageId> {
        self.send_reliable_with(destination, data, SendOptions::new())
            .await
    }

    /// Like [`send_reliable`](Self::send_reliable), for a [`Message`].
    pub async fn send_reliable_typed<M: Message>(
        &self,
        destination: PeerAddress,
        message: &M,
    ) -> Result<MessageId> {
        self.send_reliable_with(destination, &encode(message)?, SendOptions::of::<M>())
            .await
    }

    /// Like [`send_reliable`](Self::send_reliable), with options.
    pub async fn send_reliable_with(
        &self,
        destination: PeerAddress,
        data: &[u8],
        options: SendOptions,
    ) -> Result<MessageId> {
        self.require_session(destination).await?;
        let message_id = match self.next_message_id() {
            0 => self.next_message_id(), // Handshakes acknowledge ID 0
            id => id,
        };
        let packets = self.packets(message_id, data, options, EnvelopeContent::OPTION_RELIABLE)?;

        let waiting = self.unconfirmed.add(destination, message_id);
        let give_up_at = Instant::now() + MAX_SEND_TIME;
        for attempt in 0..self.config.reliable.max_attempts.max(1) {
            // The peer keeps the fragments it has, so every attempt fills gaps. Each starts at
            // another fragment: if losses follow a pattern, they must not always hit the same.
            let start = attempt as usize % packets.len();
            for packet in packets[start..].iter().chain(&packets[..start]) {
                if waiting.is_confirmed() {
                    break; // The confirmation of the last attempt was late
                }
                match self
                    .transmit(Some(destination), message_id, packet.clone())
                    .await
                {
                    // Out of range or busy, which may change
                    Err(Error::Transport(e)) => log::debug!("Failed to send, will retry: {}", e),
                    result => result?,
                }
            }
            let timeout = self.config.reliable.timeout(attempt);
            let remaining = give_up_at.saturating_duration_since(Instant::now());
            if with_timeout(timeout.min(remaining), waiting.confirmed())
                .await
                .is_ok()
            {
                return Ok(message_id);
            }
            if timeout >= remaining {
                break;
            }
        }
        Err(Error::Timeout)
    }

    /// Fail if there is no session with a peer yet, but request one.
    async fn require_session(&self, peer: PeerAddress) -> Result<()> {
        if let Some(security) = &self.security {
            let output = {
                let mut security = security.lock().await;
                (!security.is_authenticated(&peer))
                    .then(|| security.connect(peer, Instant::now().as_millis()))
            };
            if let Some(output) = output {
                self.apply(output).await;
                return Err(SecurityError::NotAuthenticated.into());
            }
        }
        Ok(())
    }

    /// Split a message into packets.
    fn packets(
        &self,
        id: MessageId,
        data: &[u8],
        options: SendOptions,
        more_bits: u8,
    ) -> Result<Vec<EnvelopeContent>> {
        let bits = option_bits(options) | more_bits;
        let with_channel;
        let data = if options.channel == 0 {
            data
        } else {
            with_channel = [&[options.channel], data].concat();
            &with_channel
        };
        let envelopes =
            self.fragmenter
                .fragment(self.local_address(), id, MessageKind::Data, data)?;
        Ok(envelopes
            .into_iter()
            .map(|e| e.content.with_options(bits))
            .collect())
    }

    async fn send_data(
        &self,
        destination: Option<PeerAddress>,
        data: &[u8],
        options: SendOptions,
    ) -> Result<MessageId> {
        let message_id = self.next_message_id();
        for packet in self.packets(message_id, data, options, 0)? {
            self.transmit(destination, message_id, packet).await?;
        }
        Ok(message_id)
    }

    /// Send one packet to a peer, or to everyone if `destination` is `None`.
    /// It is encrypted if security is enabled.
    async fn transmit(
        &self,
        destination: Option<PeerAddress>,
        message_id: MessageId,
        content: EnvelopeContent,
    ) -> Result<()> {
        let Some(security) = &self.security else {
            return self.transmit_raw(destination, message_id, content).await;
        };
        if let Some(peer) = destination {
            let sealed = security.lock().await.seal(&peer, message_id, &content)?;
            return self.transmit_raw(destination, 0, sealed).await;
        }
        let peers = security.lock().await.authenticated();
        for peer in peers {
            let sealed = security.lock().await.seal(&peer, message_id, &content);
            let result = match sealed {
                Ok(sealed) => self.transmit_raw(Some(peer), 0, sealed).await,
                Err(e) => Err(e),
            };
            // One unreachable peer must not keep the others from getting it
            if let Err(e) = result {
                log::warn!("Broadcast failed to reach {:?}: {}", peer, e);
            }
        }
        Ok(())
    }

    async fn transmit_raw(
        &self,
        destination: Option<PeerAddress>,
        message_id: MessageId,
        content: EnvelopeContent,
    ) -> Result<()> {
        let envelope = Envelope {
            version: Envelope::VERSION,
            source: self.local_address(),
            message_id,
            content,
        };
        let bytes = envelope
            .to_bytes()
            .ok_or(SerializationError::BufferTooSmall)?;
        if bytes.len() > self.capabilities().mtu {
            return Err(FragmentationError::MtuTooSmall.into());
        }
        match destination {
            Some(peer) => {
                if !self.transport.is_peer_registered(peer) {
                    self.transport.register_peer(peer).await?;
                }
                self.transport.send(peer, &bytes).await
            }
            None => self.transport.broadcast(&bytes).await,
        }
    }

    /// Carry out what the security layer asks for.
    async fn apply(&self, output: Output) {
        for event in output.events {
            self.emit(event);
        }
        for (peer, packet) in output.packets {
            if let Err(e) = self.transmit_raw(Some(peer), 0, packet).await {
                log::debug!("Failed to send handshake packet to {:?}: {}", peer, e);
            }
        }
        for peer in output.released {
            if let Err(e) = self.transport.unregister_peer(peer).await {
                log::warn!("Failed to unregister peer: {}", e);
            }
        }
    }

    /// Receive the next message.
    ///
    /// This will wait until a complete message is available.
    /// Fragmented messages are automatically reassembled. Messages with
    /// [`Priority::High`] come first, the others in order of arrival.
    ///
    /// The latest 16 messages of normal and 8 of high priority are kept until they are read;
    /// newer ones then displace the oldest of the same priority, except reliable ones.
    pub async fn receive(&self) -> Result<ReceivedMessage> {
        Ok(self.inbox.wait_for(|inbox| inbox.pop(None)).await)
    }

    /// Receive the next message of one type, and leave the others for somebody else.
    ///
    /// Several tasks can each wait for another type. Make sure that somebody receives every
    /// type that peers send: unread messages take up space in the queue, and unread reliable ones
    /// keep further reliable messages from being accepted.
    ///
    /// Fails with [`SerializationError::DeserializeFailed`] if the message is invalid, e.g.
    /// because the sender uses another version of the type. The message is gone then.
    pub async fn receive_typed<M: Message>(&self) -> Result<Received<M>> {
        const { assert!(M::CHANNEL != 0, "channel 0 is for messages without a type") };
        let message = self
            .inbox
            .wait_for(|inbox| inbox.pop(Some(M::CHANNEL)))
            .await;
        match message.decode() {
            Ok(value) => Ok(Received {
                source: message.source,
                id: message.id,
                value,
                rssi: message.rssi,
            }),
            Err(e) => {
                log::warn!(
                    "Invalid message on channel {} from {:?}",
                    message.channel,
                    message.source
                );
                Err(e)
            }
        }
    }

    /// Try to receive a message without blocking.
    pub fn try_receive(&self) -> Option<ReceivedMessage> {
        self.inbox.with(|inbox| inbox.pop(None))
    }

    /// Wait for the next change to a peer, such as going offline.
    ///
    /// The latest 32 events are kept until they are read, so it's fine not to use this.
    /// Several tasks can wait, but each event goes to only one of them.
    pub async fn next_event(&self) -> PeerEvent {
        self.events.wait_for(EventQueue::pop).await
    }

    /// Get the next event without waiting.
    pub fn try_next_event(&self) -> Option<PeerEvent> {
        self.events.with(EventQueue::pop)
    }

    /// Number of events dropped because they were not read in time.
    ///
    /// If this increases, compare your view of the peers with [`all_peers`](Self::all_peers)
    /// and [`is_authenticated`](Self::is_authenticated).
    pub fn missed_events(&self) -> u32 {
        self.events.with(|events| events.missed())
    }

    fn emit(&self, event: PeerEvent) {
        self.events.update(|events| events.push(event));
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
    /// This handles validation, reassembly, and peer tracking. [`run`](Self::run) calls
    /// it for every packet; `current_ms` is a monotonic time in milliseconds.
    pub async fn process_received(
        &self,
        received: ReceivedData,
        current_ms: u64,
    ) -> Result<Option<ReceivedMessage>> {
        let envelope = match Envelope::from_bytes(&received.payload) {
            Some(e) => e,
            None => {
                log::debug!("Failed to deserialize envelope");
                return Ok(None);
            }
        };

        if envelope.version != Envelope::VERSION {
            log::debug!("Ignoring protocol version {}", envelope.version);
            return Ok(None);
        }
        // Peers talk directly, so the sender must be who the transport says it is
        if envelope.source != received.source || envelope.source == self.local_address() {
            log::debug!("Ignoring packet with wrong source {:?}", envelope.source);
            return Ok(None);
        }

        let (source, message_id, content) = match &self.security {
            None => (envelope.source, envelope.message_id, envelope.content),
            Some(security) => {
                let mut output =
                    security
                        .lock()
                        .await
                        .handle(envelope.source, envelope.content, current_ms);
                let opened = output.opened.take();
                self.apply(output).await;
                match opened {
                    Some((message_id, content)) => (envelope.source, message_id, content),
                    None => return Ok(None),
                }
            }
        };

        // Update peer registry. If it's full we still deliver, but don't track or answer.
        let tracked = match self
            .registry
            .upsert(source, current_ms, received.rssi)
            .await
        {
            Ok(upserted) => {
                if let Some(evicted) = upserted.evicted {
                    let output = match &self.security {
                        Some(security) => security.lock().await.remove(&evicted),
                        None => Output {
                            released: alloc::vec![evicted],
                            ..Output::default()
                        },
                    };
                    self.apply(output).await;
                }
                if upserted.is_new {
                    self.emit(PeerEvent::Discovered(source));
                } else if upserted.was_offline {
                    self.emit(PeerEvent::Online(source));
                }
                if upserted.is_new && self.config.auto_discovery {
                    // Tell the peer our name and ask for theirs
                    for msg in [self.discovery_message(), SystemMessage::PeerRequest] {
                        if let Err(e) = self.send_system(Some(source), &msg).await {
                            log::warn!("Failed to introduce ourselves: {}", e);
                        }
                    }
                }
                true
            }
            Err(e) => {
                log::warn!("Not tracking {:?}: {}", source, e);
                false
            }
        };

        match content {
            EnvelopeContent::Complete { kind, payload } => {
                self.handle_complete_message(
                    source,
                    message_id,
                    kind,
                    &payload,
                    received.rssi,
                    current_ms,
                    tracked,
                )
                .await
            }
            EnvelopeContent::Fragment { index, total, data } => {
                self.handle_fragment(
                    source,
                    message_id,
                    index,
                    total,
                    &data,
                    0,
                    current_ms,
                    received.rssi,
                    tracked,
                )
                .await
            }
            EnvelopeContent::Data {
                options,
                part,
                data,
            } => {
                const KNOWN: u8 = EnvelopeContent::OPTION_HIGH_PRIORITY
                    | EnvelopeContent::OPTION_RELIABLE
                    | EnvelopeContent::OPTION_CHANNEL;
                if options & !KNOWN != 0 {
                    log::debug!("Ignoring message with unknown options {:#x}", options);
                    return Ok(None);
                }
                self.handle_fragment(
                    source,
                    message_id,
                    part >> 4,
                    (part & 0xF) + 1,
                    &data,
                    options,
                    current_ms,
                    received.rssi,
                    tracked,
                )
                .await
            }
            EnvelopeContent::Ack { acked_id } => {
                self.unconfirmed.confirm(source, acked_id);
                Ok(None)
            }
            // Only used by the security layer
            EnvelopeContent::Hello { .. }
            | EnvelopeContent::Handshake { .. }
            | EnvelopeContent::HandshakeAck { .. }
            | EnvelopeContent::Sealed { .. } => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_complete_message(
        &self,
        source: PeerAddress,
        message_id: MessageId,
        kind: MessageKind,
        payload: &[u8],
        rssi: Option<i8>,
        current_ms: u64,
        tracked: bool,
    ) -> Result<Option<ReceivedMessage>> {
        // Handle system messages internally
        if kind == MessageKind::System {
            if tracked {
                self.handle_system_message(source, payload, current_ms)
                    .await?;
            }
            return Ok(None);
        }

        let msg = ReceivedMessage {
            source,
            id: message_id,
            kind,
            payload: payload.to_vec(),
            priority: Priority::Normal,
            channel: 0,
            rssi,
        };

        self.enqueue(msg.clone());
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
        options: u8,
        current_ms: u64,
        rssi: Option<i8>,
        tracked: bool,
    ) -> Result<Option<ReceivedMessage>> {
        let reliable = options & EnvelopeContent::OPTION_RELIABLE != 0;
        let key = (source, message_id);
        if reliable
            && self
                .accepted
                .with(|accepted| accepted.contains(key, (index, total), data, current_ms))
        {
            // Our confirmation got lost. Two chances to repeat it are enough.
            if tracked && (index == 0 || index + 1 == total) {
                self.confirm(source, message_id).await;
            }
            return Ok(None);
        }

        let complete = self
            .reassembler
            .lock()
            .await
            .process_fragment(source, message_id, index, total, data, current_ms)?;
        let Some(payload) = complete else {
            return Ok(None);
        };
        let (channel, body) = if options & EnvelopeContent::OPTION_CHANNEL == 0 {
            (0, payload.clone())
        } else if let Some((channel, body)) = payload.split_first() {
            (*channel, body.to_vec())
        } else {
            log::debug!("Ignoring message without the channel it promises");
            return Ok(None);
        };
        // The fragmenter only accepts data messages
        let msg = ReceivedMessage {
            source,
            id: message_id,
            kind: MessageKind::Data,
            payload: body,
            channel,
            priority: if options & EnvelopeContent::OPTION_HIGH_PRIORITY != 0 {
                Priority::High
            } else {
                Priority::Normal
            },
            rssi,
        };
        if !reliable {
            self.enqueue(msg.clone());
            return Ok(Some(msg));
        }
        if !self.inbox.update(|inbox| inbox.push(msg.clone(), true)) {
            return Ok(None); // Without a confirmation, the peer tries again
        }
        // Only the last fragment can be shorter than the others
        let chunk = if total > 1 && index + 1 == total {
            (payload.len() - data.len()) / (total as usize - 1)
        } else {
            data.len()
        };
        self.accepted
            .with(|accepted| accepted.add(key, (total, chunk), &payload, current_ms));
        // Peers we don't track may not have a slot in the transport
        if tracked {
            self.confirm(source, message_id).await;
        }
        Ok(Some(msg))
    }

    /// Tell a peer that we have its message.
    async fn confirm(&self, peer: PeerAddress, message_id: MessageId) {
        let ack = EnvelopeContent::Ack {
            acked_id: message_id,
        };
        if let Err(e) = self.transmit(Some(peer), self.next_message_id(), ack).await {
            log::debug!("Failed to confirm a message, it will be repeated: {}", e);
        }
    }

    /// Queue a message for `receive`.
    fn enqueue(&self, msg: ReceivedMessage) {
        self.inbox.update(|inbox| inbox.push(msg, false));
    }

    async fn handle_system_message(
        &self,
        source: PeerAddress,
        payload: &[u8],
        current_ms: u64,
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

                self.registry
                    .record_heartbeat(&source, sequence, current_ms, None, None)
                    .await?;

                // Respond with ack if configured
                if self.config.heartbeat.respond_to_heartbeats {
                    self.send_system(Some(source), &SystemMessage::HeartbeatAck { sequence })
                        .await?;
                }
            }
            SystemMessage::HeartbeatAck { sequence } => {
                log::debug!("Received heartbeat ack {} from {:?}", sequence, source);
                let last = *self.last_heartbeat.lock().await;
                if let Some((sent_sequence, sent_at)) = last {
                    let rtt = current_ms.saturating_sub(sent_at);
                    if sent_sequence == sequence && rtt <= self.config.heartbeat.ack_timeout_ms {
                        let rtt = rtt.min(u16::MAX as u64) as u16;
                        self.registry.record_rtt(&source, rtt).await?;
                    }
                }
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
                if self.config.auto_discovery {
                    self.send_system(Some(source), &self.discovery_message())
                        .await?;
                }
            }
            SystemMessage::PeerList { peers } => {
                log::debug!("Received peer list with {} peers", peers.len());
                // TODO: Process peer list
            }
        }

        Ok(())
    }

    /// Run the node: receive packets, send heartbeats and detect offline peers.
    ///
    /// This should be spawned as a background task. It returns after
    /// [`stop`](Self::stop) and can then be called again.
    pub async fn run(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            log::warn!("Node is already running");
            return;
        }
        let _guard = RunningGuard(&self.running);
        self.stop_signal.reset();

        embassy_futures::select::select4(
            self.receive_loop(),
            self.heartbeat_loop(),
            self.security_loop(),
            self.stop_signal.wait(),
        )
        .await;
    }

    async fn receive_loop(&self) {
        loop {
            match self.transport.receive().await {
                Ok(data) => {
                    let now = Instant::now().as_millis();
                    if let Err(e) = self.process_received(data, now).await {
                        log::warn!("Error processing received data: {}", e);
                    }
                    // Let heartbeats and stop() through under constant traffic
                    embassy_futures::yield_now().await;
                }
                Err(e) => {
                    log::warn!("Transport receive error: {}", e);
                    Timer::after(RECEIVE_ERROR_BACKOFF).await;
                }
            }
        }
    }

    async fn security_loop(&self) {
        if self.security.is_none() {
            return core::future::pending().await;
        }
        loop {
            self.poll_security(Instant::now().as_millis()).await;
            Timer::after(SECURITY_POLL_INTERVAL).await;
        }
    }

    /// Retransmit handshake packets, renew keys and end expired sessions.
    ///
    /// [`run`](Self::run) does this several times per second; `current_ms` must be on
    /// the same clock as in [`process_received`](Self::process_received).
    pub async fn poll_security(&self, current_ms: u64) {
        if let Some(security) = &self.security {
            let output = security.lock().await.poll(current_ms);
            self.apply(output).await;
        }
    }

    async fn heartbeat_loop(&self) {
        if self.config.auto_discovery
            && let Err(e) = self.announce().await
        {
            log::warn!("Failed to announce: {}", e);
        }
        let interval = Duration::from_millis(self.config.heartbeat.interval_ms.max(1));
        loop {
            if let Err(e) = self.send_heartbeat(Instant::now().as_millis()).await {
                log::warn!("Failed to send heartbeat: {}", e);
            }
            Timer::after(interval).await;
        }
    }

    /// Stop the node. Does nothing if it isn't running.
    pub fn stop(&self) {
        if self.is_running() {
            self.stop_signal.signal(());
        }
    }

    /// Check if the node is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Update peer liveness and broadcast one heartbeat.
    ///
    /// [`run`](Self::run) does this every heartbeat interval; `current_ms` must be on
    /// the same clock as in [`process_received`](Self::process_received).
    pub async fn send_heartbeat(&self, current_ms: u64) -> Result<MessageId> {
        let offline = self
            .registry
            .tick_heartbeats(current_ms, self.config.heartbeat.interval_ms)
            .await;
        for peer in offline {
            self.emit(PeerEvent::Offline(peer));
        }

        if self.security.is_some() {
            // Lets peers that don't know us yet start a handshake
            let hello = EnvelopeContent::Hello {
                needs_session: false,
            };
            self.transmit_raw(None, 0, hello).await?;
        }

        let sequence = self.heartbeat_sequence.fetch_add(1, Ordering::SeqCst);
        *self.last_heartbeat.lock().await = Some((sequence, current_ms));
        let heartbeat = SystemMessage::Heartbeat {
            sequence,
            timestamp: None, // Would be set from RTC if available
        };
        self.send_system(None, &heartbeat).await
    }

    /// Send a discovery announcement.
    pub async fn announce(&self) -> Result<MessageId> {
        self.send_system(None, &self.discovery_message()).await
    }

    fn discovery_message(&self) -> SystemMessage {
        let mut name = HeaplessVec::new();
        for c in self.config.name.unwrap_or_default().chars() {
            // Names that don't fit are cut at a character boundary
            if name
                .extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes())
                .is_err()
            {
                break;
            }
        }
        SystemMessage::Discovery {
            name,
            capabilities: 0, // TODO: Define capability flags
        }
    }

    /// Send a system message to one peer, or to everyone if `destination` is `None`.
    async fn send_system(
        &self,
        destination: Option<PeerAddress>,
        msg: &SystemMessage,
    ) -> Result<MessageId> {
        let payload =
            postcard::to_allocvec(msg).map_err(|_| SerializationError::SerializeFailed)?;
        let message_id = self.next_message_id();
        let content = EnvelopeContent::Complete {
            kind: MessageKind::System,
            payload,
        };
        self.transmit(destination, message_id, content).await?;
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
        MeshNode::new_insecure(transport, MeshNodeConfig::default())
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

        let envelope = Envelope::complete(source, 42, MessageKind::Data, b"test");
        let bytes = envelope.to_bytes().unwrap();

        let received = ReceivedData {
            source,
            payload: bytes,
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
        let node = MeshNode::new_insecure(transport, config);

        let msg_id = node.announce().await.unwrap();
        assert_eq!(msg_id, 0);
    }
}
