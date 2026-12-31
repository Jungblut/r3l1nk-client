//! UDP transport for computers, and anything else with the standard library.
//!
//! Lets a laptop join robots on the same network, and runs the complete protocol over real
//! sockets without special hardware.
//!
//! Peers have the same kind of address as on other transports, independent of their IP
//! address, so certificates stay valid when a router assigns a new one. Every datagram names
//! its sender, and the transport remembers where each peer was last heard. Like a radio
//! address, this can be forged; only [`security`](crate::security) proves who a peer is.
//!
//! ```no_run
//! use r3l1nk_client::prelude::*;
//! use r3l1nk_client::transport::udp::{Discovery, UdpTransport};
//!
//! # fn main() -> Result<()> {
//! let address = PeerAddress::new(&[2, 0, 0, 0, 0, 1]).unwrap();
//! // Finds all robots in the local network, and other programs on this computer
//! let transport = UdpTransport::discover(address, Discovery::default())?;
//! # Ok(())
//! # }
//! ```
//!
//! Where multicast doesn't work, as in some guest and company networks, use
//! [`UdpTransport::bind`] with the addresses of the peers.
//!
//! Firewalls have to let UDP packets in: to port 7313 for discovery, and to the port in
//! [`Discovery::port`] for everything else.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::vec::Vec;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::Timer;
use socket2::{Domain, Protocol, Socket, Type};

use super::{MAX_ADDRESS_LEN, PeerAddress, ReceivedData, Transport, TransportCapabilities};
use crate::error::{Error, Result, TransportError};

/// Fits into any network without being split up by IP: IPv6 guarantees 1280 bytes, of which
/// 48 are for IP and UDP headers and up to 19 for ours.
const MTU: usize = 1200;
/// Peers that can be registered.
const MAX_PEERS: usize = 32;
/// Peers whose location is remembered, including unregistered ones.
const MAX_LOCATIONS: usize = 64;
/// Received packets waiting to be processed; more are lost. Enough for messages of the largest
/// size from 16 peers at once.
const RX_CAPACITY: usize = 256;
/// Start of every datagram, to ignore those of other programs. Followed by the length of the
/// sender's address, the address and the packet.
const MAGIC: [u8; 2] = *b"R3";
/// A peer can only appear in a new place after being silent in the old one for this long, so
/// that forged datagrams don't redirect the packets for an active peer.
const MOVE_AFTER: Duration = Duration::from_secs(3);
/// How often the receiving thread checks whether to stop, if waking it fails.
const STOP_INTERVAL: Duration = Duration::from_millis(500);

/// Pause after an error, so a broken network doesn't keep the thread busy.
const ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// How [`UdpTransport::discover`] finds peers.
#[derive(Debug, Clone, Copy)]
pub struct Discovery {
    /// Multicast group and port where peers find each other. Must be the same for all; use
    /// different ones to keep fleets apart.
    pub group: SocketAddrV4,
    /// IP address of the network interface to use, or `0.0.0.0` to let the system choose.
    pub interface: Ipv4Addr,
    /// Port for messages to this node, or 0 to let the system choose. Must not be the port of
    /// the group. Only set this if a firewall needs to know it.
    pub port: u16,
}

impl Default for Discovery {
    /// Group 239.255.73.13 and port 7313, on the default interface.
    fn default() -> Self {
        Self {
            // From the range for private use within a site
            group: SocketAddrV4::new(Ipv4Addr::new(239, 255, 73, 13), 7313),
            interface: Ipv4Addr::UNSPECIFIED,
            port: 0,
        }
    }
}

/// Limits how fast packets are sent.
///
/// UDP itself accepts packets much faster than a wireless network can carry them, and the rest
/// is lost.
#[derive(Debug, Clone, Copy)]
pub struct Pacing {
    /// Packets that can be sent at once after a pause.
    pub burst: u32,
    /// Packets per second after that. A packet has up to 1200 bytes.
    pub packets_per_second: u32,
}

impl Default for Pacing {
    /// Two messages of the largest size at once, then 2000 packets per second, i.e. about
    /// 20 Mbit/s.
    fn default() -> Self {
        Self {
            burst: 32,
            packets_per_second: 2000,
        }
    }
}

impl Pacing {
    /// Reserve the next packet's turn. Returns how long to wait for it.
    ///
    /// `next` is when the packet would be due without bursts.
    fn reserve(&self, next: &mut Instant, now: Instant) -> Duration {
        let interval = Duration::from_secs(1) / self.packets_per_second.max(1);
        let due = (*next).max(now);
        *next = due + interval;
        // The first packet of a burst is always free
        (due - now).saturating_sub(interval * self.burst.saturating_sub(1))
    }
}

/// Where a peer was last heard.
struct Location {
    peer: PeerAddress,
    socket: SocketAddr,
    heard_at: Instant,
    registered: bool,
}

struct Inner {
    address: PeerAddress,
    socket: UdpSocket,
    locations: Mutex<Vec<Location>>,
    received: Channel<CriticalSectionRawMutex, ReceivedData, RX_CAPACITY>,
    dropped: AtomicU32,
    stop: AtomicBool,
}

/// Sends and receives packets over UDP.
///
/// Peers can only be reached after they were heard, which the heartbeats of
/// [`MeshNode::run`](crate::node::MeshNode::run) take care of. Sending succeeds even if
/// nobody receives the packet.
pub struct UdpTransport {
    inner: Arc<Inner>,
    broadcast_to: Vec<SocketAddr>,
    pacing: Pacing,
    /// When the next packet is due, see [`Pacing::reserve`].
    next: Mutex<Instant>,
    thread: Option<JoinHandle<()>>,
}

impl UdpTransport {
    /// Find peers in the local network by multicast, without knowing their IP addresses.
    ///
    /// `address` is our own peer address; with security, the one in our certificate.
    /// Several nodes can run on the same computer. Routers don't forward the multicast
    /// packets, so only peers in the same network are found.
    pub fn discover(address: PeerAddress, discovery: Discovery) -> Result<Self> {
        let Discovery {
            group,
            interface,
            port,
        } = discovery;
        // All nodes on this computer share the port of the group. Only one of them would get a
        // packet to that port and our IP address, so everything else uses a port of our own.
        let shared = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(error)?;
        shared.set_reuse_address(true).map_err(error)?;
        #[cfg(all(unix, not(target_os = "espidf")))]
        shared.set_reuse_port(true).map_err(error)?;
        // Otherwise we get packets for all groups that other programs have joined on this port.
        // Not possible on Windows.
        let filter = if cfg!(all(unix, not(target_os = "espidf"))) {
            *group.ip()
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        shared
            .bind(&SocketAddrV4::new(filter, group.port()).into())
            .map_err(error)?;
        shared
            .join_multicast_v4(group.ip(), &interface)
            .map_err(error)?;

        let own = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(error)?;
        own.set_multicast_if_v4(&interface).map_err(error)?;
        own.set_multicast_loop_v4(true).map_err(error)?;
        own.bind(&SocketAddrV4::new(interface, port).into())
            .map_err(error)?;

        let transport = Self::start(address, own.into(), &[group.into()])?;
        // Not joined on drop: it can't be woken reliably, and doesn't block the port
        transport.inner.clone().listen(shared.into())?;
        Ok(transport)
    }

    /// Open a socket, and receive from it in a background thread.
    ///
    /// `address` is our own peer address; with security, the one in our certificate.
    /// Broadcasts are sent to every socket address in `broadcast_to`. That is usually the
    /// broadcast address of the local network, but can also be a list of individual peers
    /// where broadcasts don't work. Peers only hear us if they are covered by it, and the
    /// other way around. No peer should be covered twice.
    pub fn bind(
        address: PeerAddress,
        local: impl ToSocketAddrs,
        broadcast_to: &[SocketAddr],
    ) -> Result<Self> {
        let socket = UdpSocket::bind(local).map_err(error)?;
        Self::start(address, socket, broadcast_to)
    }

    fn start(address: PeerAddress, socket: UdpSocket, broadcast_to: &[SocketAddr]) -> Result<Self> {
        socket.set_broadcast(true).map_err(error)?;
        let receiver = socket.try_clone().map_err(error)?;
        let inner = Arc::new(Inner {
            address,
            socket,
            locations: Mutex::new(Vec::new()),
            received: Channel::new(),
            dropped: AtomicU32::new(0),
            stop: AtomicBool::new(false),
        });
        let thread = inner.clone().listen(receiver)?;
        Ok(Self {
            inner,
            broadcast_to: broadcast_to.to_vec(),
            pacing: Pacing::default(),
            next: Mutex::new(Instant::now()),
            thread: Some(thread),
        })
    }

    /// Number of received packets dropped because they were not processed fast enough.
    ///
    /// If this increases, the peers send more than this computer can handle, or
    /// [`MeshNode::run`](crate::node::MeshNode::run) doesn't get enough time. Messages with
    /// lost packets don't arrive, unless they are sent reliably.
    pub fn dropped_packets(&self) -> u32 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Change how fast packets are sent.
    pub fn set_pacing(&mut self, pacing: Pacing) {
        self.pacing = pacing;
    }

    /// Wait until the next packet may be sent.
    async fn pace(&self) {
        let wait = {
            let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            self.pacing.reserve(&mut next, Instant::now())
        };
        if !wait.is_zero() {
            Timer::after_micros(wait.as_micros() as u64).await;
        }
    }

    /// The socket address in use, e.g. to find out the port after binding to port 0.
    pub fn socket_addr(&self) -> Result<SocketAddr> {
        self.inner.socket.local_addr().map_err(error)
    }

    /// Replace the socket addresses that broadcasts are sent to.
    pub fn set_broadcast_to(&mut self, broadcast_to: &[SocketAddr]) {
        self.broadcast_to = broadcast_to.to_vec();
    }
}

impl Drop for UdpTransport {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        // Wake the thread, so that the port is free again when we return
        if let Ok(mut target) = self.inner.socket.local_addr() {
            if target.ip().is_unspecified() {
                target.set_ip(match target {
                    SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                });
            }
            let _ = self.inner.socket.send_to(&[], target);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Inner {
    fn locations(&self) -> MutexGuard<'_, Vec<Location>> {
        self.locations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Receive from a socket in a background thread.
    fn listen(self: Arc<Self>, socket: UdpSocket) -> Result<JoinHandle<()>> {
        socket
            .set_read_timeout(Some(STOP_INTERVAL))
            .map_err(error)?;
        std::thread::Builder::new()
            .name("r3l1nk-udp".into())
            .spawn(move || self.receive_loop(&socket))
            .map_err(error)
    }

    fn receive_loop(&self, socket: &UdpSocket) {
        // One byte more than allowed, to recognise datagrams that are too long
        let mut buffer = [0; MAGIC.len() + 1 + MAX_ADDRESS_LEN + MTU + 1];
        while !self.stop.load(Ordering::SeqCst) {
            let (len, from) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) => {
                    log::warn!("Failed to receive: {}", e);
                    std::thread::sleep(ERROR_BACKOFF);
                    continue;
                }
            };
            if let Some(data) = parse(&buffer[..len])
                && data.source != self.address
                && self.locate(data.source, from)
                && self.received.try_send(data).is_err()
            {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Remember where a peer is. Returns false if it should be somewhere else.
    fn locate(&self, peer: PeerAddress, socket: SocketAddr) -> bool {
        let mut locations = self.locations();
        let now = Instant::now();
        if let Some(known) = locations.iter_mut().find(|l| l.peer == peer) {
            if known.socket != socket && now.duration_since(known.heard_at) < MOVE_AFTER {
                log::debug!(
                    "Ignoring {:?} at {}, it is at {}",
                    peer,
                    socket,
                    known.socket
                );
                return false;
            }
            known.socket = socket;
            known.heard_at = now;
            return true;
        }
        if locations.len() >= MAX_LOCATIONS {
            let oldest = (0..locations.len())
                .filter(|&i| !locations[i].registered)
                .min_by_key(|&i| locations[i].heard_at);
            let Some(oldest) = oldest else { return false };
            locations.swap_remove(oldest);
        }
        locations.push(Location {
            peer,
            socket,
            heard_at: now,
            registered: false,
        });
        true
    }

    fn send_to(&self, target: SocketAddr, data: &[u8]) -> Result<()> {
        if data.len() > MTU {
            return Err(TransportError::SendFailed.into());
        }
        let address = self.address.as_bytes();
        let datagram = [&MAGIC, &[address.len() as u8][..], address, data].concat();
        self.socket.send_to(&datagram, target).map_err(error)?;
        Ok(())
    }
}

fn parse(datagram: &[u8]) -> Option<ReceivedData> {
    let (len, rest) = datagram.strip_prefix(&MAGIC)?.split_first()?;
    let (address, packet) = rest.split_at_checked(*len as usize)?;
    if address.is_empty() {
        return None;
    }
    Some(ReceivedData {
        source: PeerAddress::new(address)?,
        payload: (packet.len() <= MTU).then(|| packet.to_vec())?,
        rssi: None,
    })
}

fn error(e: std::io::Error) -> Error {
    match e.raw_os_error() {
        Some(code) => TransportError::Other(code).into(),
        None => TransportError::InitializationFailed.into(),
    }
}

impl Transport for UdpTransport {
    type Error = TransportError;

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            mtu: MTU,
            max_peers: MAX_PEERS,
            supports_broadcast: true,
            supports_ack: false,
        }
    }

    fn local_address(&self) -> PeerAddress {
        self.inner.address
    }

    async fn send(&self, destination: PeerAddress, data: &[u8]) -> Result<()> {
        self.pace().await;
        let target = self
            .inner
            .locations()
            .iter()
            .find(|l| l.peer == destination && l.registered)
            .map(|l| l.socket)
            .ok_or(TransportError::InvalidAddress)?;
        self.inner.send_to(target, data)
    }

    async fn broadcast(&self, data: &[u8]) -> Result<()> {
        // One unreachable target must not keep the others from getting it
        let mut result = Ok(());
        for target in &self.broadcast_to {
            self.pace().await;
            if let Err(e) = self.inner.send_to(*target, data) {
                result = Err(e);
            }
        }
        result
    }

    async fn receive(&self) -> Result<ReceivedData> {
        Ok(self.inner.received.receive().await)
    }

    fn try_receive(&self) -> Option<ReceivedData> {
        self.inner.received.try_receive().ok()
    }

    /// Fails with [`TransportError::NotConnected`] if the peer has not been heard yet.
    async fn register_peer(&self, address: PeerAddress) -> Result<()> {
        let mut locations = self.inner.locations();
        let registered = locations.iter().filter(|l| l.registered).count();
        let location = locations
            .iter_mut()
            .find(|l| l.peer == address)
            .ok_or(TransportError::NotConnected)?;
        if !location.registered && registered >= MAX_PEERS {
            return Err(TransportError::Other(-1).into());
        }
        location.registered = true;
        Ok(())
    }

    async fn unregister_peer(&self, address: PeerAddress) -> Result<()> {
        let mut locations = self.inner.locations();
        if let Some(location) = locations.iter_mut().find(|l| l.peer == address) {
            location.registered = false;
        }
        Ok(())
    }

    fn is_peer_registered(&self, address: PeerAddress) -> bool {
        self.inner
            .locations()
            .iter()
            .any(|l| l.peer == address && l.registered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacing_allows_bursts_after_pauses() {
        let pacing = Pacing {
            burst: 3,
            packets_per_second: 100,
        };
        let start = Instant::now();
        let mut next = start;
        let mut waits = |after_ms, count| -> Vec<u128> {
            let now = start + Duration::from_millis(after_ms);
            (0..count)
                .map(|_| pacing.reserve(&mut next, now).as_millis())
                .collect()
        };
        assert_eq!(waits(0, 5), [0, 0, 0, 10, 20]);
        assert_eq!(waits(30, 2), [0, 10], "only one packet was saved up");
        assert_eq!(waits(1000, 4), [0, 0, 0, 10], "never more than the burst");
    }
}
