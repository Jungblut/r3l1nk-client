//! Peer registry for tracking known peers.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use heapless::Vec as HeaplessVec;
use serde::{Deserialize, Serialize};

use crate::error::{PeerError, Result};
use crate::transport::PeerAddress;

/// Maximum number of peers that can be tracked.
pub const MAX_PEERS: usize = 32;

/// State of a peer in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PeerState {
    /// Peer has been discovered but not yet confirmed.
    #[default]
    Discovered,
    /// Peer is active and responding to heartbeats.
    Active,
    /// Peer missed recent heartbeats but not yet timed out.
    Degraded,
    /// Peer has not responded and is considered offline.
    Offline,
}

/// Information about a known peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    /// The peer's network address.
    pub address: PeerAddress,
    /// Current state of the peer.
    pub state: PeerState,
    /// Human-readable name (if known).
    pub name: Option<HeaplessVec<u8, 32>>,
    /// Last seen timestamp (in milliseconds).
    pub last_seen: u64,
    /// Last heartbeat sequence number received.
    pub last_heartbeat_seq: u32,
    /// Round-trip time in milliseconds (if known).
    pub rtt_ms: Option<u16>,
    /// Signal strength of the latest packet in dBm, if the transport can measure it.
    ///
    /// -30 is very strong, and below about -85 packets get lost. It varies a lot, even if nobody
    /// moves, so use the average of several values, and don't expect it to tell the distance.
    pub rssi: Option<i8>,
    /// Number of consecutive missed heartbeats.
    pub missed_heartbeats: u8,
}

impl PeerInfo {
    /// Create new peer info for a discovered peer.
    pub fn new(address: PeerAddress, discovered_at: u64) -> Self {
        Self {
            address,
            state: PeerState::Discovered,
            name: None,
            last_seen: discovered_at,
            last_heartbeat_seq: 0,
            rtt_ms: None,
            rssi: None,
            missed_heartbeats: 0,
        }
    }

    /// Update the peer as active.
    pub fn mark_active(&mut self, timestamp: u64, rssi: Option<i8>) {
        self.state = PeerState::Active;
        self.last_seen = timestamp;
        self.missed_heartbeats = 0;
        if rssi.is_some() {
            self.rssi = rssi;
        }
    }

    /// Set the number of consecutive missed heartbeats and derive the state.
    pub fn set_missed_heartbeats(&mut self, missed: u8, max_missed: u8) {
        self.missed_heartbeats = missed;
        if self.missed_heartbeats >= max_missed {
            self.state = PeerState::Offline;
        } else if self.missed_heartbeats > max_missed / 2 {
            self.state = PeerState::Degraded;
        }
    }

    /// Check if the peer is considered alive.
    pub fn is_alive(&self) -> bool {
        matches!(self.state, PeerState::Active | PeerState::Degraded)
    }
}

/// What [`PeerRegistry::upsert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upserted {
    /// The peer was not known before.
    pub is_new: bool,
    /// The peer was known, but offline.
    pub was_offline: bool,
    /// An offline peer that was evicted to make room.
    pub evicted: Option<PeerAddress>,
}

/// Thread-safe registry of known peers with LRU-style eviction.
///
/// When the registry is full and a new peer needs to be added,
/// the oldest offline peer (by `last_seen` timestamp) is evicted.
pub struct PeerRegistry {
    peers: Mutex<CriticalSectionRawMutex, HeaplessVec<PeerInfo, MAX_PEERS>>,
    /// Threshold for missed heartbeats before marking offline.
    max_missed_heartbeats: u8,
    /// Maximum number of peers to cache (must be <= MAX_PEERS).
    max_size: usize,
}

impl PeerRegistry {
    /// Create a new empty peer registry with specified capacity.
    ///
    /// # Arguments
    /// * `max_missed_heartbeats` - Number of missed heartbeats before marking offline
    /// * `max_size` - Maximum number of peers to cache (clamped to MAX_PEERS)
    pub fn new(max_missed_heartbeats: u8, max_size: usize) -> Self {
        Self {
            peers: Mutex::new(HeaplessVec::new()),
            max_missed_heartbeats: max_missed_heartbeats.max(1),
            max_size: max_size.min(MAX_PEERS),
        }
    }

    /// Create a new peer registry with default capacity (MAX_PEERS).
    pub fn with_missed_heartbeats(max_missed_heartbeats: u8) -> Self {
        Self::new(max_missed_heartbeats, MAX_PEERS)
    }

    /// Add or update a peer in the registry.
    ///
    /// If the registry is at capacity, the oldest offline peer (by `last_seen`)
    /// will be evicted to make room. Returns an error if the registry is full
    /// and no offline peers are available for eviction.
    pub async fn upsert(
        &self,
        address: PeerAddress,
        timestamp: u64,
        rssi: Option<i8>,
    ) -> Result<Upserted> {
        let mut peers = self.peers.lock().await;
        let mut evicted = None;

        if let Some(peer) = peers.iter_mut().find(|p| p.address == address) {
            let was_offline = peer.state == PeerState::Offline;
            peer.mark_active(timestamp, rssi);
            Ok(Upserted {
                is_new: false,
                was_offline,
                evicted,
            })
        } else {
            // Need to add a new peer - check if we have room
            if peers.len() >= self.max_size {
                // Try to evict the oldest offline peer
                evicted = self.evict_oldest_offline(&mut peers);
                if evicted.is_none() {
                    return Err(PeerError::RegistryFull.into());
                }
            }

            let mut info = PeerInfo::new(address, timestamp);
            info.mark_active(timestamp, rssi);
            peers.push(info).map_err(|_| PeerError::RegistryFull)?;
            Ok(Upserted {
                is_new: true,
                was_offline: false,
                evicted,
            })
        }
    }

    /// Evict the oldest offline peer from the registry.
    ///
    /// Returns the evicted address, or `None` if no offline peers exist.
    fn evict_oldest_offline(
        &self,
        peers: &mut HeaplessVec<PeerInfo, MAX_PEERS>,
    ) -> Option<PeerAddress> {
        // Find the index of the oldest offline peer (smallest last_seen)
        let oldest_offline_idx = peers
            .iter()
            .enumerate()
            .filter(|(_, p)| p.state == PeerState::Offline)
            .min_by_key(|(_, p)| p.last_seen)
            .map(|(idx, _)| idx);

        oldest_offline_idx.map(|idx| peers.swap_remove(idx).address)
    }

    /// Get a peer by address.
    pub async fn get(&self, address: &PeerAddress) -> Option<PeerInfo> {
        let peers = self.peers.lock().await;
        peers.iter().find(|p| &p.address == address).cloned()
    }

    /// Remove a peer from the registry.
    pub async fn remove(&self, address: &PeerAddress) -> Result<()> {
        let mut peers = self.peers.lock().await;
        if let Some(pos) = peers.iter().position(|p| &p.address == address) {
            peers.swap_remove(pos);
            Ok(())
        } else {
            Err(PeerError::NotFound.into())
        }
    }

    /// Get all active peers.
    pub async fn active_peers(&self) -> HeaplessVec<PeerInfo, MAX_PEERS> {
        let peers = self.peers.lock().await;
        peers.iter().filter(|p| p.is_alive()).cloned().collect()
    }

    /// Get all known peers.
    pub async fn all_peers(&self) -> HeaplessVec<PeerInfo, MAX_PEERS> {
        self.peers.lock().await.clone()
    }

    /// Get the number of known peers.
    pub async fn len(&self) -> usize {
        self.peers.lock().await.len()
    }

    /// Check if the registry is empty.
    pub async fn is_empty(&self) -> bool {
        self.peers.lock().await.is_empty()
    }

    /// Get the maximum cache size.
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Update heartbeat status for all peers.
    ///
    /// A heartbeat counts as missed for every full `interval_ms` since the peer was
    /// last heard from, so all nodes should use the same heartbeat interval.
    /// This should be called periodically to detect offline peers. Returns those that are
    /// offline since this call.
    pub async fn tick_heartbeats(
        &self,
        current_ms: u64,
        interval_ms: u64,
    ) -> HeaplessVec<PeerAddress, MAX_PEERS> {
        let mut peers = self.peers.lock().await;
        let mut offline = HeaplessVec::new();
        for peer in peers.iter_mut() {
            if peer.state == PeerState::Active || peer.state == PeerState::Degraded {
                let missed = current_ms.saturating_sub(peer.last_seen) / interval_ms.max(1);
                peer.set_missed_heartbeats(
                    missed.min(u8::MAX as u64) as u8,
                    self.max_missed_heartbeats,
                );
                if peer.state == PeerState::Offline {
                    let _ = offline.push(peer.address); // As large as the registry
                }
            }
        }
        offline
    }

    /// Record a heartbeat received from a peer.
    pub async fn record_heartbeat(
        &self,
        address: &PeerAddress,
        sequence: u32,
        timestamp: u64,
        rtt_ms: Option<u16>,
        rssi: Option<i8>,
    ) -> Result<()> {
        let mut peers = self.peers.lock().await;
        let peer = peers
            .iter_mut()
            .find(|p| &p.address == address)
            .ok_or(PeerError::NotFound)?;

        peer.mark_active(timestamp, rssi);
        peer.last_heartbeat_seq = sequence;
        if rtt_ms.is_some() {
            peer.rtt_ms = rtt_ms;
        }

        Ok(())
    }

    /// Record a measured round-trip time.
    pub async fn record_rtt(&self, address: &PeerAddress, rtt_ms: u16) -> Result<()> {
        let mut peers = self.peers.lock().await;
        let peer = peers
            .iter_mut()
            .find(|p| &p.address == address)
            .ok_or(PeerError::NotFound)?;
        peer.rtt_ms = Some(rtt_ms);
        Ok(())
    }

    /// Clean up offline peers that have been offline for too long.
    pub async fn cleanup_stale(&self, stale_threshold: u64, current_timestamp: u64) -> usize {
        let mut peers = self.peers.lock().await;
        let before_len = peers.len();

        peers.retain(|p| {
            if p.state != PeerState::Offline {
                return true;
            }
            current_timestamp.saturating_sub(p.last_seen) < stale_threshold
        });

        before_len - peers.len()
    }

    /// Get addresses of all known peers.
    pub async fn addresses(&self) -> HeaplessVec<PeerAddress, MAX_PEERS> {
        let peers = self.peers.lock().await;
        peers.iter().map(|p| p.address).collect()
    }

    /// Set peer name.
    pub async fn set_name(&self, address: &PeerAddress, name: &[u8]) -> Result<()> {
        let mut peers = self.peers.lock().await;
        let peer = peers
            .iter_mut()
            .find(|p| &p.address == address)
            .ok_or(PeerError::NotFound)?;

        let mut n = HeaplessVec::new();
        let _ = n.extend_from_slice(name);
        peer.name = Some(n);
        Ok(())
    }
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self::new(3, MAX_PEERS) // Default: 3 missed heartbeats = offline, max capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_add_and_get() {
        let registry = PeerRegistry::default();
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();

        registry.upsert(addr, 100, Some(-50)).await.unwrap();

        let peer = registry.get(&addr).await.unwrap();
        assert_eq!(peer.address, addr);
        assert_eq!(peer.rssi, Some(-50));
        assert_eq!(peer.state, PeerState::Active);
    }

    #[tokio::test]
    async fn registry_heartbeat_tracking() {
        let registry = PeerRegistry::with_missed_heartbeats(3);
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();

        registry.upsert(addr, 100, None).await.unwrap();

        // Miss one heartbeat
        registry.tick_heartbeats(1100, 1000).await;
        let peer = registry.get(&addr).await.unwrap();
        assert_eq!(peer.state, PeerState::Active);

        // Miss another - should be degraded
        registry.tick_heartbeats(2100, 1000).await;
        let peer = registry.get(&addr).await.unwrap();
        assert_eq!(peer.state, PeerState::Degraded);

        // Miss third - should be offline
        registry.tick_heartbeats(3100, 1000).await;
        let peer = registry.get(&addr).await.unwrap();
        assert_eq!(peer.state, PeerState::Offline);
    }

    #[tokio::test]
    async fn registry_record_heartbeat_resets_state() {
        let registry = PeerRegistry::with_missed_heartbeats(3);
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();

        registry.upsert(addr, 100, None).await.unwrap();
        registry.tick_heartbeats(1100, 1000).await;
        registry.tick_heartbeats(2100, 1000).await;

        let peer = registry.get(&addr).await.unwrap();
        assert_eq!(peer.state, PeerState::Degraded);

        // Record heartbeat - should reset to active
        registry
            .record_heartbeat(&addr, 1, 200, Some(10), None)
            .await
            .unwrap();

        let peer = registry.get(&addr).await.unwrap();
        assert_eq!(peer.state, PeerState::Active);
        assert_eq!(peer.missed_heartbeats, 0);
        assert_eq!(peer.rtt_ms, Some(10));
    }

    #[tokio::test]
    async fn registry_evicts_oldest_offline_peer() {
        // Create a registry with max size of 2
        let registry = PeerRegistry::new(1, 2);
        let addr1 = PeerAddress::new(&[1, 0, 0, 0, 0, 0]).unwrap();
        let addr2 = PeerAddress::new(&[2, 0, 0, 0, 0, 0]).unwrap();
        let addr3 = PeerAddress::new(&[3, 0, 0, 0, 0, 0]).unwrap();

        // Add two peers (fills to capacity)
        registry.upsert(addr1, 100, None).await.unwrap();
        registry.upsert(addr2, 200, None).await.unwrap();
        assert_eq!(registry.len().await, 2);

        // Mark addr1 as offline (oldest by last_seen=100)
        registry.tick_heartbeats(1150, 1000).await;
        let peer1 = registry.get(&addr1).await.unwrap();
        assert_eq!(peer1.state, PeerState::Offline);

        // Try to add a third peer - should evict addr1 (oldest offline)
        registry.upsert(addr3, 300, None).await.unwrap();
        assert_eq!(registry.len().await, 2);

        // addr1 should be gone, addr2 and addr3 should exist
        assert!(registry.get(&addr1).await.is_none());
        assert!(registry.get(&addr2).await.is_some());
        assert!(registry.get(&addr3).await.is_some());
    }

    #[tokio::test]
    async fn registry_full_error_when_no_offline_peers() {
        // Create a registry with max size of 2
        let registry = PeerRegistry::new(3, 2);
        let addr1 = PeerAddress::new(&[1, 0, 0, 0, 0, 0]).unwrap();
        let addr2 = PeerAddress::new(&[2, 0, 0, 0, 0, 0]).unwrap();
        let addr3 = PeerAddress::new(&[3, 0, 0, 0, 0, 0]).unwrap();

        // Add two active peers
        registry.upsert(addr1, 100, None).await.unwrap();
        registry.upsert(addr2, 200, None).await.unwrap();
        assert_eq!(registry.len().await, 2);

        // Both peers are active, no offline peers to evict
        // Adding a third peer should fail
        let result = registry.upsert(addr3, 300, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn registry_evicts_oldest_among_multiple_offline() {
        // Create a registry with max size of 3
        let registry = PeerRegistry::new(1, 3);
        let addr1 = PeerAddress::new(&[1, 0, 0, 0, 0, 0]).unwrap();
        let addr2 = PeerAddress::new(&[2, 0, 0, 0, 0, 0]).unwrap();
        let addr3 = PeerAddress::new(&[3, 0, 0, 0, 0, 0]).unwrap();
        let addr4 = PeerAddress::new(&[4, 0, 0, 0, 0, 0]).unwrap();

        // Add three peers with different timestamps
        registry.upsert(addr1, 100, None).await.unwrap(); // oldest
        registry.upsert(addr2, 200, None).await.unwrap();
        registry.upsert(addr3, 300, None).await.unwrap();

        // Mark all as offline
        registry.tick_heartbeats(1300, 1000).await;

        // Add new peer - should evict addr1 (last_seen=100, oldest)
        registry.upsert(addr4, 400, None).await.unwrap();

        assert!(registry.get(&addr1).await.is_none()); // evicted
        assert!(registry.get(&addr2).await.is_some());
        assert!(registry.get(&addr3).await.is_some());
        assert!(registry.get(&addr4).await.is_some());
    }
}
