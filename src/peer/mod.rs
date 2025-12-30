//! Peer management for mesh network communication.
//!
//! This module provides the core abstractions for managing peers in the mesh network:
//!
//! - [`PeerInfo`]: Information about a known peer
//! - [`PeerRegistry`]: Registry for tracking all known peers
//! - [`Peer`]: High-level async API for mesh communication
//!
//! # Heartbeat System
//!
//! Peers maintain liveness through periodic heartbeats. The [`HeartbeatService`]
//! handles sending and tracking heartbeat responses.

mod registry;

pub use registry::{PeerInfo, PeerRegistry, PeerState};


