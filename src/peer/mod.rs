//! Peer management for mesh network communication.
//!
//! This module provides the core abstractions for managing peers in the mesh network:
//!
//! - [`PeerInfo`]: Information about a known peer
//! - [`PeerRegistry`]: Registry for tracking all known peers
//! - [`PeerState`]: Liveness of a peer
//! - [`PeerEvent`]: Notification when something about a peer changes
//!
//! # Heartbeat System
//!
//! Peers maintain liveness through periodic heartbeats. [`MeshNode::run`](crate::node::MeshNode::run)
//! sends them and marks silent peers as degraded, then offline.

mod event;
mod registry;

pub(crate) use event::EventQueue;
pub use event::PeerEvent;
pub use registry::{PeerInfo, PeerRegistry, PeerState, Upserted};
