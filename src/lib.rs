//! # r3l1nk-client
//!
//! A mesh network client library for robotic communication.
//!
//! This library enables robots to communicate with each other over a mesh network topology,
//! with a focus on peer-to-peer communication, automatic peer discovery via heartbeats,
//! and support for pluggable transport backends.
//!
//! ## Features
//!
//! - **Peer-centric design**: All communication centers around peers that broadcast,
//!   receive, and track each other using heartbeats
//! - **Async from the ground up**: Built on Embassy for efficient async operation
//! - **Protocol agnostic**: Start with ESP-NOW, swap to gRPC, BLE, or any other transport
//! - **Automatic fragmentation**: Large messages are transparently split and reassembled
//! - **Testable**: Clean abstractions with mock implementations for easy testing
//!
//! ## Quick Start
//!
//! ```ignore
//! use r3l1nk_client::prelude::*;
//! use r3l1nk_client::transport::mock::MockTransport;
//!
//! // Create a mesh node with a mock transport (for testing)
//! let addr = PeerAddress::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]).unwrap();
//! let transport = MockTransport::new(addr);
//! let node = MeshNode::new(transport, MeshNodeConfig::with_name("my-robot"));
//!
//! // Broadcast a message to all peers
//! node.broadcast(b"Hello mesh!").await.unwrap();
//!
//! // Receive messages
//! let msg = node.receive().await.unwrap();
//! println!("Received from {:?}: {:?}", msg.source, msg.payload);
//! ```
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                        MeshNode                             │
//! │  ┌─────────────┐  ┌──────────────┐  ┌───────────────────┐  │
//! │  │ PeerRegistry│  │HeartbeatSvc  │  │ Fragmenter/       │  │
//! │  │             │  │              │  │ Reassembler       │  │
//! │  └─────────────┘  └──────────────┘  └───────────────────┘  │
//! └────────────────────────────┬────────────────────────────────┘
//!                              │
//!                     ┌────────┴────────┐
//!                     │   Transport     │ (trait)
//!                     └────────┬────────┘
//!           ┌──────────────────┼──────────────────┐
//!           │                  │                  │
//!    ┌──────┴──────┐   ┌───────┴──────┐   ┌──────┴──────┐
//!    │  ESP-NOW    │   │    gRPC      │   │    Mock     │
//!    │  Transport  │   │  Transport   │   │  Transport  │
//!    └─────────────┘   └──────────────┘   └─────────────┘
//! ```
//!
//! ## Module Overview
//!
//! - [`transport`]: Transport layer abstraction for pluggable backends
//! - [`message`]: Message types and automatic fragmentation
//! - [`peer`]: Peer tracking and registry
//! - [`node`]: High-level mesh node API
//! - [`error`]: Error types

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod error;
pub mod message;
pub mod node;
pub mod peer;
pub mod transport;

/// Prelude module for convenient imports.
///
/// ```ignore
/// use r3l1nk_client::prelude::*;
/// ```
pub mod prelude {
    pub use crate::error::{Error, Result};
    pub use crate::message::{Envelope, MeshMessage, MessageKind, SystemMessage};
    pub use crate::node::{HeartbeatConfig, MeshNode, MeshNodeConfig};
    pub use crate::peer::{PeerInfo, PeerRegistry, PeerState};
    pub use crate::transport::{PeerAddress, Transport, TransportCapabilities};
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::prelude::*;
    use crate::transport::mock::MockTransport;

    #[test]
    fn prelude_imports_work() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);
        let _node = MeshNode::new(transport, MeshNodeConfig::default());
    }

    #[tokio::test]
    async fn integration_broadcast_and_receive() {
        use crate::transport::ReceivedData;
        use heapless::Vec as HeaplessVec;

        // Create two nodes
        let addr1 = PeerAddress::new(&[1, 1, 1, 1, 1, 1]).unwrap();
        let addr2 = PeerAddress::new(&[2, 2, 2, 2, 2, 2]).unwrap();

        let transport1 = MockTransport::new(addr1);
        let transport2 = MockTransport::new(addr2);

        let node1 = MeshNode::new(transport1, MeshNodeConfig::with_name("node1"));
        let node2 = MeshNode::new(transport2, MeshNodeConfig::with_name("node2"));

        // Node1 "broadcasts" - we simulate node2 receiving it
        let msg_id = node1.broadcast(b"hello from node1").await.unwrap();

        // Create what node2 would receive
        let envelope =
            Envelope::complete(addr1, msg_id, MessageKind::Data, b"hello from node1").unwrap();
        let bytes = envelope.to_bytes().unwrap();
        let mut payload = HeaplessVec::new();
        payload.extend_from_slice(&bytes).unwrap();

        let received = ReceivedData {
            source: addr1,
            payload,
            rssi: Some(-50),
        };

        // Node2 processes the received message
        let msg = node2.process_received(received, 1).await.unwrap();
        assert!(msg.is_some());

        let msg = msg.unwrap();
        assert_eq!(msg.source, addr1);
        assert_eq!(msg.payload, b"hello from node1");

        // Node2 should now know about node1
        let peers = node2.all_peers().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].address, addr1);
    }
}
