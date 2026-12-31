//! # r3l1nk-client
//!
//! A peer-to-peer communication library for robots.
//!
//! Robots in direct range of each other exchange messages without a central server, with
//! automatic peer discovery via heartbeats, and support for pluggable transport backends.
//! Messages are not relayed between peers, and delivery is best effort.
//!
//! ## Features
//!
//! - **Peer-centric design**: All communication centers around peers that broadcast,
//!   receive, and track each other using heartbeats
//! - **Async from the ground up**: Built on Embassy for efficient async operation
//! - **Protocol agnostic**: Start with ESP-NOW, or implement the `Transport` trait for others
//! - **Automatic fragmentation**: Large messages are transparently split and reassembled
//! - **Testable**: Clean abstractions with mock implementations for easy testing
//!
//! ## Quick Start
//!
//! ```
//! use r3l1nk_client::prelude::*;
//! use r3l1nk_client::transport::mock::MockNetwork;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<()> {
//! // An in-memory network (for testing); on a robot, use a real transport
//! let network = MockNetwork::new();
//! let alice_addr = PeerAddress::new(&[1; 6]).unwrap();
//! let bob_addr = PeerAddress::new(&[2; 6]).unwrap();
//!
//! let alice = MeshNode::new(network.join(alice_addr), MeshNodeConfig::with_name("alice"));
//! let bob = MeshNode::new(network.join(bob_addr), MeshNodeConfig::with_name("bob"));
//!
//! // `run` drives a node; normally you spawn it as a background task
//! let talk = async {
//!     alice.send(bob_addr, b"Hello Bob!").await?;
//!     let msg = bob.receive().await?;
//!     assert_eq!(msg.source, alice_addr);
//!     assert_eq!(msg.payload, b"Hello Bob!");
//!     alice.stop();
//!     bob.stop();
//!     Ok(())
//! };
//! let (_, _, result) = tokio::join!(alice.run(), bob.run(), talk);
//! result
//! # }
//! ```
//!
//! ## Platform support
//!
//! The crate is `no_std` and needs a `critical-section` implementation and an
//! `embassy-time` driver. Embedded HALs usually provide both. On a desktop, enable the
//! `std` feature.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                        MeshNode                             │
//! │  ┌─────────────┐  ┌──────────────┐  ┌───────────────────┐  │
//! │  │ PeerRegistry│  │ HeartbeatSvc │  │ Fragmenter/       │  │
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
/// ```
/// use r3l1nk_client::prelude::*;
/// ```
pub mod prelude {
    pub use crate::error::{Error, Result};
    pub use crate::message::{Envelope, MeshMessage, MessageKind, SystemMessage};
    pub use crate::node::{HeartbeatConfig, MeshNode, MeshNodeConfig, ReceivedMessage};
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
}
