//! # r3l1nk-client
//!
//! A peer-to-peer communication library for robots.
//!
//! Robots in direct range of each other exchange messages without a central server, with
//! automatic peer discovery via heartbeats, and support for pluggable transport backends.
//! Messages are not relayed between peers. Delivery is best effort, unless you use
//! [`send_reliable`](node::MeshNode::send_reliable).
//!
//! Nodes authenticate each other with certificates and encrypt all messages, using
//! post-quantum cryptography; see [`security`].
//!
//! ## Features
//!
//! - **Peer-centric design**: All communication centers around peers that broadcast,
//!   receive, and track each other using heartbeats
//! - **Async from the ground up**: Built on Embassy for efficient async operation
//! - **Protocol agnostic**: ESP-NOW and UDP, or implement the `Transport` trait for others
//! - **Reliable when needed**: Messages can be confirmed and repeated, and urgent ones overtake
//!   others
//! - **Typed messages**: Send your own structs and enums, and receive each kind where it is
//!   needed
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
//! // Every robot has its own certificate and key, and all of them trust the same CA
//! # macro_rules! load { ($f:expr) => { include_bytes!(concat!("../tests/fixtures/", $f)) } }
//! let security = |certificate: &[u8], key: &[u8]| {
//!     SecurityConfig::new(
//!         NodeIdentity::from_der(certificate, key).unwrap(),
//!         TrustAnchor::from_der(load!("ca.crt.der")).unwrap(),
//!         |buf| getrandom::fill(buf).unwrap(),
//!         || std::time::UNIX_EPOCH.elapsed().ok().map(|t| t.as_secs()),
//!     )
//! };
//! let alice = MeshNode::new(
//!     network.join(alice_addr),
//!     MeshNodeConfig::with_name("alice"),
//!     security(load!("robot1.crt.der"), load!("robot1.key.der")),
//! )?;
//! let bob = MeshNode::new(
//!     network.join(bob_addr),
//!     MeshNodeConfig::with_name("bob"),
//!     security(load!("robot2.crt.der"), load!("robot2.key.der")),
//! )?;
//!
//! // `run` drives a node; normally you spawn it as a background task
//! let talk = async {
//!     // Sending fails until the peers have authenticated each other
//!     while alice.send(bob_addr, b"Hello Bob!").await.is_err() {
//!         tokio::time::sleep(std::time::Duration::from_millis(50)).await;
//!     }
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
//! `embassy-time` driver. On a desktop, enable
//! the `std` feature, and `udp` for a transport that works between computers. On an ESP32 with ESP-IDF, enable `esp-idf`, which also adds the ESP-NOW
//! transport; `examples/esp32` is a complete program. Other embedded HALs usually provide both.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                        MeshNode                             │
//! │  ┌─────────────┐  ┌──────────────┐  ┌───────────────────┐  │
//! │  │ PeerRegistry│  │   Security   │  │ Fragmenter/       │  │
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
//!    │  ESP-NOW    │   │     UDP      │   │    Mock     │
//!    │  Transport  │   │  Transport   │   │  Transport  │
//!    └─────────────┘   └──────────────┘   └─────────────┘
//! ```
//!
//! ## Module Overview
//!
//! - [`transport`]: Transport layer abstraction for pluggable backends
//! - [`message`]: Message types and automatic fragmentation
//! - [`peer`]: Peer tracking and registry
//! - [`security`]: Post-quantum authentication and encryption
//! - [`node`]: High-level mesh node API
//! - [`error`]: Error types

#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(feature = "udp")]
extern crate std;

pub mod error;
pub mod message;
pub mod node;
pub mod peer;
pub mod security;
pub mod transport;

/// Makes sure that the code in the README compiles.
#[cfg(all(doctest, feature = "udp"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// Prelude module for convenient imports.
///
/// ```
/// use r3l1nk_client::prelude::*;
/// ```
pub mod prelude {
    pub use crate::error::{Error, Result};
    pub use crate::message::{
        Channel, Envelope, MeshMessage, Message, MessageKind, Priority, Received, SendOptions,
        SystemMessage,
    };
    pub use crate::node::{
        HeartbeatConfig, MeshNode, MeshNodeConfig, ReceivedMessage, ReliableConfig,
    };
    pub use crate::peer::{PeerEvent, PeerInfo, PeerRegistry, PeerState};
    pub use crate::security::{NodeIdentity, SecurityConfig, TrustAnchor};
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
        let _node = MeshNode::new_insecure(transport, MeshNodeConfig::default());
    }
}
