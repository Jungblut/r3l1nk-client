//! Mesh network node implementation.
//!
//! This module provides the high-level [`MeshNode`] abstraction that combines
//! transport, message handling, peer tracking, and heartbeat services.
//!
//! # Example
//!
//! ```ignore
//! use r3l1nk_client::node::{MeshNode, MeshNodeConfig};
//! use r3l1nk_client::transport::mock::MockTransport;
//!
//! async fn example() {
//!     let transport = MockTransport::new(addr);
//!     let config = MeshNodeConfig::default();
//!     let node = MeshNode::new(transport, config);
//!     
//!     // Start the node
//!     node.start().await.unwrap();
//!     
//!     // Send a message
//!     node.broadcast(b"hello mesh!").await.unwrap();
//! }
//! ```

mod config;
mod heartbeat;
mod mesh_node;

pub use config::MeshNodeConfig;
pub use heartbeat::HeartbeatConfig;
pub use mesh_node::MeshNode;


