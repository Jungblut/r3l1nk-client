//! Mesh network node implementation.
//!
//! This module provides the high-level [`MeshNode`] abstraction that combines
//! transport, message handling, peer tracking, and heartbeat services.
//!
//! # Example
//!
//! ```
//! use r3l1nk_client::{error::Result, node::MeshNode, transport::Transport};
//!
//! /// Spawn this as a background task; it returns after `node.stop()`.
//! async fn node_task<T: Transport>(node: &MeshNode<T>) {
//!     node.run().await;
//! }
//!
//! async fn say_hello<T: Transport>(node: &MeshNode<T>) -> Result<()> {
//!     node.broadcast(b"hello peers!").await?;
//!     Ok(())
//! }
//! ```

mod config;
mod heartbeat;
mod inbox;
mod mesh_node;
mod reliable;
mod shared;

pub use config::MeshNodeConfig;
pub use heartbeat::HeartbeatConfig;
pub use mesh_node::{MeshNode, ReceivedMessage};
pub use reliable::ReliableConfig;
