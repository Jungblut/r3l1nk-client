//! Transport layer abstraction for pluggable network backends.
//!
//! This module defines the core traits that any network transport must implement,
//! allowing the mesh network to work over ESP-NOW, UDP, BLE, or any other protocol.
//!
//! # Design Goals
//!
//! - **Protocol agnostic**: Hide protocol-specific details like packet size limits
//! - **Async first**: All operations are async using Embassy primitives
//! - **Testable**: Easy to mock for unit testing
//!
//! # Example
//!
//! ```
//! use r3l1nk_client::transport::Transport;
//!
//! async fn example<T: Transport>(transport: &T) {
//!     let data = b"hello peers!";
//!     transport.broadcast(data).await.unwrap();
//! }
//! ```

mod traits;

pub use traits::*;

#[cfg(feature = "mock")]
pub mod mock;

#[cfg(feature = "udp")]
pub mod udp;

#[cfg(all(feature = "esp-idf", target_os = "espidf"))]
pub mod espnow;
