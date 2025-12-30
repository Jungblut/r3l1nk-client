//! Transport layer abstraction for pluggable network backends.
//!
//! This module defines the core traits that any network transport must implement,
//! allowing the mesh network to work over ESP-NOW, gRPC, BLE, or any other protocol.
//!
//! # Design Goals
//!
//! - **Protocol agnostic**: Hide protocol-specific details like packet size limits
//! - **Async first**: All operations are async using Embassy primitives
//! - **Testable**: Easy to mock for unit testing
//!
//! # Example
//!
//! ```ignore
//! use r3l1nk_client::transport::{Transport, TransportConfig};
//!
//! async fn example<T: Transport>(transport: &T) {
//!     let data = b"hello mesh!";
//!     transport.broadcast(data).await.unwrap();
//! }
//! ```

mod traits;

pub use traits::*;

#[cfg(feature = "mock")]
pub mod mock;

