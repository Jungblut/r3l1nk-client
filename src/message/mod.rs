//! Message types and fragmentation for mesh network communication.
//!
//! This module provides protocol-agnostic message types that handle
//! automatic fragmentation for protocols with size limits (like ESP-NOW's 250 bytes).
//!
//! # Message Types
//!
//! - [`MeshMessage`]: High-level message wrapper with automatic fragmentation
//! - [`Fragment`]: Individual packet fragment for transmission
//! - [`Envelope`]: Wire format for all protocol messages
//!
//! # Fragmentation
//!
//! Large messages are automatically split into fragments that fit within
//! the transport's MTU. The [`Fragmenter`] and [`Reassembler`] handle this transparently.

mod fragment;
mod types;

pub use fragment::{Fragmenter, Reassembler, ReassemblyBuffer};
pub use types::{Envelope, EnvelopeContent, MessageId, MessageKind, MeshMessage, SystemMessage};

