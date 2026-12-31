//! Configuration for mesh node.

use super::heartbeat::HeartbeatConfig;
use super::reliable::ReliableConfig;

/// Configuration for a mesh node.
#[derive(Debug, Clone)]
pub struct MeshNodeConfig {
    /// Human-readable name for this node.
    pub name: Option<&'static str>,
    /// Heartbeat configuration.
    pub heartbeat: HeartbeatConfig,
    /// Maximum number of peers to track.
    pub max_peers: usize,
    /// Maximum missed heartbeats before marking peer offline.
    pub max_missed_heartbeats: u8,
    /// Announce our name when the node starts and whenever a new peer appears.
    pub auto_discovery: bool,
    /// Timeout for message reassembly (in milliseconds).
    pub reassembly_timeout_ms: u64,
    /// Drop received messages that the application hasn't read after this time (in
    /// milliseconds), e.g. because outdated positions are worse than none.
    ///
    /// Reliable messages are kept, because their senders know that they arrived.
    pub max_message_age_ms: Option<u64>,
    /// How long to try to deliver reliable messages.
    pub reliable: ReliableConfig,
    /// First message ID to use.
    ///
    /// Set this to a random number (e.g. from the hardware RNG) on every boot, so
    /// that peers can't confuse messages from before and after a restart. If it is 0, nodes
    /// with security choose a random one themselves.
    pub initial_message_id: u32,
}

impl Default for MeshNodeConfig {
    fn default() -> Self {
        Self {
            name: None,
            heartbeat: HeartbeatConfig::default(),
            max_peers: 20,
            max_missed_heartbeats: 3,
            auto_discovery: true,
            reassembly_timeout_ms: 5000,
            max_message_age_ms: None,
            reliable: ReliableConfig::default(),
            initial_message_id: 0,
        }
    }
}

impl MeshNodeConfig {
    /// Create a new configuration with a custom name.
    pub fn with_name(name: &'static str) -> Self {
        Self {
            name: Some(name),
            ..Default::default()
        }
    }

    /// Set heartbeat configuration.
    pub fn heartbeat(mut self, config: HeartbeatConfig) -> Self {
        self.heartbeat = config;
        self
    }

    /// Drop received messages that the application hasn't read after this time.
    pub fn max_message_age_ms(mut self, age: u64) -> Self {
        self.max_message_age_ms = Some(age);
        self
    }

    /// Set how long to try to deliver reliable messages.
    pub fn reliable(mut self, config: ReliableConfig) -> Self {
        self.reliable = config;
        self
    }

    /// Set the first message ID, ideally a random number on every boot.
    pub fn initial_message_id(mut self, id: u32) -> Self {
        self.initial_message_id = id;
        self
    }

    /// Disable automatic discovery.
    pub fn no_auto_discovery(mut self) -> Self {
        self.auto_discovery = false;
        self
    }
}
