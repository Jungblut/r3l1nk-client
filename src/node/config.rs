//! Configuration for mesh node.

use super::heartbeat::HeartbeatConfig;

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
    /// Enable automatic peer discovery.
    pub auto_discovery: bool,
    /// Timeout for message reassembly (in milliseconds).
    pub reassembly_timeout_ms: u64,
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

    /// Disable automatic discovery.
    pub fn no_auto_discovery(mut self) -> Self {
        self.auto_discovery = false;
        self
    }
}


