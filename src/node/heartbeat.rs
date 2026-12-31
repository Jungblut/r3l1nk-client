//! Heartbeat configuration for peer liveness detection.

/// Configuration for heartbeat behavior.
#[derive(Debug, Clone, Copy)]
pub struct HeartbeatConfig {
    /// Interval between heartbeat broadcasts (in milliseconds).
    ///
    /// Use the same value on all nodes: it is also how often peers are expected to be heard.
    pub interval_ms: u64,
    /// Acknowledgments arriving later than this (in milliseconds) are not used for RTT.
    pub ack_timeout_ms: u64,
    /// Whether to acknowledge received heartbeats, which lets peers measure RTT.
    ///
    /// Liveness does not need this. Every peer acknowledges every heartbeat, so
    /// traffic grows with the square of the number of peers.
    pub respond_to_heartbeats: bool,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            ack_timeout_ms: 500,
            respond_to_heartbeats: true,
        }
    }
}

impl HeartbeatConfig {
    /// Create a fast heartbeat config for testing.
    pub fn fast() -> Self {
        Self {
            interval_ms: 100,
            ack_timeout_ms: 50,
            respond_to_heartbeats: true,
        }
    }

    /// Create a slow heartbeat config for power-sensitive applications.
    pub fn power_saving() -> Self {
        Self {
            interval_ms: 10_000,
            ack_timeout_ms: 2000,
            respond_to_heartbeats: true,
        }
    }
}
