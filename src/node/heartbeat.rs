//! Heartbeat service for peer liveness detection.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};

use crate::error::Result;
use crate::message::{Envelope, MessageKind, SystemMessage};
use crate::peer::PeerRegistry;
use crate::transport::{PeerAddress, Transport};

/// Configuration for heartbeat behavior.
#[derive(Debug, Clone, Copy)]
pub struct HeartbeatConfig {
    /// Interval between heartbeat broadcasts (in milliseconds).
    pub interval_ms: u64,
    /// Timeout for heartbeat acknowledgments (in milliseconds).
    pub ack_timeout_ms: u64,
    /// Whether to respond to received heartbeats.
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

/// Service that handles heartbeat sending and processing.
#[allow(dead_code)]
pub struct HeartbeatService<T: Transport> {
    transport: T,
    config: HeartbeatConfig,
    sequence: AtomicU32,
    running: AtomicBool,
    stop_signal: Signal<CriticalSectionRawMutex, ()>,
}

#[allow(dead_code)]
impl<T: Transport> HeartbeatService<T> {
    /// Create a new heartbeat service.
    pub fn new(transport: T, config: HeartbeatConfig) -> Self {
        Self {
            transport,
            config,
            sequence: AtomicU32::new(0),
            running: AtomicBool::new(false),
            stop_signal: Signal::new(),
        }
    }

    /// Get the next sequence number.
    pub fn next_sequence(&self) -> u32 {
        self.sequence.fetch_add(1, Ordering::SeqCst)
    }

    /// Send a heartbeat broadcast.
    pub async fn send_heartbeat(&self, message_id: u32) -> Result<u32> {
        let sequence = self.next_sequence();
        let msg = SystemMessage::Heartbeat {
            sequence,
            timestamp: None, // Would be set from RTC if available
        };

        let payload = postcard::to_allocvec(&msg)
            .map_err(|_| crate::error::SerializationError::SerializeFailed)?;

        let envelope = Envelope::complete(
            self.transport.local_address(),
            message_id,
            MessageKind::System,
            &payload,
        )
        .ok_or(crate::error::SerializationError::BufferTooSmall)?;

        let bytes = envelope
            .to_bytes()
            .ok_or(crate::error::SerializationError::BufferTooSmall)?;
        self.transport.broadcast(&bytes).await?;

        Ok(sequence)
    }

    /// Send a heartbeat acknowledgment to a specific peer.
    pub async fn send_heartbeat_ack(
        &self,
        destination: PeerAddress,
        sequence: u32,
        message_id: u32,
    ) -> Result<()> {
        let msg = SystemMessage::HeartbeatAck { sequence };
        let payload = postcard::to_allocvec(&msg)
            .map_err(|_| crate::error::SerializationError::SerializeFailed)?;

        let envelope = Envelope::complete(
            self.transport.local_address(),
            message_id,
            MessageKind::System,
            &payload,
        )
        .ok_or(crate::error::SerializationError::BufferTooSmall)?;

        let bytes = envelope
            .to_bytes()
            .ok_or(crate::error::SerializationError::BufferTooSmall)?;
        self.transport.send(destination, &bytes).await?;

        Ok(())
    }

    /// Run the heartbeat service loop.
    ///
    /// This is designed to be spawned as a task.
    pub async fn run(&self, registry: &PeerRegistry, message_id_generator: impl Fn() -> u32) {
        self.running.store(true, Ordering::SeqCst);
        let interval = Duration::from_millis(self.config.interval_ms);

        loop {
            // Check for stop signal
            if !self.running.load(Ordering::SeqCst) {
                break;
            }

            // Send heartbeat
            let msg_id = message_id_generator();
            if let Err(e) = self.send_heartbeat(msg_id).await {
                log::warn!("Failed to send heartbeat: {}", e);
            }

            // Update registry to track missed heartbeats
            registry.tick_heartbeats().await;

            // Wait for next interval or stop signal
            embassy_futures::select::select(Timer::after(interval), self.stop_signal.wait()).await;
        }
    }

    /// Stop the heartbeat service.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        self.stop_signal.signal(());
    }

    /// Check if the service is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Get the current sequence number.
    pub fn current_sequence(&self) -> u32 {
        self.sequence.load(Ordering::SeqCst)
    }

    /// Get the configuration.
    pub fn config(&self) -> HeartbeatConfig {
        self.config
    }
}

/// Tracks pending heartbeat acknowledgments for RTT calculation.
#[allow(dead_code)]
pub struct PendingHeartbeat {
    /// Sequence number of the heartbeat.
    pub sequence: u32,
    /// When the heartbeat was sent.
    pub sent_at: Instant,
}

#[allow(dead_code)]
impl PendingHeartbeat {
    /// Create a new pending heartbeat.
    pub fn new(sequence: u32) -> Self {
        Self {
            sequence,
            sent_at: Instant::now(),
        }
    }

    /// Calculate RTT in milliseconds.
    pub fn rtt_ms(&self) -> u16 {
        self.sent_at.elapsed().as_millis() as u16
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;
    use crate::transport::mock::MockTransport;

    #[tokio::test]
    async fn heartbeat_sequence_increments() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);
        let service = HeartbeatService::new(transport, HeartbeatConfig::fast());

        assert_eq!(service.next_sequence(), 0);
        assert_eq!(service.next_sequence(), 1);
        assert_eq!(service.next_sequence(), 2);
        assert_eq!(service.current_sequence(), 3);
    }

    #[tokio::test]
    async fn heartbeat_sends_message() {
        let addr = PeerAddress::new(&[1, 2, 3, 4, 5, 6]).unwrap();
        let transport = MockTransport::new(addr);
        let service = HeartbeatService::new(transport, HeartbeatConfig::fast());

        let sequence: u32 = service.send_heartbeat(1).await.unwrap();
        assert_eq!(sequence, 0);
    }
}
