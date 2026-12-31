//! Post-quantum authentication and encryption between peers.
//!
//! Every robot has an X.509 certificate, signed by a certificate authority (CA) that
//! all robots trust. Two peers run a mutual handshake before they exchange anything else:
//!
//! 1. The peer with the lower address sends an ephemeral ML-KEM-768 key.
//! 2. The other one answers with a ciphertext, its certificate and an ML-DSA-44
//!    signature over everything exchanged so far.
//! 3. The first one validates that, and sends its own certificate and signature.
//!
//! Both then derive fresh keys and seal every packet with ChaCha20-Poly1305. Packets
//! that are forged, replayed or not sealed at all are ignored.
//!
//! See `tests/fixtures/generate.sh` for how to issue certificates with OpenSSL.
//!
//! # Limits
//!
//! - Anyone in radio range can still jam the channel or disturb handshakes in progress.
//! - Peers' certificates and addresses are visible to eavesdroppers.
//! - Handshakes need about 136 KB of stack (measured on a PC), wherever [`MeshNode::run`] is polled. Loading a
//!   [`NodeIdentity`] and creating a node need as much.
//! - The cryptography crates used have not been independently audited.
//!
//! [`MeshNode::run`]: crate::node::MeshNode::run

mod certificate;
mod handshake;
mod protocol;
mod session;

pub use certificate::{NodeIdentity, TrustAnchor, VerifiedCertificate, verify_certificate};
pub(crate) use protocol::{Output, Security};

use alloc::vec::Vec;

/// Everything a node needs to authenticate itself and its peers.
pub struct SecurityConfig {
    /// This node's certificate and private key.
    pub identity: NodeIdentity,
    /// The CAs whose certificates are accepted.
    pub trust_anchors: Vec<TrustAnchor>,
    /// Serial numbers of revoked certificates, as big-endian bytes.
    pub revoked_serials: Vec<Vec<u8>>,
    /// Fills a buffer from a cryptographically secure random number generator.
    ///
    /// All security depends on this. On an ESP32, `esp_fill_random` is only
    /// secure while Wi-Fi or Bluetooth is enabled.
    pub fill_random: fn(&mut [u8]),
    /// Current Unix time in seconds, to check certificate validity.
    ///
    /// While this returns `None`, no peer can be authenticated.
    pub unix_time: fn() -> Option<u64>,
    /// Replace session keys after this time (in milliseconds).
    pub rekey_interval_ms: u64,
    /// Give up on an unfinished handshake after this time (in milliseconds).
    pub handshake_timeout_ms: u64,
}

impl SecurityConfig {
    /// Create a configuration with a single CA and default timeouts.
    pub fn new(
        identity: NodeIdentity,
        trust_anchor: TrustAnchor,
        fill_random: fn(&mut [u8]),
        unix_time: fn() -> Option<u64>,
    ) -> Self {
        Self {
            identity,
            trust_anchors: alloc::vec![trust_anchor],
            revoked_serials: Vec::new(),
            fill_random,
            unix_time,
            rekey_interval_ms: 3_600_000,
            handshake_timeout_ms: 10_000,
        }
    }
}

/// Adapts [`SecurityConfig::fill_random`] to the crypto crates.
pub(crate) struct Random(pub fn(&mut [u8]));

impl rand_core::TryRng for Random {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        (self.0)(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        (self.0)(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        (self.0)(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Random {}
