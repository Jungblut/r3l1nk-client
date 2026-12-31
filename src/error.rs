//! Error types for the r3l1nk mesh network library.

use core::fmt;

/// Result type alias using [`Error`] as the default error type.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Main error type for the r3l1nk library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Transport layer error with a description.
    Transport(TransportError),
    /// Message serialization/deserialization failed.
    Serialization(SerializationError),
    /// Peer-related error.
    Peer(PeerError),
    /// Message fragmentation error.
    Fragmentation(FragmentationError),
    /// Peer authentication error.
    Security(SecurityError),
    /// Operation timed out.
    Timeout,
    /// Channel is full, cannot send.
    ChannelFull,
    /// Channel was closed.
    ChannelClosed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Transport(e) => write!(f, "transport error: {}", e),
            Error::Serialization(e) => write!(f, "serialization error: {}", e),
            Error::Peer(e) => write!(f, "peer error: {}", e),
            Error::Fragmentation(e) => write!(f, "fragmentation error: {}", e),
            Error::Security(e) => write!(f, "security error: {}", e),
            Error::Timeout => write!(f, "operation timed out"),
            Error::ChannelFull => write!(f, "channel is full"),
            Error::ChannelClosed => write!(f, "channel was closed"),
        }
    }
}

impl core::error::Error for Error {}

/// Transport-specific errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Failed to initialize the transport.
    InitializationFailed,
    /// Failed to send data.
    SendFailed,
    /// Failed to receive data.
    ReceiveFailed,
    /// Transport is not connected.
    NotConnected,
    /// Invalid peer address.
    InvalidAddress,
    /// Transport-specific error with code.
    Other(i32),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::InitializationFailed => write!(f, "initialization failed"),
            TransportError::SendFailed => write!(f, "send failed"),
            TransportError::ReceiveFailed => write!(f, "receive failed"),
            TransportError::NotConnected => write!(f, "not connected"),
            TransportError::InvalidAddress => write!(f, "invalid address"),
            TransportError::Other(code) => write!(f, "transport error code: {}", code),
        }
    }
}

/// Serialization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializationError {
    /// Failed to serialize data.
    SerializeFailed,
    /// Failed to deserialize data.
    DeserializeFailed,
    /// Buffer too small.
    BufferTooSmall,
    /// The message is of another type.
    WrongChannel,
}

impl fmt::Display for SerializationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SerializationError::SerializeFailed => write!(f, "serialization failed"),
            SerializationError::DeserializeFailed => write!(f, "deserialization failed"),
            SerializationError::BufferTooSmall => write!(f, "buffer too small"),
            SerializationError::WrongChannel => write!(f, "message is of another type"),
        }
    }
}

/// Peer-related errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerError {
    /// Peer not found in registry.
    NotFound,
    /// Peer is not responding (heartbeat timeout).
    Unresponsive,
    /// Maximum number of peers reached.
    RegistryFull,
    /// Duplicate peer address.
    Duplicate,
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerError::NotFound => write!(f, "peer not found"),
            PeerError::Unresponsive => write!(f, "peer unresponsive"),
            PeerError::RegistryFull => write!(f, "peer registry full"),
            PeerError::Duplicate => write!(f, "duplicate peer"),
        }
    }
}

/// Fragmentation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FragmentationError {
    /// Message too large to fragment.
    MessageTooLarge,
    /// The transport MTU leaves no room for payload after the envelope overhead.
    MtuTooSmall,
    /// Missing fragments in reassembly.
    MissingFragments,
    /// Invalid fragment sequence.
    InvalidSequence,
    /// Fragment reassembly timed out.
    ReassemblyTimeout,
}

impl fmt::Display for FragmentationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FragmentationError::MessageTooLarge => write!(f, "message too large"),
            FragmentationError::MtuTooSmall => write!(f, "transport MTU too small"),
            FragmentationError::MissingFragments => write!(f, "missing fragments"),
            FragmentationError::InvalidSequence => write!(f, "invalid fragment sequence"),
            FragmentationError::ReassemblyTimeout => write!(f, "reassembly timed out"),
        }
    }
}

/// Errors of peer authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    /// There is no authenticated session with this peer yet. A handshake has been
    /// requested; try again once the peer is authenticated.
    NotAuthenticated,
    /// A certificate was rejected.
    Certificate(CertificateError),
    /// The peer sent a malformed handshake message, or couldn't prove that it owns its
    /// certificate.
    HandshakeFailed,
    /// Certificates can't be checked because the current time is unknown.
    ClockUnavailable,
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecurityError::NotAuthenticated => write!(f, "peer not authenticated"),
            SecurityError::Certificate(e) => write!(f, "invalid certificate: {}", e),
            SecurityError::HandshakeFailed => write!(f, "handshake failed"),
            SecurityError::ClockUnavailable => write!(f, "current time unknown"),
        }
    }
}

/// Why a certificate or its private key was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateError {
    /// Not a valid X.509 v3 certificate in DER form, or too large.
    Malformed,
    /// Uses something other than ML-DSA-44.
    UnsupportedAlgorithm,
    /// Not issued by a trusted CA.
    UnknownIssuer,
    /// The CA's signature is wrong.
    InvalidSignature,
    /// The validity period has not started.
    NotYetValid,
    /// The validity period is over.
    Expired,
    /// The certificate has been revoked.
    Revoked,
    /// The certificate is not meant for this purpose.
    InvalidUsage,
    /// Contains a critical extension we don't know.
    UnknownCriticalExtension,
    /// Doesn't name exactly one valid peer address.
    InvalidAddress,
    /// Issued for a different peer address.
    WrongAddress,
    /// The private key is malformed or in an unsupported format.
    InvalidKey,
    /// The private key doesn't belong to the certificate.
    KeyMismatch,
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CertificateError::Malformed => "malformed",
            CertificateError::UnsupportedAlgorithm => "unsupported algorithm",
            CertificateError::UnknownIssuer => "unknown issuer",
            CertificateError::InvalidSignature => "invalid signature",
            CertificateError::NotYetValid => "not yet valid",
            CertificateError::Expired => "expired",
            CertificateError::Revoked => "revoked",
            CertificateError::InvalidUsage => "not valid for this usage",
            CertificateError::UnknownCriticalExtension => "unknown critical extension",
            CertificateError::InvalidAddress => "no valid peer address",
            CertificateError::WrongAddress => "issued for a different address",
            CertificateError::InvalidKey => "invalid private key",
            CertificateError::KeyMismatch => "private key does not match",
        })
    }
}

impl core::error::Error for CertificateError {}

impl From<SecurityError> for Error {
    fn from(e: SecurityError) -> Self {
        Error::Security(e)
    }
}

impl From<TransportError> for Error {
    fn from(e: TransportError) -> Self {
        Error::Transport(e)
    }
}

impl From<SerializationError> for Error {
    fn from(e: SerializationError) -> Self {
        Error::Serialization(e)
    }
}

impl From<PeerError> for Error {
    fn from(e: PeerError) -> Self {
        Error::Peer(e)
    }
}

impl From<FragmentationError> for Error {
    fn from(e: FragmentationError) -> Self {
        Error::Fragmentation(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display() {
        let err = Error::Timeout;
        assert_eq!(format!("{}", err), "operation timed out");
    }

    #[test]
    fn error_from_transport() {
        let transport_err = TransportError::SendFailed;
        let err: Error = transport_err.into();
        assert!(matches!(err, Error::Transport(TransportError::SendFailed)));
    }
}
