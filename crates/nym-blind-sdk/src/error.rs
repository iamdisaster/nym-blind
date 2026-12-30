//! Unified error type for `nym-blind-sdk`.

use std::io;

use thiserror::Error;

/// Unified error returned by all fallible operations in `nym-blind-sdk`.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Builder or runtime configuration is missing or invalid.
    #[error("configuration error: {0}")]
    Config(String),

    /// Failed reading, writing, parsing, or validating an Ed25519 keyfile.
    #[error("keyfile error: {0}")]
    Keyfile(String),

    /// Failed parsing or M-of-N verifying a [`crate::SignedTopologyManifest`].
    #[error("topology manifest error: {0}")]
    Manifest(String),

    /// Cryptographic primitive failure (Ed25519, blinding, Noise AEAD, or PoW).
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Live Nym mixnet bootstrap, gateway connection, or SURB dispatch failure.
    #[error("mixnet error: {0}")]
    Mixnet(String),

    /// Target peer is offline across all `k = 3` HRW rendezvous relays (and wake fallback is disabled).
    #[error("remote peer is offline across all epoch rendezvous nodes")]
    PeerOffline,

    /// A network handshake, relay control exchange, or `WakeCapsule` wait timed out.
    #[error("operation timed out: {0}")]
    Timeout(&'static str),

    /// Transport-layer protocol, disjointness, or session error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Stream multiplexer framing or flow-control error.
    #[error("multiplexer error: {0}")]
    Mux(String),

    /// Standard operating-system or async stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Nyx epoch resolution or Nym node discovery failed. Live discovery is experimental.
    #[error("discovery error: {0}")]
    Discovery(String),
}

impl From<core_crypto::CryptoError> for SdkError {
    fn from(err: core_crypto::CryptoError) -> Self {
        Self::Crypto(err.to_string())
    }
}

impl From<mixnet_adapter::MixnetError> for SdkError {
    fn from(err: mixnet_adapter::MixnetError) -> Self {
        Self::Mixnet(err.to_string())
    }
}

impl From<transport::TransportError> for SdkError {
    fn from(err: transport::TransportError) -> Self {
        match err {
            transport::TransportError::PeerOffline => Self::PeerOffline,
            transport::TransportError::Timeout(op) => Self::Timeout(op),
            transport::TransportError::InvalidManifest(msg) => Self::Manifest(msg),
            transport::TransportError::Crypto(c) => Self::Crypto(c.to_string()),
            transport::TransportError::Mixnet(m) => Self::Mixnet(m.to_string()),
            other => Self::Transport(other.to_string()),
        }
    }
}
