//! Discovery error type.

use thiserror::Error;

/// Failure while resolving a Nyx epoch or discovering `nym-blind:` relays.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// Discovery configuration is missing or invalid.
    #[error("invalid discovery config: {0}")]
    Config(String),

    /// HTTP fetch or JSON decoding failed.
    #[error("discovery HTTP error: {0}")]
    Http(String),

    /// Nyx RPC responses were missing, malformed, or disagreed.
    #[error("Nyx RPC error: {0}")]
    Rpc(String),

    /// Nym directory / Node Status responses were missing or malformed.
    #[error("Nym directory error: {0}")]
    Directory(String),

    /// Filtering produced no usable blind relays.
    #[error("discovery produced no usable relays: {0}")]
    Empty(String),

    /// Filtering produced no usable blind relays, with live scan diagnostics.
    #[error("discovery produced no usable relays: {message}")]
    NoUsableRelays {
        /// Human-readable reason.
        message: String,
        /// Epoch and directory counters collected before the empty result.
        metadata: Box<super::DiscoveryMetadata>,
    },
}

impl From<DiscoveryError> for crate::SdkError {
    fn from(err: DiscoveryError) -> Self {
        Self::Discovery(err.to_string())
    }
}
