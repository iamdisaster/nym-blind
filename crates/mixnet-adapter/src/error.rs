use thiserror::Error;

use crate::types::MixnetAddress;

/// Errors returned by mixnet client, gateway pool, or blind relay operations.
#[derive(Debug, Error)]
pub enum MixnetError {
    /// Target mixnet address does not exist or is unreachable.
    #[error("unknown or unreachable mixnet endpoint: {0}")]
    UnknownEndpoint(MixnetAddress),

    /// Local or remote endpoint has been disconnected / shut down.
    #[error("mixnet endpoint disconnected")]
    EndpointDisconnected,

    /// SURB capacity or client SURB minting budget was exhausted.
    #[error("SURB budget or capacity exhausted")]
    SurbExhausted,

    /// Attempted to redeem a `ReplySurb` past its expiry TTL.
    #[error("SURB has expired")]
    SurbExpired,

    /// Attempted to redeem a `ReplySurb` that was already consumed.
    #[error("SURB was already used")]
    SurbAlreadyUsed,

    /// Unrecognized or malformed `ReplySurb`.
    #[error("invalid or unknown SURB")]
    InvalidSurb,

    /// Requested reply SURB batch exceeded backend per-packet maximum.
    #[error("SURB batch too large: requested {requested}, max {max}")]
    SurbBatchTooLarge { requested: u16, max: u16 },

    /// `GatewayPool` was configured with zero gateways or has no live gateways.
    #[error("gateway pool has no active gateways")]
    GatewayPoolEmpty,

    /// Requested gateway index is out of bounds for this `GatewayPool`.
    #[error("invalid gateway index {index} for pool size {pool_size}")]
    InvalidGatewayIndex { index: usize, pool_size: usize },

    /// Internal inbox channel closed unexpectedly.
    #[error("mixnet receive channel closed")]
    ChannelClosed,

    /// Generic backend-specific failure (e.g., live Nym SDK error).
    #[error("mixnet backend error: {0}")]
    Backend(String),
}
