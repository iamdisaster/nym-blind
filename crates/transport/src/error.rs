use thiserror::Error;

/// Errors returned by `nym-blind-transport` operations.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Underlying cryptographic error.
    #[error("crypto error: {0}")]
    Crypto(#[from] core_crypto::CryptoError),

    /// Wire encoding/decoding or validation error.
    #[error("wire error: {0}")]
    Wire(#[from] wire::WireError),

    /// Mixnet adapter or gateway pool error.
    #[error("mixnet error: {0}")]
    Mixnet(#[from] mixnet_adapter::MixnetError),

    /// Epoch topology contained no relays or an invalid configuration.
    #[error("invalid epoch topology: {0}")]
    InvalidTopology(&'static str),

    /// Epoch topology JSON or field values failed validation.
    #[error("invalid epoch topology: {0}")]
    InvalidTopologyOwned(String),

    /// Off-chain M-of-N signed topology manifest failed validation or signature verification.
    #[error("invalid signed topology manifest: {0}")]
    InvalidManifest(String),

    /// Cannot construct strictly disjoint Tx and Rx relay sets from the active topology.
    #[error("insufficient disjoint relays: needed {needed}, available {available}")]
    InsufficientDisjointRelays { needed: usize, available: usize },

    /// Remote peer advertised paths that overlap with our local Rx relays when topology has >= 4 relays.
    #[error("remote peer paths overlap with local Rx relays (violates Tx != Rx invariant)")]
    PathsNotDisjoint,

    /// Remote peer is offline at all `k` deterministic epoch rendezvous nodes.
    #[error("remote peer is offline at all rendezvous nodes")]
    PeerOffline,

    /// Operation timed out waiting for relay acknowledgement or handshake completion.
    #[error("transport operation timed out: {0}")]
    Timeout(&'static str),

    /// Blind relay rejected channel or intro admission.
    #[error("relay rejected request: {0:?}")]
    RelayRejected(wire::RelayRejectReason),

    /// Referenced relay ID was not present in the current `EpochTopology`.
    #[error("unknown relay in epoch topology: {0}")]
    UnknownRelay(core_crypto::RelayId),

    /// Datagram payload exceeded `MAX_DATA_PAYLOAD_SIZE`.
    #[error("datagram payload too large: max {max} bytes, got {actual}")]
    DatagramTooLarge { max: usize, actual: usize },

    /// Session or listener has already been closed.
    #[error("transport session or listener closed")]
    Closed,

    /// Protocol invariant violation during handshake or session framing.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
}
