use std::sync::Arc;

use async_trait::async_trait;
use core_crypto::RelayId;

use crate::error::MixnetError;
use crate::types::{BlindInboundPacket, GatewayId, MixnetAddress, ReplySurb};

/// Client-side mixnet connection used by anonymous peers (and managed by [`crate::GatewayPool`]).
///
/// Peers send messages to public blind relay addresses while attaching anonymous
/// reply SURBs, and receive spliced traffic returning via those SURBs.
#[async_trait]
pub trait MixnetClient: Send + Sync {
    /// Gateway identifier this ephemeral client instance is connected through.
    fn gateway_id(&self) -> GatewayId;

    /// Anonymously send `payload` to a public relay `recipient`, minting `reply_surbs`
    /// opaque single-use reply SURBs routed back to this client.
    async fn send_anonymous(
        &self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
        reply_surbs: u16,
    ) -> Result<(), MixnetError>;

    /// Receive the next payload delivered back to this client through one of its SURBs.
    async fn recv(&self) -> Result<Vec<u8>, MixnetError>;

    /// Gracefully disconnect this ephemeral client instance.
    async fn close(&self) -> Result<(), MixnetError>;
}

/// Strictly blind relay-side mixnet endpoint.
///
/// Type-level blindness guarantees:
/// - `recv_blind` delivers ONLY [`BlindInboundPacket`] (payload + opaque `ReplySurb`s),
///   never any client `MixnetAddress` or `GatewayId`.
/// - `reply_with_surb` consumes a [`ReplySurb`] by value (single-use linear capability).
/// - Exposes NO method to send directly to a `MixnetAddress`.
#[async_trait]
pub trait BlindRelayEndpoint: Send + Sync {
    /// Public address of THIS relay (advertised in `EpochTopology` so peers can reach it).
    fn relay_address(&self) -> MixnetAddress;

    /// Receive the next anonymous inbound packet along with any attached reply SURBs.
    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError>;

    /// Forward `payload` anonymously by consuming a single-use `ReplySurb`.
    async fn reply_with_surb(&self, surb: ReplySurb, payload: Vec<u8>) -> Result<(), MixnetError>;
}

/// Factory abstraction over a Nym mixnet implementation ([`crate::NymSdkBackend`]).
#[async_trait]
pub trait MixnetBackend: Send + Sync {
    /// Spawn an independent anonymous client connected to an optional preferred gateway.
    async fn spawn_client(
        &self,
        gateway_hint: Option<GatewayId>,
    ) -> Result<Arc<dyn MixnetClient>, MixnetError>;

    /// Spawn a blind relay endpoint bound to `relay_id`.
    async fn spawn_relay_endpoint(
        &self,
        relay_id: RelayId,
    ) -> Result<Arc<dyn BlindRelayEndpoint>, MixnetError>;
}
