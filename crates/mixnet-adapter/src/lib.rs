//! Mixnet backend abstractions, [`GatewayPool`], and live [`NymSdkBackend`] (`nym-sdk 4.0`).
//!
//! Blindness is enforced at the type level:
//! - Peers use [`MixnetClient`] / [`GatewayPool`] to send anonymous messages with
//!   reply SURBs to public relay [`MixnetAddress`]es.
//! - Blind relays ONLY receive [`BlindRelayEndpoint`], which yields
//!   [`BlindInboundPacket`] containing raw payload bytes and linear, single-use
//!   opaque [`ReplySurb`] handles — never any sender or receiver address — and
//!   exposes ONLY `reply_with_surb`, never arbitrary address sending.

#![deny(clippy::unwrap_used, clippy::expect_used)]

mod connection;
pub mod error;
pub mod loopback;
pub mod nym;
pub mod pool;
mod relay_storage;
pub mod traits;
pub mod types;
mod unsent;

pub use error::MixnetError;
pub use loopback::LoopbackMixnet;
pub use nym::{NymMixnetMode, NymSdkBackend, NymSdkBackendConfig};
pub use pool::{GatewayPool, GatewayPoolConfig, GatewaySelectionStrategy};
pub use relay_storage::check_or_prepare_gateway_persistence;
pub use traits::{BlindRelayEndpoint, MixnetBackend, MixnetClient};
pub use types::{BlindInboundPacket, GatewayId, MixnetAddress, ReplySurb};
