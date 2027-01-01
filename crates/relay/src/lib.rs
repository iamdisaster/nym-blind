//! RAM-only Blind Rendezvous & `WakeCapsule` relay service.
//!
//! Type-level blindness invariants:
//! - Operates strictly over [`mixnet_adapter::BlindRelayEndpoint`], which NEVER
//!   delivers client addresses and exposes ONLY single-use `reply_with_surb`.
//! - Indexes live splicing channels exclusively by opaque 32-byte
//!   [`core_crypto::RendezvousToken`]s.
//! - Indexes intro slots and bounded 4 KiB [`wire::WakeCapsule`] ring-buffers
//!   exclusively by epoch-blinded [`core_crypto::BlindedPeerId`]s.
//! - Never imports, receives, stores, or logs any peer's real `PeerId` or
//!   client `MixnetAddress`.

#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod cli;
pub mod config;
pub mod epoch;
pub mod node;
pub mod service;
pub mod wake_store;

pub use config::{GraceEpoch, RelayConfig, RelayEpochs};
pub use node::{
    read_stored_relay_id, resolve_persistent_relay_id, BlindRelayNode, BlindRelayNodeBuilder,
};
pub use service::{BlindRelay, BlindRelayHandle, RelayStats};
pub use wake_store::{WakeRingBuffer, WakeStoreConfig, WakeStoreStats};

#[cfg(test)]
mod dual_epoch_tests;
#[cfg(test)]
mod lease_tests;
