//! Core mutually anonymous P2P transport engine (`nym-blind-transport`).
//!
//! Implements:
//! - Zero-DHT deterministic epoch rendezvous discovery (HRW + Ed25519 key blinding).
//! - Strictly disjoint asymmetric split-path striping (`Tx ∩ Rx == ∅`).
//! - Make-Before-Break "Hop-Scotch" scheduled relay rotation & reactive dead-relay failover.
//! - Mixnet-aware Selective-ACK ARQ (128-bit `SackBitmap`, adaptive SRTT/RTTVAR
//!   RTO with jitter floor, no TCP 3-dup-ACK fast retransmit, path rotation on retry).
//! - Proactive SURB credit pipelining with relay ground-truth sync (`ReplenishSurbsAck`).
//! - Pluggable per-stream traffic shaping (`TrafficProfile::ConstantRate` vs `ElasticBulk`).
//! - Automatic offline-to-online `WakeCapsule` deposit, `k = 3` deduplicated polling,
//!   and reverse live socket handoff.
//! - Standard [`BlindListener`] and [`BlindStream`] (`tokio::io::AsyncRead` +
//!   `AsyncWrite` + unordered datagrams).

#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod arq;
pub mod config;
pub mod endpoint;
mod epochs;
pub mod error;
pub mod manifest;
mod recent;
mod requests;
pub mod session;
pub mod topology;
pub mod unsigned;

pub use arq::{
    AckOutcome, PiggybackMeta, RecvInsertStatus, RecvReorderBuffer, RttEstimator, SendWindow,
};
pub use config::{RecoveryProfile, TransportConfig, DEFAULT_RENDEZVOUS_K};
pub use endpoint::{BlindEndpoint, BlindListener};
pub use epochs::Topologies;
pub use error::TransportError;
pub use manifest::{
    AuthoritySignature, ManifestRelayEntry, SignedTopologyManifest, MANIFEST_SCHEMA_VERSION,
};
pub use session::{ActiveRelaySnapshot, BlindStream, BlindStreamHandle, SessionStats};
pub use topology::{
    EpochTopology, RelayDescriptor, DEFAULT_UNSIGNED_INITIAL_TIME_SECS, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS,
};
pub use unsigned::{
    load_unsigned_topology_json, unsigned_topology_to_json, UnsignedRelayEntry,
    UnsignedTopologySnapshot,
};
