//! Cryptographic primitives for `nym-blind-transport`.
//!
//! Provides:
//! - Long-term Ed25519 peer identities (`IdentityKeypair`, `PeerId`) and verified
//!   Edwards-to-Montgomery (X25519) key conversion for Noise sessions.
//! - Per-epoch Ed25519 key blinding (`BlindedPeerId`, `BlindedKeypair`) so blind
//!   rendezvous relays cannot link peers across epochs or learn real `PeerId`s.
//! - `Noise_XX` and `Noise_IK` handshake + stateless out-of-order AEAD transport
//!   sessions with a 2048-bit sliding anti-replay window, plus epoch/slot-bound
//!   `WakeCapsule` sealing.
//! - Adaptive BLAKE3 Hashcash-style Proof-of-Work solver and verifier.
//! - Constant-size frame padding (`pad_zero`/`unpad_zero`, `pad_random`/`unpad_random`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod blinding;
pub mod error;
pub mod identity;
pub mod manifest_auth;
pub mod noise;
pub mod padding;
pub mod pow;

pub use blinding::{hrw_weight, BlindedKeypair, BlindedPeerId, EpochSeed};
pub use error::CryptoError;
pub use identity::{IdentityKeypair, PeerId, RelayId, RendezvousToken, SignatureBytes};
pub use manifest_auth::{
    build_canonical_topology_signing_bytes, topology_canonical_blake3, verify_topology_signatures,
    CanonicalTopologyParams, TOPOLOGY_MANIFEST_VERSION, TOPOLOGY_SIGNING_DOMAIN,
};
pub use noise::{
    open_wake_payload, seal_wake_payload, NoiseHandshake, NoisePattern, NoiseSession, ReplayWindow,
    MAX_NOISE_MESSAGE_LEN, NOISE_IK_PATTERN, NOISE_TAG_LEN, NOISE_XX_PATTERN, REPLAY_WINDOW_BITS,
};
pub use padding::{
    pad_random, pad_zero, unpad_random, unpad_zero, MAX_PADDED_BLOCK_SIZE, PADDING_HEADER_LEN,
};
pub use pow::{
    derive_pow_challenge, leading_zero_bits, pow_digest, solve_pow, verify_pow, PowPolicy,
    PowSolution, MAX_POW_DIFFICULTY_BITS,
};
