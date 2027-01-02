//! Compact binary wire schemas and strict fixed-size framing for `nym-blind-transport`.
//!
//! All end-to-end encrypted session frames (`DataFrame`, `ControlFrame`) and
//! Noise handshake messages are padded and encoded into exact `FIXED_FRAME_SIZE`
//! envelopes so intermediate blind relays cannot distinguish frame
//! types or payload lengths. `WakeCapsule` entries are strictly bounded to
//! `MAX_WAKE_CAPSULE_SIZE` (4096 bytes).
//!
//! `FIXED_FRAME_SIZE` is sized so one `RelayMessage::ForwardCell` plus the
//! 2-byte mixnet `reply_surbs` prefix fits in a single Nym 4.0 RegularPacket.

#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod error;
pub mod frame;
pub mod relay;
pub mod wake;

pub use error::WireError;
pub use frame::{
    ControlFrame, DataFlags, DataFrame, FecParityFrame, FixedFrameType, FixedWireFrame,
    IntroDescriptor, RelayPathSpec, SackBitmap, SessionFrame, SurbCreditHeader, TrafficProfile,
    MAX_FEC_BLOCK_LEN,
};
pub use relay::{
    close_channel_commit, deposit_wake_pow_binding, open_channel_pow_binding,
    open_intro_pow_binding, open_intro_signing_bytes, poll_wake_signing_bytes, RelayMessage,
    RelayRejectReason, RequestId,
};
pub use wake::WakeCapsule;

/// Current wire protocol version byte.
pub const WIRE_PROTOCOL_VERSION: u8 = 1;

/// Exact byte length of every on-the-wire session or handshake frame.
///
/// Chosen as the largest size whose postcard `ForwardCell` (35 B overhead) plus
/// the 2-byte anonymous-send prefix still fits in one Nym RegularPacket
/// (measured max repliable payload: 1581 B).
pub const FIXED_FRAME_SIZE: usize = 1544;

/// Outer fixed-frame header length: `version (1) + frame_type (1) + nonce (8)`.
pub const FIXED_FRAME_HEADER_LEN: usize = 10;

/// Body size inside a `FixedWireFrame` (`1534` bytes).
pub const FIXED_FRAME_BODY_LEN: usize = FIXED_FRAME_SIZE - FIXED_FRAME_HEADER_LEN;

/// Exact padded plaintext length encrypted into an `EncryptedSession` body (`1518` bytes).
pub const ENCRYPTED_PLAINTEXT_BLOCK_LEN: usize = FIXED_FRAME_BODY_LEN - core_crypto::NOISE_TAG_LEN;

/// Maximum serialized `SessionFrame` length fitting inside a `FixedWireFrame` (`1516` bytes).
pub const MAX_SERIALIZED_SESSION_FRAME: usize =
    ENCRYPTED_PLAINTEXT_BLOCK_LEN - core_crypto::PADDING_HEADER_LEN;

/// Maximum raw Noise handshake message length fitting inside a `FixedWireFrame` (`1532` bytes).
pub const MAX_HANDSHAKE_MSG_LEN: usize = FIXED_FRAME_BODY_LEN - core_crypto::PADDING_HEADER_LEN;

/// Maximum application payload bytes carried in a single `DataFrame`.
///
/// Kept at `1448` (`<= MAX_SERIALIZED_SESSION_FRAME = 1516`) so both a worst-case
/// varint `DataFrame` (including a full 128-bit `SackBitmap`) and a worst-case
/// 16-member `FecParityFrame` always seal inside [`FIXED_FRAME_SIZE`] (`1544` B).
pub const MAX_DATA_PAYLOAD_SIZE: usize = 1448;

/// Maximum number of blind relay paths advertised per direction.
pub const MAX_PATHS_PER_DIRECTION: usize = 8;

/// Maximum length in bytes of the optional ALPN tag in `IntroDescriptor`.
pub const MAX_ALPN_LEN: usize = 64;

/// Strict upper bound in bytes for a serialized `WakeCapsule` (4 KiB).
pub const MAX_WAKE_CAPSULE_SIZE: usize = 4096;

/// Strict upper bound for the Noise-sealed ciphertext inside a `WakeCapsule`.
pub const MAX_WAKE_SEALED_PAYLOAD_SIZE: usize = 3968;

/// Maximum number of `WakeCapsule`s returned in a single `PollWakeResponse`.
pub const MAX_WAKE_POLL_BATCH: usize = 8;

/// Maximum encoded bytes of all `WakeCapsule`s in a single `PollWakeResponse`.
///
/// The response leaves over the reply SURBs of the poll, about 1600 bytes for each. This fits in
/// five of them. A single capsule always fits.
pub const MAX_WAKE_POLL_BYTES: usize = 7_500;

/// Strict upper bound in bytes for any serialized outer `RelayMessage` (36 KiB).
pub const MAX_RELAY_MESSAGE_SIZE: usize = 36 * 1024;
