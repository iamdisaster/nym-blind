use thiserror::Error;

/// Errors returned while encoding, decoding, or validating wire messages.
#[derive(Debug, Error)]
pub enum WireError {
    /// Wire protocol version byte did not match [`crate::WIRE_PROTOCOL_VERSION`].
    #[error("unsupported wire protocol version: expected {expected}, got {actual}")]
    UnsupportedVersion { expected: u8, actual: u8 },

    /// Unrecognized `FixedFrameType` discriminator byte.
    #[error("invalid fixed frame type: 0x{0:02x}")]
    InvalidFrameType(u8),

    /// Fixed-size wire frame did not have exact length [`crate::FIXED_FRAME_SIZE`].
    #[error("invalid fixed frame length: expected {expected} bytes, got {actual}")]
    InvalidFixedFrameLength { expected: usize, actual: usize },

    /// Encoded or incoming message exceeded its strict byte-size bound.
    #[error("{kind} exceeds maximum size: max {max} bytes, got {actual}")]
    MessageTooLarge {
        kind: &'static str,
        max: usize,
        actual: usize,
    },

    /// Unexpected trailing bytes remained after decoding a binary message.
    #[error("unexpected trailing bytes after decode: {remaining} byte(s) left")]
    TrailingBytes { remaining: usize },

    /// Postcard binary serialization error.
    #[error("wire serialization error: {0}")]
    Serialize(String),

    /// Postcard binary deserialization error.
    #[error("wire deserialization error: {0}")]
    Deserialize(String),

    /// Structural or semantic invariant violation in a decoded message.
    #[error("wire validation error: {0}")]
    Validation(&'static str),

    /// Underlying cryptographic error during Noise framing or capsule sealing.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] core_crypto::CryptoError),
}
