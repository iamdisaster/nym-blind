use thiserror::Error;

/// Errors produced by cryptographic operations in `core-crypto`.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// A byte slice did not match the expected fixed length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    /// Encoded Ed25519 public key was not a valid canonical compressed EdwardsY point.
    #[error("invalid Ed25519 public key encoding")]
    InvalidPublicKey,

    /// Public key was the identity point or contained a small-order torsion component.
    #[error("public key is identity or contains a small-order torsion component")]
    TorsionOrWeakPoint,

    /// Ed25519 signature verification failed.
    #[error("signature verification failed")]
    InvalidSignature,

    /// Error from the underlying Noise Protocol (`snow`) engine.
    #[error("noise protocol error: {0}")]
    Noise(#[from] snow::Error),

    /// Noise handshake/transport method invoked in an invalid state.
    #[error("invalid noise state: {0}")]
    NoiseState(&'static str),

    /// Message exceeded Noise's maximum 65535-byte message bound.
    #[error("noise message too large: max {max} bytes, got {actual}")]
    NoiseMessageTooLarge { max: usize, actual: usize },

    /// Remote Noise static key did not match the expected `PeerId`.
    #[error("remote static key does not match expected PeerId")]
    PeerIdMismatch,

    /// Transport nonce counter reached exhaustion threshold.
    #[error("transport nonce space exhausted; rekey required")]
    NonceExhausted,

    /// Received frame nonce was already seen or fell behind the replay window.
    #[error("replayed or out-of-window nonce: {nonce}")]
    ReplayDetected { nonce: u64 },

    /// Output buffer supplied to encrypt/decrypt was too small.
    #[error("output buffer too small: required {required} bytes, available {available}")]
    BufferTooSmall { required: usize, available: usize },

    /// Requested fixed block size was outside allowed bounds.
    #[error("invalid padded block size: {size}")]
    InvalidBlockSize { size: usize },

    /// Payload exceeded the capacity of the target fixed-size padded frame.
    #[error("payload too large for padded block: max {max} bytes, got {actual}")]
    PayloadTooLarge { max: usize, actual: usize },

    /// Padded frame failed exact-size, length-prefix, or zero-padding validation.
    #[error("invalid padded frame format")]
    InvalidPadding,

    /// Proof-of-Work difficulty exceeded the supported maximum.
    #[error("invalid PoW difficulty: {bits} bits exceeds max {max}")]
    InvalidPowDifficulty { bits: u8, max: u8 },

    /// Proof-of-Work search exhausted `max_iterations` without finding a valid nonce.
    #[error("PoW solver exhausted iteration limit")]
    PowExhausted,

    /// Proof-of-Work verification failed.
    #[error("PoW verification failed")]
    PowVerificationFailed,
}
