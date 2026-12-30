use std::fmt;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Canonical, prime-order Ed25519 public identity of a peer (`[u8; 32]`).
///
/// Construction validates that the encoded bytes are a canonical compressed
/// EdwardsY coordinate, non-identity, not weak, and torsion-free (in the
/// prime-order subgroup). This prevents subgroup confinement attacks during
/// per-epoch key blinding and Edwards-to-Montgomery conversion.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId([u8; 32]);

impl PeerId {
    /// Construct and strictly validate a `PeerId` from 32 compressed Ed25519 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        validate_prime_order_ed25519(&bytes)?;
        Ok(Self(bytes))
    }

    /// Construct a `PeerId` from a byte slice, checking exact length and curve validity.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = slice
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: slice.len(),
            })?;
        Self::from_bytes(bytes)
    }

    /// Return the canonical 32-byte representation.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return a copy of the canonical 32-byte representation.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Convert to an `ed25519_dalek::VerifyingKey`.
    pub(crate) fn to_verifying_key(self) -> Result<VerifyingKey, CryptoError> {
        VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey)
    }

    /// Decompress to the validated prime-order `EdwardsPoint`.
    pub(crate) fn to_edwards_point(self) -> Result<EdwardsPoint, CryptoError> {
        CompressedEdwardsY(self.0)
            .decompress()
            .ok_or(CryptoError::InvalidPublicKey)
    }

    /// Deterministically map this Ed25519 `PeerId` to its corresponding X25519
    /// static public key (birational map to Montgomery u-coordinate) for Noise.
    pub fn to_x25519_public(&self) -> X25519PublicKey {
        // `self.0` was already validated on construction.
        let montgomery = CompressedEdwardsY(self.0)
            .decompress()
            .map(|p| p.to_montgomery().to_bytes())
            .unwrap_or([0u8; 32]);
        X25519PublicKey::from(montgomery)
    }

    /// Strictly verify an Ed25519 signature under this `PeerId`.
    pub fn verify(&self, message: &[u8], signature: &SignatureBytes) -> Result<(), CryptoError> {
        let vk = self.to_verifying_key()?;
        let sig = Signature::from_bytes(signature.as_bytes());
        vk.verify_strict(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Check in constant time whether `x25519_public` matches this `PeerId`'s
    /// derived X25519 static key.
    pub fn matches_x25519_public(&self, x25519_public: &[u8; 32]) -> bool {
        bool::from(self.to_x25519_public().as_bytes().ct_eq(x25519_public))
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({}..)", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl Serialize for PeerId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        Self::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

/// Long-term Ed25519 peer identity keypair.
///
/// Automatically zeroizes secret material on drop and never formats secret bytes
/// in `Debug` output.
pub struct IdentityKeypair {
    signing_key: SigningKey,
    peer_id: PeerId,
}

impl IdentityKeypair {
    /// Generate a fresh random peer identity keypair.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let signing_key = SigningKey::generate(rng);
        let peer_id = PeerId(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            peer_id,
        }
    }

    /// Reconstruct an `IdentityKeypair` from a 32-byte Ed25519 secret seed.
    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        let peer_id = PeerId(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            peer_id,
        }
    }

    /// Return the 32-byte secret seed wrapped in [`Zeroizing`] so copies are
    /// scrubbed automatically when dropped.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Return the public `PeerId` corresponding to this identity.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Sign `message` with the long-term Ed25519 key.
    pub fn sign(&self, message: &[u8]) -> SignatureBytes {
        let sig = self.signing_key.sign(message);
        SignatureBytes(sig.to_bytes())
    }

    /// Derive the X25519 static secret corresponding to `self.peer_id().to_x25519_public()`
    /// for use in Noise `XX` / `IK` handshakes.
    pub fn to_x25519_secret(&self) -> X25519StaticSecret {
        let scalar_bytes = Zeroizing::new(self.signing_key.to_scalar_bytes());
        X25519StaticSecret::from(*scalar_bytes)
    }

    /// Return raw 32-byte clamped X25519 private key bytes wrapped in [`Zeroizing`].
    pub(crate) fn x25519_private_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.to_x25519_secret().to_bytes())
    }
}

impl ZeroizeOnDrop for IdentityKeypair {}

impl Clone for IdentityKeypair {
    fn clone(&self) -> Self {
        let seed = self.secret_bytes();
        Self::from_secret_bytes(*seed)
    }
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("peer_id", &self.peer_id)
            .finish_non_exhaustive()
    }
}

/// 64-byte Ed25519 signature wrapper with zero-overhead fixed-size serde encoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureBytes([u8; 64]);

impl SignatureBytes {
    /// Wrap raw 64 signature bytes.
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Construct from a slice, requiring exact length 64.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 64] = slice
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 64,
                actual: slice.len(),
            })?;
        Ok(Self(bytes))
    }

    /// Borrow the underlying 64 signature bytes.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Copy out the underlying 64 signature bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignatureBytes({}..)", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut halves = [[0u8; 32]; 2];
        halves[0].copy_from_slice(&self.0[..32]);
        halves[1].copy_from_slice(&self.0[32..]);
        halves.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let halves = <[[u8; 32]; 2]>::deserialize(deserializer)?;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&halves[0]);
        out[32..].copy_from_slice(&halves[1]);
        Ok(Self(out))
    }
}

/// 32-byte identifier of a blind relay node in an `EpochTopology`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RelayId([u8; 32]);

impl RelayId {
    /// Construct a `RelayId` from 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32-byte identifier.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy out the 32-byte identifier.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for RelayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelayId({}..)", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for RelayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// 32-byte opaque blind splicing token mapping `(RendezvousToken -> SURB queue)`
/// inside a blind relay.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RendezvousToken([u8; 32]);

impl RendezvousToken {
    /// Generate a cryptographically random 32-byte token.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Construct from 32 raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32 raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy out the 32 raw bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for RendezvousToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RendezvousToken({}..)", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for RendezvousToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Validate that `bytes` represents a canonical, non-identity, torsion-free
/// (prime-order subgroup) Ed25519 curve point.
pub(crate) fn validate_prime_order_ed25519(bytes: &[u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    let vk = VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    let point = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(CryptoError::InvalidPublicKey)?;

    // Reject non-canonical encodings (y >= p or negative zero).
    if point.compress().to_bytes() != *bytes {
        return Err(CryptoError::InvalidPublicKey);
    }

    // Reject identity and all small-order / torsion-contaminated points.
    if vk.is_weak() || !point.is_torsion_free() {
        return Err(CryptoError::TorsionOrWeakPoint);
    }

    Ok(point)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use curve25519_dalek::constants::EIGHT_TORSION;
    use rand::rngs::OsRng;

    use super::*;

    #[test]
    fn identity_sign_and_verify_roundtrip() {
        let id = IdentityKeypair::generate(&mut OsRng);
        let msg = b"nym-blind-transport test message";
        let sig = id.sign(msg);
        assert!(id.peer_id().verify(msg, &sig).is_ok());
        assert!(id.peer_id().verify(b"tampered", &sig).is_err());

        let other = IdentityKeypair::generate(&mut OsRng);
        assert!(other.peer_id().verify(msg, &sig).is_err());
    }

    #[test]
    fn ed25519_to_x25519_birational_consistency() {
        for _ in 0..16 {
            let id = IdentityKeypair::generate(&mut OsRng);
            let x_secret = id.to_x25519_secret();
            let derived_x_pub = X25519PublicKey::from(&x_secret);
            let mapped_x_pub = id.peer_id().to_x25519_public();
            assert_eq!(derived_x_pub.as_bytes(), mapped_x_pub.as_bytes());
            assert!(id.peer_id().matches_x25519_public(derived_x_pub.as_bytes()));
        }
    }

    #[test]
    fn peer_id_rejects_all_small_order_and_torsion_points() {
        // Reject all 8 torsion points directly.
        for pt in &EIGHT_TORSION {
            let bytes = pt.compress().to_bytes();
            let err = PeerId::from_bytes(bytes).expect_err("torsion point must be rejected");
            assert!(matches!(
                err,
                CryptoError::TorsionOrWeakPoint | CryptoError::InvalidPublicKey
            ));
        }

        // Reject valid prime-order point + non-identity torsion point.
        let id = IdentityKeypair::generate(&mut OsRng);
        let valid_point = id
            .peer_id()
            .to_edwards_point()
            .expect("valid point must decompress");
        for pt in &EIGHT_TORSION[1..] {
            let contaminated = (valid_point + pt).compress().to_bytes();
            let err = PeerId::from_bytes(contaminated)
                .expect_err("torsion-contaminated point must be rejected");
            assert!(matches!(err, CryptoError::TorsionOrWeakPoint));
        }
    }

    #[test]
    fn debug_never_exposes_secret_seed() {
        let seed = [0xABu8; 32];
        let id = IdentityKeypair::from_secret_bytes(seed);
        let dbg = format!("{id:?}");
        assert!(!dbg.contains("abababab"));
    }
}
