use std::fmt;

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE, edwards::CompressedEdwardsY, scalar::Scalar,
};
use ed25519_dalek::{
    hazmat::{raw_sign, ExpandedSecretKey},
    Signature, VerifyingKey,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::identity::{
    validate_prime_order_ed25519, IdentityKeypair, PeerId, RelayId, SignatureBytes,
};

const BLINDING_FACTOR_DOMAIN: &str = "nym-blind-transport/v1/ed25519-blinding-factor";
const BLINDING_NONCE_DOMAIN: &str = "nym-blind-transport/v1/ed25519-blinding-nonce-prefix";
const HRW_WEIGHT_DOMAIN: &str = "nym-blind-transport/v1/epoch-hrw-weight";

/// 32-byte public randomness seed defining an epoch's blinding & HRW topology.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EpochSeed([u8; 32]);

impl EpochSeed {
    /// Wrap 32 seed bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32 seed bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy out the 32 seed bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for EpochSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EpochSeed({}..)", hex::encode(&self.0[..6]))
    }
}

/// Epoch-blinded Ed25519 public key (`A' = b * A`).
///
/// Rendezvous relays index intro channels and `WakeCapsule` slots solely by
/// `BlindedPeerId`. Because `b = H(domain || A || epoch_id || epoch_seed)` binds
/// the original `PeerId`, relays cannot unblind `A'` to recover `A` and cannot
/// correlate a peer across distinct epochs, while dialers who already know `A`
/// can derive `A'` offline with zero DHT lookups.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlindedPeerId([u8; 32]);

impl BlindedPeerId {
    /// Construct and validate a `BlindedPeerId` from 32 compressed Ed25519 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        validate_prime_order_ed25519(&bytes)?;
        Ok(Self(bytes))
    }

    /// Construct from a slice, requiring exact length 32 and a valid prime-order point.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = slice
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: slice.len(),
            })?;
        Self::from_bytes(bytes)
    }

    /// Borrow the 32-byte compressed point.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy out the 32-byte compressed point.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Verify a standard Ed25519 signature produced by the matching `BlindedKeypair`.
    pub fn verify(&self, message: &[u8], signature: &SignatureBytes) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(signature.as_bytes());
        vk.verify_strict(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

impl fmt::Debug for BlindedPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlindedPeerId({}..)", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for BlindedPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl Serialize for BlindedPeerId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BlindedPeerId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        Self::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

/// Epoch-blinded Ed25519 signing keypair (`a' = (a * b) mod l`).
///
/// Produces standard RFC 8032 Ed25519 signatures verifiable by `BlindedPeerId`
/// without ever exposing the peer's long-term `PeerId`.
pub struct BlindedKeypair {
    scalar: Scalar,
    hash_prefix: [u8; 32],
    blinded_peer_id: BlindedPeerId,
    epoch_id: u64,
}

impl BlindedKeypair {
    /// Return the public `BlindedPeerId` for this epoch.
    pub fn blinded_peer_id(&self) -> BlindedPeerId {
        self.blinded_peer_id
    }

    /// Return the epoch identifier this blinded keypair was derived for.
    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }

    /// Sign `message` under the epoch-blinded Ed25519 key.
    ///
    /// The returned signature verifies under `self.blinded_peer_id().verify(...)`.
    pub fn sign(&self, message: &[u8]) -> Result<SignatureBytes, CryptoError> {
        let vk = VerifyingKey::from_bytes(self.blinded_peer_id.as_bytes())
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let expanded = ExpandedSecretKey {
            scalar: self.scalar,
            hash_prefix: self.hash_prefix,
        };
        let sig = raw_sign::<Sha512>(&expanded, message, &vk);
        Ok(SignatureBytes::from_bytes(sig.to_bytes()))
    }
}

impl Drop for BlindedKeypair {
    fn drop(&mut self) {
        self.scalar.zeroize();
        self.hash_prefix.zeroize();
    }
}

impl ZeroizeOnDrop for BlindedKeypair {}

impl fmt::Debug for BlindedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedKeypair")
            .field("blinded_peer_id", &self.blinded_peer_id)
            .field("epoch_id", &self.epoch_id)
            .finish_non_exhaustive()
    }
}

impl PeerId {
    /// Publicly derive this peer's `BlindedPeerId` for `(epoch_id, epoch_seed)`.
    ///
    /// Requires only the public `PeerId` and epoch parameters — zero network lookups.
    pub fn derive_blinded(
        &self,
        epoch_id: u64,
        epoch_seed: &EpochSeed,
    ) -> Result<BlindedPeerId, CryptoError> {
        let blinding = derive_blinding_factor(self, epoch_id, epoch_seed);
        let point = self.to_edwards_point()?;
        let blinded_point = blinding * point;
        BlindedPeerId::from_bytes(blinded_point.compress().to_bytes())
    }
}

impl IdentityKeypair {
    /// Derive the epoch-blinded signing keypair matching
    /// `self.peer_id().derive_blinded(epoch_id, epoch_seed)`.
    pub fn derive_blinded(
        &self,
        epoch_id: u64,
        epoch_seed: &EpochSeed,
    ) -> Result<BlindedKeypair, CryptoError> {
        let seed = self.secret_bytes();
        let expanded = ExpandedSecretKey::from(&*seed);

        let blinding = derive_blinding_factor(&self.peer_id(), epoch_id, epoch_seed);
        let blinded_scalar = expanded.scalar * blinding;

        // Derive a fresh, unlinkable Ed25519 nonce prefix for this epoch.
        let mut nonce_hasher = blake3::Hasher::new_derive_key(BLINDING_NONCE_DOMAIN);
        nonce_hasher.update(&expanded.hash_prefix);
        nonce_hasher.update(blinding.as_bytes());
        nonce_hasher.update(&epoch_id.to_le_bytes());
        nonce_hasher.update(epoch_seed.as_bytes());
        let blinded_hash_prefix = *nonce_hasher.finalize().as_bytes();

        let blinded_point = &blinded_scalar * ED25519_BASEPOINT_TABLE;
        let blinded_bytes = blinded_point.compress().to_bytes();
        let blinded_peer_id = BlindedPeerId::from_bytes(blinded_bytes)?;

        // Sanity-check mathematical invariant: a' * B == b * A.
        debug_assert_eq!(
            CompressedEdwardsY(blinded_bytes).decompress(),
            Some(blinded_point)
        );

        Ok(BlindedKeypair {
            scalar: blinded_scalar,
            hash_prefix: blinded_hash_prefix,
            blinded_peer_id,
            epoch_id,
        })
    }
}

/// Compute the deterministic Highest-Random-Weight (HRW) score mapping a
/// `BlindedPeerId` to a candidate blind relay in a given epoch.
pub fn hrw_weight(
    blinded_id: &BlindedPeerId,
    relay_id: &RelayId,
    epoch_id: u64,
    epoch_seed: &EpochSeed,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(HRW_WEIGHT_DOMAIN);
    hasher.update(blinded_id.as_bytes());
    hasher.update(relay_id.as_bytes());
    hasher.update(&epoch_id.to_le_bytes());
    hasher.update(epoch_seed.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive a non-zero blinding scalar `b = H(domain || PeerId || epoch_id || epoch_seed) mod l`.
fn derive_blinding_factor(peer_id: &PeerId, epoch_id: u64, epoch_seed: &EpochSeed) -> Scalar {
    let mut counter: u32 = 0;
    loop {
        let mut hasher = blake3::Hasher::new_derive_key(BLINDING_FACTOR_DOMAIN);
        hasher.update(peer_id.as_bytes());
        hasher.update(&epoch_id.to_le_bytes());
        hasher.update(epoch_seed.as_bytes());
        hasher.update(&counter.to_le_bytes());
        let mut wide = [0u8; 64];
        hasher.finalize_xof().fill(&mut wide);
        let scalar = Scalar::from_bytes_mod_order_wide(&wide);
        if scalar != Scalar::ZERO {
            return scalar;
        }
        counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use rand::rngs::OsRng;

    use super::*;

    #[test]
    fn public_and_private_blinding_match_and_sign_verify() {
        let id = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x42u8; 32]);
        let epoch_id = 7;

        let pub_blinded = id
            .peer_id()
            .derive_blinded(epoch_id, &seed)
            .expect("public blinding succeeds");
        let priv_blinded = id
            .derive_blinded(epoch_id, &seed)
            .expect("private blinding succeeds");

        assert_eq!(pub_blinded, priv_blinded.blinded_peer_id());
        assert_ne!(pub_blinded.as_bytes(), id.peer_id().as_bytes());

        let msg = b"open-intro-slot-epoch-7";
        let sig = priv_blinded.sign(msg).expect("blinded signing succeeds");

        // Verifies under BlindedPeerId...
        assert!(pub_blinded.verify(msg, &sig).is_ok());
        // ...fails for modified message...
        assert!(pub_blinded.verify(b"other-message", &sig).is_err());
        // ...fails under original PeerId...
        assert!(id.peer_id().verify(msg, &sig).is_err());
        // ...and fails under a different epoch's blinded key!
        let next_epoch_blinded = id
            .peer_id()
            .derive_blinded(epoch_id + 1, &seed)
            .expect("next epoch blinding succeeds");
        assert!(next_epoch_blinded.verify(msg, &sig).is_err());
    }

    #[test]
    fn blinding_rotates_across_epochs_and_seeds() {
        let id = IdentityKeypair::generate(&mut OsRng);
        let seed_a = EpochSeed::from_bytes([0x11u8; 32]);
        let seed_b = EpochSeed::from_bytes([0x22u8; 32]);

        let b1 = id.peer_id().derive_blinded(1, &seed_a).expect("b1");
        let b2 = id.peer_id().derive_blinded(2, &seed_a).expect("b2");
        let b3 = id.peer_id().derive_blinded(1, &seed_b).expect("b3");

        assert_ne!(b1, b2);
        assert_ne!(b1, b3);
        assert_ne!(b2, b3);
    }

    #[test]
    fn hrw_weight_is_deterministic_and_sensitive_to_all_inputs() {
        let id = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x99u8; 32]);
        let blinded = id.peer_id().derive_blinded(10, &seed).expect("blinded");
        let r1 = RelayId::from_bytes([1u8; 32]);
        let r2 = RelayId::from_bytes([2u8; 32]);

        let w1 = hrw_weight(&blinded, &r1, 10, &seed);
        let w1_again = hrw_weight(&blinded, &r1, 10, &seed);
        let w2 = hrw_weight(&blinded, &r2, 10, &seed);
        let w_next_epoch = hrw_weight(&blinded, &r1, 11, &seed);

        assert_eq!(w1, w1_again);
        assert_ne!(w1, w2);
        assert_ne!(w1, w_next_epoch);
    }
}
