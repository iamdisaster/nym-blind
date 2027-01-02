use core_crypto::{open_wake_payload, seal_wake_payload, BlindedPeerId, IdentityKeypair, PeerId};
use serde::{Deserialize, Serialize};

use crate::error::WireError;
use crate::frame::IntroDescriptor;
use crate::{MAX_WAKE_CAPSULE_SIZE, MAX_WAKE_SEALED_PAYLOAD_SIZE, WIRE_PROTOCOL_VERSION};

/// Offline wake-up capsule deposited at the `k = 3` deterministic epoch rendezvous
/// nodes when a target peer is unreachable for live intro handshake.
///
/// Strictly bounded to `MAX_WAKE_CAPSULE_SIZE` (4096 bytes) on the wire.
/// Relays store capsules solely under `blinded_target` in a bounded RAM ring-buffer
/// and cannot decrypt `sealed_payload` or learn either peer's real `PeerId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeCapsule {
    /// Wire protocol version (must equal [`WIRE_PROTOCOL_VERSION`]).
    pub version: u8,
    /// Epoch in which this capsule was deposited.
    pub epoch_id: u64,
    /// Recipient's epoch-blinded identity (relay slot index).
    pub blinded_target: BlindedPeerId,
    /// Random 16-byte deduplication identifier across the `k = 3` rendezvous nodes.
    pub capsule_id: [u8; 16],
    /// Requested TTL in seconds (must be `>= 1`; clamped by relay policy).
    pub ttl_secs: u32,
    /// Noise_IK ciphertext sealing an [`IntroDescriptor`], bound to `(epoch_id, blinded_target)`.
    #[serde(with = "serde_bytes")]
    pub sealed_payload: Vec<u8>,
}

impl WakeCapsule {
    /// Validate wire version, TTL, and payload bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.version != WIRE_PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion {
                expected: WIRE_PROTOCOL_VERSION,
                actual: self.version,
            });
        }
        if self.ttl_secs == 0 {
            return Err(WireError::Validation("WakeCapsule.ttl_secs must be >= 1"));
        }
        if self.sealed_payload.is_empty() {
            return Err(WireError::Validation(
                "WakeCapsule.sealed_payload must not be empty",
            ));
        }
        if self.sealed_payload.len() > MAX_WAKE_SEALED_PAYLOAD_SIZE {
            return Err(WireError::MessageTooLarge {
                kind: "WakeCapsule.sealed_payload",
                max: MAX_WAKE_SEALED_PAYLOAD_SIZE,
                actual: self.sealed_payload.len(),
            });
        }
        Ok(())
    }

    /// Seal an [`IntroDescriptor`] into an encrypted `WakeCapsule` addressed to `recipient`.
    ///
    /// Verifies that the final encoded `WakeCapsule` strictly obeys the 4 KiB bound.
    pub fn seal_intro(
        sender: &IdentityKeypair,
        recipient: &PeerId,
        epoch_id: u64,
        blinded_target: BlindedPeerId,
        capsule_id: [u8; 16],
        ttl_secs: u32,
        intro: &IntroDescriptor,
    ) -> Result<Self, WireError> {
        if intro.initiator_peer_id != sender.peer_id() {
            return Err(WireError::Validation(
                "IntroDescriptor.initiator_peer_id must match sender identity",
            ));
        }
        if intro.epoch_id != epoch_id {
            return Err(WireError::Validation(
                "IntroDescriptor.epoch_id must match WakeCapsule epoch_id",
            ));
        }
        let intro_bytes = intro.encode()?;
        let sealed_payload =
            seal_wake_payload(sender, recipient, epoch_id, &blinded_target, &intro_bytes)?;
        let capsule = Self {
            version: WIRE_PROTOCOL_VERSION,
            epoch_id,
            blinded_target,
            capsule_id,
            ttl_secs,
            sealed_payload,
        };
        // Guarantee total serialized wire footprint <= MAX_WAKE_CAPSULE_SIZE.
        let _ = capsule.encode_bounded()?;
        Ok(capsule)
    }

    /// Decrypt and authenticate the enclosed [`IntroDescriptor`], verifying both
    /// Noise_IK prologue binding (`epoch_id`, `blinded_target`) and that the
    /// initiator's claimed `PeerId` matches the Noise-authenticated sender static key.
    pub fn open_intro(&self, recipient: &IdentityKeypair) -> Result<IntroDescriptor, WireError> {
        self.validate()?;
        let (plaintext, sender_x25519) = open_wake_payload(
            recipient,
            self.epoch_id,
            &self.blinded_target,
            &self.sealed_payload,
        )?;
        let intro = IntroDescriptor::decode(&plaintext)?;
        if !intro
            .initiator_peer_id
            .matches_x25519_public(&sender_x25519)
        {
            return Err(WireError::Crypto(core_crypto::CryptoError::PeerIdMismatch));
        }
        if intro.epoch_id != self.epoch_id {
            return Err(WireError::Validation(
                "decrypted IntroDescriptor epoch_id does not match WakeCapsule",
            ));
        }
        Ok(intro)
    }

    /// Serialize to compact binary format, strictly enforcing `<= MAX_WAKE_CAPSULE_SIZE` (4096 bytes).
    pub fn encode_bounded(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let bytes = postcard::to_stdvec(self).map_err(|e| WireError::Serialize(e.to_string()))?;
        if bytes.len() > MAX_WAKE_CAPSULE_SIZE {
            return Err(WireError::MessageTooLarge {
                kind: "WakeCapsule",
                max: MAX_WAKE_CAPSULE_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(bytes)
    }

    /// Decode a `WakeCapsule`, enforcing `<= MAX_WAKE_CAPSULE_SIZE` prior to deserialization
    /// and rejecting trailing bytes or invalid fields.
    pub fn decode_bounded(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_WAKE_CAPSULE_SIZE {
            return Err(WireError::MessageTooLarge {
                kind: "WakeCapsule",
                max: MAX_WAKE_CAPSULE_SIZE,
                actual: bytes.len(),
            });
        }
        let (capsule, rest) = postcard::take_from_bytes::<Self>(bytes)
            .map_err(|e| WireError::Deserialize(e.to_string()))?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes {
                remaining: rest.len(),
            });
        }
        capsule.validate()?;
        Ok(capsule)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use core_crypto::{EpochSeed, RelayId, RendezvousToken};
    use rand::rngs::OsRng;

    use super::*;
    use crate::frame::{RelayPathSpec, TrafficProfile};

    #[test]
    fn wake_capsule_seal_encode_decode_open_roundtrip() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x33u8; 32]);
        let epoch_id = 12;
        let bob_blinded = bob.peer_id().derive_blinded(epoch_id, &seed).expect("b");

        let intro = IntroDescriptor {
            version: WIRE_PROTOCOL_VERSION,
            initiator_peer_id: alice.peer_id(),
            session_id: [0xABu8; 16],
            epoch_id,
            issued_at_secs: 1_800_000_000,
            return_paths: vec![
                RelayPathSpec {
                    path_id: 1,
                    relay_id: RelayId::from_bytes([1u8; 32]),
                    token: RendezvousToken::random(&mut OsRng),
                    initial_surb_credit: 32,
                    generation: 1,
                },
                RelayPathSpec {
                    path_id: 2,
                    relay_id: RelayId::from_bytes([2u8; 32]),
                    token: RendezvousToken::random(&mut OsRng),
                    initial_surb_credit: 32,
                    generation: 1,
                },
            ],
            traffic_profile: TrafficProfile::default_elastic_bulk(),
            alpn: b"file-transfer/1".to_vec(),
        };

        let capsule = WakeCapsule::seal_intro(
            &alice,
            &bob.peer_id(),
            epoch_id,
            bob_blinded,
            [0x55u8; 16],
            300,
            &intro,
        )
        .expect("seal_intro");

        let encoded = capsule.encode_bounded().expect("encode");
        assert!(encoded.len() <= MAX_WAKE_CAPSULE_SIZE);

        // Verify neither peer's raw PeerId appears in plaintext inside the serialized capsule.
        assert!(!encoded
            .windows(32)
            .any(|w| w == alice.peer_id().as_bytes() || w == bob.peer_id().as_bytes()));

        let decoded = WakeCapsule::decode_bounded(&encoded).expect("decode");
        assert_eq!(decoded, capsule);

        let opened = decoded.open_intro(&bob).expect("open_intro");
        assert_eq!(opened, intro);
    }

    #[test]
    fn wake_capsule_enforces_strict_4kb_limit() {
        let bob = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x12u8; 32]);
        let blinded = bob.peer_id().derive_blinded(1, &seed).expect("b");

        let oversized = WakeCapsule {
            version: WIRE_PROTOCOL_VERSION,
            epoch_id: 1,
            blinded_target: blinded,
            capsule_id: [0u8; 16],
            ttl_secs: 60,
            sealed_payload: vec![0xAAu8; MAX_WAKE_SEALED_PAYLOAD_SIZE + 1],
        };
        assert!(matches!(
            oversized.encode_bounded(),
            Err(WireError::MessageTooLarge { .. })
        ));

        let raw_too_big = vec![0u8; MAX_WAKE_CAPSULE_SIZE + 1];
        assert!(matches!(
            WakeCapsule::decode_bounded(&raw_too_big),
            Err(WireError::MessageTooLarge { .. })
        ));
    }
}
