use core_crypto::{BlindedPeerId, PowSolution, RelayId, RendezvousToken, SignatureBytes};
use serde::{Deserialize, Serialize};

use crate::error::WireError;
use crate::frame::FixedWireFrame;
use crate::wake::WakeCapsule;
use crate::{MAX_RELAY_MESSAGE_SIZE, MAX_WAKE_POLL_BATCH};

const CLOSE_COMMIT_DOMAIN: &str = "nym-blind-transport/v1/close-channel-commit";
const OPEN_CHANNEL_POW_DOMAIN: &[u8] = b"nym-blind-transport/v1/pow/open-channel";
const OPEN_INTRO_POW_DOMAIN: &[u8] = b"nym-blind-transport/v1/pow/open-intro";
const OPEN_INTRO_SIG_DOMAIN: &[u8] = b"nym-blind-transport/v1/sig/open-intro";
const DEPOSIT_WAKE_POW_DOMAIN: &str = "nym-blind-transport/v1/pow/deposit-wake";
const POLL_WAKE_SIG_DOMAIN: &[u8] = b"nym-blind-transport/v1/sig/poll-wake";

/// Random id of a request. The relay repeats it in the answer and learns nothing from it.
pub type RequestId = [u8; 16];

/// Reason returned by a blind relay when rejecting an admission or delivery request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelayRejectReason {
    /// Provided Proof-of-Work failed verification or did not meet current adaptive difficulty.
    InsufficientPow,
    /// Relay RAM table is at capacity.
    CapacityExhausted,
    /// Requested `RendezvousToken` is already open.
    TokenAlreadyOpen,
    /// Blinded Ed25519 signature did not verify against `BlindedPeerId`.
    InvalidSignature,
    /// No active live intro channel (or empty SURB queue) exists for `BlindedPeerId`.
    PeerOffline,
    /// Epoch mismatch or expired request.
    EpochMismatch,
    /// `WakeCapsule` exceeded the strict 4 KiB bound.
    CapsuleTooLarge,
    /// Malformed or unauthorized request (e.g., invalid `close_secret`).
    InvalidRequest,
}

/// Outer wire messages exchanged between peers and RAM-only blind relays over Nym.
///
/// By construction, no variant contains a peer's real `PeerId` or static Nym address:
/// relays only see random `RendezvousToken`s, epoch-blinded `BlindedPeerId`s,
/// opaque fixed-size `FixedWireFrame`s, and opaque `WakeCapsule`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayMessage {
    /// Open a blind `(RendezvousToken -> SURB queue)` splicing slot (PoW-gated).
    OpenChannel {
        token: RendezvousToken,
        /// `BLAKE3(CLOSE_COMMIT_DOMAIN || close_secret)`. Whoever knows the secret owns the
        /// channel: only the owner can replenish or close it.
        close_commit: [u8; 32],
        ttl_secs: u32,
        pow: PowSolution,
    },
    /// Relay acknowledgement for `OpenChannel`.
    OpenChannelAck {
        token: RendezvousToken,
        accepted: bool,
        granted_ttl_secs: u32,
        current_difficulty_bits: u8,
        reject_reason: Option<RelayRejectReason>,
    },
    /// Attach additional reply SURBs to an existing `RendezvousToken` slot.
    ///
    /// If the sender attaches `surb_count + 1` SURBs on the mixnet layer, the relay
    /// consumes the first SURB to return [`RelayMessage::ReplenishSurbsAck`] with the
    /// exact remaining SURB queue depth (eliminating SURB drift under packet loss).
    ///
    /// The peer that sends into the channel knows the token too, so the token alone is not
    /// enough. Only the relay sees the secret.
    ReplenishSurbs {
        token: RendezvousToken,
        close_secret: [u8; 32],
        surb_count: u16,
    },
    /// Exact ground-truth SURB queue depth acknowledgement for `ReplenishSurbs`.
    ReplenishSurbsAck {
        token: RendezvousToken,
        remaining_surbs: u16,
    },
    /// Forward an opaque fixed-size 2048-byte frame through a `RendezvousToken` slot.
    ForwardCell {
        token: RendezvousToken,
        frame: FixedWireFrame,
    },
    /// Close a `RendezvousToken` slot early by revealing the `close_secret` preimage.
    CloseChannel {
        token: RendezvousToken,
        close_secret: [u8; 32],
    },
    /// Register a live intro SURB slot at a deterministic epoch rendezvous node.
    OpenIntro {
        request_id: RequestId,
        blinded_peer_id: BlindedPeerId,
        epoch_id: u64,
        ttl_secs: u32,
        pow: PowSolution,
        /// Blinded Ed25519 signature over [`open_intro_signing_bytes`].
        signature: SignatureBytes,
    },
    /// Relay acknowledgement for `OpenIntro`.
    OpenIntroAck {
        request_id: RequestId,
        accepted: bool,
        granted_ttl_secs: u32,
        current_difficulty_bits: u8,
        reject_reason: Option<RelayRejectReason>,
    },
    /// Attempt live intro delivery to a peer's epoch-blinded rendezvous slot.
    DeliverIntro {
        request_id: RequestId,
        blinded_target: BlindedPeerId,
        epoch_id: u64,
        frame: FixedWireFrame,
    },
    /// Relay status reply for `DeliverIntro` (if `PeerOffline`, dialer deposits `WakeCapsule`).
    DeliverIntroAck {
        request_id: RequestId,
        delivered: bool,
        reject_reason: Option<RelayRejectReason>,
    },
    /// Deposit an encrypted `WakeCapsule` into the target slot's bounded ring-buffer.
    DepositWakeCapsule {
        request_id: RequestId,
        capsule: WakeCapsule,
        pow: PowSolution,
    },
    /// Relay acknowledgement for `DepositWakeCapsule`.
    DepositWakeAck {
        request_id: RequestId,
        accepted: bool,
        current_difficulty_bits: u8,
        reject_reason: Option<RelayRejectReason>,
    },
    /// Poll queued `WakeCapsule`s for `blinded_target` (authenticated by `BlindedKeypair`).
    PollWakeCapsules {
        blinded_target: BlindedPeerId,
        epoch_id: u64,
        timestamp_secs: u64,
        /// Also the id of this request.
        nonce: RequestId,
        /// Blinded Ed25519 signature over [`poll_wake_signing_bytes`].
        signature: SignatureBytes,
    },
    /// Batch of `WakeCapsule`s returned to the authenticated polling peer.
    PollWakeResponse {
        /// The nonce of the poll.
        request_id: RequestId,
        capsules: Vec<WakeCapsule>,
    },
    /// A call that the relay hands to the listener. It carries only what the listener needs, so
    /// that it fits in one Nym packet.
    IncomingIntro {
        epoch_id: u64,
        frame: FixedWireFrame,
    },
}

impl RelayMessage {
    /// Validate embedded bounds and invariants.
    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::OpenChannel { ttl_secs, .. } | Self::OpenIntro { ttl_secs, .. } => {
                if *ttl_secs == 0 {
                    return Err(WireError::Validation("relay lease ttl_secs must be >= 1"));
                }
            }
            Self::DepositWakeCapsule { capsule, .. } => {
                let _ = capsule.encode_bounded()?;
            }
            Self::PollWakeResponse { capsules, .. } => {
                if capsules.len() > MAX_WAKE_POLL_BATCH {
                    return Err(WireError::MessageTooLarge {
                        kind: "PollWakeResponse.capsules",
                        max: MAX_WAKE_POLL_BATCH,
                        actual: capsules.len(),
                    });
                }
                for c in capsules {
                    let _ = c.encode_bounded()?;
                }
            }
            Self::OpenChannelAck { .. }
            | Self::ReplenishSurbs { .. }
            | Self::ReplenishSurbsAck { .. }
            | Self::ForwardCell { .. }
            | Self::CloseChannel { .. }
            | Self::OpenIntroAck { .. }
            | Self::DeliverIntro { .. }
            | Self::DeliverIntroAck { .. }
            | Self::DepositWakeAck { .. }
            | Self::PollWakeCapsules { .. }
            | Self::IncomingIntro { .. } => {}
        }
        Ok(())
    }

    /// Validate and serialize to compact binary postcard format bounded by [`MAX_RELAY_MESSAGE_SIZE`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let bytes = postcard::to_stdvec(self).map_err(|e| WireError::Serialize(e.to_string()))?;
        if bytes.len() > MAX_RELAY_MESSAGE_SIZE {
            return Err(WireError::MessageTooLarge {
                kind: "RelayMessage",
                max: MAX_RELAY_MESSAGE_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(bytes)
    }

    /// Decode a `RelayMessage`, enforcing [`MAX_RELAY_MESSAGE_SIZE`], rejecting
    /// trailing bytes, and validating inner frames and capsules.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_RELAY_MESSAGE_SIZE {
            return Err(WireError::MessageTooLarge {
                kind: "RelayMessage",
                max: MAX_RELAY_MESSAGE_SIZE,
                actual: bytes.len(),
            });
        }
        let (msg, rest) = postcard::take_from_bytes::<Self>(bytes)
            .map_err(|e| WireError::Deserialize(e.to_string()))?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes {
                remaining: rest.len(),
            });
        }
        msg.validate()?;
        Ok(msg)
    }
}

/// Compute the 32-byte commitment stored on a relay to authorize later `CloseChannel`.
pub fn close_channel_commit(close_secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(CLOSE_COMMIT_DOMAIN);
    hasher.update(close_secret);
    *hasher.finalize().as_bytes()
}

/// Canonical PoW binding input for `RelayMessage::OpenChannel`.
pub fn open_channel_pow_binding(
    token: &RendezvousToken,
    close_commit: &[u8; 32],
    ttl_secs: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(OPEN_CHANNEL_POW_DOMAIN.len() + 32 + 32 + 4);
    buf.extend_from_slice(OPEN_CHANNEL_POW_DOMAIN);
    buf.extend_from_slice(token.as_bytes());
    buf.extend_from_slice(close_commit);
    buf.extend_from_slice(&ttl_secs.to_le_bytes());
    buf
}

/// Canonical PoW binding input for `RelayMessage::OpenIntro`.
pub fn open_intro_pow_binding(
    blinded_peer_id: &BlindedPeerId,
    epoch_id: u64,
    ttl_secs: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(OPEN_INTRO_POW_DOMAIN.len() + 32 + 8 + 4);
    buf.extend_from_slice(OPEN_INTRO_POW_DOMAIN);
    buf.extend_from_slice(blinded_peer_id.as_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&ttl_secs.to_le_bytes());
    buf
}

/// Canonical Ed25519 signing input for `RelayMessage::OpenIntro`.
///
/// It names the relay, so that one relay cannot use the signature at another.
pub fn open_intro_signing_bytes(
    relay_id: &RelayId,
    blinded_peer_id: &BlindedPeerId,
    epoch_id: u64,
    ttl_secs: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(OPEN_INTRO_SIG_DOMAIN.len() + 32 + 32 + 8 + 4);
    buf.extend_from_slice(OPEN_INTRO_SIG_DOMAIN);
    buf.extend_from_slice(relay_id.as_bytes());
    buf.extend_from_slice(blinded_peer_id.as_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&ttl_secs.to_le_bytes());
    buf
}

/// Canonical 32-byte PoW binding digest for `RelayMessage::DepositWakeCapsule`.
pub fn deposit_wake_pow_binding(capsule: &WakeCapsule) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(DEPOSIT_WAKE_POW_DOMAIN);
    hasher.update(&[capsule.version]);
    hasher.update(&capsule.epoch_id.to_le_bytes());
    hasher.update(capsule.blinded_target.as_bytes());
    hasher.update(&capsule.capsule_id);
    hasher.update(&capsule.ttl_secs.to_le_bytes());
    hasher.update(&(capsule.sealed_payload.len() as u32).to_le_bytes());
    hasher.update(&capsule.sealed_payload);
    *hasher.finalize().as_bytes()
}

/// Canonical Ed25519 signing input for `RelayMessage::PollWakeCapsules`.
///
/// It names the relay, so that one relay cannot use the signature at another.
pub fn poll_wake_signing_bytes(
    relay_id: &RelayId,
    blinded_target: &BlindedPeerId,
    epoch_id: u64,
    timestamp_secs: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(POLL_WAKE_SIG_DOMAIN.len() + 32 + 32 + 8 + 8 + 16);
    buf.extend_from_slice(POLL_WAKE_SIG_DOMAIN);
    buf.extend_from_slice(relay_id.as_bytes());
    buf.extend_from_slice(blinded_target.as_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&timestamp_secs.to_le_bytes());
    buf.extend_from_slice(nonce);
    buf
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use core_crypto::{derive_pow_challenge, solve_pow, EpochSeed, IdentityKeypair};
    use rand::rngs::OsRng;

    use super::*;

    #[test]
    fn relay_message_open_intro_and_forward_cell_roundtrip() {
        let peer = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x21u8; 32]);
        let relay_id = RelayId::from_bytes([0x99u8; 32]);
        let blinded = peer.derive_blinded(3, &seed).expect("blinded");

        let binding = open_intro_pow_binding(&blinded.blinded_peer_id(), 3, 120);
        let challenge = derive_pow_challenge(&relay_id, &seed, 1);
        let pow = solve_pow(&challenge, &binding, 8, 100_000).expect("pow");
        let sig_bytes = open_intro_signing_bytes(&relay_id, &blinded.blinded_peer_id(), 3, 120);
        let sig = blinded.sign(&sig_bytes).expect("sign");

        let msg = RelayMessage::OpenIntro {
            request_id: [5; 16],
            blinded_peer_id: blinded.blinded_peer_id(),
            epoch_id: 3,
            ttl_secs: 120,
            pow,
            signature: sig,
        };
        let encoded = msg.encode().expect("encode");
        let decoded = RelayMessage::decode(&encoded).expect("decode");
        assert_eq!(decoded, msg);

        let frame = FixedWireFrame::pack_handshake(b"hs-payload", &mut OsRng).expect("pack");
        let fwd = RelayMessage::ForwardCell {
            token: RendezvousToken::random(&mut OsRng),
            frame,
        };
        let enc_fwd = fwd.encode().expect("encode fwd");
        let dec_fwd = RelayMessage::decode(&enc_fwd).expect("decode fwd");
        assert_eq!(dec_fwd, fwd);
    }

    #[test]
    fn a_signature_for_one_relay_says_nothing_to_another() {
        let seed = EpochSeed::from_bytes([0x21u8; 32]);
        let peer = IdentityKeypair::generate(&mut OsRng);
        let blinded = peer.derive_blinded(3, &seed).expect("blinded");
        let id = blinded.blinded_peer_id();
        let (one, other) = (RelayId::from_bytes([1; 32]), RelayId::from_bytes([2; 32]));

        let signed = blinded.sign(&open_intro_signing_bytes(&one, &id, 3, 120));
        let signed = signed.expect("sign");
        assert!(id
            .verify(&open_intro_signing_bytes(&one, &id, 3, 120), &signed)
            .is_ok());
        assert!(id
            .verify(&open_intro_signing_bytes(&other, &id, 3, 120), &signed)
            .is_err());

        let nonce = [4; 16];
        let signed = blinded.sign(&poll_wake_signing_bytes(&one, &id, 3, 99, &nonce));
        let signed = signed.expect("sign");
        assert!(id
            .verify(&poll_wake_signing_bytes(&one, &id, 3, 99, &nonce), &signed)
            .is_ok());
        assert!(id
            .verify(
                &poll_wake_signing_bytes(&other, &id, 3, 99, &nonce),
                &signed
            )
            .is_err());
    }

    #[test]
    fn what_a_relay_hands_over_fits_in_one_nym_packet() {
        // That much fits in a request, see `wire.md`. An answer has a little more room.
        const ROOM: usize = 1581;
        let frame = FixedWireFrame::pack_handshake(b"call", &mut OsRng).expect("pack");
        let messages = [
            RelayMessage::IncomingIntro {
                epoch_id: u64::MAX,
                frame: frame.clone(),
            },
            RelayMessage::ForwardCell {
                token: RendezvousToken::random(&mut OsRng),
                frame,
            },
        ];
        for message in messages {
            assert!(message.encode().expect("encode").len() <= ROOM);
        }
    }

    #[test]
    fn relay_message_rejects_excessive_wake_batch() {
        let peer = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x11u8; 32]);
        let blinded = peer.peer_id().derive_blinded(1, &seed).expect("b");

        let capsules = (0..=MAX_WAKE_POLL_BATCH)
            .map(|i| WakeCapsule {
                version: crate::WIRE_PROTOCOL_VERSION,
                epoch_id: 1,
                blinded_target: blinded,
                capsule_id: [i as u8; 16],
                ttl_secs: 60,
                sealed_payload: vec![1, 2, 3, 4],
            })
            .collect();

        let msg = RelayMessage::PollWakeResponse {
            request_id: [5; 16],
            capsules,
        };
        assert!(matches!(
            msg.encode(),
            Err(WireError::MessageTooLarge { .. })
        ));
    }
}
