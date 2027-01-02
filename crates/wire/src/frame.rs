use std::collections::HashSet;
use std::fmt;

use core_crypto::{
    pad_random, pad_zero, unpad_random, unpad_zero, NoiseSession, PeerId, RelayId, RendezvousToken,
};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::WireError;
use crate::{
    ENCRYPTED_PLAINTEXT_BLOCK_LEN, FIXED_FRAME_BODY_LEN, FIXED_FRAME_HEADER_LEN, FIXED_FRAME_SIZE,
    MAX_ALPN_LEN, MAX_DATA_PAYLOAD_SIZE, MAX_HANDSHAKE_MSG_LEN, MAX_PATHS_PER_DIRECTION,
    MAX_SERIALIZED_SESSION_FRAME, WIRE_PROTOCOL_VERSION,
};

/// Encrypted SURB inventory credit report piggybacked in session frames.
///
/// Enables proactive pipelined SURB replenishment before starvation occurs
/// during asymmetric bulk transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SurbCreditHeader {
    /// Logical path identifier within the session.
    pub path_id: u16,
    /// Number of SURBs currently remaining on this path.
    pub remaining_surbs: u16,
    /// Requested replenishment batch size (`0` if no immediate top-up is needed).
    pub requested_replenish: u16,
    /// Monotonic per-path credit sequence number to ignore stale out-of-order reports.
    pub credit_seq: u32,
}

/// Pluggable per-stream traffic shaping profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrafficProfile {
    /// Fixed-cadence packet emission with dummy cover padding when idle.
    ConstantRate {
        /// Target inter-frame emission cadence in milliseconds (must be `>= 1`).
        interval_ms: u32,
    },
    /// Higher-throughput elastic profile with larger pipelined SURB batches.
    ElasticBulk {
        /// Maximum concurrent unacknowledged frames in flight (must be `>= 1`).
        max_in_flight: u16,
        /// Target SURB replenishment batch size per blind relay path (must be `>= 1`).
        surb_batch_size: u16,
    },
}

impl TrafficProfile {
    /// Sensible default constant-rate profile for live Nym (250ms cadence = 4 frames/s).
    pub fn default_constant_rate() -> Self {
        Self::ConstantRate { interval_ms: 250 }
    }

    /// Sensible default elastic bulk profile for live Nym (64 in-flight frames, 20-SURB batches).
    pub fn default_elastic_bulk() -> Self {
        Self::ElasticBulk {
            max_in_flight: 64,
            surb_batch_size: 20,
        }
    }

    /// Validate profile parameters.
    pub fn validate(&self) -> Result<(), WireError> {
        match *self {
            Self::ConstantRate { interval_ms } => {
                if interval_ms == 0 {
                    return Err(WireError::Validation(
                        "ConstantRate interval_ms must be >= 1",
                    ));
                }
            }
            Self::ElasticBulk {
                max_in_flight,
                surb_batch_size,
            } => {
                if max_in_flight == 0 {
                    return Err(WireError::Validation(
                        "ElasticBulk max_in_flight must be >= 1",
                    ));
                }
                if surb_batch_size == 0 {
                    return Err(WireError::Validation(
                        "ElasticBulk surb_batch_size must be >= 1",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Descriptor for a single unidirectional blind relay path (`relay_id`, `token`, SURB credit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RelayPathSpec {
    /// Session-local logical identifier for this path.
    pub path_id: u16,
    /// Target blind relay node in the active `EpochTopology`.
    pub relay_id: RelayId,
    /// 32-byte blind splicing token opened on `relay_id`.
    pub token: RendezvousToken,
    /// Initial SURB credit provisioned on `relay_id` for this token.
    pub initial_surb_credit: u16,
    /// Monotonic Hop-Scotch generation number for Make-Before-Break rotation.
    pub generation: u32,
}

/// End-to-end encrypted session initiation descriptor.
///
/// Carried inside a Noise handshake payload (or sealed inside a `WakeCapsule`).
/// Never transmitted in plaintext to blind relays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroDescriptor {
    /// Wire protocol version (must equal [`WIRE_PROTOCOL_VERSION`]).
    pub version: u8,
    /// Initiator's real `PeerId` (visible ONLY to the peer after Noise decryption).
    pub initiator_peer_id: PeerId,
    /// Random 16-byte session correlation identifier.
    pub session_id: [u8; 16],
    /// Epoch during which this intro was created.
    pub epoch_id: u64,
    /// Unix time at which this intro was created. Old ones are ignored, see [`Self::is_recent`].
    pub issued_at_secs: u64,
    /// Blind receive paths opened by the initiator where the responder should Tx back.
    pub return_paths: Vec<RelayPathSpec>,
    /// Requested traffic profile for the primary stream.
    pub traffic_profile: TrafficProfile,
    /// Optional application-layer subprotocol identifier (`<= MAX_ALPN_LEN` bytes).
    pub alpn: Vec<u8>,
}

impl IntroDescriptor {
    /// Validate version, path uniqueness/bounds, traffic profile, and ALPN bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.version != WIRE_PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion {
                expected: WIRE_PROTOCOL_VERSION,
                actual: self.version,
            });
        }
        validate_path_list(&self.return_paths)?;
        self.traffic_profile.validate()?;
        if self.alpn.len() > MAX_ALPN_LEN {
            return Err(WireError::MessageTooLarge {
                kind: "IntroDescriptor.alpn",
                max: MAX_ALPN_LEN,
                actual: self.alpn.len(),
            });
        }
        Ok(())
    }

    /// Whether this intro was made at most `max_age_secs` before, or after, `now_secs`.
    pub fn is_recent(&self, now_secs: u64, max_age_secs: u64) -> bool {
        now_secs.abs_diff(self.issued_at_secs) <= max_age_secs
    }

    /// Validate and serialize to compact binary postcard format.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        postcard::to_stdvec(self).map_err(|e| WireError::Serialize(e.to_string()))
    }

    /// Deserialize from postcard format, rejecting trailing bytes and invalid fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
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

/// 128-bit selective-ACK bitmap covering sequence numbers `[ack_base + 1 ..= ack_base + 128]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub struct SackBitmap([u64; 2]);

impl SackBitmap {
    /// Empty SACK bitmap (no out-of-order frames acknowledged).
    pub const EMPTY: Self = Self([0, 0]);

    /// Construct from two raw 64-bit words (`[low_64, high_64]`).
    pub const fn from_words(words: [u64; 2]) -> Self {
        Self(words)
    }

    /// Return raw `[low_64, high_64]` words.
    pub const fn words(self) -> [u64; 2] {
        self.0
    }

    /// Mark sequence number `ack_base + offset` as received, where `offset` is in `1..=128`.
    /// Returns `false` if `offset` is outside `1..=128`.
    pub fn set(&mut self, offset: u8) -> bool {
        if offset == 0 || offset > 128 {
            return false;
        }
        let bit = (offset - 1) as usize;
        self.0[bit / 64] |= 1u64 << (bit % 64);
        true
    }

    /// Check whether `ack_base + offset` (`offset` in `1..=128`) is marked received.
    pub fn is_set(self, offset: u8) -> bool {
        if offset == 0 || offset > 128 {
            return false;
        }
        let bit = (offset - 1) as usize;
        (self.0[bit / 64] & (1u64 << (bit % 64))) != 0
    }

    /// Count how many out-of-order frames are selectively acknowledged.
    pub fn count_ones(self) -> u32 {
        self.0[0].count_ones() + self.0[1].count_ones()
    }

    /// Iterate over all sequence numbers selectively acknowledged relative to `ack_base`.
    pub fn iter_acked(self, ack_base: u64) -> impl Iterator<Item = u64> {
        (1u8..=128).filter_map(move |offset| {
            if self.is_set(offset) {
                ack_base.checked_add(u64::from(offset))
            } else {
                None
            }
        })
    }
}

/// Bitflags for [`DataFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub struct DataFlags(u8);

impl DataFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);
    /// Stream open / first frame indicator.
    pub const SYN: Self = Self(1 << 0);
    /// Graceful half-close / end-of-stream marker.
    pub const FIN: Self = Self(1 << 1);
    /// Unordered datagram frame (bypasses stream byte-reassembly).
    pub const DATAGRAM: Self = Self(1 << 2);
    /// Immediate ACK requested by sender.
    pub const ACK_NOW: Self = Self(1 << 3);
    /// Frame participates in selective hedged racing / Tail Loss Probe (receiver suppresses
    /// duplicate immediate ACK and counts `hedged_dups_dropped` on losing copies).
    pub const HEDGED: Self = Self(1 << 4);

    const ALL_KNOWN_MASK: u8 =
        Self::SYN.0 | Self::FIN.0 | Self::DATAGRAM.0 | Self::ACK_NOW.0 | Self::HEDGED.0;

    /// Construct from raw bits, rejecting unknown reserved bits.
    pub fn from_bits(bits: u8) -> Result<Self, WireError> {
        let flags = Self(bits);
        flags.validate()?;
        Ok(flags)
    }

    /// Return the raw flag bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Combine two flag sets with bitwise OR.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Clear bits present in `other`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Test whether all bits in `flag` are set in `self`.
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Validate that no unknown reserved flag bits are set.
    pub fn validate(self) -> Result<(), WireError> {
        if (self.0 & !Self::ALL_KNOWN_MASK) != 0 {
            return Err(WireError::Validation("unknown DataFlags bit set"));
        }
        Ok(())
    }
}

/// Encrypted application data & piggybacked reliability/SURB-credit frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFrame {
    /// Logical multiplexed stream identifier (`0` for primary stream).
    pub stream_id: u32,
    /// Per-stream monotonic frame sequence number.
    pub seq: u64,
    /// Cumulative ACK: next expected contiguous sequence number from peer
    /// (all `seq < ack_base` are cumulatively acknowledged).
    pub ack_base: u64,
    /// Selective ACK bitmap for out-of-order frames `[ack_base + 1 ..= ack_base + 128]`.
    pub sack_bitmap: SackBitmap,
    /// Piggybacked SURB credit report.
    pub surb_credit: SurbCreditHeader,
    /// Frame control bitflags (`SYN`, `FIN`, `DATAGRAM`, `ACK_NOW`).
    pub flags: DataFlags,
    /// Application payload chunk (`<= MAX_DATA_PAYLOAD_SIZE`).
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

impl DataFrame {
    /// Validate payload size bound and flag bits.
    pub fn validate(&self) -> Result<(), WireError> {
        self.flags.validate()?;
        if self.payload.len() > MAX_DATA_PAYLOAD_SIZE {
            return Err(WireError::MessageTooLarge {
                kind: "DataFrame.payload",
                max: MAX_DATA_PAYLOAD_SIZE,
                actual: self.payload.len(),
            });
        }
        Ok(())
    }
}

/// Maximum number of consecutive stream data frames covered by one [`FecParityFrame`].
pub const MAX_FEC_BLOCK_LEN: usize = 16;

/// Systematic XOR parity frame covering `[block_base_seq .. block_base_seq + block_len)`.
///
/// Encrypted inside the uniform `1544 B` [`FixedWireFrame`] (`ControlFrame::FecParity`) so
/// intermediate blind relays cannot distinguish parity frames from data, ACKs, or cover traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FecParityFrame {
    /// Logical multiplexed stream identifier (`0` for primary stream).
    pub stream_id: u32,
    /// First sequence number covered by this systematic XOR block.
    pub block_base_seq: u64,
    /// Number of consecutive data frames in this block (`2..=16`).
    pub block_len: u8,
    /// Piggybacked SURB credit report.
    pub surb_credit: SurbCreditHeader,
    /// Exact payload byte lengths (`<= MAX_DATA_PAYLOAD_SIZE`) for each member frame `0..block_len`.
    pub payload_lens: Vec<u16>,
    /// Bitwise XOR of member stream `DataFlags` (`SYN`/`FIN`, excluding `DATAGRAM`).
    pub flags_xor: u8,
    /// Zero-extended byte-wise XOR of the `block_len` payloads (`len == max(payload_lens)`).
    #[serde(with = "serde_bytes")]
    pub payload_xor: Vec<u8>,
}

impl FecParityFrame {
    /// Construct a validated [`FecParityFrame`] from `2..=16` consecutive `(flags, payload)` members.
    pub fn from_frames(
        stream_id: u32,
        block_base_seq: u64,
        surb_credit: SurbCreditHeader,
        members: &[(DataFlags, &[u8])],
    ) -> Result<Self, WireError> {
        if !(2..=MAX_FEC_BLOCK_LEN).contains(&members.len()) {
            return Err(WireError::Validation(
                "FecParityFrame requires 2..=16 member frames",
            ));
        }
        let mut payload_lens = Vec::with_capacity(members.len());
        let mut max_len = 0usize;
        let mut flags_xor = 0u8;

        for &(flags, bytes) in members {
            flags.validate()?;
            if flags.contains(DataFlags::DATAGRAM) {
                return Err(WireError::Validation(
                    "FecParityFrame cannot include DATAGRAM frames",
                ));
            }
            if bytes.len() > MAX_DATA_PAYLOAD_SIZE {
                return Err(WireError::MessageTooLarge {
                    kind: "FecParityFrame.member_payload",
                    max: MAX_DATA_PAYLOAD_SIZE,
                    actual: bytes.len(),
                });
            }
            payload_lens.push(bytes.len() as u16);
            max_len = max_len.max(bytes.len());
            // XOR only stream-semantic flags (`SYN` / `FIN`), stripping transient transport hints.
            let semantic = flags.without(DataFlags::ACK_NOW).without(DataFlags::HEDGED);
            flags_xor ^= semantic.bits();
        }

        let mut payload_xor = vec![0u8; max_len];
        for &(_, bytes) in members {
            for (dst, &src) in payload_xor.iter_mut().zip(bytes.iter()) {
                *dst ^= src;
            }
        }

        let frame = Self {
            stream_id,
            block_base_seq,
            block_len: members.len() as u8,
            surb_credit,
            payload_lens,
            flags_xor,
            payload_xor,
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Strictly validate all `FecParityFrame` decode invariants before transport processing.
    pub fn validate(&self) -> Result<(), WireError> {
        let k = usize::from(self.block_len);
        if !(2..=MAX_FEC_BLOCK_LEN).contains(&k) {
            return Err(WireError::Validation(
                "FecParityFrame.block_len must be in 2..=16",
            ));
        }
        if self
            .block_base_seq
            .checked_add(self.block_len as u64)
            .is_none()
        {
            return Err(WireError::Validation(
                "FecParityFrame.block_base_seq + block_len overflow",
            ));
        }
        if self.payload_lens.len() != k {
            return Err(WireError::Validation(
                "FecParityFrame.payload_lens length must equal block_len",
            ));
        }
        let mut max_len = 0usize;
        for &len in &self.payload_lens {
            let l = usize::from(len);
            if l > MAX_DATA_PAYLOAD_SIZE {
                return Err(WireError::MessageTooLarge {
                    kind: "FecParityFrame.payload_lens",
                    max: MAX_DATA_PAYLOAD_SIZE,
                    actual: l,
                });
            }
            max_len = max_len.max(l);
        }
        if self.payload_xor.len() != max_len {
            return Err(WireError::Validation(
                "FecParityFrame.payload_xor length must equal max(payload_lens)",
            ));
        }
        let flags = DataFlags::from_bits(self.flags_xor)?;
        if flags.contains(DataFlags::DATAGRAM) {
            return Err(WireError::Validation(
                "FecParityFrame.flags_xor cannot include DATAGRAM",
            ));
        }
        Ok(())
    }
}

/// Encrypted in-band control plane frame (indistinguishable from `DataFrame` on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlFrame {
    /// Responder accepts an intro handshake and advertises its disjoint receive paths.
    IntroAccept {
        session_id: [u8; 16],
        responder_peer_id: PeerId,
        return_paths: Vec<RelayPathSpec>,
        accepted_profile: TrafficProfile,
    },
    /// Standalone cumulative ACK + SACK + SURB credit report.
    Ack {
        stream_id: u32,
        ack_base: u64,
        sack_bitmap: SackBitmap,
        surb_credit: SurbCreditHeader,
    },
    /// Notification that additional SURBs have been pushed onto a blind relay token.
    SurbReplenished {
        path_id: u16,
        added_surbs: u16,
        credit_seq: u32,
    },
    /// Hop-Scotch step 1 (Make-Before-Break): propose a fresh disjoint blind path.
    PathOffer { path: RelayPathSpec },
    /// Hop-Scotch step 2: confirm the proposed path is active and ready.
    PathReady { path_id: u16, generation: u32 },
    /// Hop-Scotch step 3: ask peer to stop transmitting on an old path so it can drain.
    PathDrain { path_id: u16, generation: u32 },
    /// Hop-Scotch step 4: confirm the old path has been drained and closed.
    PathClosed { path_id: u16 },
    /// Switch active per-stream traffic shaping profile.
    ProfileUpdate {
        stream_id: u32,
        profile: TrafficProfile,
    },
    /// Constant-rate cover traffic / keepalive dummy frame.
    DummyPadding {
        surb_credit: Option<SurbCreditHeader>,
    },
    /// Graceful session shutdown.
    CloseSession { reason_code: u16 },
    /// Opportunistic systematic XOR parity frame for inline single-erasure recovery.
    FecParity(FecParityFrame),
}

impl ControlFrame {
    /// Validate embedded paths, traffic profiles, and FEC parity invariants.
    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::IntroAccept {
                return_paths,
                accepted_profile,
                ..
            } => {
                validate_path_list(return_paths)?;
                accepted_profile.validate()?;
            }
            Self::ProfileUpdate { profile, .. } => {
                profile.validate()?;
            }
            Self::FecParity(parity) => {
                parity.validate()?;
            }
            Self::Ack { .. }
            | Self::SurbReplenished { .. }
            | Self::PathOffer { .. }
            | Self::PathReady { .. }
            | Self::PathDrain { .. }
            | Self::PathClosed { .. }
            | Self::DummyPadding { .. }
            | Self::CloseSession { .. } => {}
        }
        Ok(())
    }
}

/// Top-level plaintext frame encrypted inside a [`FixedWireFrame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionFrame {
    /// Application stream or datagram payload frame.
    Data(DataFrame),
    /// In-band control, ACK, SURB replenishment, Hop-Scotch, or dummy cover frame.
    Control(ControlFrame),
}

impl SessionFrame {
    /// Validate invariants of the enclosed frame.
    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::Data(df) => df.validate(),
            Self::Control(cf) => cf.validate(),
        }
    }

    /// Validate and serialize to compact postcard bytes bounded by [`MAX_SERIALIZED_SESSION_FRAME`].
    pub fn encode_bounded(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let bytes = postcard::to_stdvec(self).map_err(|e| WireError::Serialize(e.to_string()))?;
        if bytes.len() > MAX_SERIALIZED_SESSION_FRAME {
            return Err(WireError::MessageTooLarge {
                kind: "SessionFrame",
                max: MAX_SERIALIZED_SESSION_FRAME,
                actual: bytes.len(),
            });
        }
        Ok(bytes)
    }

    /// Decode a bounded `SessionFrame`, rejecting oversized inputs, trailing bytes,
    /// and invalid field invariants.
    pub fn decode_bounded(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_SERIALIZED_SESSION_FRAME {
            return Err(WireError::MessageTooLarge {
                kind: "SessionFrame",
                max: MAX_SERIALIZED_SESSION_FRAME,
                actual: bytes.len(),
            });
        }
        let (frame, rest) = postcard::take_from_bytes::<Self>(bytes)
            .map_err(|e| WireError::Deserialize(e.to_string()))?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes {
                remaining: rest.len(),
            });
        }
        frame.validate()?;
        Ok(frame)
    }
}

/// Discriminator byte inside a [`FixedWireFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FixedFrameType {
    /// Noise-encrypted padded [`SessionFrame`].
    EncryptedSession = 0x01,
    /// Random-padded Noise handshake message.
    NoiseHandshake = 0x02,
}

impl TryFrom<u8> for FixedFrameType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::EncryptedSession),
            0x02 => Ok(Self::NoiseHandshake),
            other => Err(WireError::InvalidFrameType(other)),
        }
    }
}

/// Constant-size (`FIXED_FRAME_SIZE` = 1544 bytes) on-the-wire transport frame.
///
/// Layout:
/// - `[0]`: `version` (`WIRE_PROTOCOL_VERSION`)
/// - `[1]`: `frame_type` (`0x01` = EncryptedSession, `0x02` = NoiseHandshake)
/// - `[2..10]`: `nonce` (`u64` big-endian; `0` for `NoiseHandshake`)
/// - `[10..1544]`: `body` (1534 bytes — Noise AEAD ciphertext of 1518-byte
///   zero-padded `SessionFrame`, or random-padded Noise handshake message).
#[derive(Clone, PartialEq, Eq)]
pub struct FixedWireFrame([u8; FIXED_FRAME_SIZE]);

impl FixedWireFrame {
    /// Validate and construct a `FixedWireFrame` from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != FIXED_FRAME_SIZE {
            return Err(WireError::InvalidFixedFrameLength {
                expected: FIXED_FRAME_SIZE,
                actual: bytes.len(),
            });
        }
        let version = bytes[0];
        if version != WIRE_PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion {
                expected: WIRE_PROTOCOL_VERSION,
                actual: version,
            });
        }
        let frame_type = FixedFrameType::try_from(bytes[1])?;
        let nonce = u64::from_be_bytes([
            bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
        ]);
        if frame_type == FixedFrameType::NoiseHandshake && nonce != 0 {
            return Err(WireError::Validation(
                "NoiseHandshake frame must carry nonce == 0",
            ));
        }
        let mut buf = [0u8; FIXED_FRAME_SIZE];
        buf.copy_from_slice(bytes);
        Ok(Self(buf))
    }

    /// Borrow the exact `FIXED_FRAME_SIZE`-byte wire representation.
    pub fn as_bytes(&self) -> &[u8; FIXED_FRAME_SIZE] {
        &self.0
    }

    /// Consume into the owned `FIXED_FRAME_SIZE`-byte wire buffer.
    pub fn into_bytes(self) -> [u8; FIXED_FRAME_SIZE] {
        self.0
    }

    /// Return the wire protocol version byte.
    pub fn version(&self) -> u8 {
        self.0[0]
    }

    /// Return the frame type discriminator.
    pub fn frame_type(&self) -> FixedFrameType {
        // Validated on construction.
        FixedFrameType::try_from(self.0[1]).unwrap_or(FixedFrameType::EncryptedSession)
    }

    /// Return the 64-bit Noise transport nonce (always 0 for handshake frames).
    pub fn nonce(&self) -> u64 {
        u64::from_be_bytes([
            self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7], self.0[8], self.0[9],
        ])
    }

    /// Borrow the 1534-byte body section.
    pub fn body(&self) -> &[u8] {
        &self.0[FIXED_FRAME_HEADER_LEN..]
    }

    /// Encode, zero-pad to 1518 bytes, and Noise-encrypt a [`SessionFrame`] into
    /// an exact 1544-byte `FixedWireFrame`.
    pub fn seal_session_frame(
        session: &mut NoiseSession,
        frame: &SessionFrame,
    ) -> Result<Self, WireError> {
        let encoded = frame.encode_bounded()?;
        let padded = pad_zero(&encoded, ENCRYPTED_PLAINTEXT_BLOCK_LEN)?;

        let mut buf = [0u8; FIXED_FRAME_SIZE];
        buf[0] = WIRE_PROTOCOL_VERSION;
        buf[1] = FixedFrameType::EncryptedSession as u8;

        let (nonce, written) = session.encrypt_into(&padded, &mut buf[FIXED_FRAME_HEADER_LEN..])?;
        if written != FIXED_FRAME_BODY_LEN {
            return Err(WireError::InvalidFixedFrameLength {
                expected: FIXED_FRAME_BODY_LEN,
                actual: written,
            });
        }
        buf[2..FIXED_FRAME_HEADER_LEN].copy_from_slice(&nonce.to_be_bytes());
        Ok(Self(buf))
    }

    /// Decrypt, strictly unpad, and decode an `EncryptedSession` `FixedWireFrame`.
    pub fn open_session_frame(
        &self,
        session: &mut NoiseSession,
    ) -> Result<SessionFrame, WireError> {
        if self.frame_type() != FixedFrameType::EncryptedSession {
            return Err(WireError::Validation("expected EncryptedSession frame"));
        }
        let mut plaintext = Zeroizing::new([0u8; ENCRYPTED_PLAINTEXT_BLOCK_LEN]);
        let written = session.decrypt_into(self.nonce(), self.body(), &mut *plaintext)?;
        if written != ENCRYPTED_PLAINTEXT_BLOCK_LEN {
            return Err(WireError::InvalidFixedFrameLength {
                expected: ENCRYPTED_PLAINTEXT_BLOCK_LEN,
                actual: written,
            });
        }
        let raw = unpad_zero(&*plaintext, ENCRYPTED_PLAINTEXT_BLOCK_LEN)?;
        SessionFrame::decode_bounded(raw)
    }

    /// Random-pad a raw Noise handshake message into an exact 1544-byte `FixedWireFrame`.
    pub fn pack_handshake<R: RngCore + CryptoRng>(
        handshake_msg: &[u8],
        rng: &mut R,
    ) -> Result<Self, WireError> {
        if handshake_msg.len() > MAX_HANDSHAKE_MSG_LEN {
            return Err(WireError::MessageTooLarge {
                kind: "NoiseHandshake",
                max: MAX_HANDSHAKE_MSG_LEN,
                actual: handshake_msg.len(),
            });
        }
        let padded = pad_random(handshake_msg, FIXED_FRAME_BODY_LEN, rng)?;
        let mut buf = [0u8; FIXED_FRAME_SIZE];
        buf[0] = WIRE_PROTOCOL_VERSION;
        buf[1] = FixedFrameType::NoiseHandshake as u8;
        // Bytes 2..10 remain 0u64.
        buf[FIXED_FRAME_HEADER_LEN..].copy_from_slice(&padded);
        Ok(Self(buf))
    }

    /// Unpack the raw Noise handshake message from a `NoiseHandshake` `FixedWireFrame`.
    pub fn unpack_handshake(&self) -> Result<&[u8], WireError> {
        if self.frame_type() != FixedFrameType::NoiseHandshake {
            return Err(WireError::Validation("expected NoiseHandshake frame"));
        }
        if self.nonce() != 0 {
            return Err(WireError::Validation(
                "NoiseHandshake frame must carry nonce == 0",
            ));
        }
        Ok(unpad_random(self.body(), FIXED_FRAME_BODY_LEN)?)
    }
}

impl fmt::Debug for FixedWireFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedWireFrame")
            .field("version", &self.version())
            .field("frame_type", &self.frame_type())
            .field("nonce", &self.nonce())
            .field("len", &FIXED_FRAME_SIZE)
            .finish()
    }
}

impl Serialize for FixedWireFrame {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FixedWireFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

fn validate_path_list(paths: &[RelayPathSpec]) -> Result<(), WireError> {
    if paths.is_empty() {
        return Err(WireError::Validation(
            "return_paths must contain at least 1 path",
        ));
    }
    if paths.len() > MAX_PATHS_PER_DIRECTION {
        return Err(WireError::MessageTooLarge {
            kind: "return_paths",
            max: MAX_PATHS_PER_DIRECTION,
            actual: paths.len(),
        });
    }
    let mut seen_ids = HashSet::with_capacity(paths.len());
    let mut seen_relays = HashSet::with_capacity(paths.len());
    for p in paths {
        if !seen_ids.insert(p.path_id) {
            return Err(WireError::Validation("duplicate path_id in return_paths"));
        }
        if !seen_relays.insert(p.relay_id) {
            return Err(WireError::Validation("duplicate relay_id in return_paths"));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use core_crypto::{IdentityKeypair, NoiseHandshake};
    use rand::rngs::OsRng;

    use super::*;

    fn sample_paths(base: u8, count: usize) -> Vec<RelayPathSpec> {
        (0..count)
            .map(|i| RelayPathSpec {
                path_id: i as u16 + 1,
                relay_id: RelayId::from_bytes([base.wrapping_add(i as u8); 32]),
                token: RendezvousToken::random(&mut OsRng),
                initial_surb_credit: 32,
                generation: 1,
            })
            .collect()
    }

    #[test]
    fn fixed_wire_frame_exact_size_across_all_session_frame_types() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);

        let mut init =
            NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), b"wire-test").expect("init");
        let mut resp = NoiseHandshake::new_ik_responder(&bob, b"wire-test").expect("resp");

        // Handshake messages packed into exact 2048-byte frames.
        let m1_raw = init.write_message(b"intro").expect("m1");
        let m1_frame = FixedWireFrame::pack_handshake(&m1_raw, &mut OsRng).expect("pack m1");
        assert_eq!(m1_frame.as_bytes().len(), FIXED_FRAME_SIZE);
        let m1_roundtrip = FixedWireFrame::from_bytes(m1_frame.as_bytes()).expect("parse m1");
        assert_eq!(
            resp.read_message(m1_roundtrip.unpack_handshake().expect("unpack m1"))
                .expect("r1"),
            b"intro"
        );

        let m2_raw = resp.write_message(b"accept").expect("m2");
        let m2_frame = FixedWireFrame::pack_handshake(&m2_raw, &mut OsRng).expect("pack m2");
        assert_eq!(m2_frame.as_bytes().len(), FIXED_FRAME_SIZE);
        assert_eq!(
            init.read_message(m2_frame.unpack_handshake().expect("unpack m2"))
                .expect("r2"),
            b"accept"
        );

        let mut a_sess = init.into_transport().expect("a");
        let mut b_sess = resp.into_transport().expect("b");

        // Compare empty dummy frame, small ACK, and max-payload DataFrame — ALL MUST BE 2048 BYTES!
        let mut sack = SackBitmap::EMPTY;
        sack.set(1);
        sack.set(64);
        sack.set(128);

        let frames = vec![
            SessionFrame::Control(ControlFrame::DummyPadding { surb_credit: None }),
            SessionFrame::Control(ControlFrame::Ack {
                stream_id: 0,
                ack_base: 42,
                sack_bitmap: sack,
                surb_credit: SurbCreditHeader {
                    path_id: 1,
                    remaining_surbs: 12,
                    requested_replenish: 32,
                    credit_seq: 9,
                },
            }),
            SessionFrame::Data(DataFrame {
                stream_id: 0,
                seq: 99,
                ack_base: 42,
                sack_bitmap: sack,
                surb_credit: SurbCreditHeader::default(),
                flags: DataFlags::SYN.union(DataFlags::ACK_NOW),
                payload: vec![0x5Au8; MAX_DATA_PAYLOAD_SIZE],
            }),
        ];

        for frame in frames {
            let wire = FixedWireFrame::seal_session_frame(&mut a_sess, &frame).expect("seal");
            assert_eq!(wire.as_bytes().len(), FIXED_FRAME_SIZE);
            let parsed = FixedWireFrame::from_bytes(wire.as_bytes()).expect("from_bytes");
            let opened = parsed.open_session_frame(&mut b_sess).expect("open");
            assert_eq!(opened, frame);
        }
    }

    #[test]
    fn intro_descriptor_rejects_duplicate_relays_and_oversized_alpn() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let mut paths = sample_paths(10, 2);
        paths[1].relay_id = paths[0].relay_id;

        let bad_dup = IntroDescriptor {
            version: WIRE_PROTOCOL_VERSION,
            initiator_peer_id: alice.peer_id(),
            session_id: [1u8; 16],
            epoch_id: 5,
            issued_at_secs: 1_800_000_000,
            return_paths: paths,
            traffic_profile: TrafficProfile::default_elastic_bulk(),
            alpn: b"echo/1".to_vec(),
        };
        assert!(bad_dup.encode().is_err());

        let bad_alpn = IntroDescriptor {
            version: WIRE_PROTOCOL_VERSION,
            initiator_peer_id: alice.peer_id(),
            session_id: [1u8; 16],
            epoch_id: 5,
            issued_at_secs: 1_800_000_000,
            return_paths: sample_paths(20, 2),
            traffic_profile: TrafficProfile::default_constant_rate(),
            alpn: vec![b'x'; MAX_ALPN_LEN + 1],
        };
        assert!(bad_alpn.encode().is_err());
    }

    #[test]
    fn sack_bitmap_covers_full_128_offsets() {
        let mut sack = SackBitmap::EMPTY;
        assert!(!sack.set(0));
        assert!(!sack.set(129));
        assert!(sack.set(1));
        assert!(sack.set(64));
        assert!(sack.set(65));
        assert!(sack.set(128));
        assert_eq!(sack.count_ones(), 4);

        let acked: Vec<u64> = sack.iter_acked(1000).collect();
        assert_eq!(acked, vec![1001, 1064, 1065, 1128]);
    }

    #[test]
    fn rejects_trailing_bytes_and_oversized_data_payload() {
        let df = SessionFrame::Data(DataFrame {
            stream_id: 1,
            seq: 0,
            ack_base: 0,
            sack_bitmap: SackBitmap::EMPTY,
            surb_credit: SurbCreditHeader::default(),
            flags: DataFlags::NONE,
            payload: vec![0u8; MAX_DATA_PAYLOAD_SIZE + 1],
        });
        assert!(matches!(
            df.encode_bounded(),
            Err(WireError::MessageTooLarge { .. })
        ));

        let ok = SessionFrame::Control(ControlFrame::CloseSession { reason_code: 0 });
        let mut encoded = ok.encode_bounded().expect("encode");
        encoded.push(0x00);
        assert!(matches!(
            SessionFrame::decode_bounded(&encoded),
            Err(WireError::TrailingBytes { remaining: 1 })
        ));
    }

    #[test]
    fn fec_parity_frame_seals_in_2048_bytes_and_enforces_strict_decode_checks() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);
        let mut init =
            NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), b"fec-wire").expect("init");
        let mut resp = NoiseHandshake::new_ik_responder(&bob, b"fec-wire").expect("resp");
        let m1 = init.write_message(b"").expect("m1");
        let _ = resp.read_message(&m1).expect("r1");
        let m2 = resp.write_message(b"").expect("m2");
        let _ = init.read_message(&m2).expect("r2");
        let mut a_sess = init.into_transport().expect("a");
        let mut b_sess = resp.into_transport().expect("b");

        // Max 16-frame block with 1900-byte payload still fits cleanly inside 2048 B FixedWireFrame!
        let max_buf = vec![0xABu8; MAX_DATA_PAYLOAD_SIZE];
        let tail_buf = vec![0xCDu8; 37];
        let mut members: Vec<(DataFlags, &[u8])> = (0..15)
            .map(|_| (DataFlags::HEDGED, max_buf.as_slice()))
            .collect();
        members.push((
            DataFlags::FIN.union(DataFlags::ACK_NOW),
            tail_buf.as_slice(),
        ));

        let parity =
            FecParityFrame::from_frames(0, 100, SurbCreditHeader::default(), &members).expect("ok");
        assert_eq!(parity.flags_xor, DataFlags::FIN.bits());
        let sf = SessionFrame::Control(ControlFrame::FecParity(parity.clone()));
        let sealed = FixedWireFrame::seal_session_frame(&mut a_sess, &sf).expect("seal");
        assert_eq!(sealed.as_bytes().len(), FIXED_FRAME_SIZE);
        let opened = sealed.open_session_frame(&mut b_sess).expect("open");
        assert_eq!(opened, sf);

        // Strict validation rejections:
        // 1) block_len < 2 or > 16
        let mut bad_len = parity.clone();
        bad_len.block_len = 1;
        bad_len.payload_lens = vec![10];
        bad_len.payload_xor = vec![0; 10];
        assert!(bad_len.validate().is_err());

        let mut bad_len_hi = parity.clone();
        bad_len_hi.block_len = 17;
        bad_len_hi.payload_lens = vec![10; 17];
        bad_len_hi.payload_xor = vec![0; 10];
        assert!(bad_len_hi.validate().is_err());

        // 2) payload_lens.len() != block_len
        let mut bad_mismatch = parity.clone();
        bad_mismatch.payload_lens.pop();
        assert!(bad_mismatch.validate().is_err());

        // 3) length > MAX_DATA_PAYLOAD_SIZE
        let mut bad_oversize = parity.clone();
        bad_oversize.payload_lens[0] = (MAX_DATA_PAYLOAD_SIZE + 1) as u16;
        bad_oversize.payload_xor = vec![0; MAX_DATA_PAYLOAD_SIZE + 1];
        assert!(bad_oversize.validate().is_err());

        // 4) payload_xor.len() != max(payload_lens)
        let mut bad_xor_len = parity.clone();
        bad_xor_len.payload_xor.pop();
        assert!(bad_xor_len.validate().is_err());

        // 5) DATAGRAM or unknown reserved bit in flags_xor
        let mut bad_flags = parity;
        bad_flags.flags_xor = DataFlags::DATAGRAM.bits();
        assert!(bad_flags.validate().is_err());
        bad_flags.flags_xor = 0x80;
        assert!(bad_flags.validate().is_err());
    }

    #[test]
    fn worst_case_varint_dataframe_and_fec16_both_seal_inside_fixed_frame_size() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);
        let mut init =
            NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), b"worst-varint").expect("i");
        let mut resp = NoiseHandshake::new_ik_responder(&bob, b"worst-varint").expect("r");
        let m1 = init.write_message(b"").expect("m1");
        let _ = resp.read_message(&m1).expect("r1");
        let m2 = resp.write_message(b"").expect("m2");
        let _ = init.read_message(&m2).expect("r2");
        let mut a_sess = init.into_transport().expect("a");
        let mut b_sess = resp.into_transport().expect("b");

        let max_credit = SurbCreditHeader {
            path_id: u16::MAX,
            remaining_surbs: u16::MAX,
            requested_replenish: u16::MAX,
            credit_seq: u32::MAX,
        };

        let worst_data = SessionFrame::Data(DataFrame {
            stream_id: u32::MAX,
            seq: u64::MAX,
            ack_base: u64::MAX,
            sack_bitmap: SackBitmap::from_words([u64::MAX, u64::MAX]),
            surb_credit: max_credit,
            flags: DataFlags::SYN
                .union(DataFlags::FIN)
                .union(DataFlags::ACK_NOW)
                .union(DataFlags::HEDGED),
            payload: vec![0x5Au8; MAX_DATA_PAYLOAD_SIZE],
        });
        let sealed_data =
            FixedWireFrame::seal_session_frame(&mut a_sess, &worst_data).expect("seal worst data");
        assert_eq!(sealed_data.as_bytes().len(), FIXED_FRAME_SIZE);
        assert_eq!(
            sealed_data.open_session_frame(&mut b_sess).expect("open"),
            worst_data
        );

        let max_buf = vec![0xABu8; MAX_DATA_PAYLOAD_SIZE];
        let members: Vec<(DataFlags, &[u8])> = (0..MAX_FEC_BLOCK_LEN)
            .map(|_| (DataFlags::FIN.union(DataFlags::HEDGED), max_buf.as_slice()))
            .collect();
        let worst_fec = SessionFrame::Control(ControlFrame::FecParity(
            FecParityFrame::from_frames(u32::MAX, u64::MAX - 32, max_credit, &members)
                .expect("build worst fec16"),
        ));
        let sealed_fec =
            FixedWireFrame::seal_session_frame(&mut a_sess, &worst_fec).expect("seal worst fec16");
        assert_eq!(sealed_fec.as_bytes().len(), FIXED_FRAME_SIZE);
        assert_eq!(
            sealed_fec.open_session_frame(&mut b_sess).expect("open"),
            worst_fec
        );
    }
}
