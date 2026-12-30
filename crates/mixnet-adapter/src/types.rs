use std::fmt;

use serde::{Deserialize, Serialize};

/// Public reachable Nym mixnet destination address (e.g., a blind relay's Nym
/// base58 address published in `EpochTopology`).
///
/// Client peers NEVER disclose their own `MixnetAddress` to relays or remote peers;
/// all return paths use opaque single-use [`ReplySurb`]s.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MixnetAddress(String);

impl MixnetAddress {
    /// Create a `MixnetAddress` from its string representation.
    pub fn new(addr: impl Into<String>) -> Self {
        Self(addr.into())
    }

    /// Borrow the underlying address string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MixnetAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MixnetAddress({})", self.0)
    }
}

impl fmt::Display for MixnetAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier of an individual mixnet gateway connection managed by [`crate::GatewayPool`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GatewayId(u64);

impl GatewayId {
    /// Construct a `GatewayId`.
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Return the numeric gateway identifier.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for GatewayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GatewayId({})", self.0)
    }
}

impl fmt::Display for GatewayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gw-{}", self.0)
    }
}

/// Opaque, non-clonable, single-use anonymous reply capability (Nym SURB / `AnonymousSenderTag`).
///
/// Security invariants enforced at the type level:
/// - Does NOT implement `Clone` or `Copy`: redeeming via
///   [`crate::BlindRelayEndpoint::reply_with_surb`] consumes it by value.
/// - Exposes NO sender `MixnetAddress`, NO `GatewayId`, and NO `PeerId`.
/// - Internal handle is `pub(crate)` so external crates (including `crates/relay`)
///   cannot inspect, forge, or correlate routing metadata.
#[derive(PartialEq, Eq, Hash)]
pub struct ReplySurb {
    tag: [u8; 16],
    seq: u32,
}

impl ReplySurb {
    pub(crate) fn from_nym_tag(tag: [u8; 16], seq: u32) -> Self {
        Self { tag, seq }
    }

    pub(crate) fn nym_tag(&self) -> [u8; 16] {
        self.tag
    }

    pub(crate) fn seq(&self) -> u32 {
        self.seq
    }
}

impl fmt::Debug for ReplySurb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReplySurb(nym:{}..#{})",
            hex::encode(&self.tag[..4]),
            self.seq
        )
    }
}

/// Packet delivered to a blind relay via [`crate::BlindRelayEndpoint::recv_blind`].
///
/// By type construction, carries ONLY raw payload bytes and opaque single-use
/// [`ReplySurb`] capabilities — never a sender or receiver `MixnetAddress`.
#[derive(Debug)]
pub struct BlindInboundPacket {
    /// Raw serialized `RelayMessage` bytes.
    pub payload: Vec<u8>,
    /// Zero or more opaque single-use reply SURBs attached by the anonymous sender.
    pub reply_surbs: Vec<ReplySurb>,
}
