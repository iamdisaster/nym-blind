//! Unsigned epoch-topology JSON snapshots.
//!
//! These files carry the same relay membership and epoch parameters as a signed
//! manifest, but they are **not** authenticated by M-of-N directory signatures.
//! Signed [`crate::SignedTopologyManifest`] verification remains the production
//! trust path.

use core_crypto::{EpochSeed, RelayId};
use mixnet_adapter::MixnetAddress;
use serde::{Deserialize, Serialize};

use crate::error::TransportError;
use crate::topology::{
    EpochTopology, RelayDescriptor, DEFAULT_UNSIGNED_INITIAL_TIME_SECS, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS,
};

fn default_pow_bucket_secs() -> u64 {
    DEFAULT_UNSIGNED_POW_BUCKET_SECS
}

fn default_pow_bits() -> u8 {
    DEFAULT_UNSIGNED_POW_BITS
}

fn default_initial_time_secs() -> u64 {
    DEFAULT_UNSIGNED_INITIAL_TIME_SECS
}

/// One relay entry inside an [`UnsignedTopologySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedRelayEntry {
    /// 64-character hex-encoded 32-byte [`RelayId`].
    pub relay_id: String,
    /// Public reachable mixnet address of this blind relay.
    pub address: String,
}

/// JSON snapshot used by the explicit unsigned topology loaders.
///
/// Unknown fields are rejected so a [`crate::SignedTopologyManifest`] cannot be
/// silently accepted on the unsigned path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedTopologySnapshot {
    /// Epoch identifier shared by every client and relay in this snapshot.
    pub epoch_id: u64,
    /// 64-character hex-encoded 32-byte epoch seed.
    pub epoch_seed: String,
    /// Active blind relays for this epoch.
    pub relays: Vec<UnsignedRelayEntry>,
    /// Stateless PoW bucket duration in seconds.
    #[serde(default = "default_pow_bucket_secs")]
    pub pow_bucket_secs: u64,
    /// Logical initial timestamp used only if wall-clock time is unavailable.
    #[serde(default = "default_initial_time_secs")]
    pub initial_time_secs: u64,
    /// Baseline PoW difficulty hint.
    #[serde(default = "default_pow_bits")]
    pub default_pow_bits: u8,
}

impl UnsignedTopologySnapshot {
    /// Parse an unsigned topology JSON document.
    pub fn from_json(json: &str) -> Result<Self, TransportError> {
        serde_json::from_str(json).map_err(|e| {
            TransportError::InvalidTopologyOwned(format!(
                "unsigned topology JSON parse failed: {e}"
            ))
        })
    }

    /// Convert this snapshot into an [`EpochTopology`] via [`EpochTopology::from_unsigned`].
    pub fn into_topology(self) -> Result<EpochTopology, TransportError> {
        let seed_bytes = decode_32_hex(&self.epoch_seed, "epoch_seed")?;
        let mut relays = Vec::with_capacity(self.relays.len());
        for entry in self.relays {
            let relay_id = RelayId::from_bytes(decode_32_hex(&entry.relay_id, "relay_id")?);
            if entry.address.trim().is_empty() {
                return Err(TransportError::InvalidTopologyOwned(format!(
                    "empty address for relay {relay_id}"
                )));
            }
            relays.push(RelayDescriptor {
                relay_id,
                address: MixnetAddress::new(entry.address),
            });
        }
        EpochTopology::from_unsigned(
            self.epoch_id,
            EpochSeed::from_bytes(seed_bytes),
            relays,
            self.pow_bucket_secs,
            self.initial_time_secs,
            self.default_pow_bits,
        )
    }
}

/// Load an unsigned topology JSON file and construct an [`EpochTopology`].
pub fn load_unsigned_topology_json(json: &str) -> Result<EpochTopology, TransportError> {
    UnsignedTopologySnapshot::from_json(json)?.into_topology()
}

fn decode_32_hex(input: &str, field: &str) -> Result<[u8; 32], TransportError> {
    let bytes = hex::decode(input.trim()).map_err(|e| {
        TransportError::InvalidTopologyOwned(format!("invalid hex for {field}: {e}"))
    })?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        TransportError::InvalidTopologyOwned(format!(
            "{field} must be 32 bytes (64 hex chars), got {}",
            v.len()
        ))
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_snapshot_defaults_pow_params_and_rejects_signed_manifest_fields() {
        let relay_id = "11".repeat(32);
        let seed = "42".repeat(32);
        let json = format!(
            r#"{{
                "epoch_id": 4,
                "epoch_seed": "{seed}",
                "relays": [{{ "relay_id": "{relay_id}", "address": "nym-a.example" }}]
            }}"#
        );
        let topo = load_unsigned_topology_json(&json).expect("unsigned");
        assert_eq!(topo.epoch_id(), 4);
        assert_eq!(topo.pow_bucket_secs(), DEFAULT_UNSIGNED_POW_BUCKET_SECS);
        assert_eq!(topo.default_pow_bits(), DEFAULT_UNSIGNED_POW_BITS);
        assert_eq!(topo.initial_time_secs(), DEFAULT_UNSIGNED_INITIAL_TIME_SECS);

        let signedish = format!(
            r#"{{
                "epoch_id": 4,
                "epoch_seed": "{seed}",
                "relays": [{{ "relay_id": "{relay_id}", "address": "nym-a.example" }}],
                "threshold_m": 1,
                "signatures": []
            }}"#
        );
        assert!(load_unsigned_topology_json(&signedish).is_err());
    }
}
