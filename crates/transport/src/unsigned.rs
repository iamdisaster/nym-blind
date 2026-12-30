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

impl UnsignedTopologySnapshot {
    /// Build a snapshot from an already-constructed [`EpochTopology`].
    pub fn from_topology(topology: &EpochTopology) -> Self {
        Self {
            epoch_id: topology.epoch_id(),
            epoch_seed: hex::encode(topology.epoch_seed().as_bytes()),
            relays: topology
                .relays()
                .iter()
                .map(|relay| UnsignedRelayEntry {
                    relay_id: relay.relay_id.to_string(),
                    address: relay.address.as_str().to_string(),
                })
                .collect(),
            pow_bucket_secs: topology.pow_bucket_secs(),
            initial_time_secs: topology.initial_time_secs(),
            default_pow_bits: topology.default_pow_bits(),
        }
    }

    /// Serialize this snapshot as pretty-printed JSON accepted by `--unsigned-topology`.
    pub fn to_json_pretty(&self) -> Result<String, TransportError> {
        serde_json::to_string_pretty(self).map_err(|e| {
            TransportError::InvalidTopologyOwned(format!(
                "unsigned topology JSON serialization failed: {e}"
            ))
        })
    }
}

/// Load an unsigned topology JSON file and construct an [`EpochTopology`].
pub fn load_unsigned_topology_json(json: &str) -> Result<EpochTopology, TransportError> {
    UnsignedTopologySnapshot::from_json(json)?.into_topology()
}

/// Serialize an [`EpochTopology`] as unsigned JSON accepted by `--unsigned-topology`.
pub fn unsigned_topology_to_json(topology: &EpochTopology) -> Result<String, TransportError> {
    UnsignedTopologySnapshot::from_topology(topology).to_json_pretty()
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

    #[test]
    fn unsigned_topology_to_json_roundtrips_through_loader() {
        let relays = vec![crate::topology::RelayDescriptor {
            relay_id: RelayId::from_bytes([0x11; 32]),
            address: mixnet_adapter::MixnetAddress::new("nym-unsigned.example"),
        }];
        let topo = EpochTopology::from_unsigned_with_defaults(
            4,
            EpochSeed::from_bytes([0x42; 32]),
            relays,
        )
        .expect("unsigned");
        let json = unsigned_topology_to_json(&topo).expect("json");
        let loaded = load_unsigned_topology_json(&json).expect("reload");
        assert_eq!(loaded.epoch_id(), 4);
        assert_eq!(loaded.epoch_seed(), topo.epoch_seed());
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.pow_bucket_secs(), DEFAULT_UNSIGNED_POW_BUCKET_SECS);
        assert_eq!(loaded.default_pow_bits(), DEFAULT_UNSIGNED_POW_BITS);
    }
}
