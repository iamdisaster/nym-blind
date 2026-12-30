//! Off-chain M-of-N threshold-signed [`EpochTopology`] manifest.
//!
//! No blockchain or smart contract is required: a set of `N` directory authorities
//! independently sign a canonical, domain-separated representation of the epoch's
//! seed, PoW parameters, threshold `M`, authority set, and relay descriptors.
//! Peers distribute the small JSON manifest over any channel (HTTPS, IPFS, Tor,
//! Nym, or peer gossip) and verify `valid_sigs >= threshold_m` before activating
//! the epoch topology.

use std::collections::HashSet;

use core_crypto::{
    build_canonical_topology_signing_bytes, topology_canonical_blake3, verify_topology_signatures,
    CanonicalTopologyParams, EpochSeed, IdentityKeypair, PeerId, RelayId, SignatureBytes,
    TOPOLOGY_MANIFEST_VERSION,
};
use mixnet_adapter::MixnetAddress;
use serde::{Deserialize, Serialize};

use crate::error::TransportError;
use crate::topology::{EpochTopology, RelayDescriptor};

/// Current schema version of [`SignedTopologyManifest`].
pub const MANIFEST_SCHEMA_VERSION: u16 = TOPOLOGY_MANIFEST_VERSION;

fn default_version() -> u16 {
    MANIFEST_SCHEMA_VERSION
}

fn default_pow_bucket_secs() -> u64 {
    60
}

fn default_pow_bits() -> u8 {
    8
}

/// JSON-serializable relay entry inside a [`SignedTopologyManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRelayEntry {
    /// 64-character hex-encoded 32-byte [`RelayId`].
    pub relay_id: String,
    /// Public reachable mixnet address of this blind relay.
    pub address: String,
}

/// Detached Ed25519 signature by one directory authority inside a [`SignedTopologyManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritySignature {
    /// 64-character hex-encoded 32-byte Ed25519 authority public key ([`PeerId`]).
    pub authority_pubkey: String,
    /// 128-character hex-encoded 64-byte Ed25519 signature over the canonical signing payload.
    pub signature: String,
}

/// Lightweight off-chain M-of-N threshold-signed epoch topology manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTopologyManifest {
    /// Schema version (must equal [`MANIFEST_SCHEMA_VERSION`]).
    #[serde(default = "default_version")]
    pub version: u16,
    /// Monotonically increasing epoch identifier.
    pub epoch_id: u64,
    /// 64-character hex-encoded 32-byte epoch blinding seed.
    pub epoch_seed: String,
    /// Logical epoch start timestamp (seconds) for PoW challenge bucketing.
    #[serde(default)]
    pub initial_time_secs: u64,
    /// Duration of each PoW challenge bucket in seconds (must be >= 1).
    #[serde(default = "default_pow_bucket_secs")]
    pub pow_bucket_secs: u64,
    /// Baseline PoW difficulty hint in leading zero bits.
    #[serde(default = "default_pow_bits")]
    pub default_pow_bits: u8,
    /// Minimum number `M` of distinct valid authority signatures required (`1 <= M <= N`).
    pub threshold_m: usize,
    /// Ordered list of `N` authorized Ed25519 directory authority public keys (hex-encoded).
    pub authority_pubkeys: Vec<String>,
    /// Active blind relays for this epoch.
    pub relays: Vec<ManifestRelayEntry>,
    /// Collected Ed25519 signatures from directory authorities.
    pub signatures: Vec<AuthoritySignature>,
}

struct ValidatedBody {
    epoch_seed: EpochSeed,
    authorities: HashSet<PeerId>,
    relays: Vec<RelayDescriptor>,
    canonical_payload: Vec<u8>,
}

impl SignedTopologyManifest {
    /// Construct an unsigned manifest from an [`EpochTopology`], authority set, and threshold `M`.
    ///
    /// Relays and authorities are normalized into deterministic canonical order so
    /// multiple authorities signing independently produce identical payloads.
    pub fn new_unsigned(
        topology: &EpochTopology,
        threshold_m: usize,
        authority_pubkeys: &[PeerId],
    ) -> Result<Self, TransportError> {
        if authority_pubkeys.is_empty() {
            return Err(TransportError::InvalidManifest(
                "authority_pubkeys must not be empty".to_string(),
            ));
        }
        if threshold_m == 0 || threshold_m > authority_pubkeys.len() {
            return Err(TransportError::InvalidManifest(format!(
                "invalid threshold_m={threshold_m} for {} authorities",
                authority_pubkeys.len()
            )));
        }

        let mut sorted_authorities: Vec<PeerId> = authority_pubkeys.to_vec();
        sorted_authorities.sort();
        let orig_len = sorted_authorities.len();
        sorted_authorities.dedup();
        if sorted_authorities.len() != orig_len {
            return Err(TransportError::InvalidManifest(
                "duplicate authority public keys are not allowed".to_string(),
            ));
        }

        let relays = topology
            .relays()
            .iter()
            .map(|r| ManifestRelayEntry {
                relay_id: hex::encode(r.relay_id.as_bytes()),
                address: r.address.as_str().to_string(),
            })
            .collect();

        let manifest = Self {
            version: MANIFEST_SCHEMA_VERSION,
            epoch_id: topology.epoch_id(),
            epoch_seed: hex::encode(topology.epoch_seed().as_bytes()),
            initial_time_secs: topology.initial_time_secs(),
            pow_bucket_secs: topology.pow_bucket_secs(),
            default_pow_bits: topology.default_pow_bits(),
            threshold_m,
            authority_pubkeys: sorted_authorities
                .into_iter()
                .map(|p| hex::encode(p.as_bytes()))
                .collect(),
            relays,
            signatures: Vec::new(),
        };

        // Ensure invariants hold right away.
        let _ = manifest.validate_body()?;
        Ok(manifest)
    }

    /// Build a manifest and immediately sign it with the provided authority keypairs.
    pub fn create_and_sign(
        topology: &EpochTopology,
        threshold_m: usize,
        authority_pubkeys: &[PeerId],
        signers: &[&IdentityKeypair],
    ) -> Result<Self, TransportError> {
        let mut manifest = Self::new_unsigned(topology, threshold_m, authority_pubkeys)?;
        for signer in signers {
            manifest.sign_with(signer)?;
        }
        Ok(manifest)
    }

    /// Append a detached Ed25519 signature from `authority` over the canonical signing payload.
    ///
    /// Validates the manifest body and all pre-existing signatures first so an honest
    /// authority never co-signs a malformed or corrupted partial manifest. Fails if
    /// `authority` is not in `self.authority_pubkeys` or has already signed.
    pub fn sign_with(&mut self, authority: &IdentityKeypair) -> Result<(), TransportError> {
        let body = self.validate_body()?;
        // Reject corrupted, unauthorized, or duplicate pre-existing signatures before co-signing.
        let _ = self.verify_signatures_against(&body, &body.authorities, 0)?;

        let pubkey = authority.peer_id();
        if !body.authorities.contains(&pubkey) {
            return Err(TransportError::InvalidManifest(format!(
                "signer {pubkey} is not listed in authority_pubkeys"
            )));
        }

        for existing in &self.signatures {
            let existing_pk = decode_peer_id(&existing.authority_pubkey)?;
            if existing_pk == pubkey {
                return Err(TransportError::InvalidManifest(format!(
                    "authority {pubkey} has already signed this manifest"
                )));
            }
        }

        let sig = authority.sign(&body.canonical_payload);
        self.signatures.push(AuthoritySignature {
            authority_pubkey: hex::encode(pubkey.as_bytes()),
            signature: hex::encode(sig.as_bytes()),
        });
        self.sort_signatures_canonically()?;
        Ok(())
    }

    /// Compute the deterministic, domain-separated byte payload that authorities sign.
    ///
    /// Canonicalization sorts authorities and relays by their raw 32-byte identifiers so
    /// JSON field ordering or whitespace formatting never affects signature validity.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, TransportError> {
        Ok(self.validate_body()?.canonical_payload)
    }

    /// Compute the 32-byte BLAKE3 digest of [`Self::canonical_signing_bytes`] so independent
    /// operators can compare a compact fingerprint before co-signing.
    pub fn canonical_fingerprint_blake3(&self) -> Result<[u8; 32], TransportError> {
        let payload = self.canonical_signing_bytes()?;
        Ok(topology_canonical_blake3(&payload))
    }

    /// Lowercase 64-character hex representation of [`Self::canonical_fingerprint_blake3`].
    pub fn canonical_fingerprint_hex(&self) -> Result<String, TransportError> {
        Ok(hex::encode(self.canonical_fingerprint_blake3()?))
    }

    /// Validate the manifest body and verify every signature currently present in `self.signatures`
    /// without requiring `signatures.len() >= threshold_m` yet (for inspecting unsigned/partial drafts).
    ///
    /// Returns the number of valid distinct authority signatures currently attached.
    pub fn verify_existing_signatures(&self) -> Result<usize, TransportError> {
        let body = self.validate_body()?;
        self.verify_signatures_against(&body, &body.authorities, 0)
    }

    /// Merge verified signatures from `other` into `self` when both manifests share an
    /// identical canonical topology body (`canonical_signing_bytes`).
    ///
    /// - Cryptographically verifies all signatures on both `self` and `other`.
    /// - Rejects if `other` differs in any topology field, authority set, threshold, or epoch seed.
    /// - Deduplicates overlapping signers idempotently and sorts `self.signatures` canonically
    ///   so merge output is 100% independent of merge input order.
    /// - Returns the number of newly added signatures.
    pub fn merge_signatures(&mut self, other: &Self) -> Result<usize, TransportError> {
        let self_body = self.validate_body()?;
        let _ = self.verify_signatures_against(&self_body, &self_body.authorities, 0)?;

        let other_body = other.validate_body()?;
        let _ = other.verify_signatures_against(&other_body, &other_body.authorities, 0)?;

        if self_body.canonical_payload != other_body.canonical_payload {
            return Err(TransportError::InvalidManifest(
                "cannot merge topology manifests with different canonical bodies".to_string(),
            ));
        }

        let mut have: HashSet<PeerId> = HashSet::with_capacity(self.signatures.len());
        for entry in &self.signatures {
            have.insert(decode_peer_id(&entry.authority_pubkey)?);
        }

        let mut added = 0usize;
        for entry in &other.signatures {
            let pk = decode_peer_id(&entry.authority_pubkey)?;
            if have.insert(pk) {
                let sig_bytes = decode_fixed_hex::<64>(&entry.signature, "signature")?;
                self.signatures.push(AuthoritySignature {
                    authority_pubkey: hex::encode(pk.as_bytes()),
                    signature: hex::encode(sig_bytes),
                });
                added += 1;
            }
        }

        self.normalize_canonical(&self_body)?;
        Ok(added)
    }

    /// Combine two or more partial/signed manifests sharing the same canonical topology body
    /// into a single canonically ordered [`SignedTopologyManifest`].
    ///
    /// When `require_quorum` is `true`, strictly enforces `valid_sigs >= threshold_m` before returning.
    pub fn merge_all(manifests: &[Self], require_quorum: bool) -> Result<Self, TransportError> {
        let Some((first, rest)) = manifests.split_first() else {
            return Err(TransportError::InvalidManifest(
                "at least one manifest is required to merge".to_string(),
            ));
        };
        let mut combined = first.clone();
        let first_body = combined.validate_body()?;
        let _ = combined.verify_signatures_against(&first_body, &first_body.authorities, 0)?;
        combined.normalize_canonical(&first_body)?;

        for item in rest {
            let _ = combined.merge_signatures(item)?;
        }

        if require_quorum {
            let _ = combined.verify_and_into_topology()?;
        }
        Ok(combined)
    }

    /// Strictly verify all manifest fields and Ed25519 signatures against the manifest's
    /// declared `authority_pubkeys` and `threshold_m`, returning the verified [`EpochTopology`].
    ///
    /// Security checks enforced:
    /// - Valid schema version, 32-byte `epoch_seed`, non-zero `pow_bucket_secs`, non-empty relays.
    /// - Valid prime-order Ed25519 authority keys with no duplicates; `1 <= threshold_m <= N`.
    /// - Rejects any unknown signer not in `authority_pubkeys`.
    /// - Rejects any duplicate signer (prevents single-authority replay forgery).
    /// - Strictly verifies every attached Ed25519 signature (`verifying_key.verify_strict`).
    /// - Enforces `valid_sigs >= threshold_m`.
    pub fn verify_and_into_topology(&self) -> Result<EpochTopology, TransportError> {
        let body = self.validate_body()?;
        let _ = self.verify_signatures_against(&body, &body.authorities, self.threshold_m)?;

        let topo = EpochTopology::new(self.epoch_id, body.epoch_seed, body.relays)?
            .with_pow_params(
                self.initial_time_secs,
                self.pow_bucket_secs,
                self.default_pow_bits,
            );
        Ok(topo)
    }

    /// Strictly verify this manifest against a locally pinned set of trusted authority
    /// public keys and a minimum threshold `min_threshold`.
    ///
    /// Unlike [`Self::verify_and_into_topology`], this prevents a malicious distributor from
    /// substituting its own `authority_pubkeys` and self-signing a rogue relay list.
    pub fn verify_with_trust_root(
        &self,
        trusted_authorities: &[PeerId],
        min_threshold: usize,
    ) -> Result<EpochTopology, TransportError> {
        if trusted_authorities.is_empty() {
            return Err(TransportError::InvalidManifest(
                "trusted_authorities must not be empty".to_string(),
            ));
        }
        if min_threshold == 0 || min_threshold > trusted_authorities.len() {
            return Err(TransportError::InvalidManifest(format!(
                "invalid min_threshold={min_threshold} for {} trusted authorities",
                trusted_authorities.len()
            )));
        }

        let body = self.validate_body()?;
        if self.threshold_m < min_threshold {
            return Err(TransportError::InvalidManifest(format!(
                "manifest threshold_m={} is below pinned min_threshold={min_threshold}",
                self.threshold_m
            )));
        }

        let trusted_set: HashSet<PeerId> = trusted_authorities.iter().copied().collect();
        for declared in &body.authorities {
            if !trusted_set.contains(declared) {
                return Err(TransportError::InvalidManifest(format!(
                    "manifest declares untrusted authority {declared}"
                )));
            }
        }

        let required = self.threshold_m.max(min_threshold);
        let _ = self.verify_signatures_against(&body, &trusted_set, required)?;

        let topo = EpochTopology::new(self.epoch_id, body.epoch_seed, body.relays)?
            .with_pow_params(
                self.initial_time_secs,
                self.pow_bucket_secs,
                self.default_pow_bits,
            );
        Ok(topo)
    }

    /// Serialize this manifest to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, TransportError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| TransportError::InvalidManifest(format!("JSON serialization failed: {e}")))
    }

    /// Deserialize a manifest from JSON (call [`Self::verify_and_into_topology`] or
    /// [`Self::verify_with_trust_root`] before trusting its contents).
    pub fn from_json(json: &str) -> Result<Self, TransportError> {
        serde_json::from_str(json)
            .map_err(|e| TransportError::InvalidManifest(format!("JSON parse failed: {e}")))
    }

    fn validate_body(&self) -> Result<ValidatedBody, TransportError> {
        if self.version != MANIFEST_SCHEMA_VERSION {
            return Err(TransportError::InvalidManifest(format!(
                "unsupported manifest version {}, expected {MANIFEST_SCHEMA_VERSION}",
                self.version
            )));
        }
        if self.pow_bucket_secs == 0 {
            return Err(TransportError::InvalidManifest(
                "pow_bucket_secs must be >= 1".to_string(),
            ));
        }
        if self.authority_pubkeys.is_empty() {
            return Err(TransportError::InvalidManifest(
                "authority_pubkeys must not be empty".to_string(),
            ));
        }
        if self.threshold_m == 0 || self.threshold_m > self.authority_pubkeys.len() {
            return Err(TransportError::InvalidManifest(format!(
                "invalid threshold_m={} for {} authorities",
                self.threshold_m,
                self.authority_pubkeys.len()
            )));
        }
        if self.relays.is_empty() {
            return Err(TransportError::InvalidManifest(
                "relays must not be empty".to_string(),
            ));
        }

        let seed_bytes = decode_fixed_hex::<32>(&self.epoch_seed, "epoch_seed")?;
        let epoch_seed = EpochSeed::from_bytes(seed_bytes);

        let mut authorities_set = HashSet::with_capacity(self.authority_pubkeys.len());
        let mut sorted_authorities = Vec::with_capacity(self.authority_pubkeys.len());
        for pk_hex in &self.authority_pubkeys {
            let pk = decode_peer_id(pk_hex)?;
            if !authorities_set.insert(pk) {
                return Err(TransportError::InvalidManifest(format!(
                    "duplicate authority public key {pk}"
                )));
            }
            sorted_authorities.push(pk);
        }
        sorted_authorities.sort();

        let mut relay_ids_seen = HashSet::with_capacity(self.relays.len());
        let mut relays = Vec::with_capacity(self.relays.len());
        for entry in &self.relays {
            let rid_bytes = decode_fixed_hex::<32>(&entry.relay_id, "relay_id")?;
            let relay_id = RelayId::from_bytes(rid_bytes);
            if !relay_ids_seen.insert(relay_id) {
                return Err(TransportError::InvalidManifest(format!(
                    "duplicate relay_id {relay_id}"
                )));
            }
            if entry.address.trim().is_empty() {
                return Err(TransportError::InvalidManifest(format!(
                    "empty address for relay {relay_id}"
                )));
            }
            relays.push(RelayDescriptor {
                relay_id,
                address: MixnetAddress::new(entry.address.clone()),
            });
        }
        relays.sort_by_key(|r| r.relay_id);

        let relay_pairs: Vec<(RelayId, &str)> = relays
            .iter()
            .map(|r| (r.relay_id, r.address.as_str()))
            .collect();
        let payload = build_canonical_topology_signing_bytes(&CanonicalTopologyParams {
            version: self.version,
            epoch_id: self.epoch_id,
            epoch_seed,
            initial_time_secs: self.initial_time_secs,
            pow_bucket_secs: self.pow_bucket_secs,
            default_pow_bits: self.default_pow_bits,
            threshold_m: self.threshold_m,
            sorted_authorities: &sorted_authorities,
            sorted_relays: &relay_pairs,
        })
        .map_err(TransportError::InvalidManifest)?;

        Ok(ValidatedBody {
            epoch_seed,
            authorities: authorities_set,
            relays,
            canonical_payload: payload,
        })
    }

    fn sort_signatures_canonically(&mut self) -> Result<(), TransportError> {
        let mut decoded: Vec<(PeerId, AuthoritySignature)> =
            Vec::with_capacity(self.signatures.len());
        for entry in &self.signatures {
            let pk = decode_peer_id(&entry.authority_pubkey)?;
            let sig_bytes = decode_fixed_hex::<64>(&entry.signature, "signature")?;
            decoded.push((
                pk,
                AuthoritySignature {
                    authority_pubkey: hex::encode(pk.as_bytes()),
                    signature: hex::encode(sig_bytes),
                },
            ));
        }
        decoded.sort_by_key(|(pk, _)| *pk);
        self.signatures = decoded.into_iter().map(|(_, sig)| sig).collect();
        Ok(())
    }

    fn normalize_canonical(&mut self, body: &ValidatedBody) -> Result<(), TransportError> {
        let mut sorted_auths: Vec<PeerId> = body.authorities.iter().copied().collect();
        sorted_auths.sort();
        self.authority_pubkeys = sorted_auths
            .into_iter()
            .map(|pk| hex::encode(pk.as_bytes()))
            .collect();
        self.epoch_seed = hex::encode(body.epoch_seed.as_bytes());
        self.relays = body
            .relays
            .iter()
            .map(|r| ManifestRelayEntry {
                relay_id: hex::encode(r.relay_id.as_bytes()),
                address: r.address.as_str().to_string(),
            })
            .collect();
        self.sort_signatures_canonically()
    }

    fn verify_signatures_against(
        &self,
        body: &ValidatedBody,
        allowed_authorities: &HashSet<PeerId>,
        required_threshold: usize,
    ) -> Result<usize, TransportError> {
        let mut parsed = Vec::with_capacity(self.signatures.len());
        for entry in &self.signatures {
            let signer_pk = decode_peer_id(&entry.authority_pubkey)?;
            let sig_bytes = decode_fixed_hex::<64>(&entry.signature, "signature")?;
            parsed.push((signer_pk, SignatureBytes::from_bytes(sig_bytes)));
        }
        verify_topology_signatures(
            &body.canonical_payload,
            &parsed,
            allowed_authorities,
            required_threshold,
        )
        .map_err(TransportError::InvalidManifest)
    }
}

fn decode_fixed_hex<const N: usize>(input: &str, field: &str) -> Result<[u8; N], TransportError> {
    let bytes = hex::decode(input.trim())
        .map_err(|e| TransportError::InvalidManifest(format!("invalid hex for {field}: {e}")))?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        TransportError::InvalidManifest(format!(
            "invalid byte length for {field}: expected {N}, got {}",
            v.len()
        ))
    })
}

fn decode_peer_id(input: &str) -> Result<PeerId, TransportError> {
    let bytes = decode_fixed_hex::<32>(input, "authority_pubkey")?;
    PeerId::from_bytes(bytes).map_err(|e| {
        TransportError::InvalidManifest(format!("invalid Ed25519 authority public key: {e}"))
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::*;

    fn sample_topology() -> EpochTopology {
        let relays = (1u8..=6)
            .map(|i| RelayDescriptor {
                relay_id: RelayId::from_bytes([i; 32]),
                address: MixnetAddress::new(format!("nym-relay-{i}.example")),
            })
            .collect();
        EpochTopology::new(42, EpochSeed::from_bytes([0xABu8; 32]), relays)
            .expect("topology")
            .with_pow_params(1_700_000_000, 60, 10)
    }

    fn make_authorities(seed: u64) -> [IdentityKeypair; 3] {
        let mut rng = StdRng::seed_from_u64(seed);
        [
            IdentityKeypair::generate(&mut rng),
            IdentityKeypair::generate(&mut rng),
            IdentityKeypair::generate(&mut rng),
        ]
    }

    #[test]
    fn valid_2_of_3_quorum_roundtrips_json_and_verifies() {
        let topo = sample_topology();
        let auths = make_authorities(101);
        let pubkeys: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();

        let manifest =
            SignedTopologyManifest::create_and_sign(&topo, 2, &pubkeys, &[&auths[0], &auths[2]])
                .expect("sign 2-of-3");

        let json = manifest.to_json_pretty().expect("serialize");
        let parsed = SignedTopologyManifest::from_json(&json).expect("deserialize");

        let verified = parsed
            .verify_with_trust_root(&pubkeys, 2)
            .expect("valid 2-of-3 quorum must verify");

        assert_eq!(verified.epoch_id(), 42);
        assert_eq!(verified.epoch_seed(), EpochSeed::from_bytes([0xABu8; 32]));
        assert_eq!(verified.initial_time_secs(), 1_700_000_000);
        assert_eq!(verified.pow_bucket_secs(), 60);
        assert_eq!(verified.default_pow_bits(), 10);
        assert_eq!(verified.relays(), topo.relays());
    }

    #[test]
    fn rejects_insufficient_quorum() {
        let topo = sample_topology();
        let auths = make_authorities(102);
        let pubkeys: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();

        // Only 1 signature when threshold_m = 2.
        let manifest = SignedTopologyManifest::create_and_sign(&topo, 2, &pubkeys, &[&auths[0]])
            .expect("create with 1 sig");

        let err = manifest
            .verify_and_into_topology()
            .expect_err("1-of-3 must fail when threshold_m=2");
        assert!(
            matches!(err, TransportError::InvalidManifest(ref msg) if msg.contains("insufficient")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_tampered_relay_list_and_tampered_seed() {
        let topo = sample_topology();
        let auths = make_authorities(103);
        let pubkeys: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();

        let manifest =
            SignedTopologyManifest::create_and_sign(&topo, 2, &pubkeys, &[&auths[0], &auths[1]])
                .expect("sign");

        // Tamper with a relay's mixnet address.
        let mut tampered_addr = manifest.clone();
        tampered_addr.relays[0].address = "evil-mitm-relay.example".to_string();
        assert!(matches!(
            tampered_addr.verify_and_into_topology(),
            Err(TransportError::InvalidManifest(_))
        ));

        // Append a rogue relay.
        let mut tampered_extra = manifest.clone();
        tampered_extra.relays.push(ManifestRelayEntry {
            relay_id: hex::encode([0xEEu8; 32]),
            address: "rogue-relay.example".to_string(),
        });
        assert!(matches!(
            tampered_extra.verify_and_into_topology(),
            Err(TransportError::InvalidManifest(_))
        ));

        // Tamper with epoch_seed.
        let mut tampered_seed = manifest;
        tampered_seed.epoch_seed = hex::encode([0xCDu8; 32]);
        assert!(matches!(
            tampered_seed.verify_and_into_topology(),
            Err(TransportError::InvalidManifest(_))
        ));
    }

    #[test]
    fn rejects_duplicate_signature_forgery_by_single_authority() {
        let topo = sample_topology();
        let auths = make_authorities(104);
        let pubkeys: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();

        let mut manifest =
            SignedTopologyManifest::create_and_sign(&topo, 2, &pubkeys, &[&auths[0]])
                .expect("single sig");

        // Attacker duplicates authority 0's valid signature (even uppercasing hex!) to reach count=2.
        let mut dup = manifest.signatures[0].clone();
        dup.authority_pubkey = dup.authority_pubkey.to_uppercase();
        manifest.signatures.push(dup);

        let err = manifest
            .verify_and_into_topology()
            .expect_err("duplicate signer forgery must be rejected");
        assert!(
            matches!(err, TransportError::InvalidManifest(ref msg) if msg.contains("duplicate")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_unknown_authority_and_untrusted_authority_substitution() {
        let topo = sample_topology();
        let auths = make_authorities(105);
        let pubkeys: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();

        let mut rng = StdRng::seed_from_u64(999);
        let rogue = IdentityKeypair::generate(&mut rng);

        // Case 1: rogue authority injects a signature into a legitimately declared manifest.
        let mut manifest =
            SignedTopologyManifest::create_and_sign(&topo, 2, &pubkeys, &[&auths[0]])
                .expect("single sig");
        let payload = manifest.canonical_signing_bytes().expect("payload");
        let rogue_sig = rogue.sign(&payload);
        manifest.signatures.push(AuthoritySignature {
            authority_pubkey: hex::encode(rogue.peer_id().as_bytes()),
            signature: hex::encode(rogue_sig.as_bytes()),
        });

        let err = manifest
            .verify_and_into_topology()
            .expect_err("unknown authority signature must be rejected");
        assert!(
            matches!(err, TransportError::InvalidManifest(ref msg) if msg.contains("unknown")),
            "unexpected error: {err:?}"
        );

        // Case 2: rogue attacker crafts a self-signed 1-of-1 manifest; pinned trust root must reject it.
        let rogue_manifest =
            SignedTopologyManifest::create_and_sign(&topo, 1, &[rogue.peer_id()], &[&rogue])
                .expect("rogue self-signed");
        assert!(rogue_manifest.verify_and_into_topology().is_ok());
        assert!(matches!(
            rogue_manifest.verify_with_trust_root(&pubkeys, 2),
            Err(TransportError::InvalidManifest(_))
        ));
    }

    #[test]
    fn four_operator_3_of_4_parallel_ceremony_and_order_independent_merge() {
        let topo = sample_topology();
        let mut rng = StdRng::seed_from_u64(2026);
        let ops: [IdentityKeypair; 4] = [
            IdentityKeypair::generate(&mut rng),
            IdentityKeypair::generate(&mut rng),
            IdentityKeypair::generate(&mut rng),
            IdentityKeypair::generate(&mut rng),
        ];
        let auth_pubkeys: Vec<PeerId> = ops.iter().map(IdentityKeypair::peer_id).collect();

        // Step 1: Unsigned 0-of-4 proposal draft (threshold_m = 3).
        let draft =
            SignedTopologyManifest::new_unsigned(&topo, 3, &auth_pubkeys).expect("unsigned draft");
        assert_eq!(draft.verify_existing_signatures().expect("0 valid sigs"), 0);
        assert!(draft.verify_and_into_topology().is_err());

        // Step 2: Operators 0, 1, and 3 sign the draft independently in parallel.
        let mut op0_signed = draft.clone();
        op0_signed.sign_with(&ops[0]).expect("op0 sign");
        let mut op1_signed = draft.clone();
        op1_signed.sign_with(&ops[1]).expect("op1 sign");
        let mut op3_signed = draft.clone();
        op3_signed.sign_with(&ops[3]).expect("op3 sign");

        // All drafts & partial signatures share the exact same canonical BLAKE3 fingerprint.
        let fp = draft.canonical_fingerprint_hex().expect("fp");
        assert_eq!(op0_signed.canonical_fingerprint_hex().expect("fp0"), fp);
        assert_eq!(op3_signed.canonical_fingerprint_hex().expect("fp3"), fp);

        // Partial 2-of-4 merge must fail when require_quorum=true, succeed when require_quorum=false,
        // and still be rejected by verify_with_trust_root!
        assert!(SignedTopologyManifest::merge_all(
            &[op0_signed.clone(), op1_signed.clone()],
            true
        )
        .is_err());
        let partial_2_of_4 = SignedTopologyManifest::merge_all(
            &[op0_signed.clone(), op1_signed.clone()],
            false,
        )
        .expect("partial merge");
        assert_eq!(partial_2_of_4.signatures.len(), 2);
        assert!(partial_2_of_4
            .verify_with_trust_root(&auth_pubkeys, 3)
            .is_err());

        // Step 3: Merging 3-of-4 in different orders (and with overlapping partial chain) produces
        // byte-for-byte identical canonical JSON!
        let merged_a = SignedTopologyManifest::merge_all(
            &[op0_signed.clone(), op1_signed.clone(), op3_signed.clone()],
            true,
        )
        .expect("merge A");
        let merged_b = SignedTopologyManifest::merge_all(
            &[op3_signed, partial_2_of_4, op0_signed],
            true,
        )
        .expect("merge B");
        assert_eq!(
            merged_a.to_json_pretty().expect("json a"),
            merged_b.to_json_pretty().expect("json b"),
            "merged manifest JSON must be byte-for-byte deterministic regardless of input order"
        );
        let verified = merged_a
            .verify_with_trust_root(&auth_pubkeys, 3)
            .expect("3-of-4 verified");
        assert_eq!(verified.epoch_id(), topo.epoch_id());
        assert_eq!(verified.relays(), topo.relays());
    }

    #[test]
    fn rejects_mismatched_body_merge_and_corrupted_partial_before_cosigning() {
        let topo = sample_topology();
        let auths = make_authorities(707);
        let pubkeys: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();

        let mut m1 =
            SignedTopologyManifest::create_and_sign(&topo, 2, &pubkeys, &[&auths[0]]).expect("m1");

        // Another manifest with a 1-character difference in a relay address signed by auths[1].
        let mut altered_relays = topo.relays().to_vec();
        altered_relays[0].address = MixnetAddress::new("nym-relay-tampered.example");
        let altered_topo =
            EpochTopology::new(topo.epoch_id(), topo.epoch_seed(), altered_relays).expect("t2");
        let m2 = SignedTopologyManifest::create_and_sign(&altered_topo, 2, &pubkeys, &[&auths[1]])
            .expect("m2");

        let merge_err = m1
            .merge_signatures(&m2)
            .expect_err("must reject merging manifests with different bodies");
        assert!(
            matches!(merge_err, TransportError::InvalidManifest(ref msg) if msg.contains("different canonical bodies")),
            "unexpected error: {merge_err:?}"
        );

        // Corrupt m1's existing signature and verify auths[2] refuses to co-sign it!
        m1.signatures[0].signature = hex::encode([0xFFu8; 64]);
        let cosign_err = m1
            .sign_with(&auths[2])
            .expect_err("sign_with must reject corrupted pre-existing signature");
        assert!(matches!(cosign_err, TransportError::InvalidManifest(_)));
    }
}
