//! Canonical signing payload and strict M-of-N Ed25519 signature verification for
//! off-chain epoch topology manifests.
//!
//! Placed in `core-crypto` so both `transport` (clients/SDK) and `relay` (`--topology`
//! synchronization) execute the exact same domain-separated cryptographic verification
//! without crate dependency cycles.

use std::collections::HashSet;

use crate::blinding::EpochSeed;
use crate::identity::{PeerId, RelayId, SignatureBytes};

/// Canonical schema version for signed epoch topology manifests.
pub const TOPOLOGY_MANIFEST_VERSION: u16 = 1;

/// Domain separator for off-chain M-of-N signed epoch topology manifests.
pub const TOPOLOGY_SIGNING_DOMAIN: &[u8] = b"nym-blind-transport/v1/signed-epoch-topology";

/// Input fields covered by [`build_canonical_topology_signing_bytes`].
#[derive(Debug, Clone)]
pub struct CanonicalTopologyParams<'a> {
    pub version: u16,
    pub epoch_id: u64,
    pub epoch_seed: EpochSeed,
    pub initial_time_secs: u64,
    pub pow_bucket_secs: u64,
    pub default_pow_bits: u8,
    pub threshold_m: usize,
    /// Must already be deduplicated and sorted ascending by `PeerId`.
    pub sorted_authorities: &'a [PeerId],
    /// Must already be deduplicated and sorted ascending by `RelayId`.
    pub sorted_relays: &'a [(RelayId, &'a str)],
}

/// Build the deterministic, domain-separated byte buffer signed by directory authorities.
pub fn build_canonical_topology_signing_bytes(
    params: &CanonicalTopologyParams<'_>,
) -> Result<Vec<u8>, String> {
    if params.version != TOPOLOGY_MANIFEST_VERSION {
        return Err(format!(
            "unsupported manifest version {}, expected {TOPOLOGY_MANIFEST_VERSION}",
            params.version
        ));
    }
    if params.pow_bucket_secs == 0 {
        return Err("pow_bucket_secs must be >= 1".to_string());
    }
    if params.sorted_authorities.is_empty() {
        return Err("authority_pubkeys must not be empty".to_string());
    }
    if params.threshold_m == 0 || params.threshold_m > params.sorted_authorities.len() {
        return Err(format!(
            "invalid threshold_m={} for {} authorities",
            params.threshold_m,
            params.sorted_authorities.len()
        ));
    }
    if params.sorted_relays.is_empty() {
        return Err("relays must not be empty".to_string());
    }

    let threshold_u32 = u32::try_from(params.threshold_m)
        .map_err(|_| "threshold_m overflows u32".to_string())?;
    let auth_count_u32 = u32::try_from(params.sorted_authorities.len())
        .map_err(|_| "authority count overflows u32".to_string())?;
    let relay_count_u32 = u32::try_from(params.sorted_relays.len())
        .map_err(|_| "relay count overflows u32".to_string())?;

    let mut payload = Vec::with_capacity(
        TOPOLOGY_SIGNING_DOMAIN.len()
            + 64
            + params.sorted_authorities.len() * 32
            + params.sorted_relays.len() * 64,
    );
    payload.extend_from_slice(TOPOLOGY_SIGNING_DOMAIN);
    payload.extend_from_slice(&params.version.to_be_bytes());
    payload.extend_from_slice(&params.epoch_id.to_be_bytes());
    payload.extend_from_slice(params.epoch_seed.as_bytes());
    payload.extend_from_slice(&params.initial_time_secs.to_be_bytes());
    payload.extend_from_slice(&params.pow_bucket_secs.to_be_bytes());
    payload.push(params.default_pow_bits);
    payload.extend_from_slice(&threshold_u32.to_be_bytes());
    payload.extend_from_slice(&auth_count_u32.to_be_bytes());
    for pk in params.sorted_authorities {
        payload.extend_from_slice(pk.as_bytes());
    }
    payload.extend_from_slice(&relay_count_u32.to_be_bytes());
    for (relay_id, addr) in params.sorted_relays {
        payload.extend_from_slice(relay_id.as_bytes());
        let addr_bytes = addr.as_bytes();
        let addr_len = u32::try_from(addr_bytes.len())
            .map_err(|_| "relay address length overflows u32".to_string())?;
        payload.extend_from_slice(&addr_len.to_be_bytes());
        payload.extend_from_slice(addr_bytes);
    }

    Ok(payload)
}

/// Compute the 32-byte BLAKE3 digest of `canonical_signing_bytes` for human comparison.
pub fn topology_canonical_blake3(canonical_signing_bytes: &[u8]) -> [u8; 32] {
    blake3::hash(canonical_signing_bytes).into()
}

/// Verify detached Ed25519 signatures over `canonical_payload`, rejecting unknown
/// authorities, duplicate signers, invalid signatures, and (when `required_threshold > 0`)
/// insufficient valid signatures.
pub fn verify_topology_signatures(
    canonical_payload: &[u8],
    signatures: &[(PeerId, SignatureBytes)],
    allowed_authorities: &HashSet<PeerId>,
    required_threshold: usize,
) -> Result<usize, String> {
    let mut seen_signers = HashSet::with_capacity(signatures.len());
    let mut valid_sigs = 0usize;

    for (signer_pk, sig) in signatures {
        if !allowed_authorities.contains(signer_pk) {
            return Err(format!(
                "signature from unknown or untrusted authority {signer_pk}"
            ));
        }
        if !seen_signers.insert(*signer_pk) {
            return Err(format!(
                "duplicate signature from authority {signer_pk}"
            ));
        }
        signer_pk.verify(canonical_payload, sig).map_err(|_| {
            format!("invalid Ed25519 signature from authority {signer_pk}")
        })?;
        valid_sigs += 1;
    }

    if valid_sigs < required_threshold {
        return Err(format!(
            "insufficient valid signatures: got {valid_sigs}, required {required_threshold}"
        ));
    }

    Ok(valid_sigs)
}
