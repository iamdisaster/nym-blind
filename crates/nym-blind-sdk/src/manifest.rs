//! Helpers for loading, saving, creating, and M-of-N verifying [`SignedTopologyManifest`] files.

use std::fs;
use std::path::Path;

use core_crypto::{EpochSeed, IdentityKeypair, PeerId, RelayId};
use mixnet_adapter::MixnetAddress;
use transport::{EpochTopology, RelayDescriptor, SignedTopologyManifest};

use crate::error::SdkError;

/// Load and parse a [`SignedTopologyManifest`] JSON file from disk (without verifying signatures yet).
pub fn load_manifest(path: impl AsRef<Path>) -> Result<SignedTopologyManifest, SdkError> {
    let path = path.as_ref();
    let raw = fs::read_to_string(path).map_err(|e| {
        SdkError::Manifest(format!(
            "failed reading topology manifest {}: {e}",
            path.display()
        ))
    })?;
    SignedTopologyManifest::from_json(&raw).map_err(|e| {
        SdkError::Manifest(format!(
            "failed parsing topology manifest {}: {e}",
            path.display()
        ))
    })
}

/// Write a [`SignedTopologyManifest`] as pretty-printed JSON to `path`.
pub fn save_manifest(
    path: impl AsRef<Path>,
    manifest: &SignedTopologyManifest,
) -> Result<(), SdkError> {
    let path = path.as_ref();
    let json = manifest
        .to_json_pretty()
        .map_err(|e| SdkError::Manifest(format!("failed serializing manifest JSON: {e}")))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                SdkError::Manifest(format!(
                    "failed creating parent directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }
    fs::write(path, json.as_bytes())
        .map_err(|e| SdkError::Manifest(format!("failed writing manifest {}: {e}", path.display())))
}

/// Verify a [`SignedTopologyManifest`] into an [`EpochTopology`].
///
/// - When `trust_authorities` is non-empty, enforces pinned root-of-trust verification
///   (`verify_with_trust_root`) requiring at least `min_threshold.unwrap_or(manifest.threshold_m)`
///   valid signatures from the pinned authority set.
/// - When `trust_authorities` is empty, verifies against the manifest's self-declared
///   M-of-N quorum (`verify_and_into_topology`).
pub fn verify_manifest(
    manifest: &SignedTopologyManifest,
    trust_authorities: &[PeerId],
    min_threshold: Option<usize>,
) -> Result<EpochTopology, SdkError> {
    if trust_authorities.is_empty() {
        manifest.verify_and_into_topology().map_err(SdkError::from)
    } else {
        let req = min_threshold.unwrap_or(manifest.threshold_m);
        manifest
            .verify_with_trust_root(trust_authorities, req)
            .map_err(SdkError::from)
    }
}

/// Load a [`SignedTopologyManifest`] JSON file from `path` and verify its M-of-N quorum.
pub fn verify_manifest_file(
    path: impl AsRef<Path>,
    trust_authorities: &[PeerId],
    min_threshold: Option<usize>,
) -> Result<EpochTopology, SdkError> {
    let manifest = load_manifest(path)?;
    verify_manifest(&manifest, trust_authorities, min_threshold)
}

/// Construct a [`RelayDescriptor`] from a [`RelayId`] and a Nym base58 address string.
pub fn relay_descriptor(relay_id: RelayId, nym_address: impl Into<String>) -> RelayDescriptor {
    RelayDescriptor {
        relay_id,
        address: MixnetAddress::new(nym_address.into()),
    }
}

/// Create and M-of-N sign a [`SignedTopologyManifest`] in one step.
pub fn create_signed_manifest(
    epoch_id: u64,
    epoch_seed: EpochSeed,
    relays: Vec<RelayDescriptor>,
    threshold_m: usize,
    authority_pubkeys: &[PeerId],
    signers: &[&IdentityKeypair],
) -> Result<SignedTopologyManifest, SdkError> {
    let topology = EpochTopology::new(epoch_id, epoch_seed, relays)?;
    SignedTopologyManifest::create_and_sign(&topology, threshold_m, authority_pubkeys, signers)
        .map_err(SdkError::from)
}

/// Merge multiple partial or signed [`SignedTopologyManifest`] instances sharing the same
/// canonical topology body into one canonically ordered manifest.
///
/// When `require_quorum` is `true`, strictly enforces `valid_sigs >= threshold_m`.
pub fn merge_manifests(
    manifests: &[SignedTopologyManifest],
    require_quorum: bool,
) -> Result<SignedTopologyManifest, SdkError> {
    SignedTopologyManifest::merge_all(manifests, require_quorum).map_err(SdkError::from)
}

/// Load multiple [`SignedTopologyManifest`] JSON files from disk and merge their verified signatures.
///
/// When `require_quorum` is `true`, strictly enforces `valid_sigs >= threshold_m`.
pub fn merge_manifest_files<P: AsRef<Path>>(
    paths: &[P],
    require_quorum: bool,
) -> Result<SignedTopologyManifest, SdkError> {
    let mut loaded = Vec::with_capacity(paths.len());
    for p in paths {
        loaded.push(load_manifest(p)?);
    }
    merge_manifests(&loaded, require_quorum)
}
