//! Deterministic Nyx epoch resolver.

use core_crypto::EpochSeed;

use super::config::EPOCH_SEED_DOMAIN;
use super::http::{join_url, DiscoveryHttp};
use super::schema::{parse_u64_value, unwrap_rpc_result, BlockResult, StatusResult};
use super::{DiscoveryConfig, DiscoveryError};

/// Resolved Nyx epoch identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEpoch {
    /// `latest_height / epoch_blocks`, always `>= 1`.
    pub epoch_id: u64,
    /// `epoch_id * epoch_blocks`.
    pub boundary_height: u64,
    /// Latest height observed on the agreeing RPC set.
    pub latest_height: u64,
    /// Canonical 32-byte boundary block hash.
    pub boundary_block_hash: [u8; 32],
    /// Deterministic epoch seed derived from the boundary hash.
    pub epoch_seed: EpochSeed,
}

/// Primary epoch plus optional previous epoch when still inside the grace window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEpochPair {
    /// Current epoch.
    pub primary: ResolvedEpoch,
    /// Previous epoch when `latest_height - boundary_height < grace_blocks` and `epoch_id > 1`.
    pub grace: Option<ResolvedEpoch>,
}

/// Compute `(epoch_id, boundary_height)` from a latest height.
pub fn epoch_from_height(
    latest_height: u64,
    epoch_blocks: u64,
) -> Result<(u64, u64), DiscoveryError> {
    if epoch_blocks == 0 {
        return Err(DiscoveryError::Config(
            "epoch_blocks must be >= 1".to_string(),
        ));
    }
    let epoch_id = latest_height / epoch_blocks;
    if epoch_id < 1 {
        return Err(DiscoveryError::Rpc(format!(
            "latest Nyx height {latest_height} is before the first epoch boundary {epoch_blocks}"
        )));
    }
    Ok((epoch_id, epoch_id.saturating_mul(epoch_blocks)))
}

/// Derive `BLAKE3("nyxser-topology-v1" || epoch_id_le || boundary_height_le || block_hash)`.
pub fn derive_epoch_seed(
    epoch_id: u64,
    boundary_height: u64,
    boundary_block_hash: &[u8; 32],
) -> EpochSeed {
    let mut hasher = blake3::Hasher::new();
    hasher.update(EPOCH_SEED_DOMAIN);
    hasher.update(&epoch_id.to_le_bytes());
    hasher.update(&boundary_height.to_le_bytes());
    hasher.update(boundary_block_hash);
    EpochSeed::from_bytes(*hasher.finalize().as_bytes())
}

/// Decode a Tendermint block hash. Live RPC returns uppercase hex.
pub fn decode_block_hash(hex_hash: &str) -> Result<[u8; 32], DiscoveryError> {
    let bytes = hex::decode(hex_hash.trim()).map_err(|e| {
        DiscoveryError::Rpc(format!("invalid boundary block hash hex '{hex_hash}': {e}"))
    })?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        DiscoveryError::Rpc(format!(
            "boundary block hash must be 32 bytes, got {}",
            v.len()
        ))
    })
}

/// Resolve the current epoch, and the previous epoch when inside the grace window.
pub async fn resolve_epochs(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<ResolvedEpochPair, DiscoveryError> {
    config.validate()?;
    let latest_height = fetch_agreed_latest_height(config, http).await?;
    let (epoch_id, boundary_height) = epoch_from_height(latest_height, config.epoch_blocks)?;
    let primary = resolve_one_epoch(config, http, epoch_id, boundary_height, latest_height).await?;

    let in_grace = latest_height.saturating_sub(boundary_height) < config.grace_blocks;
    let grace = if in_grace && epoch_id > 1 {
        let prev_id = epoch_id - 1;
        let prev_boundary = prev_id.saturating_mul(config.epoch_blocks);
        Some(resolve_one_epoch(config, http, prev_id, prev_boundary, latest_height).await?)
    } else {
        None
    };

    Ok(ResolvedEpochPair { primary, grace })
}

async fn resolve_one_epoch(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    epoch_id: u64,
    boundary_height: u64,
    latest_height: u64,
) -> Result<ResolvedEpoch, DiscoveryError> {
    let boundary_block_hash = fetch_agreed_block_hash(config, http, boundary_height).await?;
    Ok(ResolvedEpoch {
        epoch_id,
        boundary_height,
        latest_height,
        boundary_block_hash,
        epoch_seed: derive_epoch_seed(epoch_id, boundary_height, &boundary_block_hash),
    })
}

async fn fetch_agreed_latest_height(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<u64, DiscoveryError> {
    let mut heights = Vec::new();
    let mut last_err = DiscoveryError::Rpc("no Nyx RPC URLs succeeded".to_string());
    for base in &config.nyx_rpc_urls {
        let url = join_url(base, "status");
        match fetch_latest_height(http, &url).await {
            Ok(height) => heights.push((url, height)),
            Err(err) => last_err = err,
        }
    }
    if heights.is_empty() {
        return Err(last_err);
    }

    let mut epoch_ids = Vec::new();
    for (_, height) in &heights {
        epoch_ids.push(epoch_from_height(*height, config.epoch_blocks)?.0);
    }
    if epoch_ids.iter().any(|id| *id != epoch_ids[0]) {
        return Err(DiscoveryError::Rpc(format!(
            "Nyx RPC URLs disagree on epoch_id derived from latest height: {epoch_ids:?}"
        )));
    }
    // Use the minimum observed height so a lagging replica cannot skip a boundary.
    heights
        .iter()
        .map(|(_, h)| *h)
        .min()
        .ok_or_else(|| DiscoveryError::Rpc("no latest height available".to_string()))
}

async fn fetch_latest_height(http: &dyn DiscoveryHttp, url: &str) -> Result<u64, DiscoveryError> {
    let body = http.get_text(url).await?;
    let result = unwrap_rpc_result(&body)?;
    let status: StatusResult = serde_json::from_value(result)
        .map_err(|e| DiscoveryError::Rpc(format!("invalid /status payload from {url}: {e}")))?;
    parse_u64_value(&status.sync_info.latest_block_height, "latest_block_height")
}

async fn fetch_agreed_block_hash(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    height: u64,
) -> Result<[u8; 32], DiscoveryError> {
    let mut hashes = Vec::new();
    let mut last_err = DiscoveryError::Rpc("no Nyx RPC URLs succeeded for /block".to_string());
    for base in &config.nyx_rpc_urls {
        let url = format!("{}?height={height}", join_url(base, "block"));
        match fetch_block_hash(http, &url).await {
            Ok(hash) => hashes.push((url, hash)),
            Err(err) => last_err = err,
        }
    }
    if hashes.is_empty() {
        return Err(last_err);
    }
    let first = hashes[0].1;
    if hashes.iter().any(|(_, hash)| *hash != first) {
        return Err(DiscoveryError::Rpc(format!(
            "Nyx RPC URLs disagree on boundary block hash at height {height}"
        )));
    }
    Ok(first)
}

async fn fetch_block_hash(http: &dyn DiscoveryHttp, url: &str) -> Result<[u8; 32], DiscoveryError> {
    let body = http.get_text(url).await?;
    let result = unwrap_rpc_result(&body)?;
    let block: BlockResult = serde_json::from_value(result)
        .map_err(|e| DiscoveryError::Rpc(format!("invalid /block payload from {url}: {e}")))?;
    decode_block_hash(&block.block_id.hash)
}
