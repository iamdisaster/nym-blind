//! The current epoch, read from the Nyx chain.
//!
//! An epoch is a fixed number of blocks. The hash of its first block gives the seed, so nobody
//! knows it earlier, and everybody computes the same one. Relays and peers use this code, and
//! after a change both accept the previous epoch for a while.

mod follow;
mod http;

use core_crypto::EpochSeed;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

pub use follow::{follow_epochs, next_check};
pub use http::{join_url, DiscoveryHttp, MapDiscoveryHttp, ReqwestDiscoveryHttp};

/// Default Nyx Tendermint RPC endpoint.
pub const DEFAULT_NYX_RPC_URL: &str = "https://rpc.nymtech.net";
/// Default epoch length in Nyx blocks, about six and a half days.
pub const DEFAULT_EPOCH_BLOCKS: u64 = 100_000;
/// Default time after a change in which the previous epoch also counts, about 23 hours.
pub const DEFAULT_GRACE_BLOCKS: u64 = 14_400;
/// Domain separator mixed into the deterministic epoch seed.
pub const EPOCH_SEED_DOMAIN: &[u8] = b"nyxser-topology-v1";

/// Failure while reading the epoch.
#[derive(Debug, Error)]
pub enum EpochError {
    /// The rules are missing something or contradict themselves.
    #[error("invalid epoch config: {0}")]
    Config(String),

    /// A server could not be reached or answered with an error.
    #[error("HTTP error: {0}")]
    Http(String),

    /// Nyx RPC responses were missing, malformed, or disagreed.
    #[error("Nyx RPC error: {0}")]
    Rpc(String),
}

/// How epochs are counted. Relays and peers must use the same lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochRules {
    /// Tendermint RPC URLs. Those that answer must agree.
    pub nyx_rpc_urls: Vec<String>,
    /// Blocks in one epoch.
    pub epoch_blocks: u64,
    /// Blocks after a change in which the previous epoch also counts.
    pub grace_blocks: u64,
}

impl Default for EpochRules {
    fn default() -> Self {
        Self {
            nyx_rpc_urls: vec![DEFAULT_NYX_RPC_URL.to_string()],
            epoch_blocks: DEFAULT_EPOCH_BLOCKS,
            grace_blocks: DEFAULT_GRACE_BLOCKS,
        }
    }
}

impl EpochRules {
    /// Check the values before any request.
    pub fn validate(&self) -> Result<(), EpochError> {
        if self.nyx_rpc_urls.iter().all(|url| url.trim().is_empty()) {
            return Err(EpochError::Config(
                "at least one Nyx RPC URL is required".to_string(),
            ));
        }
        if self.epoch_blocks == 0 {
            return Err(EpochError::Config("epoch_blocks must be >= 1".to_string()));
        }
        Ok(())
    }
}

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
pub fn epoch_from_height(latest_height: u64, epoch_blocks: u64) -> Result<(u64, u64), EpochError> {
    if epoch_blocks == 0 {
        return Err(EpochError::Config("epoch_blocks must be >= 1".to_string()));
    }
    let epoch_id = latest_height / epoch_blocks;
    if epoch_id < 1 {
        return Err(EpochError::Rpc(format!(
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
pub fn decode_block_hash(hex_hash: &str) -> Result<[u8; 32], EpochError> {
    let bytes = hex::decode(hex_hash.trim()).map_err(|e| {
        EpochError::Rpc(format!("invalid boundary block hash hex '{hex_hash}': {e}"))
    })?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        EpochError::Rpc(format!(
            "boundary block hash must be 32 bytes, got {}",
            v.len()
        ))
    })
}

/// Resolve the current epoch, and the previous epoch when inside the grace window.
pub async fn resolve_epochs(
    rules: &EpochRules,
    http: &dyn DiscoveryHttp,
) -> Result<ResolvedEpochPair, EpochError> {
    rules.validate()?;
    let latest_height = fetch_agreed_latest_height(rules, http).await?;
    let (epoch_id, boundary_height) = epoch_from_height(latest_height, rules.epoch_blocks)?;
    let primary = resolve_one_epoch(rules, http, epoch_id, boundary_height, latest_height).await?;

    let in_grace = latest_height.saturating_sub(boundary_height) < rules.grace_blocks;
    let grace = if in_grace && epoch_id > 1 {
        let prev_id = epoch_id - 1;
        let prev_boundary = prev_id.saturating_mul(rules.epoch_blocks);
        Some(resolve_one_epoch(rules, http, prev_id, prev_boundary, latest_height).await?)
    } else {
        None
    };

    Ok(ResolvedEpochPair { primary, grace })
}

async fn resolve_one_epoch(
    rules: &EpochRules,
    http: &dyn DiscoveryHttp,
    epoch_id: u64,
    boundary_height: u64,
    latest_height: u64,
) -> Result<ResolvedEpoch, EpochError> {
    let boundary_block_hash = fetch_agreed_block_hash(rules, http, boundary_height).await?;
    Ok(ResolvedEpoch {
        epoch_id,
        boundary_height,
        latest_height,
        boundary_block_hash,
        epoch_seed: derive_epoch_seed(epoch_id, boundary_height, &boundary_block_hash),
    })
}

async fn fetch_agreed_latest_height(
    rules: &EpochRules,
    http: &dyn DiscoveryHttp,
) -> Result<u64, EpochError> {
    let mut heights = Vec::new();
    let mut last_err = EpochError::Rpc("no Nyx RPC URLs succeeded".to_string());
    for base in &rules.nyx_rpc_urls {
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
        epoch_ids.push(epoch_from_height(*height, rules.epoch_blocks)?.0);
    }
    if epoch_ids.iter().any(|id| *id != epoch_ids[0]) {
        return Err(EpochError::Rpc(format!(
            "Nyx RPC URLs disagree on epoch_id derived from latest height: {epoch_ids:?}"
        )));
    }
    // Use the minimum observed height so a lagging replica cannot skip a boundary.
    heights
        .iter()
        .map(|(_, h)| *h)
        .min()
        .ok_or_else(|| EpochError::Rpc("no latest height available".to_string()))
}

async fn fetch_latest_height(http: &dyn DiscoveryHttp, url: &str) -> Result<u64, EpochError> {
    let body = http.get_text(url).await?;
    let result = unwrap_rpc_result(&body)?;
    let status: StatusResult = serde_json::from_value(result)
        .map_err(|e| EpochError::Rpc(format!("invalid /status payload from {url}: {e}")))?;
    parse_u64_value(&status.sync_info.latest_block_height, "latest_block_height")
}

async fn fetch_agreed_block_hash(
    rules: &EpochRules,
    http: &dyn DiscoveryHttp,
    height: u64,
) -> Result<[u8; 32], EpochError> {
    let mut hashes = Vec::new();
    let mut last_err = EpochError::Rpc("no Nyx RPC URLs succeeded for /block".to_string());
    for base in &rules.nyx_rpc_urls {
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
        return Err(EpochError::Rpc(format!(
            "Nyx RPC URLs disagree on boundary block hash at height {height}"
        )));
    }
    Ok(first)
}

async fn fetch_block_hash(http: &dyn DiscoveryHttp, url: &str) -> Result<[u8; 32], EpochError> {
    let body = http.get_text(url).await?;
    let result = unwrap_rpc_result(&body)?;
    let block: BlockResult = serde_json::from_value(result)
        .map_err(|e| EpochError::Rpc(format!("invalid /block payload from {url}: {e}")))?;
    decode_block_hash(&block.block_id.hash)
}

/// `GET {rpc}/status` → `result.sync_info.latest_block_height`, a decimal string.
#[derive(Debug, Deserialize)]
struct StatusResult {
    sync_info: SyncInfo,
}

#[derive(Debug, Deserialize)]
struct SyncInfo {
    latest_block_height: Value,
}

/// `GET {rpc}/block?height=N` → `result.block_id.hash`, 64 hex characters.
#[derive(Debug, Deserialize)]
struct BlockResult {
    block_id: BlockId,
}

#[derive(Debug, Deserialize)]
struct BlockId {
    hash: String,
}

/// Parse a JSON body that may be a raw object or a Tendermint JSON-RPC envelope.
pub fn unwrap_rpc_result(body: &str) -> Result<Value, EpochError> {
    let value: Value = serde_json::from_str(body)
        .map_err(|e| EpochError::Rpc(format!("RPC JSON parse failed: {e}")))?;
    if let Some(result) = value.get("result") {
        return Ok(result.clone());
    }
    Ok(value)
}

/// Parse a height that may be a JSON number or a decimal string.
fn parse_u64_value(value: &Value, field: &str) -> Result<u64, EpochError> {
    if let Some(n) = value.as_u64() {
        return Ok(n);
    }
    if let Some(s) = value.as_str() {
        return s
            .parse::<u64>()
            .map_err(|e| EpochError::Rpc(format!("invalid {field} '{s}': {e}")));
    }
    Err(EpochError::Rpc(format!(
        "{field} must be a u64 or decimal string"
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn epoch_from_height_computes_id_and_boundary_and_rejects_pre_first_epoch() {
        assert_eq!(epoch_from_height(200, 100).unwrap(), (2, 200));
        assert_eq!(epoch_from_height(250, 100).unwrap(), (2, 200));
        assert_eq!(epoch_from_height(100, 100).unwrap(), (1, 100));
        assert!(epoch_from_height(99, 100).is_err());
        assert!(epoch_from_height(100, 0).is_err());
    }

    #[test]
    fn derive_epoch_seed_is_deterministic_blake3() {
        let hash = [0xABu8; 32];
        let seed = derive_epoch_seed(2, 200, &hash);
        let mut hasher = blake3::Hasher::new();
        hasher.update(EPOCH_SEED_DOMAIN);
        hasher.update(&2u64.to_le_bytes());
        hasher.update(&200u64.to_le_bytes());
        hasher.update(&hash);
        assert_eq!(seed.as_bytes(), hasher.finalize().as_bytes());
        assert_eq!(seed, derive_epoch_seed(2, 200, &hash));
        assert_ne!(seed, derive_epoch_seed(3, 300, &hash));
    }

    #[test]
    fn decode_block_hash_accepts_uppercase_tendermint_hex() {
        let hex_hash = "AB".repeat(32);
        let decoded = decode_block_hash(&hex_hash).unwrap();
        assert_eq!(decoded, [0xABu8; 32]);
        assert!(decode_block_hash("abcd").is_err());
    }
}
