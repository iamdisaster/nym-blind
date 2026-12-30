//! Discovery configuration and defaults.

/// Default Nyx Tendermint RPC endpoint.
pub const DEFAULT_NYX_RPC_URL: &str = "https://rpc.nymtech.net";
/// Default Nym validator API base URL.
pub const DEFAULT_NYM_API_URL: &str = "https://validator.nymtech.net/api";
/// Default Node Status API base URL. `/explorer/v3/nym-nodes` lives here.
pub const DEFAULT_NODE_STATUS_URL: &str = "https://mainnet-node-status-api.nymtech.cc";
/// Default epoch length in Nyx blocks (~7 days at ~6s/block).
pub const DEFAULT_EPOCH_BLOCKS: u64 = 100_000;
/// Default grace window after an epoch boundary (~24h).
pub const DEFAULT_GRACE_BLOCKS: u64 = 14_400;
/// Default minimum routing/performance score in `[0.0, 1.0]`.
pub const DEFAULT_MIN_PERFORMANCE_SCORE: f64 = 0.90;
/// Domain separator mixed into the deterministic epoch seed.
pub const EPOCH_SEED_DOMAIN: &[u8] = b"nyxser-topology-v1";

/// Runtime configuration for Nyx epoch resolution and Nym node discovery.
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Tendermint RPC URLs. Multiple URLs are consistency-checked and used for failover.
    pub nyx_rpc_urls: Vec<String>,
    /// Nym validator API base URLs (`/v2/unstable/nym-nodes/skimmed`, `/v1/nym-nodes/rewarded-set`).
    pub nym_api_urls: Vec<String>,
    /// Node Status API base URLs (`/explorer/v3/nym-nodes`).
    pub node_status_urls: Vec<String>,
    /// Fixed epoch interval in Nyx blocks.
    pub epoch_blocks: u64,
    /// Blocks after an epoch boundary during which the previous epoch is also resolved.
    pub grace_blocks: u64,
    /// Minimum skimmed/annotation performance score required to keep a node.
    pub min_performance_score: f64,
    /// When `true`, keep only nodes whose skimmed role is in the active set.
    pub require_active_set: bool,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            nyx_rpc_urls: vec![DEFAULT_NYX_RPC_URL.to_string()],
            nym_api_urls: vec![DEFAULT_NYM_API_URL.to_string()],
            node_status_urls: vec![DEFAULT_NODE_STATUS_URL.to_string()],
            epoch_blocks: DEFAULT_EPOCH_BLOCKS,
            grace_blocks: DEFAULT_GRACE_BLOCKS,
            min_performance_score: DEFAULT_MIN_PERFORMANCE_SCORE,
            require_active_set: true,
        }
    }
}

impl DiscoveryConfig {
    /// Validate numeric bounds before any network request.
    pub fn validate(&self) -> Result<(), super::DiscoveryError> {
        if self.nyx_rpc_urls.iter().all(|u| u.trim().is_empty()) {
            return Err(super::DiscoveryError::Config(
                "at least one nyx_rpc_urls entry is required".to_string(),
            ));
        }
        if self.nym_api_urls.iter().all(|u| u.trim().is_empty()) {
            return Err(super::DiscoveryError::Config(
                "at least one nym_api_urls entry is required".to_string(),
            ));
        }
        if self.node_status_urls.iter().all(|u| u.trim().is_empty()) {
            return Err(super::DiscoveryError::Config(
                "at least one node_status_urls entry is required".to_string(),
            ));
        }
        if self.epoch_blocks == 0 {
            return Err(super::DiscoveryError::Config(
                "epoch_blocks must be >= 1".to_string(),
            ));
        }
        if !(0.0..=1.0).contains(&self.min_performance_score) {
            return Err(super::DiscoveryError::Config(
                "min_performance_score must be in [0.0, 1.0]".to_string(),
            ));
        }
        Ok(())
    }
}
