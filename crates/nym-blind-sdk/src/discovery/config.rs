//! Discovery configuration and defaults.

/// Default Nyx Tendermint RPC endpoint.
pub const DEFAULT_NYX_RPC_URL: &str = "https://rpc.nymtech.net";
/// Mixnet contract on Nyx: who bonded which node, and the stake.
pub const DEFAULT_MIXNET_CONTRACT: &str =
    "n17srjznxl9dvzdkpwpw24gg668wc73val88a6m5ajg6ankwvz9wtst0cznr";
/// Performance contract on Nyx: the hourly score of every node.
pub const DEFAULT_PERFORMANCE_CONTRACT: &str =
    "n1gjjt4v9hjnnnjlxe6y27twjhf6lsp8vm9ju0g5d308dhavujna9q69n5vp";
/// Default Node Status API base URL. `/explorer/v3/nym-nodes` lives here.
pub const DEFAULT_NODE_STATUS_URL: &str = "https://mainnet-node-status-api.nymtech.cc";
/// Default epoch length in Nyx blocks (~7 days at ~6s/block).
pub const DEFAULT_EPOCH_BLOCKS: u64 = 100_000;
/// Default grace window after an epoch boundary (~24h).
pub const DEFAULT_GRACE_BLOCKS: u64 = 14_400;
/// Default minimum mean score in `[0.0, 1.0]`.
pub const DEFAULT_MIN_PERFORMANCE_SCORE: f64 = 0.90;
/// Default minimum stake, pledge plus delegations, in NYM.
pub const DEFAULT_MIN_STAKE_NYM: u128 = 100_000;
/// Default minimum number of relays. Below four, a session cannot use different relays for
/// each direction.
pub const DEFAULT_MIN_RELAYS: usize = 4;
/// Domain separator mixed into the deterministic epoch seed.
pub const EPOCH_SEED_DOMAIN: &[u8] = b"nyxser-topology-v1";

/// Runtime configuration for Nyx epoch resolution and Nym node discovery.
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Tendermint RPC URLs. Multiple URLs are consistency-checked and used for failover.
    pub nyx_rpc_urls: Vec<String>,
    /// Node Status API base URLs (`/explorer/v3/nym-nodes`), for the descriptions only.
    pub node_status_urls: Vec<String>,
    /// Fixed epoch interval in Nyx blocks.
    pub epoch_blocks: u64,
    /// Blocks after an epoch boundary during which the previous epoch is also resolved.
    pub grace_blocks: u64,
    /// Address of the mixnet contract.
    pub mixnet_contract: String,
    /// Address of the performance contract.
    pub performance_contract: String,
    /// Minimum mean score over the day before the epoch.
    pub min_performance_score: f64,
    /// Minimum stake in NYM at the first block of the epoch.
    pub min_stake_nym: u128,
    /// With fewer relays than this, discovery reports that there is no usable topology.
    pub min_relays: usize,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            nyx_rpc_urls: vec![DEFAULT_NYX_RPC_URL.to_string()],
            node_status_urls: vec![DEFAULT_NODE_STATUS_URL.to_string()],
            epoch_blocks: DEFAULT_EPOCH_BLOCKS,
            grace_blocks: DEFAULT_GRACE_BLOCKS,
            mixnet_contract: DEFAULT_MIXNET_CONTRACT.to_string(),
            performance_contract: DEFAULT_PERFORMANCE_CONTRACT.to_string(),
            min_performance_score: DEFAULT_MIN_PERFORMANCE_SCORE,
            min_stake_nym: DEFAULT_MIN_STAKE_NYM,
            min_relays: DEFAULT_MIN_RELAYS,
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
        if self.min_relays == 0 {
            return Err(super::DiscoveryError::Config(
                "min_relays must be >= 1".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn min_score_millionths(&self) -> u128 {
        (self.min_performance_score * 1_000_000.0).round() as u128
    }
}
