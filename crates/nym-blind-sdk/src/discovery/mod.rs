//! Deterministic, signature-less Nym discovery and Nyx epoch resolution.
//!
//! This module resolves a Nyx epoch from Tendermint RPC, scrapes `nym-blind:`
//! announcements from Nym Node `description.details`, applies active-set / stake /
//! performance filters, and builds [`EpochTopology::from_unsigned`] snapshots.
//!
//! Live JSON field paths confirmed on 2026-12-30:
//! - Nyx RPC `/status` → `result.sync_info.latest_block_height`
//! - Nyx RPC `/block?height=` → `result.block_id.hash`
//! - Node Status `/explorer/v3/nym-nodes` → `items[].description.details`, `bonded`,
//!   `total_stake`, `identity_key`, `node_id`
//! - Nym API `/v2/unstable/nym-nodes/skimmed` → `nodes.data[].role` and `performance`
//!
//! Validator `/v1/nym-nodes/described` and `/v1/nym-nodes/bonded` do **not** carry
//! `description.toml` `details`. `https://validator.nymtech.net/api/explorer/v3/nym-nodes`
//! returned HTTP 404; explorer data is served by the Node Status API.

mod config;
mod directory;
mod epoch;
mod error;
mod filter;
mod http;
mod parse;
mod schema;

use transport::{
    EpochTopology, DEFAULT_UNSIGNED_INITIAL_TIME_SECS, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS,
};

use crate::error::SdkError;

pub use config::{
    DiscoveryConfig, DEFAULT_EPOCH_BLOCKS, DEFAULT_GRACE_BLOCKS, DEFAULT_MIN_PERFORMANCE_SCORE,
    DEFAULT_NODE_STATUS_URL, DEFAULT_NYM_API_URL, DEFAULT_NYX_RPC_URL, EPOCH_SEED_DOMAIN,
};
pub use directory::{explorer_page_url, skimmed_page_url, EXPLORER_PAGE_SIZE, SKIMMED_PAGE_SIZE};
pub use epoch::{
    decode_block_hash, derive_epoch_seed, epoch_from_height, resolve_epochs, ResolvedEpoch,
    ResolvedEpochPair,
};
pub use error::DiscoveryError;
pub use filter::{select_blind_relays, FilterStats};
pub use http::{join_url, DiscoveryHttp, MapDiscoveryHttp, ReqwestDiscoveryHttp};
pub use parse::{
    format_announce_line, is_valid_nym_address, parse_details_announcements,
    parse_nym_blind_announcement, ANNOUNCE_PREFIX,
};

use directory::fetch_directory;
use epoch::ResolvedEpoch as Epoch;
use http::ReqwestDiscoveryHttp as LiveHttp;

/// Diagnostic counters and Nyx boundary metadata from one discovery run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryMetadata {
    /// Latest Nyx height observed on the agreeing RPC set.
    pub latest_height: u64,
    /// Resolved primary epoch id (`latest_height / epoch_blocks`).
    pub epoch_id: u64,
    /// Primary epoch boundary height (`epoch_id * epoch_blocks`).
    pub boundary_height: u64,
    /// Canonical 32-byte hash of the primary boundary block.
    pub boundary_block_hash: [u8; 32],
    /// Previous epoch id when the grace window is active.
    pub grace_epoch_id: Option<u64>,
    /// Explorer nodes examined.
    pub total_nodes_scanned: usize,
    /// Nodes that passed bonded/stake/active-set/performance checks.
    pub filtered_active_nodes: usize,
    /// Unique announced blind relays kept after collision drops.
    pub valid_blind_relays: usize,
}

/// Primary unsigned topology plus optional grace topology and discovery metadata.
#[derive(Debug, Clone)]
pub struct DiscoveredTopology {
    /// Current-epoch unsigned topology.
    pub primary: EpochTopology,
    /// Previous-epoch topology when still inside `grace_blocks` of the boundary.
    pub grace: Option<EpochTopology>,
    /// Scan counters and Nyx boundary metadata.
    pub metadata: DiscoveryMetadata,
}

/// Resolve the current unsigned topology from live Nyx / Nym / Node Status endpoints.
pub async fn discover_unsigned_topology(
    config: &DiscoveryConfig,
) -> Result<DiscoveredTopology, SdkError> {
    let http = LiveHttp::new()?;
    discover_unsigned_topology_with(config, &http).await
}

/// Resolve the current unsigned topology using a caller-supplied HTTP client.
pub async fn discover_unsigned_topology_with(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveredTopology, SdkError> {
    discover_inner(config, http).await.map_err(Into::into)
}

async fn discover_inner(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveredTopology, DiscoveryError> {
    config.validate()?;
    let epochs = resolve_epochs(config, http).await?;
    let snapshot = fetch_directory(http, &config.nym_api_urls, &config.node_status_urls).await?;
    let (relays, stats) = select_blind_relays(config, &snapshot)?;

    let primary = topology_from_epoch(&epochs.primary, relays.clone())?;
    let grace = match epochs.grace.as_ref() {
        Some(prev) => Some(topology_from_epoch(prev, relays)?),
        None => None,
    };

    Ok(DiscoveredTopology {
        metadata: DiscoveryMetadata {
            latest_height: epochs.primary.latest_height,
            epoch_id: epochs.primary.epoch_id,
            boundary_height: epochs.primary.boundary_height,
            boundary_block_hash: epochs.primary.boundary_block_hash,
            grace_epoch_id: epochs.grace.as_ref().map(|g| g.epoch_id),
            total_nodes_scanned: stats.total_nodes_scanned,
            filtered_active_nodes: stats.filtered_active_nodes,
            valid_blind_relays: stats.valid_blind_relays,
        },
        primary,
        grace,
    })
}

fn topology_from_epoch(
    epoch: &Epoch,
    relays: Vec<transport::RelayDescriptor>,
) -> Result<EpochTopology, DiscoveryError> {
    EpochTopology::from_unsigned(
        epoch.epoch_id,
        epoch.epoch_seed,
        relays,
        DEFAULT_UNSIGNED_POW_BUCKET_SECS,
        DEFAULT_UNSIGNED_INITIAL_TIME_SECS,
        DEFAULT_UNSIGNED_POW_BITS,
    )
    .map_err(|e| DiscoveryError::Directory(format!("unsigned topology construction failed: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
