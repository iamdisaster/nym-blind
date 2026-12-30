//! Deterministic, signature-less Nym discovery and Nyx epoch resolution.
//!
//! Live discovery from Nym nodes is experimental and is not usable on mainnet yet.
//! It depends on operators publishing `nym-blind:` announcements, which is not yet
//! adopted on the network.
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
    /// Deterministic epoch seed derived from the boundary hash.
    pub epoch_seed: core_crypto::EpochSeed,
    /// Previous epoch id when the grace window is active.
    pub grace_epoch_id: Option<u64>,
    /// Explorer nodes examined.
    pub total_nodes_scanned: usize,
    /// Explorer nodes fetched from Node Status.
    pub explorer_nodes_fetched: usize,
    /// Skimmed role/performance rows fetched from the Nym API.
    pub skimmed_nodes_fetched: usize,
    /// Nodes that passed bonded/stake/active-set/performance checks.
    pub filtered_active_nodes: usize,
    /// Nodes that passed bonded/stake/active-set/performance checks.
    pub active_high_score_nodes: usize,
    /// Valid announcements kept after Active Set / score filters, before collision drops.
    pub valid_announcements_found: usize,
    /// Unique announced blind relays kept after collision drops.
    pub valid_blind_relays: usize,
}

impl DiscoveryMetadata {
    /// Whether a previous grace epoch is currently active.
    pub fn grace_active(&self) -> bool {
        self.grace_epoch_id.is_some()
    }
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

/// Discovery diagnostics plus an optional topology when at least one relay survived.
#[derive(Debug, Clone)]
pub struct DiscoveryReport {
    /// Scan counters and Nyx boundary metadata, filled even when no relays survive.
    pub metadata: DiscoveryMetadata,
    /// Present only when discovery produced a usable unsigned topology.
    pub discovered: Option<DiscoveredTopology>,
}

/// Resolve the current unsigned topology from live Nyx / Nym / Node Status endpoints.
///
/// Experimental: live mainnet discovery is not usable yet.
pub async fn discover_unsigned_topology(
    config: &DiscoveryConfig,
) -> Result<DiscoveredTopology, SdkError> {
    let http = LiveHttp::new()?;
    discover_unsigned_topology_with(config, &http).await
}

/// Resolve the current unsigned topology using a caller-supplied HTTP client.
///
/// Experimental: live mainnet discovery is not usable yet.
pub async fn discover_unsigned_topology_with(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveredTopology, SdkError> {
    discover_inner(config, http).await.map_err(Into::into)
}

/// Resolve live diagnostics and an optional unsigned topology.
///
/// Experimental: live mainnet discovery is not usable yet.
pub async fn discover_unsigned_topology_report(
    config: &DiscoveryConfig,
) -> Result<DiscoveryReport, SdkError> {
    let http = LiveHttp::new()?;
    discover_unsigned_topology_report_with(config, &http).await
}

/// Resolve live diagnostics and an optional unsigned topology with a caller-supplied HTTP client.
///
/// Experimental: live mainnet discovery is not usable yet.
pub async fn discover_unsigned_topology_report_with(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveryReport, SdkError> {
    discover_report_inner(config, http)
        .await
        .map_err(Into::into)
}

async fn discover_inner(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveredTopology, DiscoveryError> {
    let report = discover_report_inner(config, http).await?;
    match report.discovered {
        Some(discovered) => Ok(discovered),
        None => Err(DiscoveryError::NoUsableRelays {
            message: "no bonded, active, high-score Nym nodes announced a unique nym-blind relay"
                .to_string(),
            metadata: Box::new(report.metadata),
        }),
    }
}

async fn discover_report_inner(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveryReport, DiscoveryError> {
    config.validate()?;
    let epochs = resolve_epochs(config, http).await?;
    let snapshot = fetch_directory(http, &config.nym_api_urls, &config.node_status_urls).await?;
    let (relays, stats) = select_blind_relays(config, &snapshot)?;
    let metadata = DiscoveryMetadata {
        latest_height: epochs.primary.latest_height,
        epoch_id: epochs.primary.epoch_id,
        boundary_height: epochs.primary.boundary_height,
        boundary_block_hash: epochs.primary.boundary_block_hash,
        epoch_seed: epochs.primary.epoch_seed,
        grace_epoch_id: epochs.grace.as_ref().map(|g| g.epoch_id),
        total_nodes_scanned: stats.total_nodes_scanned,
        explorer_nodes_fetched: stats.explorer_nodes_fetched,
        skimmed_nodes_fetched: stats.skimmed_nodes_fetched,
        filtered_active_nodes: stats.filtered_active_nodes,
        active_high_score_nodes: stats.active_high_score_nodes,
        valid_announcements_found: stats.valid_announcements_found,
        valid_blind_relays: stats.valid_blind_relays,
    };

    if relays.is_empty() {
        return Ok(DiscoveryReport {
            metadata,
            discovered: None,
        });
    }

    let primary = topology_from_epoch(&epochs.primary, relays.clone())?;
    let grace = match epochs.grace.as_ref() {
        Some(prev) => Some(topology_from_epoch(prev, relays)?),
        None => None,
    };

    Ok(DiscoveryReport {
        metadata: metadata.clone(),
        discovered: Some(DiscoveredTopology {
            metadata,
            primary,
            grace,
        }),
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
