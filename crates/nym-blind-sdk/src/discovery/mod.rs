//! The same relays for everybody, without signatures and without a shared file.
//!
//! Live discovery is experimental. It depends on operators of Nym nodes running a relay and
//! announcing it, which nobody does yet.
//!
//! 1. An epoch is a fixed number of Nyx blocks. Its first block gives the seed.
//! 2. Operators announce a relay in the description of their Nym node, and name the epoch
//!    from which it counts. All peers have read it before then, so they switch together.
//! 3. The chain decides who takes part: stake and score **at the first block of the epoch**.
//!    That is the past, so the answer never changes. The `RelayId` is the identity key of
//!    the node, also from the chain, so nobody can choose one or take that of another node.
//!
//! Only step 2 uses data that can differ for a moment between two peers, for example when a
//! server hides a description. Peers meet at three relays, so small differences do no harm.

mod chain;
mod config;
mod directory;
mod error;
mod filter;
mod follow;
mod parse;
mod schema;

use transport::{
    EpochTopology, DEFAULT_UNSIGNED_INITIAL_TIME_SECS, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS,
};

use crate::error::SdkError;

pub use chain::{contract_query_url, SCORE_EPOCHS};
pub use config::{
    DiscoveryConfig, DEFAULT_MIN_PERFORMANCE_SCORE, DEFAULT_MIN_RELAYS, DEFAULT_MIN_STAKE_NYM,
    DEFAULT_MIXNET_CONTRACT, DEFAULT_NODE_STATUS_URL, DEFAULT_PERFORMANCE_CONTRACT,
};
pub use directory::{explorer_page_url, EXPLORER_PAGE_SIZE};
pub use error::DiscoveryError;
pub use filter::{select_blind_relays, LeftOut, Selection};
pub use follow::follow_topologies;
pub use parse::{
    announced_relay, format_announce_line, is_valid_nym_address, parse_nym_blind_announcement,
    AnnouncedRelay, Announcement, ANNOUNCE_PREFIX,
};

pub use relay::epoch::{
    next_check, DiscoveryHttp, MapDiscoveryHttp, ReqwestDiscoveryHttp, ResolvedEpoch,
    ResolvedEpochPair, DEFAULT_EPOCH_BLOCKS, DEFAULT_GRACE_BLOCKS, DEFAULT_NYX_RPC_URL,
};

use directory::fetch_descriptions;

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
    /// Nym nodes whose description was read.
    pub nodes_read: usize,
    /// Usable relays in this epoch.
    pub usable_relays: usize,
    /// Nodes that announce a relay but are not used in this epoch, with the reason.
    pub left_out: Vec<(u32, LeftOut)>,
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
    let http = ReqwestDiscoveryHttp::new().map_err(DiscoveryError::from)?;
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
    let http = ReqwestDiscoveryHttp::new().map_err(DiscoveryError::from)?;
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

/// The current epoch, and the previous one while it also counts.
pub async fn resolve_epochs(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<ResolvedEpochPair, SdkError> {
    relay::epoch::resolve_epochs(&config.epoch_rules(), http)
        .await
        .map_err(|e| SdkError::Discovery(e.to_string()))
}

async fn discover_inner(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveredTopology, DiscoveryError> {
    let report = discover_report_inner(config, http).await?;
    match report.discovered {
        Some(discovered) => Ok(discovered),
        None => Err(DiscoveryError::NoUsableRelays {
            message: format!(
                "found {} of at least {}",
                report.metadata.usable_relays, config.min_relays
            ),
            metadata: Box::new(report.metadata),
        }),
    }
}

async fn discover_report_inner(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
) -> Result<DiscoveryReport, DiscoveryError> {
    config.validate()?;
    let epochs = relay::epoch::resolve_epochs(&config.epoch_rules(), http).await?;
    let nodes = fetch_descriptions(http, &config.node_status_urls).await?;
    let selection = select_blind_relays(config, http, &epochs.primary, &nodes).await?;
    let metadata = DiscoveryMetadata {
        latest_height: epochs.primary.latest_height,
        epoch_id: epochs.primary.epoch_id,
        boundary_height: epochs.primary.boundary_height,
        boundary_block_hash: epochs.primary.boundary_block_hash,
        epoch_seed: epochs.primary.epoch_seed,
        grace_epoch_id: epochs.grace.as_ref().map(|g| g.epoch_id),
        nodes_read: nodes.len(),
        usable_relays: selection.relays.len(),
        left_out: selection.left_out,
    };

    if selection.relays.len() < config.min_relays {
        return Ok(DiscoveryReport {
            metadata,
            discovered: None,
        });
    }

    let primary = topology_from_epoch(&epochs.primary, selection.relays)?;
    // The previous epoch has its own relays: another block decided who took part.
    let grace = match epochs.grace.as_ref() {
        Some(previous) => {
            let relays = select_blind_relays(config, http, previous, &nodes)
                .await?
                .relays;
            if relays.len() < config.min_relays {
                None
            } else {
                Some(topology_from_epoch(previous, relays)?)
            }
        }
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
    epoch: &ResolvedEpoch,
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
