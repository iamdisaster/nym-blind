//! Sybil, announcement, and canonical-order filters for unsigned discovery.

use std::collections::{HashMap, HashSet};

use core_crypto::RelayId;
use mixnet_adapter::MixnetAddress;
use transport::RelayDescriptor;

use super::directory::DirectorySnapshot;
use super::parse::parse_details_announcements;
use super::schema::role_is_active;
use super::{DiscoveryConfig, DiscoveryError};

/// Counts collected while scanning and filtering directory nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FilterStats {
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
    /// Unique valid `nym-blind:` announcements kept after Active Set / score filters
    /// and the one-announcement-per-identity rule, before collision dropping.
    pub valid_announcements_found: usize,
    /// Relays remaining after announcement parsing and collision drops.
    pub valid_blind_relays: usize,
}

/// Select at most one announced blind relay per eligible Nym node identity.
///
/// Rules, applied in order:
/// 1. Keep only bonded nodes with parseable `total_stake > 0`.
/// 2. When `require_active_set` is true, keep only skimmed roles in the active set
///    (entry/exit gateway or mix layer 1/2/3).
/// 3. Keep only nodes whose skimmed performance is `>= min_performance_score`.
/// 4. Parse `nym-blind:` lines from `description.details`. Unrelated or invalid
///    lines are ignored. A node with **more than one valid** announcement is
///    rejected entirely.
/// 5. Enforce max 1 relay per Nym identity (`identity_key`, falling back to `node_id`).
/// 6. If two **already eligible** nodes share a `relay_id` or Nym address, drop every
///    node involved in that collision. Inactive, unbonded, low-stake, or low-score
///    nodes never reach this step, so a Sybil copy of an honest announcement cannot
///    knock the honest node out.
/// 7. Sort the remaining [`RelayDescriptor`]s by `relay_id`.
///
/// An empty relay list is returned with stats rather than an error so callers can
/// still print live diagnostics when no `nym-blind:` announcements survive.
pub fn select_blind_relays(
    config: &DiscoveryConfig,
    snapshot: &DirectorySnapshot,
) -> Result<(Vec<RelayDescriptor>, FilterStats), DiscoveryError> {
    let mut stats = FilterStats {
        total_nodes_scanned: snapshot.explorer.len(),
        explorer_nodes_fetched: snapshot.explorer.len(),
        skimmed_nodes_fetched: snapshot.skimmed.len(),
        ..FilterStats::default()
    };

    let mut candidates = Vec::new();
    let mut identities_seen: HashMap<String, usize> = HashMap::new();

    let mut explorer = snapshot.explorer.clone();
    explorer.sort_by_key(|node| node.node_id);

    for node in explorer {
        if !passes_stake_filter(&node) {
            continue;
        }
        let skimmed = snapshot.skimmed.get(&node.node_id);
        if config.require_active_set {
            let Some(view) = skimmed else {
                continue;
            };
            if !role_is_active(&view.role) {
                continue;
            }
        }
        if !passes_performance_filter(config, skimmed.and_then(|v| v.performance)) {
            continue;
        }
        stats.filtered_active_nodes += 1;
        stats.active_high_score_nodes += 1;

        let details = node
            .description
            .as_ref()
            .map(|d| d.details.as_str())
            .unwrap_or("");
        let announcements = parse_details_announcements(details);
        if announcements.len() != 1 {
            continue;
        }
        let Some((relay_id, address)) = announcements.into_iter().next() else {
            continue;
        };

        let identity = node_identity(&node.identity_key, node.node_id);
        if let Some(existing_idx) = identities_seen.get(&identity).copied() {
            // Same identity advertised twice: drop both announcements.
            if let Some(slot) = candidates.get_mut(existing_idx) {
                *slot = None;
            }
            continue;
        }
        identities_seen.insert(identity, candidates.len());
        candidates.push(Some((node.node_id, relay_id, address)));
    }

    let kept: Vec<(u32, RelayId, String)> = candidates.into_iter().flatten().collect();
    stats.valid_announcements_found = kept.len();
    // Collision dropping runs only after Active Set / stake / score filtering.
    let deduped = drop_colliding_announcements(kept);
    let mut relays: Vec<RelayDescriptor> = deduped
        .into_iter()
        .map(|(_, relay_id, address)| RelayDescriptor {
            relay_id,
            address: MixnetAddress::new(address),
        })
        .collect();
    relays.sort_by_key(|relay| relay.relay_id);
    stats.valid_blind_relays = relays.len();
    Ok((relays, stats))
}

fn node_identity(identity_key: &str, node_id: u32) -> String {
    let trimmed = identity_key.trim();
    if trimmed.is_empty() {
        format!("node_id:{node_id}")
    } else {
        trimmed.to_string()
    }
}

fn passes_stake_filter(node: &super::schema::ExplorerNode) -> bool {
    node.bonded && parse_stake(&node.total_stake).is_some_and(|stake| stake > 0.0)
}

fn parse_stake(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<f64>().ok()
}

fn passes_performance_filter(config: &DiscoveryConfig, score: Option<f64>) -> bool {
    match score {
        Some(value) => value >= config.min_performance_score,
        None => config.min_performance_score <= 0.0 && !config.require_active_set,
    }
}

fn drop_colliding_announcements(
    candidates: Vec<(u32, RelayId, String)>,
) -> Vec<(u32, RelayId, String)> {
    let mut relay_counts: HashMap<RelayId, usize> = HashMap::new();
    let mut address_counts: HashMap<String, usize> = HashMap::new();
    for (_, relay_id, address) in &candidates {
        *relay_counts.entry(*relay_id).or_insert(0) += 1;
        *address_counts.entry(address.clone()).or_insert(0) += 1;
    }
    let bad_relays: HashSet<RelayId> = relay_counts
        .into_iter()
        .filter_map(|(id, count)| (count > 1).then_some(id))
        .collect();
    let bad_addresses: HashSet<String> = address_counts
        .into_iter()
        .filter_map(|(addr, count)| (count > 1).then_some(addr))
        .collect();
    candidates
        .into_iter()
        .filter(|(_, relay_id, address)| {
            !bad_relays.contains(relay_id) && !bad_addresses.contains(address)
        })
        .collect()
}
