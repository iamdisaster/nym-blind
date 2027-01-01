//! Which announced relays count in one epoch.

use std::collections::HashMap;
use std::fmt;

use core_crypto::RelayId;
use mixnet_adapter::MixnetAddress;
use transport::RelayDescriptor;

use relay::epoch::DiscoveryHttp;

use super::chain::{node_at, score_at, scoring_epoch_at};
use super::parse::{announced_relay, decode_key, AnnouncedRelay};
use super::schema::ExplorerNode;
use super::{DiscoveryConfig, DiscoveryError, ResolvedEpoch};

/// Why a node with an announcement is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeftOut {
    /// The announcement starts to count in this later epoch.
    Waits(u64),
    /// Two different addresses for the same epoch.
    TwoAddresses,
    /// The node was not bonded when the epoch began.
    NotBonded,
    /// Less stake than required, in NYM.
    LowStake(u128),
    /// Lower mean score than required, in millionths.
    LowScore(u128),
    /// The same wallet already has a relay on this node.
    SameOwner(u32),
    /// The identity key on the chain is not a valid key.
    BadIdentityKey,
}

impl fmt::Display for LeftOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Waits(epoch) => write!(f, "counts from epoch {epoch}"),
            Self::TwoAddresses => write!(f, "announces two addresses for the same epoch"),
            Self::NotBonded => write!(f, "was not bonded when the epoch began"),
            Self::LowStake(nym) => write!(f, "had only {nym} NYM of stake"),
            Self::LowScore(score) => {
                write!(f, "had a score of only {}%", *score as f64 / 10_000.0)
            }
            Self::SameOwner(node) => write!(f, "has the same owner as node {node}"),
            Self::BadIdentityKey => write!(f, "has an invalid identity key"),
        }
    }
}

/// The relays of one epoch, and the nodes that announced one but are not used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// Usable relays. The `RelayId` is the identity key of the Nym node.
    pub relays: Vec<RelayDescriptor>,
    /// Node id and reason, sorted by node id.
    pub left_out: Vec<(u32, LeftOut)>,
}

/// Select the relays of `epoch` among the nodes that announce one.
///
/// Only the addresses come from the descriptions. Whether a node may take part, and the
/// name of its relay, come from the chain at the first block of the epoch.
pub async fn select_blind_relays(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    epoch: &ResolvedEpoch,
    nodes: &[ExplorerNode],
) -> Result<Selection, DiscoveryError> {
    let mut selection = Selection::default();
    let mut candidates: Vec<(u32, String)> = Vec::new();
    for node in nodes {
        let details = node.description.as_ref().map_or("", |d| d.details.as_str());
        match announced_relay(details, epoch.epoch_id) {
            AnnouncedRelay::None => {}
            AnnouncedRelay::Later(from) => {
                selection
                    .left_out
                    .push((node.node_id, LeftOut::Waits(from)));
            }
            AnnouncedRelay::Ambiguous => {
                selection
                    .left_out
                    .push((node.node_id, LeftOut::TwoAddresses));
            }
            AnnouncedRelay::Address(address) => candidates.push((node.node_id, address)),
        }
    }
    candidates.sort();
    candidates.dedup_by_key(|(node_id, _)| *node_id);

    if !candidates.is_empty() {
        let height = epoch.boundary_height;
        let scoring_epoch = scoring_epoch_at(config, http, height).await?;
        let mut owners: HashMap<String, u32> = HashMap::new();
        for (node_id, address) in candidates {
            let (node, score) = tokio::join!(
                node_at(config, http, node_id, height),
                score_at(config, http, node_id, scoring_epoch, height)
            );
            let (node, score) = (node?, score?);
            let verdict = match node {
                None => Err(LeftOut::NotBonded),
                Some(n) if n.stake_nym < config.min_stake_nym => {
                    Err(LeftOut::LowStake(n.stake_nym))
                }
                Some(_) if score < config.min_score_millionths() => Err(LeftOut::LowScore(score)),
                Some(n) => match (owners.get(&n.owner), decode_key(&n.identity_key)) {
                    (Some(first), _) => Err(LeftOut::SameOwner(*first)),
                    (None, None) => Err(LeftOut::BadIdentityKey),
                    (None, Some(key)) => {
                        owners.insert(n.owner, node_id);
                        Ok(key)
                    }
                },
            };
            match verdict {
                Ok(key) => selection.relays.push(RelayDescriptor {
                    relay_id: RelayId::from_bytes(key),
                    address: MixnetAddress::new(address),
                }),
                Err(reason) => selection.left_out.push((node_id, reason)),
            }
        }
    }
    selection.relays.sort_by_key(|relay| relay.relay_id);
    selection.left_out.sort_by_key(|(node_id, _)| *node_id);
    Ok(selection)
}
