//! Which relays `listen`, `dial`, `expose`, and `forward` use, and how they stay current.

use std::fs;
use std::io::Write;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{ArgGroup, Args};
use nym_blind_sdk::{
    discover_unsigned_topology_report_with, follow_topologies, load_unsigned_topology_json,
    verify_manifest_file, BlindNode, BlindNodeBuilder, DiscoveryConfig, EpochTopology,
    ReqwestDiscoveryHttp,
};
use tokio::task::JoinHandle;

use crate::discover::DiscoveryArgs;
use crate::keyfile::parse_peer_id_hex;

/// Flags that choose the relays.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("relays")
        .required(true)
        .args(["topology", "unsigned_topology", "auto_topology"])
))]
pub struct TopologyArgs {
    /// Path to M-of-N signed epoch topology manifest JSON.
    #[arg(long)]
    pub topology: Option<PathBuf>,
    /// Path to an unsigned epoch topology JSON snapshot (`epoch_id`, `epoch_seed`, `relays`).
    #[arg(long = "unsigned-topology")]
    pub unsigned_topology: Option<PathBuf>,
    /// Experimental: find the relays that operators of Nym nodes announce, and move to those
    /// of each new epoch without closing connections. The other peer must do the same.
    #[arg(
        long = "auto-topology",
        conflicts_with_all = [
            "grace_topology",
            "grace_unsigned_topology",
            "grace_until",
            "trust_authorities",
            "min_threshold",
        ]
    )]
    pub auto_topology: bool,
    /// Optional signed topology accepted as the grace epoch during cutover.
    #[arg(long = "grace-topology")]
    pub grace_topology: Option<PathBuf>,
    /// Optional unsigned topology accepted as the grace epoch during cutover.
    #[arg(long = "grace-unsigned-topology", conflicts_with = "grace_topology")]
    pub grace_unsigned_topology: Option<PathBuf>,
    /// Unix timestamp after which the grace topology is ignored.
    #[arg(long = "grace-until")]
    pub grace_until: Option<u64>,
    /// Optional pinned trusted authority pubkey hex (repeatable); enables trust-root verification.
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required quorum when `--trust-authority` is set (defaults to manifest `threshold_m`).
    #[arg(long)]
    pub min_threshold: Option<usize>,
}

/// Topologies that were read, and what is needed to follow the next epochs.
pub(crate) struct CliTopologies {
    pub topology: EpochTopology,
    pub grace: Option<EpochTopology>,
    grace_until: Option<u64>,
    /// Where they come from, for the first line of the output.
    pub origin: &'static str,
    follow: Option<(DiscoveryConfig, ReqwestDiscoveryHttp)>,
}

impl TopologyArgs {
    /// Read and check the files, or ask the network in the way that `discovery` says.
    pub(crate) async fn load(self, discovery: DiscoveryArgs) -> Result<CliTopologies, String> {
        if self.auto_topology {
            return find(discovery.config()).await;
        }
        let (topology, origin) = match (&self.topology, &self.unsigned_topology) {
            (Some(path), None) => (self.signed(path)?, "verified M-of-N"),
            (None, Some(path)) => (load_unsigned(path)?, "loaded unsigned"),
            _ => {
                return Err(
                    "pass one of --topology, --unsigned-topology or --auto-topology".to_string(),
                )
            }
        };
        let grace = match (&self.grace_topology, &self.grace_unsigned_topology) {
            (Some(path), _) => Some(self.signed(path)?),
            (None, Some(path)) => Some(load_unsigned(path)?),
            (None, None) => None,
        };
        if grace.as_ref().map(EpochTopology::epoch_id) == Some(topology.epoch_id()) {
            return Err("grace epoch_id must differ from the primary epoch_id".to_string());
        }
        Ok(CliTopologies {
            topology,
            grace,
            grace_until: self.grace_until,
            origin,
            follow: None,
        })
    }

    fn signed(&self, path: &Path) -> Result<EpochTopology, String> {
        let pinned = self
            .trust_authorities
            .iter()
            .map(|key| parse_peer_id_hex(key).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let _ = fs::metadata(path)
            .map_err(|e| format!("failed reading topology manifest {}: {e}", path.display()))?;
        verify_manifest_file(path, &pinned, self.min_threshold).map_err(|e| e.to_string())
    }
}

fn load_unsigned(path: &Path) -> Result<EpochTopology, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed reading unsigned topology {}: {e}", path.display()))?;
    load_unsigned_topology_json(&text).map_err(|e| e.to_string())
}

async fn find(config: DiscoveryConfig) -> Result<CliTopologies, String> {
    let http = ReqwestDiscoveryHttp::new().map_err(|e| e.to_string())?;
    let report = discover_unsigned_topology_report_with(&config, &http)
        .await
        .map_err(|e| e.to_string())?;
    let found = report.discovered.ok_or_else(|| {
        format!(
            "the Nym network has {} usable relays, at least {} are needed; \
             use a topology file instead of --auto-topology",
            report.metadata.usable_relays, config.min_relays
        )
    })?;
    Ok(CliTopologies {
        grace_until: found.grace_until(&config),
        topology: found.primary,
        grace: found.grace,
        origin: "found unsigned",
        follow: Some((config, http)),
    })
}

impl CliTopologies {
    /// A builder that starts with these relays.
    pub(crate) fn builder(&self) -> BlindNodeBuilder {
        let mut builder = BlindNode::builder().verified_topology(self.topology.clone());
        if let Some(grace) = &self.grace {
            builder = builder.grace_topology(grace.clone());
        }
        if let Some(until) = self.grace_until {
            builder = builder.grace_expires_at_unix_secs(until);
        }
        builder
    }

    /// With `--auto-topology`, move `node` to the relays of each new epoch until it is closed.
    pub(crate) fn follow(self, node: BlindNode) -> CurrentNode {
        let node = Arc::new(node);
        let follower = self.follow.map(|(config, http)| {
            let node = Arc::clone(&node);
            let in_use = self.topology.epoch_id();
            tokio::spawn(async move {
                follow_topologies(&config, &http, in_use, |topologies| {
                    let now = topologies.primary();
                    println!("Epoch {} has begun ({} relays)", now.epoch_id(), now.len());
                    let _ = std::io::stdout().flush();
                    node.set_topologies(topologies);
                })
                .await;
            })
        });
        CurrentNode { node, follower }
    }
}

/// A node that stays on the relays of the current epoch.
pub(crate) struct CurrentNode {
    node: Arc<BlindNode>,
    follower: Option<JoinHandle<()>>,
}

impl Deref for CurrentNode {
    type Target = BlindNode;

    fn deref(&self) -> &BlindNode {
        &self.node
    }
}

impl CurrentNode {
    /// For a task of its own, which must end before [`Self::shutdown`].
    pub(crate) fn share(&self) -> Arc<BlindNode> {
        Arc::clone(&self.node)
    }

    /// Stop following, and close the node.
    pub(crate) async fn shutdown(self) {
        if let Some(follower) = self.follower {
            follower.abort();
            let _ = follower.await;
        }
        if let Ok(node) = Arc::try_unwrap(self.node) {
            let _ = node.shutdown().await;
        }
    }
}
