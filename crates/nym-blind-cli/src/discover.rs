//! `discover-topology` and `announce-line` CLI helpers.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use clap::Args;
use nym_blind_sdk::{
    discover_unsigned_topology_report, format_announce_line, is_valid_nym_address, resolve_epochs,
    unsigned_topology_to_json, DiscoveryConfig, DiscoveryMetadata, ReqwestDiscoveryHttp,
    DEFAULT_EPOCH_BLOCKS, DEFAULT_GRACE_BLOCKS, DEFAULT_MIN_PERFORMANCE_SCORE, DEFAULT_MIN_RELAYS,
    DEFAULT_MIN_STAKE_NYM,
};

/// Flags that decide which epoch it is.
#[derive(Debug, Args)]
pub struct EpochArgs {
    /// Nyx Tendermint RPC URL (repeatable; all that answer must agree). Defaults to `https://rpc.nymtech.net`.
    #[arg(long = "nyx-rpc")]
    pub nyx_rpc: Vec<String>,
    /// Epoch length in Nyx blocks.
    #[arg(long, default_value_t = DEFAULT_EPOCH_BLOCKS)]
    pub epoch_blocks: u64,
    /// Grace window in Nyx blocks after an epoch boundary.
    #[arg(long, default_value_t = DEFAULT_GRACE_BLOCKS)]
    pub grace_blocks: u64,
}

impl EpochArgs {
    fn config(self) -> DiscoveryConfig {
        let mut config = DiscoveryConfig {
            epoch_blocks: self.epoch_blocks,
            grace_blocks: self.grace_blocks,
            ..DiscoveryConfig::default()
        };
        if !self.nyx_rpc.is_empty() {
            config.nyx_rpc_urls = self.nyx_rpc;
        }
        config
    }
}

/// Flags that decide which relays are found. Peers who want to meet need the same values.
#[derive(Debug, Args)]
pub struct DiscoveryArgs {
    #[command(flatten)]
    pub epoch: EpochArgs,
    /// Node Status API base URL (repeatable). Defaults to `https://mainnet-node-status-api.nymtech.cc`.
    #[arg(long = "node-status")]
    pub node_status: Vec<String>,
    /// Minimum mean score of a node over the day before the epoch.
    #[arg(long = "min-performance", default_value_t = DEFAULT_MIN_PERFORMANCE_SCORE)]
    pub min_performance: f64,
    /// Minimum stake of a node, in NYM, when the epoch began.
    #[arg(long = "min-stake", default_value_t = DEFAULT_MIN_STAKE_NYM)]
    pub min_stake: u128,
}

impl DiscoveryArgs {
    pub(crate) fn config(self) -> DiscoveryConfig {
        let mut config = self.epoch.config();
        config.min_performance_score = self.min_performance;
        config.min_stake_nym = self.min_stake;
        if !self.node_status.is_empty() {
            config.node_status_urls = self.node_status;
        }
        config
    }
}

/// Flags for experimental unsigned topology discovery.
#[derive(Debug, Args)]
pub struct DiscoverTopologyArgs {
    #[command(flatten)]
    pub discovery: DiscoveryArgs,
    /// Fail with fewer relays than this.
    #[arg(long = "min-relays", default_value_t = DEFAULT_MIN_RELAYS)]
    pub min_relays: usize,
    /// Write the primary unsigned topology JSON accepted by `--unsigned-topology`.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
    /// Write the grace unsigned topology JSON when the grace window is active.
    #[arg(long = "out-grace")]
    pub out_grace: Option<PathBuf>,
}

/// Flags for printing the `nym-blind:` announcement.
#[derive(Debug, Args)]
pub struct AnnounceLineArgs {
    /// Public Nym address of the blind relay (`identity.encryption@gateway`).
    #[arg(long = "nym-address")]
    pub nym_address: String,
    /// First epoch in which the address counts. Without it, the next epoch.
    #[arg(long = "from-epoch")]
    pub from_epoch: Option<u64>,
    #[command(flatten)]
    pub epoch: EpochArgs,
}

/// Run discovery, print a summary, and optionally write unsigned topology JSON.
pub async fn cmd_discover_topology(args: DiscoverTopologyArgs) -> Result<(), String> {
    let mut config = args.discovery.config();
    config.min_relays = args.min_relays;

    let report = discover_unsigned_topology_report(&config)
        .await
        .map_err(|e| e.to_string())?;
    print_discovery_summary(&report.metadata);
    let Some(discovered) = report.discovered else {
        return Err(format!(
            "found {} usable relays, at least {} are needed",
            report.metadata.usable_relays, config.min_relays
        ));
    };

    let primary_json = unsigned_topology_to_json(&discovered.primary).map_err(|e| e.to_string())?;
    if let Some(path) = args.out.as_ref() {
        write_json(path, &primary_json)?;
        eprintln!("  Wrote primary  : {}", path.display());
    } else {
        println!("{primary_json}");
    }

    if let Some(path) = args.out_grace.as_ref() {
        match discovered.grace.as_ref() {
            Some(grace) => {
                let grace_json = unsigned_topology_to_json(grace).map_err(|e| e.to_string())?;
                write_json(path, &grace_json)?;
                eprintln!("  Wrote grace    : {}", path.display());
            }
            None => {
                return Err(
                    "--out-grace was set but the current Nyx height is outside the grace window"
                        .to_string(),
                );
            }
        }
    }

    let _ = std::io::stdout().flush();
    Ok(())
}

/// Print the text that an operator adds to the description of the Nym node.
pub async fn cmd_announce_line(args: AnnounceLineArgs) -> Result<(), String> {
    let address = args.nym_address.trim();
    if !is_valid_nym_address(address) {
        return Err("--nym-address is not a valid Nym address".to_string());
    }
    let from_epoch = match args.from_epoch {
        Some(epoch) => epoch,
        None => {
            let http = ReqwestDiscoveryHttp::new().map_err(|e| e.to_string())?;
            let now = resolve_epochs(&args.epoch.config(), &http)
                .await
                .map_err(|e| e.to_string())?;
            now.primary.epoch_id + 1
        }
    };
    println!("{}", format_announce_line(from_epoch, address));
    let _ = std::io::stdout().flush();
    Ok(())
}

fn print_discovery_summary(meta: &DiscoveryMetadata) {
    eprintln!("Discovered unsigned topology:");
    eprintln!("  latest_height               : {}", meta.latest_height);
    eprintln!("  epoch_id                    : {}", meta.epoch_id);
    eprintln!("  boundary_height             : {}", meta.boundary_height);
    eprintln!(
        "  boundary_block_hash         : {}",
        hex::encode(meta.boundary_block_hash)
    );
    eprintln!(
        "  epoch_seed                  : {}",
        hex::encode(meta.epoch_seed.as_bytes())
    );
    match meta.grace_epoch_id {
        Some(grace_id) => eprintln!("  grace_epoch_active          : yes ({grace_id})"),
        None => eprintln!("  grace_epoch_active          : no"),
    }
    eprintln!("  nodes_read                  : {}", meta.nodes_read);
    eprintln!("  usable_relays               : {}", meta.usable_relays);
    for (node_id, reason) in &meta.left_out {
        eprintln!("  not used                    : node {node_id} {reason}");
    }
}

fn write_json(path: &PathBuf, json: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
    }
    fs::write(path, json).map_err(|e| format!("failed writing {}: {e}", path.display()))
}
