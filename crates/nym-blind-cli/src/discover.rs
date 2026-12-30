//! `discover-topology` and `announce-line` CLI helpers.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use clap::Args;
use nym_blind_sdk::{
    discover_unsigned_topology_report, format_announce_line, parse_relay_id_hex,
    unsigned_topology_to_json, DiscoveryConfig, DiscoveryMetadata, DEFAULT_EPOCH_BLOCKS,
    DEFAULT_GRACE_BLOCKS, DEFAULT_MIN_PERFORMANCE_SCORE,
};

/// Flags for experimental unsigned topology discovery. Not usable on live mainnet yet.
#[derive(Debug, Args)]
pub struct DiscoverTopologyArgs {
    /// Nyx Tendermint RPC URL (repeatable). Defaults to `https://rpc.nymtech.net`.
    #[arg(long = "nyx-rpc")]
    pub nyx_rpc: Vec<String>,
    /// Nym validator API base URL (repeatable). Defaults to `https://validator.nymtech.net/api`.
    #[arg(long = "nym-api")]
    pub nym_api: Vec<String>,
    /// Node Status API base URL (repeatable). Defaults to `https://mainnet-node-status-api.nymtech.cc`.
    #[arg(long = "node-status")]
    pub node_status: Vec<String>,
    /// Epoch length in Nyx blocks.
    #[arg(long, default_value_t = DEFAULT_EPOCH_BLOCKS)]
    pub epoch_blocks: u64,
    /// Grace window in Nyx blocks after an epoch boundary.
    #[arg(long, default_value_t = DEFAULT_GRACE_BLOCKS)]
    pub grace_blocks: u64,
    /// Minimum skimmed performance score required to keep a node.
    #[arg(long = "min-performance", default_value_t = DEFAULT_MIN_PERFORMANCE_SCORE)]
    pub min_performance: f64,
    /// Keep nodes outside the active set. Default discovery requires the active set.
    #[arg(long = "allow-inactive")]
    pub allow_inactive: bool,
    /// Write the primary unsigned topology JSON accepted by `--unsigned-topology`.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
    /// Write the grace unsigned topology JSON when the grace window is active.
    #[arg(long = "out-grace")]
    pub out_grace: Option<PathBuf>,
}

/// Flags for printing the `nym-blind:` announcement line.
#[derive(Debug, Args)]
pub struct AnnounceLineArgs {
    /// 64-character hex RelayId.
    #[arg(long = "relay-id")]
    pub relay_id: String,
    /// Public Nym address of the blind relay (`identity.encryption@gateway`).
    #[arg(long = "nym-address")]
    pub nym_address: String,
}

/// Run discovery, print a summary, and optionally write unsigned topology JSON.
pub async fn cmd_discover_topology(args: DiscoverTopologyArgs) -> Result<(), String> {
    let mut config = DiscoveryConfig {
        epoch_blocks: args.epoch_blocks,
        grace_blocks: args.grace_blocks,
        min_performance_score: args.min_performance,
        require_active_set: !args.allow_inactive,
        ..DiscoveryConfig::default()
    };
    if !args.nyx_rpc.is_empty() {
        config.nyx_rpc_urls = args.nyx_rpc;
    }
    if !args.nym_api.is_empty() {
        config.nym_api_urls = args.nym_api;
    }
    if !args.node_status.is_empty() {
        config.node_status_urls = args.node_status;
    }

    let report = discover_unsigned_topology_report(&config)
        .await
        .map_err(|e| e.to_string())?;
    print_discovery_summary(&report.metadata);
    let Some(discovered) = report.discovered else {
        return Err(
            "discovery produced no usable relays: no bonded, active, high-score Nym nodes announced a unique nym-blind relay"
                .to_string(),
        );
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

/// Print the exact `nym-blind:<relay_id>=<nym_addr>` line for `description.toml`.
pub fn cmd_announce_line(args: AnnounceLineArgs) -> Result<(), String> {
    let relay_id = parse_relay_id_hex(&args.relay_id).map_err(|e| e.to_string())?;
    if args.nym_address.trim().is_empty() {
        return Err("--nym-address must not be empty".to_string());
    }
    println!("{}", format_announce_line(relay_id, &args.nym_address));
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
    eprintln!(
        "  explorer_nodes_fetched      : {}",
        meta.explorer_nodes_fetched
    );
    eprintln!(
        "  skimmed_nodes_fetched       : {}",
        meta.skimmed_nodes_fetched
    );
    eprintln!(
        "  active_high_score_nodes     : {}",
        meta.active_high_score_nodes
    );
    eprintln!(
        "  valid_announcements_found   : {}",
        meta.valid_announcements_found
    );
    eprintln!(
        "  valid_blind_relays          : {}",
        meta.valid_blind_relays
    );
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
