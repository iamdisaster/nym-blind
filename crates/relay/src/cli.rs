//! Shared `blind_relay` command-line startup used by the relay binary and `nym-blind relay`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use core_crypto::{
    build_canonical_topology_signing_bytes, verify_topology_signatures, CanonicalTopologyParams,
    EpochSeed, PeerId, RelayId, SignatureBytes, TOPOLOGY_MANIFEST_VERSION,
};
use mixnet_adapter::{check_or_prepare_gateway_persistence, NymMixnetMode};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use tracing::info;

use crate::epoch::{
    follow_epochs, resolve_epochs, DiscoveryHttp, EpochRules, ReqwestDiscoveryHttp,
    ResolvedEpochPair, DEFAULT_EPOCH_BLOCKS, DEFAULT_GRACE_BLOCKS, DEFAULT_NYX_RPC_URL,
};
use crate::node::{read_stored_relay_id, resolve_persistent_relay_id};
use crate::{BlindRelayNode, RelayEpochs};

/// CLI value enum for `--nym-mode <nym-default|nym-development>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliNymMode {
    /// Production default: 100% stock `nym-sdk 4.0.0` traffic & Poisson cover defaults.
    #[value(name = "nym-default")]
    NymDefault,
    /// Local dev/testing: disables client-side main Poisson burst pacing for faster multi-process testing.
    #[value(name = "nym-development")]
    NymDevelopment,
}

impl From<CliNymMode> for NymMixnetMode {
    fn from(value: CliNymMode) -> Self {
        match value {
            CliNymMode::NymDefault => Self::NymDefault,
            CliNymMode::NymDevelopment => Self::NymDevelopment,
        }
    }
}

/// Relay process flags shared by `blind_relay` and `nym-blind relay`.
#[derive(Debug, Default, Args)]
pub struct RelayArgs {
    /// Load relay settings from a JSON config file.
    #[arg(long = "from-config")]
    pub from_config: Option<PathBuf>,
    /// Identity key of your Nym node, in base58. The relay takes its RelayId from it, keeps its
    /// Nym address, and changes the epoch by itself together with everybody else.
    #[arg(
        long = "nym-node",
        value_name = "IDENTITY KEY",
        conflicts_with_all = [
            "topology", "unsigned_topology", "grace_topology", "grace_unsigned_topology",
            "grace_epoch_id", "grace_epoch_seed", "grace_until", "relay_id", "epoch_id", "epoch_seed",
        ]
    )]
    pub nym_node: Option<String>,
    /// Nyx RPC server for the epoch, with `--nym-node` (repeatable). Those that answer must agree.
    #[arg(long = "nyx-rpc", value_name = "URL", default_value = DEFAULT_NYX_RPC_URL)]
    pub nyx_rpc: Vec<String>,
    /// Blocks in one epoch, with `--nym-node`. Must be the same for everybody.
    #[arg(long, default_value_t = DEFAULT_EPOCH_BLOCKS)]
    pub epoch_blocks: u64,
    /// Blocks after a change in which the previous epoch also counts, with `--nym-node`.
    #[arg(long, default_value_t = DEFAULT_GRACE_BLOCKS)]
    pub grace_blocks: u64,
    /// Optional M-of-N signed epoch topology manifest JSON to synchronize `epoch_id`,
    /// `epoch_seed`, and PoW parameters automatically across operators.
    #[arg(long)]
    pub topology: Option<PathBuf>,
    /// Optional unsigned epoch topology JSON (`epoch_id`, `epoch_seed`, `relays`, PoW params).
    /// Does not verify M-of-N signatures. Still checks this relay's live address against the file.
    #[arg(long = "unsigned-topology", conflicts_with = "topology")]
    pub unsigned_topology: Option<PathBuf>,
    /// Optional signed topology whose epoch becomes the grace epoch during cutover.
    #[arg(long = "grace-topology")]
    pub grace_topology: Option<PathBuf>,
    /// Optional unsigned topology whose epoch becomes the grace epoch during cutover.
    #[arg(long = "grace-unsigned-topology", conflicts_with = "grace_topology")]
    pub grace_unsigned_topology: Option<PathBuf>,
    /// Grace epoch identifier accepted alongside the primary epoch.
    #[arg(long = "grace-epoch-id")]
    pub grace_epoch_id: Option<u64>,
    /// 64-char hex seed for the grace epoch.
    #[arg(long = "grace-epoch-seed")]
    pub grace_epoch_seed: Option<String>,
    /// Unix timestamp after which the grace epoch is rejected. Omit for no expiry.
    #[arg(long = "grace-until")]
    pub grace_until: Option<u64>,
    /// Optional pinned trusted directory-authority pubkey hex when `--topology` is used (repeatable).
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required authority signature quorum when `--trust-authority` is set.
    #[arg(long)]
    pub min_threshold: Option<usize>,
    /// Optional 64-char hex RelayId (generated randomly if omitted).
    #[arg(long)]
    pub relay_id: Option<String>,
    /// Explicit override allowing `--relay-id` to overwrite an existing `<storage-dir>/blind_relay_id`.
    #[arg(long)]
    pub force_relay_id: bool,
    /// Active epoch identifier (auto-loaded from `--topology` when provided).
    #[arg(long)]
    pub epoch_id: Option<u64>,
    /// 64-char hex epoch seed (auto-loaded from `--topology`, or defaults to all-0x11 for quick local tests).
    #[arg(long)]
    pub epoch_seed: Option<String>,
    /// Baseline channel/wake PoW difficulty in leading zero bits.
    #[arg(long)]
    pub pow_base_bits: Option<u8>,
    /// Stateless PoW bucket duration in seconds (synchronized from `--topology` when provided).
    #[arg(skip)]
    pub pow_bucket_secs: Option<u64>,
    /// Logical initial timestamp in seconds for PoW bucketing (synchronized from `--topology` when provided).
    #[arg(skip)]
    pub initial_time_secs: Option<u64>,
    /// Maximum concurrent RAM-only blind splicing channels.
    #[arg(long)]
    pub max_channels: Option<usize>,
    /// Physical Nym Sphinx SURBs minted per logical frame.
    #[arg(long)]
    pub surbs_per_frame: Option<u16>,
    /// Nym gateway base58 identity. Empty means automatic gateway selection.
    #[arg(long)]
    pub gateway: Option<String>,
    /// Explicit override allowing a persistent relay to migrate to a different Nym gateway
    /// (changes the `@<gateway>` suffix of the relay's public Nym address).
    #[arg(long)]
    pub rotate_gateway: bool,
    /// Nym identity mode: `ephemeral` (default) or `persistent`.
    #[arg(long)]
    pub identity: Option<String>,
    /// Directory for persistent Nym keys and gateway registration.
    #[arg(long = "storage-dir")]
    pub storage_dir: Option<PathBuf>,
}

/// JSON settings accepted by `blind_relay --from-config`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayFileConfig {
    /// `nym-default` or `nym-development`.
    #[serde(default, alias = "nym_mode")]
    mode: Option<String>,
    /// Base58 identity key of the Nym node that this relay belongs to.
    #[serde(default)]
    nym_node: Option<String>,
    /// Optional path to M-of-N signed `topology.json`.
    #[serde(default)]
    topology: Option<String>,
    /// Optional path to an unsigned epoch topology JSON snapshot.
    #[serde(default)]
    unsigned_topology: Option<String>,
    #[serde(default)]
    grace_topology: Option<String>,
    #[serde(default)]
    grace_unsigned_topology: Option<String>,
    #[serde(default)]
    grace_epoch_id: Option<u64>,
    #[serde(default)]
    grace_epoch_seed: Option<String>,
    #[serde(default)]
    grace_until: Option<u64>,
    /// Optional pinned authority pubkey hex strings when `topology` is set.
    #[serde(default)]
    trust_authorities: Vec<String>,
    #[serde(default)]
    min_threshold: Option<usize>,
    /// Base58 gateway identity. Empty or omitted means automatic selection.
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    rotate_gateway: Option<bool>,
    #[serde(default)]
    relay_id: Option<String>,
    #[serde(default)]
    force_relay_id: Option<bool>,
    #[serde(default)]
    epoch_id: Option<u64>,
    #[serde(default)]
    epoch_seed: Option<String>,
    #[serde(default)]
    pow_base_bits: Option<u8>,
    #[serde(default)]
    max_channels: Option<usize>,
    #[serde(default)]
    surbs_per_frame: Option<u16>,
    /// `ephemeral` or `persistent`.
    #[serde(default)]
    identity: Option<String>,
    /// Directory used when `identity` is `persistent`.
    #[serde(default)]
    storage_dir: Option<String>,
}

fn default_manifest_version() -> u16 {
    TOPOLOGY_MANIFEST_VERSION
}

fn default_manifest_pow_bucket_secs() -> u64 {
    60
}

fn default_manifest_pow_bits() -> u8 {
    8
}

#[derive(Debug, Deserialize)]
struct RawRelayManifestEntry {
    relay_id: String,
    address: String,
}

#[derive(Debug, Deserialize)]
struct RawAuthoritySigEntry {
    authority_pubkey: String,
    signature: String,
}

fn default_unsigned_pow_bucket_secs() -> u64 {
    60
}

fn default_unsigned_pow_bits() -> u8 {
    8
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnsignedTopology {
    epoch_id: u64,
    epoch_seed: String,
    #[serde(default)]
    initial_time_secs: u64,
    #[serde(default = "default_unsigned_pow_bucket_secs")]
    pow_bucket_secs: u64,
    #[serde(default = "default_unsigned_pow_bits")]
    default_pow_bits: u8,
    relays: Vec<RawRelayManifestEntry>,
}

#[derive(Debug, Deserialize)]
struct RawTopologyManifest {
    #[serde(default = "default_manifest_version")]
    version: u16,
    epoch_id: u64,
    epoch_seed: String,
    #[serde(default)]
    initial_time_secs: u64,
    #[serde(default = "default_manifest_pow_bucket_secs")]
    pow_bucket_secs: u64,
    #[serde(default = "default_manifest_pow_bits")]
    default_pow_bits: u8,
    threshold_m: usize,
    authority_pubkeys: Vec<String>,
    relays: Vec<RawRelayManifestEntry>,
    signatures: Vec<RawAuthoritySigEntry>,
}

/// Verified epoch parameters and canonical relay table extracted from a signed topology manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelayTopology {
    pub epoch_id: u64,
    pub epoch_seed: EpochSeed,
    pub initial_time_secs: u64,
    pub pow_bucket_secs: u64,
    pub default_pow_bits: u8,
    pub relays: HashMap<RelayId, String>,
}

/// Parse and strictly M-of-N verify a `SignedTopologyManifest` JSON file for relay startup.
pub fn load_and_verify_relay_topology(
    path: &Path,
    trust_authorities_hex: &[String],
    min_threshold: Option<usize>,
) -> Result<VerifiedRelayTopology, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed reading topology manifest {}: {e}", path.display()))?;
    let raw: RawTopologyManifest = serde_json::from_str(&text)
        .map_err(|e| format!("failed parsing topology manifest {}: {e}", path.display()))?;

    let epoch_seed = EpochSeed::from_bytes(decode_32_hex(&raw.epoch_seed, "epoch_seed")?);

    let mut auth_set = HashSet::with_capacity(raw.authority_pubkeys.len());
    let mut sorted_authorities = Vec::with_capacity(raw.authority_pubkeys.len());
    for pk_hex in &raw.authority_pubkeys {
        let pk_bytes = decode_32_hex(pk_hex, "authority_pubkey")?;
        let pk = PeerId::from_bytes(pk_bytes)
            .map_err(|e| format!("invalid Ed25519 authority public key: {e}"))?;
        if !auth_set.insert(pk) {
            return Err(format!("duplicate authority public key {pk}"));
        }
        sorted_authorities.push(pk);
    }
    sorted_authorities.sort();

    let mut relay_map = HashMap::with_capacity(raw.relays.len());
    let mut sorted_relays: Vec<(RelayId, String)> = Vec::with_capacity(raw.relays.len());
    for entry in &raw.relays {
        let rid = RelayId::from_bytes(decode_32_hex(&entry.relay_id, "relay_id")?);
        if entry.address.trim().is_empty() {
            return Err(format!("empty address for relay {rid}"));
        }
        if relay_map.insert(rid, entry.address.clone()).is_some() {
            return Err(format!("duplicate relay_id {rid}"));
        }
        sorted_relays.push((rid, entry.address.clone()));
    }
    sorted_relays.sort_by_key(|a| a.0);

    let relay_refs: Vec<(RelayId, &str)> = sorted_relays
        .iter()
        .map(|(rid, addr)| (*rid, addr.as_str()))
        .collect();
    let canonical_payload = build_canonical_topology_signing_bytes(&CanonicalTopologyParams {
        version: raw.version,
        epoch_id: raw.epoch_id,
        epoch_seed,
        initial_time_secs: raw.initial_time_secs,
        pow_bucket_secs: raw.pow_bucket_secs,
        default_pow_bits: raw.default_pow_bits,
        threshold_m: raw.threshold_m,
        sorted_authorities: &sorted_authorities,
        sorted_relays: &relay_refs,
    })?;

    let mut parsed_sigs = Vec::with_capacity(raw.signatures.len());
    for sig_entry in &raw.signatures {
        let pk = PeerId::from_bytes(decode_32_hex(
            &sig_entry.authority_pubkey,
            "authority_pubkey",
        )?)
        .map_err(|e| format!("invalid signer authority public key: {e}"))?;
        let sig_vec = hex::decode(sig_entry.signature.trim())
            .map_err(|e| format!("invalid hex for signature: {e}"))?;
        let sig_arr: [u8; 64] = sig_vec
            .try_into()
            .map_err(|v: Vec<u8>| format!("signature must be 64 bytes, got {}", v.len()))?;
        parsed_sigs.push((pk, SignatureBytes::from_bytes(sig_arr)));
    }

    if trust_authorities_hex.is_empty() {
        let req = min_threshold
            .unwrap_or(raw.threshold_m)
            .max(raw.threshold_m);
        let _ = verify_topology_signatures(&canonical_payload, &parsed_sigs, &auth_set, req)?;
    } else {
        let mut trusted_set = HashSet::with_capacity(trust_authorities_hex.len());
        for hex_pk in trust_authorities_hex {
            let pk = PeerId::from_bytes(decode_32_hex(hex_pk, "trust_authority")?)
                .map_err(|e| format!("invalid --trust-authority public key: {e}"))?;
            trusted_set.insert(pk);
        }
        let req_min = min_threshold.unwrap_or(raw.threshold_m);
        if req_min == 0 || req_min > trusted_set.len() {
            return Err(format!(
                "invalid min_threshold={req_min} for {} trusted authorities",
                trusted_set.len()
            ));
        }
        if raw.threshold_m < req_min {
            return Err(format!(
                "manifest threshold_m={} is below pinned min_threshold={req_min}",
                raw.threshold_m
            ));
        }
        for declared in &auth_set {
            if !trusted_set.contains(declared) {
                return Err(format!("manifest declares untrusted authority {declared}"));
            }
        }
        let _ = verify_topology_signatures(
            &canonical_payload,
            &parsed_sigs,
            &trusted_set,
            raw.threshold_m.max(req_min),
        )?;
    }

    Ok(VerifiedRelayTopology {
        epoch_id: raw.epoch_id,
        epoch_seed,
        initial_time_secs: raw.initial_time_secs,
        pow_bucket_secs: raw.pow_bucket_secs,
        default_pow_bits: raw.default_pow_bits,
        relays: relay_map,
    })
}

/// Load an unsigned epoch topology JSON snapshot without M-of-N verification.
pub fn load_unsigned_relay_topology(path: &Path) -> Result<VerifiedRelayTopology, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed reading unsigned topology {}: {e}", path.display()))?;
    let raw: RawUnsignedTopology = serde_json::from_str(&text)
        .map_err(|e| format!("failed parsing unsigned topology {}: {e}", path.display()))?;
    if raw.pow_bucket_secs == 0 {
        return Err("unsigned topology pow_bucket_secs must be >= 1".to_string());
    }
    let epoch_seed = EpochSeed::from_bytes(decode_32_hex(&raw.epoch_seed, "epoch_seed")?);
    let mut relay_map = HashMap::with_capacity(raw.relays.len());
    for entry in &raw.relays {
        let rid = RelayId::from_bytes(decode_32_hex(&entry.relay_id, "relay_id")?);
        if entry.address.trim().is_empty() {
            return Err(format!("empty address for relay {rid}"));
        }
        if relay_map.insert(rid, entry.address.clone()).is_some() {
            return Err(format!("duplicate relay_id {rid}"));
        }
    }
    if relay_map.is_empty() {
        return Err("unsigned topology must contain at least one relay".to_string());
    }
    Ok(VerifiedRelayTopology {
        epoch_id: raw.epoch_id,
        epoch_seed,
        initial_time_secs: raw.initial_time_secs,
        pow_bucket_secs: raw.pow_bucket_secs,
        default_pow_bits: raw.default_pow_bits,
        relays: relay_map,
    })
}

fn apply_grace_epoch_args(args: &mut RelayArgs) -> Result<(), String> {
    let loaded = if let Some(path) = args.grace_topology.as_deref() {
        Some(load_and_verify_relay_topology(
            path,
            &args.trust_authorities,
            args.min_threshold,
        )?)
    } else if let Some(path) = args.grace_unsigned_topology.as_deref() {
        Some(load_unsigned_relay_topology(path)?)
    } else {
        None
    };

    if let Some(verified) = loaded {
        if let Some(exp_id) = args.grace_epoch_id {
            if exp_id != verified.epoch_id {
                return Err(format!(
                    "explicit grace_epoch_id={exp_id} conflicts with grace topology epoch_id={}",
                    verified.epoch_id
                ));
            }
        }
        if let Some(ref exp_seed_hex) = args.grace_epoch_seed {
            let exp_seed = EpochSeed::from_bytes(decode_32_hex(exp_seed_hex, "grace_epoch_seed")?);
            if exp_seed != verified.epoch_seed {
                return Err(
                    "explicit grace_epoch_seed conflicts with grace topology epoch_seed"
                        .to_string(),
                );
            }
        }
        args.grace_epoch_id = Some(verified.epoch_id);
        args.grace_epoch_seed = Some(hex::encode(verified.epoch_seed.as_bytes()));
    }

    match (args.grace_epoch_id, args.grace_epoch_seed.as_deref()) {
        (None, None) => Ok(()),
        (Some(grace_id), Some(_)) => {
            if args.epoch_id == Some(grace_id) {
                return Err("grace epoch_id must differ from the primary epoch_id".to_string());
            }
            Ok(())
        }
        _ => Err("grace epoch requires both --grace-epoch-id and --grace-epoch-seed".to_string()),
    }
}

/// Verify that a running relay's `(relay_id, actual_address)` does not contradict its entry
/// inside `verified_topology` (when `relay_id` is listed in the manifest).
pub fn verify_relay_address_matches_topology(
    verified_topology: &VerifiedRelayTopology,
    relay_id: RelayId,
    actual_address: &str,
) -> Result<(), String> {
    if let Some(expected) = verified_topology.relays.get(&relay_id) {
        if expected != actual_address {
            return Err(format!(
                "relay {relay_id} connected at Nym address '{actual_address}', which does not match signed topology address '{expected}'"
            ));
        }
    }
    Ok(())
}

fn blank_to_none(value: Option<String>) -> Option<String> {
    value.and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn load_relay_file_config(path: &Path) -> Result<RelayFileConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed reading relay config {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("invalid relay config {}: {e}", path.display()))
}

fn parse_identity(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ephemeral" => Ok("ephemeral"),
        "persistent" => Ok("persistent"),
        other => Err(format!(
            "invalid identity '{other}' (expected 'ephemeral' or 'persistent')"
        )),
    }
}

fn parse_config_mode(raw: &str) -> Result<NymMixnetMode, String> {
    match raw.trim() {
        "nym-default" => Ok(NymMixnetMode::NymDefault),
        "nym-development" => Ok(NymMixnetMode::NymDevelopment),
        other => Err(format!(
            "invalid config mode '{other}' (expected 'nym-default' or 'nym-development')"
        )),
    }
}

fn resolve_nym_mode(
    cli_flag: Option<NymMixnetMode>,
    env_val: Option<&str>,
) -> Result<NymMixnetMode, String> {
    if let Some(mode) = cli_flag {
        return Ok(mode);
    }
    if let Some(raw) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        return raw
            .parse::<NymMixnetMode>()
            .map_err(|e| format!("invalid NYM_MIXNET_MODE='{raw}': {e}"));
    }
    Ok(NymMixnetMode::NymDefault)
}

/// Merge `--from-config` with CLI flags. Explicit CLI values win. An empty gateway
/// in the file or on the command line leaves gateway selection to Nym.
///
/// `cli_mode` is `Some` only when `--nym-mode` was passed explicitly. A mode written
/// in the config file wins over `NYM_MIXNET_MODE`. An explicit `--nym-mode` still wins
/// over the file.
pub fn prepare_relay(
    mut args: RelayArgs,
    cli_mode: Option<NymMixnetMode>,
) -> Result<(RelayArgs, NymMixnetMode), String> {
    let file = match args.from_config.as_deref() {
        Some(path) => load_relay_file_config(path)?,
        None => RelayFileConfig::default(),
    };

    let file_mode = match blank_to_none(file.mode.clone()) {
        Some(raw) => Some(parse_config_mode(&raw)?),
        None => None,
    };
    let env_val = std::env::var("NYM_MIXNET_MODE").ok();
    let mode = if cli_mode.is_some() || file_mode.is_some() {
        resolve_nym_mode(cli_mode.or(file_mode), None)?
    } else {
        resolve_nym_mode(None, env_val.as_deref())?
    };

    args.topology = args
        .topology
        .clone()
        .or_else(|| blank_to_none(file.topology).map(PathBuf::from));
    args.unsigned_topology = args
        .unsigned_topology
        .clone()
        .or_else(|| blank_to_none(file.unsigned_topology).map(PathBuf::from));
    args.grace_topology = args
        .grace_topology
        .clone()
        .or_else(|| blank_to_none(file.grace_topology).map(PathBuf::from));
    args.grace_unsigned_topology = args
        .grace_unsigned_topology
        .clone()
        .or_else(|| blank_to_none(file.grace_unsigned_topology).map(PathBuf::from));
    args.grace_epoch_id = args.grace_epoch_id.or(file.grace_epoch_id);
    args.grace_epoch_seed =
        blank_to_none(args.grace_epoch_seed).or_else(|| blank_to_none(file.grace_epoch_seed));
    args.grace_until = args.grace_until.or(file.grace_until);
    if args.topology.is_some() && args.unsigned_topology.is_some() {
        return Err("pass only one of --topology or --unsigned-topology".to_string());
    }
    if args.grace_topology.is_some() && args.grace_unsigned_topology.is_some() {
        return Err("pass only one of --grace-topology or --grace-unsigned-topology".to_string());
    }
    if args.trust_authorities.is_empty() && !file.trust_authorities.is_empty() {
        args.trust_authorities = file.trust_authorities;
    }
    args.min_threshold = args.min_threshold.or(file.min_threshold);
    args.force_relay_id = args.force_relay_id || file.force_relay_id.unwrap_or(false);
    args.rotate_gateway = args.rotate_gateway || file.rotate_gateway.unwrap_or(false);

    args.relay_id = blank_to_none(args.relay_id).or_else(|| blank_to_none(file.relay_id));
    let explicit_epoch_id = args.epoch_id.or(file.epoch_id);
    let explicit_epoch_seed =
        blank_to_none(args.epoch_seed.take()).or_else(|| blank_to_none(file.epoch_seed));
    args.nym_node = blank_to_none(args.nym_node).or_else(|| blank_to_none(file.nym_node));
    if let Some(ref key) = args.nym_node {
        let by_hand = args.topology.is_some()
            || args.unsigned_topology.is_some()
            || args.grace_topology.is_some()
            || args.grace_unsigned_topology.is_some()
            || args.grace_epoch_id.is_some()
            || args.relay_id.is_some()
            || explicit_epoch_id.is_some()
            || explicit_epoch_seed.is_some();
        if by_hand {
            return Err(
                "nym_node takes the RelayId and the epoch from the Nyx chain, so leave out relay_id, epoch and topology"
                    .to_string(),
            );
        }
        args.relay_id = Some(relay_id_of_nym_node(key)?.to_string());
        args.epoch_rules().validate().map_err(|e| e.to_string())?;
    }
    let explicit_pow_bits = args.pow_base_bits.or(file.pow_base_bits);
    args.gateway = blank_to_none(args.gateway).or_else(|| blank_to_none(file.gateway));
    args.max_channels = Some(args.max_channels.or(file.max_channels).unwrap_or(4096));
    args.surbs_per_frame = Some(args.surbs_per_frame.or(file.surbs_per_frame).unwrap_or(1));

    if let Some(ref topo_path) = args.topology {
        let verified =
            load_and_verify_relay_topology(topo_path, &args.trust_authorities, args.min_threshold)?;
        if let Some(exp_id) = explicit_epoch_id {
            if exp_id != verified.epoch_id {
                return Err(format!(
                    "explicit epoch_id={exp_id} conflicts with signed topology epoch_id={}",
                    verified.epoch_id
                ));
            }
        }
        if let Some(ref exp_seed_hex) = explicit_epoch_seed {
            let exp_seed = EpochSeed::from_bytes(decode_32_hex(exp_seed_hex, "epoch_seed")?);
            if exp_seed != verified.epoch_seed {
                return Err(
                    "explicit epoch_seed conflicts with signed topology epoch_seed".to_string(),
                );
            }
        }
        args.epoch_id = Some(verified.epoch_id);
        args.epoch_seed = Some(hex::encode(verified.epoch_seed.as_bytes()));
        args.pow_base_bits = Some(explicit_pow_bits.unwrap_or(verified.default_pow_bits));
        args.pow_bucket_secs = Some(verified.pow_bucket_secs);
        args.initial_time_secs = Some(verified.initial_time_secs);
    } else if let Some(ref topo_path) = args.unsigned_topology {
        let verified = load_unsigned_relay_topology(topo_path)?;
        if let Some(exp_id) = explicit_epoch_id {
            if exp_id != verified.epoch_id {
                return Err(format!(
                    "explicit epoch_id={exp_id} conflicts with unsigned topology epoch_id={}",
                    verified.epoch_id
                ));
            }
        }
        if let Some(ref exp_seed_hex) = explicit_epoch_seed {
            let exp_seed = EpochSeed::from_bytes(decode_32_hex(exp_seed_hex, "epoch_seed")?);
            if exp_seed != verified.epoch_seed {
                return Err(
                    "explicit epoch_seed conflicts with unsigned topology epoch_seed".to_string(),
                );
            }
        }
        args.epoch_id = Some(verified.epoch_id);
        args.epoch_seed = Some(hex::encode(verified.epoch_seed.as_bytes()));
        args.pow_base_bits = Some(explicit_pow_bits.unwrap_or(verified.default_pow_bits));
        args.pow_bucket_secs = Some(verified.pow_bucket_secs);
        args.initial_time_secs = Some(verified.initial_time_secs);
    } else {
        args.epoch_id = Some(explicit_epoch_id.unwrap_or(1));
        args.epoch_seed = explicit_epoch_seed;
        args.pow_base_bits = Some(explicit_pow_bits.unwrap_or(8));
        args.pow_bucket_secs = Some(60);
        args.initial_time_secs = Some(0);
    }

    apply_grace_epoch_args(&mut args)?;

    let identity = match blank_to_none(args.identity).or_else(|| blank_to_none(file.identity)) {
        Some(raw) => parse_identity(&raw)?,
        // The address stands in the description of the node, so it has to stay the same.
        None if args.nym_node.is_some() => "persistent",
        None => "ephemeral",
    };
    let storage_dir = args
        .storage_dir
        .clone()
        .or_else(|| blank_to_none(file.storage_dir).map(PathBuf::from));
    match identity {
        "persistent" => {
            let dir = storage_dir.unwrap_or_else(|| PathBuf::from("blind_relay_data"));
            // Perform read-only conflict validation before Nym startup if storage_dir already exists.
            if let Some(ref req_hex) = args.relay_id {
                let req_id = RelayId::from_bytes(decode_32_hex(req_hex, "relay_id")?);
                if let Some(stored_id) = read_stored_relay_id(&dir)? {
                    if stored_id != req_id && !args.force_relay_id {
                        return Err(format!(
                            "persistent relay storage {} already holds RelayId {stored_id}; refusing to overwrite with {req_id} (pass --force-relay-id to override)",
                            dir.display()
                        ));
                    }
                }
            }
            check_or_prepare_gateway_persistence(
                &dir,
                args.gateway.as_deref(),
                args.rotate_gateway,
                false,
            )?;
            args.identity = Some("persistent".to_string());
            args.storage_dir = Some(dir);
        }
        _ => {
            if storage_dir.is_some() {
                return Err(
                    "storage_dir requires identity 'persistent' (ephemeral relays keep keys in RAM)"
                        .to_string(),
                );
            }
            args.identity = Some("ephemeral".to_string());
            args.storage_dir = None;
        }
    }
    Ok((args, mode))
}

impl RelayArgs {
    fn epoch_rules(&self) -> EpochRules {
        EpochRules {
            nyx_rpc_urls: self.nyx_rpc.clone(),
            epoch_blocks: self.epoch_blocks,
            grace_blocks: self.grace_blocks,
        }
    }
}

/// The `RelayId` of a relay that belongs to a Nym node is the identity key of that node.
fn relay_id_of_nym_node(identity_key: &str) -> Result<RelayId, String> {
    bs58::decode(identity_key)
        .into_vec()
        .ok()
        .and_then(|key| <[u8; 32]>::try_from(key).ok())
        .map(RelayId::from_bytes)
        .ok_or_else(|| {
            format!("'{identity_key}' is not the identity key of a Nym node (32 bytes in base58)")
        })
}

/// Read the epoch before the start. Without it a relay is of no use, so this goes on until
/// the chain answers.
async fn first_epochs(rules: &EpochRules, http: &dyn DiscoveryHttp) -> ResolvedEpochPair {
    loop {
        match resolve_epochs(rules, http).await {
            Ok(epochs) => return epochs,
            Err(err) => {
                eprintln!("Cannot read the epoch from the Nyx chain, trying again: {err}");
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        }
    }
}

fn decode_32_hex(input: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(input.trim()).map_err(|e| format!("invalid hex for {field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("{field} must be 32 bytes (64 hex chars), got {}", v.len()))
}

/// Wait for either `SIGINT` (`Ctrl-C`) or Unix `SIGTERM` for graceful teardown.
pub async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Connect the relay, print `READY`, and run until a shutdown signal.
pub async fn cmd_relay(mut args: RelayArgs, nym_mode: NymMixnetMode) -> Result<(), String> {
    let rules = args.epoch_rules();
    let http = ReqwestDiscoveryHttp::new().map_err(|e| e.to_string())?;
    let chain = match args.nym_node {
        Some(_) => tokio::select! {
            epochs = first_epochs(&rules, &http) => Some(epochs),
            () = wait_shutdown_signal() => return Ok(()),
        },
        None => None,
    };
    if let Some(ref chain) = chain {
        let now = RelayEpochs::from_chain(chain, &rules);
        args.epoch_id = Some(now.epoch_id);
        args.epoch_seed = Some(hex::encode(now.epoch_seed.as_bytes()));
        args.grace_epoch_id = now.grace.map(|grace| grace.epoch_id);
        args.grace_epoch_seed = now
            .grace
            .map(|grace| hex::encode(grace.epoch_seed.as_bytes()));
        args.grace_until = now.grace.and_then(|grace| grace.expires_at_unix_secs);
    }
    let verified_topo = if let Some(path) = args.topology.as_deref() {
        Some(load_and_verify_relay_topology(
            path,
            &args.trust_authorities,
            args.min_threshold,
        )?)
    } else if let Some(path) = args.unsigned_topology.as_deref() {
        Some(load_unsigned_relay_topology(path)?)
    } else {
        None
    };
    let grace_address_topo = if let Some(path) = args.grace_topology.as_deref() {
        Some(load_and_verify_relay_topology(
            path,
            &args.trust_authorities,
            args.min_threshold,
        )?)
    } else if let Some(path) = args.grace_unsigned_topology.as_deref() {
        Some(load_unsigned_relay_topology(path)?)
    } else {
        None
    };

    let persistent = args.identity.as_deref() == Some("persistent");
    let requested_relay_id = match args.relay_id {
        Some(ref hex_str) => Some(RelayId::from_bytes(decode_32_hex(hex_str, "relay_id")?)),
        None => None,
    };
    let relay_id = if persistent {
        let storage_dir = args
            .storage_dir
            .as_deref()
            .ok_or_else(|| "persistent relay requires storage_dir".to_string())?;
        resolve_persistent_relay_id(storage_dir, requested_relay_id, args.force_relay_id)?
    } else {
        requested_relay_id.unwrap_or_else(|| {
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            RelayId::from_bytes(b)
        })
    };
    let epoch_seed = match args.epoch_seed {
        Some(ref hex_str) => EpochSeed::from_bytes(decode_32_hex(hex_str, "epoch_seed")?),
        None => EpochSeed::from_bytes([0x11u8; 32]),
    };

    let identity = if persistent {
        "persistent"
    } else {
        "ephemeral"
    };
    eprintln!(
        "Connecting Blind Relay {relay_id} to live Nym mixnet (mode={nym_mode}, identity={identity})..."
    );
    let mut relay_builder = BlindRelayNode::builder()
        .relay_id(relay_id)
        .epoch_id(args.epoch_id.unwrap_or(1))
        .epoch_seed(epoch_seed)
        .pow_base_bits(args.pow_base_bits.unwrap_or(8))
        .pow_bucket_secs(args.pow_bucket_secs.unwrap_or(60))
        .initial_time_secs(args.initial_time_secs.unwrap_or(0))
        .max_channels(args.max_channels.unwrap_or(4096));
    if let (Some(grace_id), Some(grace_seed_hex)) =
        (args.grace_epoch_id, args.grace_epoch_seed.as_deref())
    {
        let grace_seed = EpochSeed::from_bytes(decode_32_hex(grace_seed_hex, "grace_epoch_seed")?);
        relay_builder = relay_builder.grace_epoch(grace_id, grace_seed, args.grace_until);
    }
    let relay_node = relay_builder
        .nym_mode(nym_mode)
        .surbs_per_frame(args.surbs_per_frame.unwrap_or(1))
        .preferred_gateway(args.gateway)
        .storage_dir(args.storage_dir.clone())
        .force_relay_id(args.force_relay_id)
        .rotate_gateway(args.rotate_gateway)
        .build_and_start()
        .await
        .map_err(|e| format!("failed spawning live Nym blind relay endpoint: {e}"))?;

    let addr = relay_node.public_nym_address();
    if let Some(ref topo) = verified_topo {
        if let Err(err) = verify_relay_address_matches_topology(topo, relay_node.relay_id(), &addr)
        {
            let _ = relay_node.shutdown().await;
            return Err(err);
        }
    }
    if let Some(ref topo) = grace_address_topo {
        if let Err(err) = verify_relay_address_matches_topology(topo, relay_node.relay_id(), &addr)
        {
            let _ = relay_node.shutdown().await;
            return Err(err);
        }
    }
    println!("Blind Relay started on live Nym mixnet (strictly blind):");
    println!("  NymMode    : {}", relay_node.nym_mode());
    println!("  Identity   : {identity}");
    if let Some(dir) = args.storage_dir.as_ref() {
        println!("  StorageDir : {}", dir.display());
    }
    println!("  RelayId    : {}", relay_node.relay_id());
    println!("  Address    : {addr}");
    println!("  Epoch      : {}", relay_node.epoch_id());
    println!(
        "  EpochSeed  : {}",
        hex::encode(relay_node.epoch_seed().as_bytes())
    );
    println!("  Topology   : --relay {}={addr}", relay_node.relay_id());
    if chain.is_some() {
        println!(
            "  Announce   : nym-blind:{}={addr}",
            relay_node.epoch_id() + 1
        );
    }
    println!("READY");
    let _ = std::io::stdout().flush();

    let follow = async {
        match chain {
            Some(chain) => {
                follow_epochs(&rules, &http, chain, |epochs| {
                    relay_node.set_epochs(RelayEpochs::from_chain(epochs, &rules));
                    println!("Epoch {} has begun", epochs.primary.epoch_id);
                    let _ = std::io::stdout().flush();
                })
                .await;
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = follow => {}
        () = wait_shutdown_signal() => {}
    }
    info!("Shutdown signal received; shutting down blind relay");
    let stats = relay_node.shutdown().await;
    println!("Blind Relay stopped cleanly:");
    println!(
        "  channels_opened={} channels_closed={} cells_forwarded={} intros_delivered={} wake_stored={}",
        stats.channels_opened,
        stats.channels_closed,
        stats.cells_forwarded,
        stats.intros_delivered,
        stats.wake_store.accepted
    );
    let _ = std::io::stdout().flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_config(name: &str, body: &str) -> PathBuf {
        let path = std::env::temp_dir().join(name);
        assert!(fs::write(&path, body).is_ok(), "write temp relay config");
        path
    }

    fn empty_args(from_config: Option<PathBuf>) -> RelayArgs {
        RelayArgs {
            from_config,
            ..RelayArgs::default()
        }
    }

    #[test]
    fn from_config_reads_mode_and_treats_empty_gateway_as_automatic() {
        let path = write_config(
            "blind_relay_empty_gateway.json",
            r#"{
                "mode": "nym-development",
                "gateway": "",
                "epoch_id": 7,
                "pow_base_bits": 9,
                "max_channels": 32,
                "surbs_per_frame": 1
            }"#,
        );
        let loaded = prepare_relay(empty_args(Some(path)), None);
        assert!(loaded.is_ok(), "config should load");
        let (resolved, mode) = match loaded {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(mode, NymMixnetMode::NymDevelopment);
        assert_eq!(resolved.gateway, None);
        assert_eq!(resolved.epoch_id, Some(7));
        assert_eq!(resolved.pow_base_bits, Some(9));
        assert_eq!(resolved.max_channels, Some(32));
        assert_eq!(resolved.identity.as_deref(), Some("ephemeral"));
        assert_eq!(resolved.storage_dir, None);
    }

    #[test]
    fn a_nym_node_gives_the_relay_id_and_a_lasting_address() {
        let key = bs58::encode([7u8; 32]).into_string();
        let args = |json: &str, name: &str| {
            let path = write_config(name, json);
            RelayArgs {
                nyx_rpc: vec![DEFAULT_NYX_RPC_URL.to_string()],
                epoch_blocks: DEFAULT_EPOCH_BLOCKS,
                storage_dir: None,
                ..empty_args(Some(path))
            }
        };
        let good = args(
            &format!(r#"{{"nym_node": "{key}"}}"#),
            "blind_relay_nym_node.json",
        );
        let resolved = match prepare_relay(good, None) {
            Ok((resolved, _)) => resolved,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(resolved.relay_id, Some("07".repeat(32)));
        assert_eq!(resolved.identity.as_deref(), Some("persistent"));

        let both = format!(r#"{{"nym_node": "{key}", "epoch_id": 3}}"#);
        assert!(prepare_relay(args(&both, "blind_relay_nym_node_epoch.json"), None).is_err());
        let wrong = r#"{"nym_node": "not-a-key"}"#;
        assert!(prepare_relay(args(wrong, "blind_relay_nym_node_bad.json"), None).is_err());
    }

    #[test]
    fn cli_gateway_overrides_config_gateway() {
        let path = write_config(
            "blind_relay_gateway_override.json",
            r#"{ "mode": "nym-default", "gateway": "ConfigGateway111111111111111111111111111111" }"#,
        );
        let mut args = empty_args(Some(path));
        args.gateway = Some("CliGateway111111111111111111111111111111111".to_string());
        let loaded = prepare_relay(args, None);
        assert!(loaded.is_ok(), "config should load");
        let (resolved, mode) = match loaded {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(mode, NymMixnetMode::NymDefault);
        assert_eq!(
            resolved.gateway.as_deref(),
            Some("CliGateway111111111111111111111111111111111")
        );
    }

    #[test]
    fn persistent_config_defaults_storage_dir() {
        let path = write_config(
            "blind_relay_persistent.json",
            r#"{ "mode": "nym-default", "identity": "persistent", "storage_dir": "" }"#,
        );
        let loaded = prepare_relay(empty_args(Some(path)), None);
        assert!(loaded.is_ok(), "persistent config should load");
        let (resolved, _) = match loaded {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(resolved.identity.as_deref(), Some("persistent"));
        assert_eq!(
            resolved.storage_dir.as_deref(),
            Some(Path::new("blind_relay_data"))
        );
    }

    #[test]
    fn persistent_relay_id_preserves_across_restarts_and_rejects_accidental_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "blind-relay-id-persist-test-{}",
            rand::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);

        // First boot without --relay-id generates and stores a fixed RelayId.
        let first = match resolve_persistent_relay_id(&dir, None, false) {
            Ok(id) => id,
            Err(e) => panic!("first resolve failed: {e}"),
        };
        // Second boot without --relay-id reloads the exact same RelayId.
        let second = match resolve_persistent_relay_id(&dir, None, false) {
            Ok(id) => id,
            Err(e) => panic!("second resolve failed: {e}"),
        };
        assert_eq!(first, second);

        // Passing the matching --relay-id succeeds idempotently.
        let same = match resolve_persistent_relay_id(&dir, Some(first), false) {
            Ok(id) => id,
            Err(e) => panic!("matching relay_id failed: {e}"),
        };
        assert_eq!(same, first);

        // Passing a conflicting --relay-id MUST fail without --force-relay-id (both in node & CLI prepare_relay).
        let other = RelayId::from_bytes([0xEEu8; 32]);
        assert!(resolve_persistent_relay_id(&dir, Some(other), false).is_err());
        let mut cli_conflict = empty_args(None);
        cli_conflict.identity = Some("persistent".to_string());
        cli_conflict.storage_dir = Some(dir.clone());
        cli_conflict.relay_id = Some(other.to_string());
        assert!(prepare_relay(cli_conflict, None).is_err());

        // Passing --force-relay-id explicitly rotates the stored RelayId.
        let forced = match resolve_persistent_relay_id(&dir, Some(other), true) {
            Ok(id) => id,
            Err(e) => panic!("forced overwrite failed: {e}"),
        };
        assert_eq!(forced, other);
        assert_eq!(read_stored_relay_id(&dir), Ok(Some(other)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_topology_flag_synchronizes_epoch_params_and_detects_address_mismatch() {
        use core_crypto::IdentityKeypair;

        let dir = std::env::temp_dir().join(format!(
            "blind-relay-topo-sync-test-{}",
            rand::random::<u64>()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let topo_path = dir.join("signed_topo.json");

        let auth1 = IdentityKeypair::generate(&mut OsRng);
        let auth2 = IdentityKeypair::generate(&mut OsRng);
        let mut auths = vec![auth1.peer_id(), auth2.peer_id()];
        auths.sort();

        let rid1 = RelayId::from_bytes([0x11u8; 32]);
        let rid2 = RelayId::from_bytes([0x22u8; 32]);
        let addr1 = "Relay1Client.EncKey@Gateway1";
        let addr2 = "Relay2Client.EncKey@Gateway2";
        let epoch_id = 9u64;
        let epoch_seed = EpochSeed::from_bytes([0x7Au8; 32]);

        let sorted_relays = vec![(rid1, addr1), (rid2, addr2)];
        let payload = match build_canonical_topology_signing_bytes(&CanonicalTopologyParams {
            version: TOPOLOGY_MANIFEST_VERSION,
            epoch_id,
            epoch_seed,
            initial_time_secs: 1_700_123_456,
            pow_bucket_secs: 90,
            default_pow_bits: 12,
            threshold_m: 2,
            sorted_authorities: &auths,
            sorted_relays: &sorted_relays,
        }) {
            Ok(p) => p,
            Err(e) => panic!("canonical bytes: {e}"),
        };
        let sig1 = auth1.sign(&payload);
        let sig2 = auth2.sign(&payload);

        let manifest_json = serde_json::json!({
            "version": 1,
            "epoch_id": epoch_id,
            "epoch_seed": hex::encode(epoch_seed.as_bytes()),
            "initial_time_secs": 1_700_123_456u64,
            "pow_bucket_secs": 90u64,
            "default_pow_bits": 12u8,
            "threshold_m": 2,
            "authority_pubkeys": [
                hex::encode(auths[0].as_bytes()),
                hex::encode(auths[1].as_bytes()),
            ],
            "relays": [
                { "relay_id": rid1.to_string(), "address": addr1 },
                { "relay_id": rid2.to_string(), "address": addr2 },
            ],
            "signatures": [
                { "authority_pubkey": hex::encode(auth1.peer_id().as_bytes()), "signature": hex::encode(sig1.as_bytes()) },
                { "authority_pubkey": hex::encode(auth2.peer_id().as_bytes()), "signature": hex::encode(sig2.as_bytes()) },
            ]
        });
        assert!(fs::write(&topo_path, manifest_json.to_string()).is_ok());

        let mut args = empty_args(None);
        args.topology = Some(topo_path.clone());
        args.trust_authorities = vec![auth1.peer_id().to_string(), auth2.peer_id().to_string()];
        args.min_threshold = Some(2);

        let (resolved, _) = match prepare_relay(args, None) {
            Ok(v) => v,
            Err(e) => panic!("prepare_relay with --topology failed: {e}"),
        };
        assert_eq!(resolved.epoch_id, Some(9));
        assert_eq!(
            resolved.epoch_seed.as_deref(),
            Some(hex::encode(epoch_seed.as_bytes()).as_str())
        );
        assert_eq!(resolved.pow_base_bits, Some(12));
        assert_eq!(resolved.pow_bucket_secs, Some(90));
        assert_eq!(resolved.initial_time_secs, Some(1_700_123_456));

        // Conflicting explicit --epoch-id must fail fast.
        let mut bad_epoch = empty_args(None);
        bad_epoch.topology = Some(topo_path.clone());
        bad_epoch.epoch_id = Some(99);
        assert!(prepare_relay(bad_epoch, None).is_err());

        // Address verification succeeds on matching address and rejects mismatched Nym address.
        let verified = match load_and_verify_relay_topology(&topo_path, &[], None) {
            Ok(v) => v,
            Err(e) => panic!("verify topology: {e}"),
        };
        assert!(verify_relay_address_matches_topology(&verified, rid1, addr1).is_ok());
        assert!(
            verify_relay_address_matches_topology(&verified, rid1, "WrongClient.Key@OtherGw")
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsigned_topology_flag_loads_epoch_params_without_signatures() {
        let dir = std::env::temp_dir().join(format!(
            "blind-relay-unsigned-topo-test-{}",
            rand::random::<u64>()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let topo_path = dir.join("unsigned_topo.json");
        let rid = RelayId::from_bytes([0x11u8; 32]);
        let seed = EpochSeed::from_bytes([0x7Au8; 32]);
        let json = serde_json::json!({
            "epoch_id": 4,
            "epoch_seed": hex::encode(seed.as_bytes()),
            "relays": [
                { "relay_id": rid.to_string(), "address": "Relay1Client.EncKey@Gateway1" }
            ]
        });
        assert!(fs::write(&topo_path, json.to_string()).is_ok());

        let mut args = empty_args(None);
        args.unsigned_topology = Some(topo_path.clone());
        let (resolved, _) = match prepare_relay(args, None) {
            Ok(v) => v,
            Err(e) => panic!("prepare_relay with --unsigned-topology failed: {e}"),
        };
        assert_eq!(resolved.epoch_id, Some(4));
        assert_eq!(
            resolved.epoch_seed.as_deref(),
            Some(hex::encode(seed.as_bytes()).as_str())
        );
        assert_eq!(resolved.pow_bucket_secs, Some(60));
        assert_eq!(resolved.pow_base_bits, Some(8));
        assert_eq!(resolved.initial_time_secs, Some(0));

        let verified = match load_unsigned_relay_topology(&topo_path) {
            Ok(v) => v,
            Err(e) => panic!("unsigned load: {e}"),
        };
        assert!(verify_relay_address_matches_topology(
            &verified,
            rid,
            "Relay1Client.EncKey@Gateway1"
        )
        .is_ok());
        assert!(
            verify_relay_address_matches_topology(&verified, rid, "WrongClient.Key@OtherGw")
                .is_err()
        );

        let mut both = empty_args(None);
        both.topology = Some(topo_path.clone());
        both.unsigned_topology = Some(topo_path);
        assert!(prepare_relay(both, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grace_epoch_flags_reject_identical_primary_epoch_id() {
        let mut args = empty_args(None);
        args.epoch_id = Some(2);
        args.grace_epoch_id = Some(2);
        args.grace_epoch_seed = Some(hex::encode([0x11u8; 32]));
        assert!(prepare_relay(args, None).is_err());
    }
}
