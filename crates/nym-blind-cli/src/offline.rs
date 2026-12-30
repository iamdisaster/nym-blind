//! Offline `pubkey`, `keygen`, `sign-topology`, `merge-topology`, and `verify-topology` tools.

use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;

use clap::Args;
use nym_blind_sdk::{
    load_manifest, merge_manifest_files, relay_descriptor, save_manifest, verify_manifest,
    EpochSeed, EpochTopology, IdentityKeypair, PeerId, RelayId, SignedTopologyManifest,
};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::keyfile::{load_identity, parse_peer_id_hex, write_keyfile, KeyFile};

#[derive(Debug, Args)]
pub struct PubkeyArgs {
    /// Path to an Ed25519 identity or authority keyfile JSON.
    #[arg(long, short)]
    pub key: PathBuf,
}

#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Optional human-readable label recorded in the JSON keyfile.
    #[arg(long)]
    pub label: Option<String>,
    /// Output path for the generated JSON keyfile (prints JSON to stdout if omitted).
    #[arg(long, short)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SignTopologyArgs {
    /// Existing unsigned or partially signed manifest JSON to append signatures to.
    #[arg(long)]
    pub in_manifest: Option<PathBuf>,
    /// Monotonic epoch identifier (required when creating a new manifest).
    #[arg(long, default_value_t = 1)]
    pub epoch_id: u64,
    /// 64-char hex 32-byte epoch seed (generated randomly if omitted when creating a new manifest).
    #[arg(long)]
    pub epoch_seed: Option<String>,
    /// Logical initial timestamp (seconds) for PoW bucketing.
    #[arg(long, default_value_t = 0)]
    pub initial_time_secs: u64,
    /// PoW challenge bucket duration in seconds.
    #[arg(long, default_value_t = 60)]
    pub pow_bucket_secs: u64,
    /// Baseline PoW difficulty in leading zero bits.
    #[arg(long, default_value_t = 8)]
    pub default_pow_bits: u8,
    /// Required signature quorum M (1 <= M <= N).
    #[arg(long, default_value_t = 1)]
    pub threshold_m: usize,
    /// Relay descriptors in `<64-hex-relay-id>=<nym-address>` format (repeatable).
    #[arg(long = "relay")]
    pub relays: Vec<String>,
    /// Authorized Ed25519 directory authority public keys in 64-char hex (repeatable).
    #[arg(long = "authority-pubkey")]
    pub authority_pubkeys: Vec<String>,
    /// Path(s) to authority keyfiles used to sign the manifest (repeatable; omit to create an unsigned draft).
    #[arg(long = "signer-key")]
    pub signer_keys: Vec<PathBuf>,
    /// Output path for the signed topology JSON (prints JSON to stdout if omitted).
    #[arg(long, short)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct MergeTopologyArgs {
    /// Partial or signed manifest JSON files sharing the same canonical topology body (repeatable).
    #[arg(long = "in", visible_alias = "in-manifest", required = true)]
    pub inputs: Vec<PathBuf>,
    /// Optional pinned trusted authority pubkey hex (repeatable).
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required quorum when `--trust-authority` is set (defaults to manifest `threshold_m`).
    #[arg(long)]
    pub min_threshold: Option<usize>,
    /// Allow outputting a merged partial manifest that has not yet reached `threshold_m`.
    #[arg(long)]
    pub allow_partial: bool,
    /// Output path for the merged topology JSON (prints JSON to stdout if omitted).
    #[arg(long, short)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct VerifyTopologyArgs {
    /// Path to the topology manifest JSON file to inspect and verify.
    #[arg(long, visible_alias = "topology")]
    pub manifest: PathBuf,
    /// Optional pinned trusted authority pubkey hex (repeatable).
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required quorum when `--trust-authority` is set (defaults to manifest `threshold_m`).
    #[arg(long)]
    pub min_threshold: Option<usize>,
    /// Succeed on valid unsigned or partially signed drafts (`0 <= valid_sigs < threshold_m`).
    #[arg(long)]
    pub allow_partial: bool,
}

pub fn cmd_pubkey(args: PubkeyArgs) -> Result<(), String> {
    let kp = load_identity(&args.key).map_err(|e| e.to_string())?;
    println!("{}", kp.peer_id());
    let _ = std::io::stdout().flush();
    Ok(())
}

pub fn cmd_keygen(args: KeygenArgs) -> Result<(), String> {
    let (kp, keyfile) = KeyFile::generate(args.label);
    if let Some(ref out_path) = args.out {
        write_keyfile(out_path, &keyfile).map_err(|e| e.to_string())?;
        println!("Generated Ed25519 identity keypair:");
        println!("  PeerId : {}", kp.peer_id());
        println!("  File   : {}", out_path.display());
    } else {
        let json = keyfile.to_json_pretty().map_err(|e| e.to_string())?;
        println!("{}", *json);
    }
    let _ = std::io::stdout().flush();
    Ok(())
}

pub fn cmd_sign_topology(args: SignTopologyArgs) -> Result<(), String> {
    let mut signer_keypairs = Vec::with_capacity(args.signer_keys.len());
    for path in &args.signer_keys {
        signer_keypairs.push(load_identity(path).map_err(|e| e.to_string())?);
    }

    let manifest = if let Some(ref in_path) = args.in_manifest {
        let mut m = load_manifest(in_path).map_err(|e| e.to_string())?;
        // Always validate body + pre-existing signatures even if no new signer_keys were passed.
        let _ = m
            .verify_existing_signatures()
            .map_err(|e| format!("input manifest validation failed: {e}"))?;
        for kp in &signer_keypairs {
            m.sign_with(kp)
                .map_err(|e| format!("failed signing manifest: {e}"))?;
        }
        m
    } else {
        if args.relays.is_empty() {
            return Err("provide at least one `--relay <relay_id_hex>=<nym-address>`".to_string());
        }

        let seed = match args.epoch_seed {
            Some(ref s) => EpochSeed::from_bytes(crate::cli_util::decode_32_hex(s, "epoch_seed")?),
            None => {
                let mut b = [0u8; 32];
                OsRng.fill_bytes(&mut b);
                EpochSeed::from_bytes(b)
            }
        };

        let mut descriptors = Vec::with_capacity(args.relays.len());
        for spec in &args.relays {
            let (id_str, addr_str) = spec.split_once('=').ok_or_else(|| {
                format!("invalid --relay '{spec}': expected `<64-hex-relay-id>=<nym-address>`")
            })?;
            let relay_id = RelayId::from_bytes(crate::cli_util::decode_32_hex(id_str, "relay_id")?);
            descriptors.push(relay_descriptor(relay_id, addr_str.trim()));
        }

        let topology = EpochTopology::new(args.epoch_id, seed, descriptors)
            .map_err(|e| format!("invalid topology: {e}"))?
            .with_pow_params(
                args.initial_time_secs,
                args.pow_bucket_secs,
                args.default_pow_bits,
            );

        let mut authority_pks: Vec<PeerId> = Vec::new();
        let mut seen = HashSet::new();
        for pk_hex in &args.authority_pubkeys {
            let pk = parse_peer_id_hex(pk_hex).map_err(|e| e.to_string())?;
            if seen.insert(pk) {
                authority_pks.push(pk);
            }
        }
        // Ergonomic backwards-compatible local default: when `--authority-pubkey` is omitted,
        // derive the authority set from `--signer-key`s (for 1-of-1 / N-of-N single-host runs).
        if authority_pks.is_empty() {
            for kp in &signer_keypairs {
                if seen.insert(kp.peer_id()) {
                    authority_pks.push(kp.peer_id());
                }
            }
        }
        if authority_pks.is_empty() {
            return Err(
                "provide `--authority-pubkey <hex>` and/or `--signer-key <file>`".to_string(),
            );
        }

        let signer_refs: Vec<&IdentityKeypair> = signer_keypairs.iter().collect();
        SignedTopologyManifest::create_and_sign(
            &topology,
            args.threshold_m,
            &authority_pks,
            &signer_refs,
        )
        .map_err(|e| format!("failed creating signed manifest: {e}"))?
    };

    let fingerprint = manifest
        .canonical_fingerprint_hex()
        .map_err(|e| format!("manifest validation failed: {e}"))?;
    let valid_sigs = manifest
        .verify_existing_signatures()
        .map_err(|e| format!("manifest signature validation failed: {e}"))?;

    if valid_sigs >= manifest.threshold_m {
        let verified = manifest
            .verify_and_into_topology()
            .map_err(|e| format!("manifest self-verification failed: {e}"))?;
        eprintln!(
            "Verified M-of-N manifest: epoch={} relays={} signatures={}/{} (quorum >= {} OK) fingerprint={fingerprint}",
            verified.epoch_id(),
            verified.len(),
            valid_sigs,
            manifest.authority_pubkeys.len(),
            manifest.threshold_m
        );
    } else {
        eprintln!(
            "Partial manifest created: signatures={}/{} (needs {} more for threshold_m={}) fingerprint={fingerprint}",
            valid_sigs,
            manifest.authority_pubkeys.len(),
            manifest.threshold_m - valid_sigs,
            manifest.threshold_m
        );
    }

    if let Some(ref out_path) = args.out {
        save_manifest(out_path, &manifest).map_err(|e| e.to_string())?;
        println!("Wrote signed topology manifest to {}", out_path.display());
    } else {
        let json = manifest
            .to_json_pretty()
            .map_err(|e| format!("failed encoding manifest JSON: {e}"))?;
        println!("{json}");
    }
    let _ = std::io::stdout().flush();
    Ok(())
}

fn parse_pinned_authorities(raw_hex: &[String]) -> Result<Vec<PeerId>, String> {
    let mut out = Vec::with_capacity(raw_hex.len());
    let mut seen = HashSet::with_capacity(raw_hex.len());
    for s in raw_hex {
        let pk = parse_peer_id_hex(s).map_err(|e| e.to_string())?;
        if seen.insert(pk) {
            out.push(pk);
        }
    }
    Ok(out)
}

fn check_partial_trust_root(
    manifest: &SignedTopologyManifest,
    pinned: &[PeerId],
    min_threshold: Option<usize>,
) -> Result<(), String> {
    if pinned.is_empty() {
        if let Some(req) = min_threshold {
            if manifest.threshold_m < req {
                return Err(format!(
                    "manifest threshold_m={} is below required min_threshold={req}",
                    manifest.threshold_m
                ));
            }
        }
        return Ok(());
    }

    let req = min_threshold.unwrap_or(manifest.threshold_m);
    if req == 0 || req > pinned.len() {
        return Err(format!(
            "invalid min_threshold={req} for {} trusted authorities",
            pinned.len()
        ));
    }
    if manifest.threshold_m < req {
        return Err(format!(
            "manifest threshold_m={} is below pinned min_threshold={req}",
            manifest.threshold_m
        ));
    }

    let pinned_set: HashSet<PeerId> = pinned.iter().copied().collect();
    for declared_hex in &manifest.authority_pubkeys {
        let pk = parse_peer_id_hex(declared_hex).map_err(|e| e.to_string())?;
        if !pinned_set.contains(&pk) {
            return Err(format!("manifest declares untrusted authority {pk}"));
        }
    }
    Ok(())
}

pub fn cmd_merge_topology(args: MergeTopologyArgs) -> Result<(), String> {
    let pinned = parse_pinned_authorities(&args.trust_authorities)?;
    let merged =
        merge_manifest_files(&args.inputs, !args.allow_partial).map_err(|e| e.to_string())?;

    let fingerprint = merged
        .canonical_fingerprint_hex()
        .map_err(|e| format!("merged manifest validation failed: {e}"))?;
    let valid_sigs = merged
        .verify_existing_signatures()
        .map_err(|e| format!("merged signature validation failed: {e}"))?;

    if args.allow_partial {
        check_partial_trust_root(&merged, &pinned, args.min_threshold)?;
    } else {
        if let Some(req) = args.min_threshold {
            if valid_sigs < req {
                return Err(format!(
                    "insufficient valid signatures: got {valid_sigs}, required {req}"
                ));
            }
        }
        let _ = verify_manifest(&merged, &pinned, args.min_threshold).map_err(|e| e.to_string())?;
    }

    eprintln!(
        "Merged M-of-N manifest: epoch={} relays={} signatures={}/{} (threshold_m={}) fingerprint={fingerprint}",
        merged.epoch_id,
        merged.relays.len(),
        valid_sigs,
        merged.authority_pubkeys.len(),
        merged.threshold_m
    );

    if let Some(ref out_path) = args.out {
        save_manifest(out_path, &merged).map_err(|e| e.to_string())?;
        println!("Wrote merged topology manifest to {}", out_path.display());
    } else {
        let json = merged
            .to_json_pretty()
            .map_err(|e| format!("failed encoding merged manifest JSON: {e}"))?;
        println!("{json}");
    }
    let _ = std::io::stdout().flush();
    Ok(())
}

pub fn cmd_verify_topology(args: VerifyTopologyArgs) -> Result<(), String> {
    let manifest = load_manifest(&args.manifest).map_err(|e| e.to_string())?;
    let pinned = parse_pinned_authorities(&args.trust_authorities)?;
    let fingerprint = manifest
        .canonical_fingerprint_hex()
        .map_err(|e| format!("manifest validation failed: {e}"))?;
    let valid_sigs = manifest
        .verify_existing_signatures()
        .map_err(|e| format!("manifest signature validation failed: {e}"))?;

    let status = if !args.allow_partial || valid_sigs >= manifest.threshold_m {
        if let Some(req) = args.min_threshold {
            if valid_sigs < req && !args.allow_partial {
                return Err(format!(
                    "insufficient valid signatures: got {valid_sigs}, required {req}"
                ));
            }
        }
        if args.allow_partial {
            check_partial_trust_root(&manifest, &pinned, args.min_threshold)?;
            if valid_sigs >= manifest.threshold_m {
                let _ = verify_manifest(&manifest, &pinned, args.min_threshold)
                    .map_err(|e| e.to_string())?;
                "VERIFIED (quorum met)"
            } else {
                "PARTIAL (valid draft, awaiting remaining signatures)"
            }
        } else {
            let _ = verify_manifest(&manifest, &pinned, args.min_threshold)
                .map_err(|e| e.to_string())?;
            "VERIFIED (quorum met)"
        }
    } else {
        check_partial_trust_root(&manifest, &pinned, args.min_threshold)?;
        "PARTIAL (valid draft, awaiting remaining signatures)"
    };

    let mut signed_pks = HashSet::with_capacity(manifest.signatures.len());
    for sig in &manifest.signatures {
        if let Ok(pk) = parse_peer_id_hex(&sig.authority_pubkey) {
            signed_pks.insert(pk);
        }
    }

    println!("Topology Manifest Inspection ({}):", args.manifest.display());
    println!("  Status         : {status}");
    println!("  Fingerprint    : {fingerprint}");
    println!("  Epoch          : {}", manifest.epoch_id);
    println!("  EpochSeed      : {}", manifest.epoch_seed);
    println!(
        "  PoW            : bucket={}s base_bits={} initial_time={}s",
        manifest.pow_bucket_secs, manifest.default_pow_bits, manifest.initial_time_secs
    );
    println!(
        "  Quorum         : {valid_sigs}/{} required ({} total authorities)",
        manifest.threshold_m,
        manifest.authority_pubkeys.len()
    );
    println!("  Authorities    :");
    for (idx, auth_hex) in manifest.authority_pubkeys.iter().enumerate() {
        let tag = match parse_peer_id_hex(auth_hex) {
            Ok(pk) if signed_pks.contains(&pk) => "SIGNED ",
            _ => "PENDING",
        };
        println!("    [{}] [{}] {}", idx + 1, tag, auth_hex);
    }
    println!("  Relays ({})    :", manifest.relays.len());
    for (idx, r) in manifest.relays.iter().enumerate() {
        println!("    [{}] {} = {}", idx + 1, r.relay_id, r.address);
    }
    let _ = std::io::stdout().flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_end_to_end_4_operator_parallel_ceremony_merge_verify_and_backwards_compat() {
        let dir = std::env::temp_dir().join(format!(
            "nym-blind-offline-ceremony-test-{}",
            rand::random::<u64>()
        ));
        assert!(std::fs::create_dir_all(&dir).is_ok());

        // 1. Generate 4 independent operator authority keyfiles.
        let mut key_paths = Vec::new();
        let mut pubkeys_hex = Vec::new();
        for i in 1..=4 {
            let p = dir.join(format!("op{i}.key.json"));
            assert!(cmd_keygen(KeygenArgs {
                label: Some(format!("op{i}")),
                out: Some(p.clone()),
            })
            .is_ok());
            let kp = match load_identity(&p) {
                Ok(k) => k,
                Err(e) => panic!("load key {i}: {e}"),
            };
            assert!(cmd_pubkey(PubkeyArgs { key: p.clone() }).is_ok());
            pubkeys_hex.push(kp.peer_id().to_string());
            key_paths.push(p);
        }

        let relays = vec![
            format!("{}=Relay1.Enc@Gw1", "11".repeat(32)),
            format!("{}=Relay2.Enc@Gw2", "22".repeat(32)),
            format!("{}=Relay3.Enc@Gw3", "33".repeat(32)),
            format!("{}=Relay4.Enc@Gw4", "44".repeat(32)),
        ];

        // 2. Backwards compatibility check: 2-of-2 single-machine sign-topology WITHOUT --authority-pubkey!
        let local_2of2 = dir.join("local_2of2.json");
        assert!(cmd_sign_topology(SignTopologyArgs {
            in_manifest: None,
            epoch_id: 1,
            epoch_seed: None,
            initial_time_secs: 0,
            pow_bucket_secs: 60,
            default_pow_bits: 8,
            threshold_m: 2,
            relays: relays.clone(),
            authority_pubkeys: Vec::new(),
            signer_keys: vec![key_paths[0].clone(), key_paths[1].clone()],
            out: Some(local_2of2.clone()),
        })
        .is_ok());
        assert!(cmd_verify_topology(VerifyTopologyArgs {
            manifest: local_2of2,
            trust_authorities: vec![pubkeys_hex[0].clone(), pubkeys_hex[1].clone()],
            min_threshold: Some(2),
            allow_partial: false,
        })
        .is_ok());

        // 3. Multi-operator 3-of-4 ceremony: create unsigned 0/3 proposal draft!
        let draft_path = dir.join("epoch2.draft.json");
        assert!(cmd_sign_topology(SignTopologyArgs {
            in_manifest: None,
            epoch_id: 2,
            epoch_seed: Some("ab".repeat(32)),
            initial_time_secs: 100,
            pow_bucket_secs: 60,
            default_pow_bits: 10,
            threshold_m: 3,
            relays,
            authority_pubkeys: pubkeys_hex.clone(),
            signer_keys: Vec::new(),
            out: Some(draft_path.clone()),
        })
        .is_ok());

        // Unsigned draft must FAIL strict verify-topology, and PASS with --allow-partial!
        assert!(cmd_verify_topology(VerifyTopologyArgs {
            manifest: draft_path.clone(),
            trust_authorities: pubkeys_hex.clone(),
            min_threshold: Some(3),
            allow_partial: false,
        })
        .is_err());
        assert!(cmd_verify_topology(VerifyTopologyArgs {
            manifest: draft_path.clone(),
            trust_authorities: pubkeys_hex.clone(),
            min_threshold: Some(3),
            allow_partial: true,
        })
        .is_ok());

        // Operators 1, 3, and 4 sign the draft independently in parallel.
        let mut partial_files = Vec::new();
        for idx in [0usize, 2, 3] {
            let signed_path = dir.join(format!("op_{}_signed.json", idx + 1));
            assert!(cmd_sign_topology(SignTopologyArgs {
                in_manifest: Some(draft_path.clone()),
                epoch_id: 1,
                epoch_seed: None,
                initial_time_secs: 0,
                pow_bucket_secs: 60,
                default_pow_bits: 8,
                threshold_m: 1,
                relays: Vec::new(),
                authority_pubkeys: Vec::new(),
                signer_keys: vec![key_paths[idx].clone()],
                out: Some(signed_path.clone()),
            })
            .is_ok());
            partial_files.push(signed_path);
        }

        // Merging only 2 of 4 must fail without --allow-partial.
        let bad_merge_out = dir.join("incomplete.json");
        assert!(cmd_merge_topology(MergeTopologyArgs {
            inputs: vec![partial_files[0].clone(), partial_files[1].clone()],
            trust_authorities: pubkeys_hex.clone(),
            min_threshold: Some(3),
            allow_partial: false,
            out: Some(bad_merge_out),
        })
        .is_err());

        // Merging 3 of 4 succeeds and passes strict trust-root verification!
        let final_out = dir.join("final_epoch2.json");
        assert!(cmd_merge_topology(MergeTopologyArgs {
            inputs: partial_files,
            trust_authorities: pubkeys_hex.clone(),
            min_threshold: Some(3),
            allow_partial: false,
            out: Some(final_out.clone()),
        })
        .is_ok());
        assert!(cmd_verify_topology(VerifyTopologyArgs {
            manifest: final_out,
            trust_authorities: pubkeys_hex,
            min_threshold: Some(3),
            allow_partial: false,
        })
        .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
