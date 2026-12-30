//! Offline 3-of-5 M-of-N manifest signing ceremony, `0600` keyfiles, and epoch-blinded
//! HRW discovery showcase (`multi_party_topology_ceremony.rs`).
//!
//! Runs completely offline in `< 100 ms` and demonstrates:
//! 1. Creating & loading `0600`-permissioned Ed25519 keyfiles (`KeyFile`, `save_keyfile`, `load_keyfile`).
//! 2. Running an air-gapped 3-of-5 directory-authority signing ceremony (`create_signed_manifest` +
//!    incremental `.sign_with(...)` co-signing).
//! 3. Verifying manifests against a pinned root of trust (`verify_manifest_file`) and rejecting
//!    insufficient quorums or tampered relay addresses.
//! 4. Inspecting deterministic Zero-DHT HRW `k = 3` blinded discovery (`BlindedPeerId` unlinkability
//!    across epoch rotations).
//!
//! Usage:
//! ```bash
//! cargo run -p nym-blind-sdk --example multi_party_topology_ceremony
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use nym_blind_sdk::{
    create_signed_manifest, load_keyfile, load_manifest, relay_descriptor, save_keyfile,
    save_manifest, verify_manifest, verify_manifest_file, EpochSeed, IdentityKeypair, PeerId,
    RelayId, SdkError, DEFAULT_RENDEZVOUS_K,
};
use rand::rngs::OsRng;

fn main() -> Result<(), SdkError> {
    let workdir =
        std::env::temp_dir().join(format!("nym-blind-ceremony-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&workdir)?;

    println!("=== [1/4] Generating 5 Directory Authority Keyfiles (0600 permissions) ===");
    let mut authorities: Vec<IdentityKeypair> = Vec::with_capacity(5);
    for idx in 1..=5 {
        let kp = IdentityKeypair::generate(&mut OsRng);
        let path = workdir.join(format!("authority_{idx}.key.json"));
        save_keyfile(&path, &kp, Some(&format!("authority-{idx}")))?;
        let reloaded = load_keyfile(&path)?;
        assert_eq!(kp.peer_id(), reloaded.peer_id());
        println!("  Authority #{idx} PeerId: {}", reloaded.peer_id());
        authorities.push(reloaded);
    }
    let pinned_trust_root: Vec<PeerId> = authorities.iter().map(IdentityKeypair::peer_id).collect();

    println!("\n=== [2/4] Air-Gapped 3-of-5 M-of-N Manifest Signing Ceremony ===");
    let relays = (1u8..=6)
        .map(|i| {
            relay_descriptor(
                RelayId::from_bytes([i; 32]),
                format!("nym-mainnet-blind-relay-{i}.example"),
            )
        })
        .collect::<Vec<_>>();

    // Authority #1 creates the initial 3-of-5 manifest with only 1 signature (below quorum):
    let partial_path = workdir.join("partial_epoch1.json");
    let partial = create_signed_manifest(
        1,
        EpochSeed::from_bytes([0xA1; 32]),
        relays.clone(),
        3, // threshold_m = 3 of 5
        &pinned_trust_root,
        &[&authorities[0]],
    )?;
    save_manifest(&partial_path, &partial)?;
    println!("  Step A: Authority #1 created partial manifest (1/3 signatures).");

    // Verify that 1/3 signatures is strictly rejected before quorum is reached:
    assert!(
        verify_manifest_file(&partial_path, &pinned_trust_root, Some(3)).is_err(),
        "1-of-5 partial manifest must not pass 3-of-5 verification"
    );
    println!("  Step B: Confirmed 1/3 partial manifest is rejected prior to quorum.");

    // Authorities #3 and #5 co-sign incrementally on separate machines:
    let mut cosigned = load_manifest(&partial_path)?;
    cosigned
        .sign_with(&authorities[2])
        .map_err(|e| SdkError::Manifest(e.to_string()))?;
    cosigned
        .sign_with(&authorities[4])
        .map_err(|e| SdkError::Manifest(e.to_string()))?;
    let final_path = workdir.join("live_topology_epoch1.json");
    save_manifest(&final_path, &cosigned)?;

    let epoch1_topo = verify_manifest_file(&final_path, &pinned_trust_root, Some(3))?;
    println!(
        "  Step C: Verified 3-of-5 quorum! epoch={} relays={}",
        epoch1_topo.epoch_id(),
        epoch1_topo.len()
    );

    println!("\n=== [3/4] Tamper Detection Check ===");
    let mut tampered = load_manifest(&final_path)?;
    tampered.relays[0].address = "attacker-sybil-gateway.example".to_string();
    assert!(
        verify_manifest(&tampered, &pinned_trust_root, Some(3)).is_err(),
        "tampered relay address must invalidate Ed25519 quorum signatures"
    );
    println!("  Confirmed tampered relay address is cryptographically rejected.");

    println!("\n=== [4/4] Epoch-Blinded HRW k=3 Rendezvous Unlinkability ===");
    let anna = IdentityKeypair::generate(&mut OsRng);
    let epoch2_manifest = create_signed_manifest(
        2,
        EpochSeed::from_bytes([0xB2; 32]),
        relays,
        3,
        &pinned_trust_root,
        &[&authorities[0], &authorities[1], &authorities[3]],
    )?;
    let epoch2_topo = verify_manifest(&epoch2_manifest, &pinned_trust_root, Some(3))?;

    let (blinded_e1, hrw_e1) = epoch1_topo
        .rendezvous_nodes(&anna.peer_id(), DEFAULT_RENDEZVOUS_K)
        .map_err(SdkError::from)?;
    let (blinded_e2, hrw_e2) = epoch2_topo
        .rendezvous_nodes(&anna.peer_id(), DEFAULT_RENDEZVOUS_K)
        .map_err(SdkError::from)?;

    assert_ne!(blinded_e1, blinded_e2);
    println!("  Anna Long-Term PeerId : {}", anna.peer_id());
    println!(
        "  Epoch 1 BlindedPeerId : {} -> HRW k=3 relays: {:?}",
        blinded_e1,
        hrw_e1
            .iter()
            .map(|r| r.address.as_str())
            .collect::<Vec<_>>()
    );
    println!(
        "  Epoch 2 BlindedPeerId : {} -> HRW k=3 relays: {:?}",
        blinded_e2,
        hrw_e2
            .iter()
            .map(|r| r.address.as_str())
            .collect::<Vec<_>>()
    );

    let _ = std::fs::remove_dir_all(&workdir);
    Ok(())
}
