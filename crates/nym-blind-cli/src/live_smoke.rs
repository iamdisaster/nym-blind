use std::collections::HashSet;
use std::io::Write;
use std::time::Instant;

use clap::Args;
use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, verify_manifest, BlindNode, BlindRelayNode,
    EpochSeed, IdentityKeypair, NymMixnetMode, PeerId, RelayDescriptor, RelayId,
    SignedTopologyManifest,
};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Args)]
pub struct LiveSmokeArgs {
    /// Payload size in bytes for the live Nym BLAKE3 transfer check.
    #[arg(long, default_value_t = 32 * 1024)]
    pub bytes: usize,
    /// Number of independent ephemeral Nym gateways per peer.
    #[arg(long, default_value_t = 2)]
    pub gateways: usize,
    /// Physical Nym Sphinx SURBs minted per logical frame.
    #[arg(long, default_value_t = 1)]
    pub surbs_per_frame: u16,
}

/// Self-contained live Nym mixnet smoke test built exclusively on [`nym_blind_sdk`].
pub async fn run_live_smoke(args: LiveSmokeArgs, nym_mode: NymMixnetMode) -> Result<(), String> {
    let overall_start = Instant::now();
    println!("========================================================================");
    println!("  nym-blind-transport :: Live Nym Mixnet Smoke Test (nym-sdk 4.0)");
    println!("========================================================================");
    println!("  NymMode  : {nym_mode}");
    let _ = std::io::stdout().flush();

    let epoch_id = 1u64;
    let mut seed_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut seed_bytes);
    let epoch_seed = EpochSeed::from_bytes(seed_bytes);

    println!("[1/4] Spawning 4 Blind Relays on the live Nym mixnet concurrently...");
    let _ = std::io::stdout().flush();

    let mut relay_tasks = tokio::task::JoinSet::new();
    for i in 0u8..4 {
        let surbs_per_frame = args.surbs_per_frame;
        relay_tasks.spawn(async move {
            let mut rid_bytes = [0u8; 32];
            OsRng.fill_bytes(&mut rid_bytes);
            rid_bytes[0] = i + 1;
            let relay_id = RelayId::from_bytes(rid_bytes);
            BlindRelayNode::builder()
                .relay_id(relay_id)
                .epoch_id(epoch_id)
                .epoch_seed(epoch_seed)
                .nym_mode(nym_mode)
                .surbs_per_frame(surbs_per_frame)
                .build_and_start()
                .await
                .map_err(|e| format!("relay {i} Nym connect failed: {e}"))
        });
    }

    let mut relay_handles = Vec::with_capacity(4);
    while let Some(res) = relay_tasks.join_next().await {
        let handle = res.map_err(|e| format!("relay task panicked: {e}"))??;
        println!(
            "  Relay ready: id={}.. addr={}",
            &handle.relay_id().to_string()[..12],
            handle.public_nym_address()
        );
        let _ = std::io::stdout().flush();
        relay_handles.push(handle);
    }

    println!("[2/4] Signing & verifying 2-of-3 M-of-N EpochTopology manifest...");
    let _ = std::io::stdout().flush();

    let descriptors: Vec<RelayDescriptor> = relay_handles
        .iter()
        .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
        .collect();

    let authorities = [
        IdentityKeypair::generate(&mut OsRng),
        IdentityKeypair::generate(&mut OsRng),
        IdentityKeypair::generate(&mut OsRng),
    ];
    let auth_pks: Vec<PeerId> = authorities.iter().map(IdentityKeypair::peer_id).collect();
    let manifest = create_signed_manifest(
        epoch_id,
        epoch_seed,
        descriptors,
        2,
        &auth_pks,
        &[&authorities[0], &authorities[2]],
    )
    .map_err(|e| format!("manifest signing failed: {e}"))?;
    let manifest_json = manifest
        .to_json_pretty()
        .map_err(|e| format!("manifest JSON failed: {e}"))?;
    let parsed_manifest = SignedTopologyManifest::from_json(&manifest_json)
        .map_err(|e| format!("manifest parse failed: {e}"))?;
    let verified_topo = verify_manifest(&parsed_manifest, &auth_pks, Some(2))
        .map_err(|e| format!("manifest verify failed: {e}"))?;

    println!("[3/4] Connecting Anna (listener) and John (dialer) over live Nym...");
    let _ = std::io::stdout().flush();

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);

    let (anna_node_res, john_node_res) = tokio::join!(
        BlindNode::builder()
            .identity(anna_id.clone())
            .verified_topology(verified_topo.clone())
            .nym_mode(nym_mode)
            .gateways(args.gateways)
            .surbs_per_frame(args.surbs_per_frame)
            .build(),
        BlindNode::builder()
            .identity(john_id)
            .verified_topology(verified_topo)
            .nym_mode(nym_mode)
            .gateways(args.gateways)
            .surbs_per_frame(args.surbs_per_frame)
            .build()
    );
    let anna_node = anna_node_res.map_err(|e| format!("Anna BlindNode failed: {e}"))?;
    let john_node = john_node_res.map_err(|e| format!("John BlindNode failed: {e}"))?;

    let mut listener = anna_node
        .listen()
        .await
        .map_err(|e| format!("Anna listen failed: {e}"))?;

    let (john_stream_res, anna_stream_res) =
        tokio::join!(john_node.dial(anna_id.peer_id()), listener.accept());
    let mut john_stream = john_stream_res.map_err(|e| format!("John dial failed: {e}"))?;
    let mut anna_stream = anna_stream_res.map_err(|e| format!("Anna accept failed: {e}"))?;

    let tx_set: HashSet<RelayId> = john_stream.tx_relays().into_iter().collect();
    let rx_set: HashSet<RelayId> = john_stream.rx_relays().into_iter().collect();
    if !tx_set.is_disjoint(&rx_set) {
        return Err("strict Tx ∩ Rx == ∅ invariant violated!".to_string());
    }
    println!(
        "  Handshake complete: strict disjoint paths verified (Tx={} relays, Rx={} relays, Tx ∩ Rx = ∅)",
        tx_set.len(),
        rx_set.len()
    );
    let _ = std::io::stdout().flush();

    println!(
        "[4/4] Streaming {} bytes John -> Anna -> John echo with BLAKE3 verification...",
        args.bytes
    );
    let _ = std::io::stdout().flush();

    let mut payload = vec![0u8; args.bytes];
    OsRng.fill_bytes(&mut payload);
    let expected_hash = blake3::hash(&payload);

    let transfer_start = Instant::now();
    let (john_res, anna_res) = tokio::join!(
        async {
            john_stream
                .write_all(&payload)
                .await
                .map_err(|e| format!("John write_all: {e}"))?;
            john_stream
                .shutdown()
                .await
                .map_err(|e| format!("John shutdown: {e}"))?;
            let mut echoed = Vec::with_capacity(args.bytes);
            john_stream
                .read_to_end(&mut echoed)
                .await
                .map_err(|e| format!("John read_to_end: {e}"))?;
            Ok::<_, String>(echoed)
        },
        async {
            let mut recv = Vec::with_capacity(args.bytes);
            anna_stream
                .read_to_end(&mut recv)
                .await
                .map_err(|e| format!("Anna read_to_end: {e}"))?;
            anna_stream
                .write_all(&recv)
                .await
                .map_err(|e| format!("Anna echo write_all: {e}"))?;
            anna_stream
                .shutdown()
                .await
                .map_err(|e| format!("Anna echo shutdown: {e}"))?;
            Ok::<_, String>(recv.len())
        }
    );

    let echoed = john_res?;
    let anna_got_len = anna_res?;
    let actual_hash = blake3::hash(&echoed);
    if anna_got_len != args.bytes || echoed.len() != args.bytes || actual_hash != expected_hash {
        return Err(format!(
            "BLAKE3 mismatch: expected {} B ({expected_hash}), got {} B ({actual_hash})",
            args.bytes,
            echoed.len()
        ));
    }

    let j_stats = john_stream.stats();
    println!(
        "  Transfer & Echo OK : {} B roundtrip in {:.2}s | BLAKE3={} (BIT-EXACT)",
        echoed.len(),
        transfer_start.elapsed().as_secs_f64(),
        expected_hash
    );
    println!(
        "  Live Nym Metrics   : frames_sent={} retrans={} srtt_ms={:?} rto_ms={} surb_replenish={}",
        j_stats.frames_sent,
        j_stats.frames_retransmitted,
        j_stats.srtt_ms,
        j_stats.rto_ms,
        j_stats.surb_replenishments_sent
    );
    println!("========================================================================");
    println!(
        "  LIVE NYM SMOKE TEST PASSED in {:.2}s",
        overall_start.elapsed().as_secs_f64()
    );
    println!("========================================================================");
    let _ = std::io::stdout().flush();

    drop(john_stream);
    drop(anna_stream);
    drop(listener);
    let _ = tokio::join!(anna_node.shutdown(), john_node.shutdown());
    for r in relay_handles {
        let _ = r.shutdown().await;
    }
    Ok(())
}
