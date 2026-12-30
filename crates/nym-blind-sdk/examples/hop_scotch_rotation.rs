//! Live mid-stream Make-Before-Break "Hop-Scotch" relay rotation & dynamic profile switch
//! (`hop_scotch_rotation.rs`).
//!
//! Demonstrates two advanced mid-session `BlindStream` capabilities without dropping or
//! corrupting a single byte:
//! 1. Calling [`nym_blind_sdk::BlindStream::trigger_rotation`] mid-transfer across a 6-relay
//!    topology to open a fresh disjoint `Rx` relay, negotiate `PathOffer` / `PathReady` /
//!    `PathDrain` inside the E2EE Noise session, and wipe the retired relay channel via
//!    authenticated `CloseChannel`.
//! 2. Calling [`nym_blind_sdk::BlindStream::set_traffic_profile`] mid-transfer to switch
//!    live between `ElasticBulk` and `ConstantRate`.
//!
//! Usage:
//! ```bash
//! # Against an existing SignedTopologyManifest JSON (>= 5 relays so a spare disjoint relay exists):
//! cargo run -p nym-blind-sdk --example hop_scotch_rotation -- live_topology_6relays.json
//!
//! # Or omit arguments to auto-spawn 6 embedded relays in `nym-development` mode:
//! cargo run -p nym-blind-sdk --example hop_scotch_rotation
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::time::Duration;

use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, verify_manifest, verify_manifest_file, BlindNode,
    BlindRelayNode, EpochSeed, EpochTopology, IdentityKeypair, NymMixnetMode, PeerId,
    RecoveryProfile, RelayDescriptor, RelayId, SdkError, TrafficProfile,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn load_or_spawn_6_relay_topology(
    path_arg: Option<String>,
) -> Result<(EpochTopology, NymMixnetMode, Vec<BlindRelayNode>), SdkError> {
    if let Some(path) = path_arg {
        let topo = verify_manifest_file(path, &[], None)?;
        if topo.len() < 5 {
            return Err(SdkError::Config(format!(
                "Hop-Scotch rotation requires >= 5 relays (2 Tx + 2 Rx + >= 1 spare), got {}",
                topo.len()
            )));
        }
        return Ok((topo, NymMixnetMode::NymDefault, Vec::new()));
    }

    println!("[Setup] Spawning 6 embedded Blind Relays so 2 spare disjoint relays exist...");
    let mode = NymMixnetMode::NymDevelopment;
    let epoch_id = 1u64;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let epoch_seed = EpochSeed::from_bytes(seed);

    let mut join_set = tokio::task::JoinSet::new();
    for i in 0u8..6 {
        join_set.spawn(async move {
            let mut rid = [0u8; 32];
            OsRng.fill_bytes(&mut rid);
            rid[0] = i + 1;
            BlindRelayNode::builder()
                .relay_id(RelayId::from_bytes(rid))
                .epoch_id(epoch_id)
                .epoch_seed(epoch_seed)
                .nym_mode(mode)
                .build_and_start()
                .await
        });
    }

    let mut relays = Vec::with_capacity(6);
    while let Some(joined) = join_set.join_next().await {
        let r = joined.map_err(|e| SdkError::Transport(format!("relay task panicked: {e}")))??;
        relays.push(r);
    }

    let descriptors: Vec<RelayDescriptor> = relays
        .iter()
        .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
        .collect();
    let auth1 = IdentityKeypair::generate(&mut OsRng);
    let auth2 = IdentityKeypair::generate(&mut OsRng);
    let auth_pks: Vec<PeerId> = vec![auth1.peer_id(), auth2.peer_id()];
    let manifest = create_signed_manifest(
        epoch_id,
        epoch_seed,
        descriptors,
        2,
        &auth_pks,
        &[&auth1, &auth2],
    )?;
    let topo = verify_manifest(&manifest, &auth_pks, Some(2))?;
    Ok((topo, mode, relays))
}

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let (topology, mode, relays) = load_or_spawn_6_relay_topology(std::env::args().nth(1)).await?;

    let (server, client) = tokio::try_join!(
        BlindNode::builder()
            .ephemeral_identity()
            .verified_topology(topology.clone())
            .nym_mode(mode)
            .gateways(1)
            .recovery_profile(RecoveryProfile::Interactive)
            .build(),
        BlindNode::builder()
            .ephemeral_identity()
            .verified_topology(topology)
            .nym_mode(mode)
            .gateways(1)
            .recovery_profile(RecoveryProfile::Interactive)
            .build()
    )?;

    let server_peer = server.peer_id();
    let mut listener = server.listen().await?;
    let (mut c_stream, mut s_stream) =
        tokio::try_join!(client.dial(server_peer), listener.accept())?;

    let initial_rx = s_stream.rx_relays();
    println!("Initial server Rx relays: {initial_rx:?}");

    let total_bytes = 48 * 1024;
    let mut payload = vec![0u8; total_bytes];
    OsRng.fill_bytes(&mut payload);
    let expected_digest: [u8; 32] = Sha256::digest(&payload).into();

    let server_reader = tokio::spawn(async move {
        let mut received = Vec::with_capacity(total_bytes);
        let mut chunk = [0u8; 4096];
        let mut rotated = false;

        loop {
            let n = s_stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);

            // Trigger a live Make-Before-Break Hop-Scotch Rx rotation after the first 8 KiB!
            if !rotated && received.len() >= 8 * 1024 {
                rotated = true;
                println!(
                    "[Server] Triggering live Make-Before-Break Hop-Scotch Rx relay rotation..."
                );
                s_stream
                    .trigger_rotation()
                    .await
                    .map_err(std::io::Error::other)?;
            }

            let snap = s_stream.active_relay_snapshot();
            let tx_all: HashSet<RelayId> = snap.tx_all.iter().copied().collect();
            let rx_all: HashSet<RelayId> = snap.rx_all.iter().copied().collect();
            if !tx_all.is_disjoint(&rx_all) {
                return Err(std::io::Error::other(
                    "disjoint invariant violated during Hop-Scotch transition!",
                ));
            }
        }

        // Allow drain timer to complete CloseChannel if rotation finished right before EOF.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while s_stream.stats().hop_scotch_rotations_completed == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let digest: [u8; 32] = Sha256::digest(&received).into();
        s_stream.write_all(&digest).await?;
        s_stream.shutdown().await?;
        Ok::<_, std::io::Error>((s_stream.rx_relays(), s_stream.stats()))
    });

    // Stream first half in ElasticBulk, then switch dynamically to ConstantRate for second half!
    let mid = total_bytes / 2;
    c_stream.write_all(&payload[..mid]).await?;
    println!("[Client] Switching session dynamically to ConstantRate (200 ms) mid-stream...");
    c_stream
        .set_traffic_profile(TrafficProfile::ConstantRate { interval_ms: 200 })
        .await?;
    c_stream.write_all(&payload[mid..]).await?;
    c_stream.shutdown().await?;

    let mut actual_digest = [0u8; 32];
    c_stream.read_exact(&mut actual_digest).await?;
    if actual_digest != expected_digest {
        return Err(SdkError::Transport(
            "SHA-256 mismatch after mid-stream Hop-Scotch rotation".to_string(),
        ));
    }

    let (final_rx, srv_stats) = server_reader
        .await
        .map_err(|e| SdkError::Transport(format!("server reader panicked: {e}")))??;

    println!("Final server Rx relays  : {final_rx:?}");
    println!(
        "Bit-exact 48 KiB SHA-256 verified | rotations_completed={} old_channels_closed={}",
        srv_stats.hop_scotch_rotations_completed, srv_stats.old_channels_closed
    );

    drop((c_stream, listener));
    tokio::try_join!(client.shutdown(), server.shutdown())?;
    for r in relays {
        let _ = r.shutdown().await;
    }
    Ok(())
}
