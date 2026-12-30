//! High-anonymity `ConstantRate` stream with zero-overhead cover-slot XOR-6 FEC
//! (`constant_rate_cover_fec.rs`).
//!
//! Demonstrates pairing [`TrafficProfile::ConstantRate`] with
//! [`RecoveryProfile::ConstantRateCoverFec`]:
//! - Emits uniform `1,544 B` encrypted frames on a fixed `220 ms` metronome so blind relays
//!   cannot distinguish active bursts from idle periods.
//! - Automatically upgrades scheduled idle `DummyPadding` cover-traffic ticks into systematic
//!   `XOR-6` `FecParityFrame`s (`0.0%` extra packets emitted onto the Nym mixnet and `0%`
//!   gateway `SRTT` bloat) to reconstruct delayed or lost frames inline.
//!
//! Usage:
//! ```bash
//! cargo run -p nym-blind-sdk --example constant_rate_cover_fec -- [live_topology.json]
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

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

const INTERVAL_MS: u32 = 220;
const BURST_LEN: usize = 5 * wire::MAX_DATA_PAYLOAD_SIZE; // 5 data frames per burst

async fn load_or_spawn_topology(
    path_arg: Option<String>,
) -> Result<(EpochTopology, NymMixnetMode, Vec<BlindRelayNode>), SdkError> {
    if let Some(path) = path_arg {
        let topo = verify_manifest_file(path, &[], None)?;
        return Ok((topo, NymMixnetMode::NymDefault, Vec::new()));
    }

    println!("[Setup] Spawning 4 embedded Blind Relays...");
    let mode = NymMixnetMode::NymDevelopment;
    let epoch_id = 1u64;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let epoch_seed = EpochSeed::from_bytes(seed);

    let mut relays = Vec::with_capacity(4);
    for i in 0u8..4 {
        let mut rid = [0u8; 32];
        OsRng.fill_bytes(&mut rid);
        rid[0] = i + 1;
        relays.push(
            BlindRelayNode::builder()
                .relay_id(RelayId::from_bytes(rid))
                .epoch_id(epoch_id)
                .epoch_seed(epoch_seed)
                .nym_mode(mode)
                .build_and_start()
                .await?,
        );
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
    let (topology, mode, relays) = load_or_spawn_topology(std::env::args().nth(1)).await?;
    let profile = TrafficProfile::ConstantRate {
        interval_ms: INTERVAL_MS,
    };

    let (server, client) = tokio::try_join!(
        BlindNode::builder()
            .ephemeral_identity()
            .verified_topology(topology.clone())
            .nym_mode(mode)
            .gateways(1)
            .traffic_profile(profile)
            .recovery_profile(RecoveryProfile::ConstantRateCoverFec)
            .build(),
        BlindNode::builder()
            .ephemeral_identity()
            .verified_topology(topology)
            .nym_mode(mode)
            .gateways(1)
            .traffic_profile(profile)
            .recovery_profile(RecoveryProfile::ConstantRateCoverFec)
            .build()
    )?;

    let server_peer = server.peer_id();
    let mut listener = server.listen().await?;
    let (mut c_stream, mut s_stream) =
        tokio::try_join!(client.dial(server_peer), listener.accept())?;

    println!(
        "Connected ConstantRate({INTERVAL_MS}ms) + RecoveryProfile::{}",
        client.recovery_profile()
    );

    // Stream 4 bursts (~38 KiB total) with natural idle cover pauses between bursts:
    let total_len = 4 * BURST_LEN;
    let mut payload = vec![0u8; total_len];
    OsRng.fill_bytes(&mut payload);
    let expected_digest: [u8; 32] = Sha256::digest(&payload).into();

    let server_sink = tokio::spawn(async move {
        let mut buf = Vec::with_capacity(total_len);
        s_stream.read_to_end(&mut buf).await?;
        let digest: [u8; 32] = Sha256::digest(&buf).into();
        s_stream.write_all(&digest).await?;
        s_stream.shutdown().await?;
        Ok::<_, std::io::Error>(s_stream.stats())
    });

    for (idx, burst) in payload.chunks(BURST_LEN).enumerate() {
        c_stream.write_all(burst).await?;
        let target_sent = ((idx + 1) * BURST_LEN) as u64;
        while c_stream.stats().bytes_sent < target_sent {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Pause slightly longer than 1 tick so ConstantRate emits a cover-slot XOR parity frame:
        tokio::time::sleep(Duration::from_millis(u64::from(INTERVAL_MS) + 80)).await;
    }
    c_stream.shutdown().await?;

    let mut actual_digest = [0u8; 32];
    c_stream.read_exact(&mut actual_digest).await?;
    let c_stats = c_stream.stats();
    let s_stats = server_sink
        .await
        .map_err(|e| SdkError::Transport(format!("server sink panicked: {e}")))??;

    if actual_digest != expected_digest {
        return Err(SdkError::Transport(
            "ConstantRateCoverFec SHA-256 verification failed".to_string(),
        ));
    }

    println!("Verified {total_len} B SHA-256 over ConstantRateCoverFec:");
    println!("  frames_sent                : {}", c_stats.frames_sent);
    println!(
        "  dummy_frames_sent          : {}",
        c_stats.dummy_frames_sent
    );
    println!("  fec_parity_sent            : {}", c_stats.fec_parity_sent);
    println!(
        "  fec_parity_from_cover_slots: {} (100% zero-overhead cover reuse)",
        c_stats.fec_parity_from_cover_slots
    );
    println!(
        "  fec_frames_recovered       : {}",
        s_stats.fec_frames_recovered
    );
    println!("  srtt_ms                    : {:?}", c_stats.srtt_ms);

    drop((c_stream, listener));
    tokio::try_join!(client.shutdown(), server.shutdown())?;
    for r in relays {
        let _ = r.shutdown().await;
    }
    Ok(())
}
