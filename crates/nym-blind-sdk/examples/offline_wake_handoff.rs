//! Asynchronous offline-to-online `WakeCapsule` handoff example (`offline_wake_handoff.rs`).
//!
//! Demonstrates dialing a peer **while that peer is completely offline**:
//! 1. John calls `john.dial(anna_peer_id)` with `.enable_wake_capsule(true)` BEFORE Anna boots.
//! 2. John probes Anna's `k = 3` deterministic HRW relays, observes `PeerOffline`, opens
//!    temporary reverse rendezvous paths, deposits encrypted `<= 4 KiB` `Noise_IK`
//!    `WakeCapsule`s across all 3 HRW relays, and waits asynchronously.
//! 3. Several seconds later, Anna boots and calls `anna.listen().await?`.
//! 4. Anna polls her `k = 3` HRW wake slots, deduplicates the 3 identical capsules (`3 -> 1`),
//!    completes the reverse live handshake over disjoint `Tx ∩ Rx = ∅` paths, and exchanges
//!    bidirectional stream data with John.
//!
//! Usage:
//! ```bash
//! # Against an existing SignedTopologyManifest JSON (>= 4 running Blind Relays):
//! cargo run -p nym-blind-sdk --example offline_wake_handoff -- live_topology.json
//!
//! # Or omit arguments to auto-spawn 4 embedded relays in `nym-development` mode:
//! cargo run -p nym-blind-sdk --example offline_wake_handoff
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::time::Duration;

use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, verify_manifest, verify_manifest_file, BlindNode,
    BlindRelayNode, EpochSeed, EpochTopology, IdentityKeypair, NymMixnetMode, PeerId,
    RecoveryProfile, RelayDescriptor, RelayId, SdkError,
};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn load_or_spawn_topology(
    path_arg: Option<String>,
) -> Result<(EpochTopology, NymMixnetMode, Vec<BlindRelayNode>), SdkError> {
    if let Some(path) = path_arg {
        let topo = verify_manifest_file(path, &[], None)?;
        return Ok((topo, NymMixnetMode::NymDefault, Vec::new()));
    }

    println!("[Setup] No topology file passed; spawning 4 embedded Blind Relays...");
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

    // Anna's keypair is known ahead of time, while Anna's node is NOT running yet!
    let anna_keypair = IdentityKeypair::generate(&mut OsRng);
    let anna_peer_id = anna_keypair.peer_id();
    println!("Anna PeerId (currently OFFLINE): {anna_peer_id}");

    let john = BlindNode::builder()
        .ephemeral_identity()
        .verified_topology(topology.clone())
        .nym_mode(mode)
        .gateways(1)
        .enable_wake_capsule(true)
        .recovery_profile(RecoveryProfile::Interactive)
        .build()
        .await?;

    // Spawn John's dial task while Anna is offline:
    let dial_handle = tokio::spawn(async move {
        println!("[John] Dialing offline Anna (will deposit k=3 encrypted WakeCapsules)...");
        let mut stream = john.dial(anna_peer_id).await?;
        println!("[John] Anna woke up and completed reverse live Noise handshake!");

        let msg = b"Hello Anna! Sent after offline-to-online WakeCapsule handoff.";
        stream.write_all(msg).await?;
        stream.shutdown().await?;

        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await?;
        Ok::<(BlindNode, nym_blind_sdk::BlindStream, Vec<u8>), SdkError>((john, stream, reply))
    });

    // Give John time to probe the k=3 HRW relays, observe PeerOffline, and deposit WakeCapsules.
    println!("[Main] Waiting 12s while Anna remains offline...");
    tokio::time::sleep(Duration::from_secs(12)).await;

    println!("[Anna] Coming online now and polling k=3 HRW wake slots...");
    let anna = BlindNode::builder()
        .identity(anna_keypair)
        .verified_topology(topology)
        .nym_mode(mode)
        .gateways(1)
        .recovery_profile(RecoveryProfile::Interactive)
        .build()
        .await?;
    let mut listener = anna.listen().await?;

    let mut anna_stream = listener.accept().await?;
    let tx: HashSet<RelayId> = anna_stream.tx_relays().into_iter().collect();
    let rx: HashSet<RelayId> = anna_stream.rx_relays().into_iter().collect();
    println!(
        "[Anna] Accepted deduplicated reverse BlindStream from {} (disjoint={})",
        anna_stream.remote_peer_id(),
        tx.is_disjoint(&rx)
    );

    let mut inbound = Vec::new();
    anna_stream.read_to_end(&mut inbound).await?;
    println!("[Anna] Received: {:?}", String::from_utf8_lossy(&inbound));
    anna_stream
        .write_all(b"ACK from woken Anna over disjoint blind relays!")
        .await?;
    anna_stream.shutdown().await?;

    let (john, john_stream, reply) = dial_handle
        .await
        .map_err(|e| SdkError::Transport(format!("dial task panicked: {e}")))??;
    println!(
        "[John] Received reply: {:?}",
        String::from_utf8_lossy(&reply)
    );

    drop((anna_stream, john_stream, listener));
    tokio::try_join!(john.shutdown(), anna.shutdown())?;
    for r in relays {
        let _ = r.shutdown().await;
    }
    Ok(())
}
