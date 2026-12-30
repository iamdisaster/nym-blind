//! Zero-setup self-contained programmatic network example (`embedded_network.rs`).
//!
//! Programmatically launches an entire mutually anonymous overlay network in one process
//! using only `nym_blind_sdk`:
//! 1. Spawns 4 RAM-only [`BlindRelayNode`]s on the live Nym mixnet concurrently.
//! 2. Runs an in-memory 2-of-3 M-of-N authority signing ceremony ([`create_signed_manifest`]).
//! 3. Boots two [`BlindNode`]s (Anna & John) with pinned `.trust_authorities(...)` and
//!    [`RecoveryProfile::Interactive`].
//! 4. Verifies strict `Tx ∩ Rx = ∅` disjoint relay selection, streams a SHA-256-verified
//!    payload + unordered encrypted datagram, and inspects privacy-preserving [`RelayStats`].
//!
//! Usage:
//! ```bash
//! # Fast local multi-process mode (default for co-located 6-client single-host runs):
//! cargo run -p nym-blind-sdk --example embedded_network
//!
//! # Or force 100% stock Nym production Poisson cover profile:
//! cargo run -p nym-blind-sdk --example embedded_network -- nym-default
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, BlindNode, BlindRelayNode, Bytes, EpochSeed,
    IdentityKeypair, NymMixnetMode, PeerId, RecoveryProfile, RelayDescriptor, RelayId, SdkError,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let mode = match std::env::args().nth(1) {
        Some(raw) => raw.parse::<NymMixnetMode>()?,
        None => NymMixnetMode::NymDevelopment,
    };

    let epoch_id = 1u64;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let epoch_seed = EpochSeed::from_bytes(seed);

    println!("[1/4] Spawning 4 RAM-only BlindRelayNodes (mode={mode})...");
    let mut join_set = tokio::task::JoinSet::new();
    for idx in 0u8..4 {
        join_set.spawn(async move {
            let mut rid = [0u8; 32];
            OsRng.fill_bytes(&mut rid);
            rid[0] = idx + 1;
            BlindRelayNode::builder()
                .relay_id(RelayId::from_bytes(rid))
                .epoch_id(epoch_id)
                .epoch_seed(epoch_seed)
                .nym_mode(mode)
                .build_and_start()
                .await
        });
    }

    let mut relays = Vec::with_capacity(4);
    while let Some(joined) = join_set.join_next().await {
        let relay =
            joined.map_err(|e| SdkError::Transport(format!("relay task panicked: {e}")))??;
        println!(
            "  Relay ready: id={:.12}.. addr={:.28}..",
            relay.relay_id(),
            relay.public_nym_address()
        );
        relays.push(relay);
    }

    println!("[2/4] Signing 2-of-3 off-chain SignedTopologyManifest...");
    let descriptors: Vec<RelayDescriptor> = relays
        .iter()
        .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
        .collect();
    let auth1 = IdentityKeypair::generate(&mut OsRng);
    let auth2 = IdentityKeypair::generate(&mut OsRng);
    let auth3 = IdentityKeypair::generate(&mut OsRng);
    let authority_pks: Vec<PeerId> = vec![auth1.peer_id(), auth2.peer_id(), auth3.peer_id()];
    let manifest = create_signed_manifest(
        epoch_id,
        epoch_seed,
        descriptors,
        2,
        &authority_pks,
        &[&auth1, &auth3],
    )?;

    println!("[3/4] Building Anna & John BlindNodes with pinned 2-of-3 trust root...");
    let (anna, john) = tokio::try_join!(
        BlindNode::builder()
            .ephemeral_identity()
            .topology_manifest(manifest.clone())
            .trust_authorities(authority_pks.clone())
            .min_threshold(2)
            .nym_mode(mode)
            .gateways(1)
            .recovery_profile(RecoveryProfile::Interactive)
            .build(),
        BlindNode::builder()
            .ephemeral_identity()
            .topology_manifest(manifest)
            .trust_authorities(authority_pks)
            .min_threshold(2)
            .nym_mode(mode)
            .gateways(1)
            .recovery_profile(RecoveryProfile::Interactive)
            .build()
    )?;

    let anna_peer = anna.peer_id();
    let mut listener = anna.listen().await?;

    let (mut john_stream, mut anna_stream) =
        tokio::try_join!(john.dial(anna_peer), listener.accept())?;

    let tx_set: HashSet<RelayId> = john_stream.tx_relays().into_iter().collect();
    let rx_set: HashSet<RelayId> = john_stream.rx_relays().into_iter().collect();
    if !tx_set.is_disjoint(&rx_set) {
        return Err(SdkError::Transport(
            "Tx ∩ Rx = ∅ invariant violated".to_string(),
        ));
    }
    println!(
        "  Connected! Disjoint paths verified (Tx={} relays, Rx={} relays)",
        tx_set.len(),
        rx_set.len()
    );

    println!("[4/4] Exchanging 16 KiB stream + unordered encrypted datagram...");
    let mut data = vec![0u8; 16 * 1024];
    OsRng.fill_bytes(&mut data);
    let expected_digest: [u8; 32] = Sha256::digest(&data).into();

    john_stream
        .send_datagram(Bytes::from_static(b"side-channel-ping"))
        .await?;

    let server_task = tokio::spawn(async move {
        let dgram = anna_stream.recv_datagram().await?;
        anna_stream.send_datagram(dgram).await?;

        let mut received = Vec::new();
        anna_stream.read_to_end(&mut received).await?;
        let digest: [u8; 32] = Sha256::digest(&received).into();
        anna_stream.write_all(&digest).await?;
        anna_stream.shutdown().await?;
        Ok::<usize, SdkError>(received.len())
    });

    john_stream.write_all(&data).await?;
    john_stream.shutdown().await?;
    let mut remote_digest = [0u8; 32];
    john_stream.read_exact(&mut remote_digest).await?;
    let echoed_dgram = john_stream.recv_datagram().await?;

    let srv_bytes = server_task
        .await
        .map_err(|e| SdkError::Transport(format!("server join error: {e}")))??;

    if srv_bytes != data.len()
        || remote_digest != expected_digest
        || echoed_dgram.as_ref() != b"side-channel-ping"
    {
        return Err(SdkError::Transport(
            "stream or datagram verification failed".to_string(),
        ));
    }

    let metrics = john_stream.stats();
    println!(
        "  Verified 16 KiB SHA-256 + datagram | frames_sent={} hedged={}/{} srtt_ms={:?}",
        metrics.frames_sent, metrics.hedged_dups_sent, metrics.hedged_dups_dropped, metrics.srtt_ms
    );

    drop((john_stream, listener));
    tokio::try_join!(john.shutdown(), anna.shutdown())?;

    for (i, r) in relays.into_iter().enumerate() {
        let r_stats = r.shutdown().await;
        println!(
            "  Relay #{} stopped: channels_opened={} closed={} cells_forwarded={}",
            i + 1,
            r_stats.channels_opened,
            r_stats.channels_closed,
            r_stats.cells_forwarded
        );
    }
    Ok(())
}
