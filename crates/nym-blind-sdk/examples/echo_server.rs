//! Minimal `BlindNode` echo server example over the live Nym mixnet.
//!
//! Usage:
//! ```bash
//! cargo run -p nym-blind-sdk --example echo_server -- live_topology.json [server_key.json]
//! ```

#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use nym_blind_sdk::{load_or_generate_keyfile, BlindNode, RelayId, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let mut args = std::env::args().skip(1);
    let topology_path = args.next().ok_or_else(|| {
        SdkError::Config("usage: echo_server <topology.json> [server_key.json]".to_string())
    })?;
    let key_path = args
        .next()
        .unwrap_or_else(|| "echo_server_key.json".to_string());

    let identity = load_or_generate_keyfile(&key_path, Some("echo-server"))?;
    let node = BlindNode::builder()
        .identity(identity)
        .topology_file(&topology_path)
        .build()
        .await?;

    let mut listener = node.listen().await?;
    println!("Listening anonymously on live Nym mixnet:");
    println!("  PeerId        : {}", node.peer_id());
    println!("  BlindedPeerId : {}", listener.blinded_peer_id());
    println!("  NymMode       : {}", node.nym_mode());

    let mut stream = listener.accept().await?;
    let snap = stream.active_relay_snapshot();
    let tx_set: HashSet<RelayId> = snap.tx_active.iter().copied().collect();
    let rx_set: HashSet<RelayId> = snap.rx_active.iter().copied().collect();
    println!(
        "Accepted BlindStream from {} (tx={} relays, rx={} relays, disjoint={})",
        stream.remote_peer_id(),
        tx_set.len(),
        rx_set.len(),
        tx_set.is_disjoint(&rx_set)
    );

    // Echo one optional unordered datagram if one arrives alongside the stream payload.
    let mut payload = Vec::new();
    stream.read_to_end(&mut payload).await?;
    if let Ok(Ok(dgram)) = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        stream.recv_datagram(),
    )
    .await
    {
        println!("Echoing {} B unordered datagram", dgram.len());
        stream.send_datagram(dgram).await?;
    }

    stream.write_all(&payload).await?;
    stream.shutdown().await?;

    let metrics = stream.stats();
    println!(
        "Echoed {} B cleanly | frames_sent={} retrans={} srtt_ms={:?} rto_ms={}",
        payload.len(),
        metrics.frames_sent,
        metrics.frames_retransmitted,
        metrics.srtt_ms,
        metrics.rto_ms
    );

    drop(stream);
    drop(listener);
    node.shutdown().await
}
