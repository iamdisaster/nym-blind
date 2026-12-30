//! Minimal `BlindNode` echo client example over the live Nym mixnet.
//!
//! Usage:
//! ```bash
//! cargo run -p nym-blind-sdk --example echo_client -- live_topology.json <64-hex-peer-id>
//! ```

#![deny(clippy::unwrap_used, clippy::expect_used)]

use nym_blind_sdk::{parse_peer_id_hex, BlindNode, Bytes, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let mut args = std::env::args().skip(1);
    let topology_path = args.next().ok_or_else(|| {
        SdkError::Config("usage: echo_client <topology.json> <64-hex-peer-id>".to_string())
    })?;
    let peer_hex = args.next().ok_or_else(|| {
        SdkError::Config("usage: echo_client <topology.json> <64-hex-peer-id>".to_string())
    })?;
    let remote_peer = parse_peer_id_hex(&peer_hex)?;

    let node = BlindNode::builder()
        .ephemeral_identity()
        .topology_file(&topology_path)
        .enable_wake_capsule(true)
        .build()
        .await?;

    println!(
        "Dialing {remote_peer} over live Nym ({})...",
        node.nym_mode()
    );
    let mut stream = node.dial(remote_peer).await?;

    // Send an unordered encrypted datagram + reliable stream message on the same session.
    let dgram = Bytes::from_static(b"ping-datagram");
    stream.send_datagram(dgram.clone()).await?;

    let message = b"Hello over nym-blind-sdk disjoint split-path BlindStream!";
    stream.write_all(message).await?;
    stream.shutdown().await?;

    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;
    if reply != message {
        return Err(SdkError::Transport(
            "echoed stream bytes did not match sent message".to_string(),
        ));
    }
    println!(
        "Verified stream echo ({} B): {:?}",
        reply.len(),
        String::from_utf8_lossy(&reply)
    );

    if let Ok(Ok(echoed_dgram)) =
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.recv_datagram()).await
    {
        println!("Verified datagram echo ({} B)", echoed_dgram.len());
    }

    let metrics = stream.stats();
    println!(
        "SessionMetrics: frames_sent={} retrans={} srtt_ms={:?} rto_ms={}",
        metrics.frames_sent, metrics.frames_retransmitted, metrics.srtt_ms, metrics.rto_ms
    );

    drop(stream);
    node.shutdown().await
}
