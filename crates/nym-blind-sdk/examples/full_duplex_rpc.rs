//! Full-duplex framed JSON-RPC + server-push event streaming over lock-free
//! [`MuxStream::split`] halves (`full_duplex_rpc.rs`).
//!
//! Demonstrates how to build typed application protocols (length-prefixed JSON request/response
//! RPC + concurrent full-duplex event push on sibling [`MuxStream`]s) over a single mutually
//! anonymous [`MuxSession`]:
//! - Stream `#1`: Request/Response JSON-RPC (`Ping`, `Blake3Hash`, `GetNodeInfo`).
//! - Stream `#3`: Lock-free full-duplex event stream using `mux_stream.split() -> (MuxReadHalf, MuxWriteHalf)`
//!   and independent half-close (`writer.finish().await`).
//!
//! Usage:
//! ```bash
//! # Self-contained run (uses existing topology.json or auto-spawns 4 embedded relays):
//! cargo run -p nym-blind-sdk --example full_duplex_rpc -- [live_topology.json]
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use nym_blind_sdk::mux::{MuxConfig, MuxStream};
use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, verify_manifest, verify_manifest_file, BlindNode,
    BlindRelayNode, EpochSeed, EpochTopology, IdentityKeypair, NymMixnetMode, PeerId,
    RecoveryProfile, RelayDescriptor, RelayId, SdkError,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_RPC_FRAME: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
enum RpcRequest {
    Ping { nonce: u64 },
    Sha256Hex { payload: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum RpcResponse {
    Pong { nonce: u64, server_peer: String },
    Digest { sha256_hex: String, len: usize },
}

async fn write_json_frame<T: Serialize>(stream: &mut MuxStream, msg: &T) -> Result<(), SdkError> {
    let bytes =
        serde_json::to_vec(msg).map_err(|e| SdkError::Mux(format!("JSON encode failed: {e}")))?;
    let len =
        u32::try_from(bytes.len()).map_err(|_| SdkError::Mux("RPC frame too large".into()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

async fn read_json_frame<T: DeserializeOwned>(
    stream: &mut MuxStream,
) -> Result<Option<T>, SdkError> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(SdkError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_RPC_FRAME {
        return Err(SdkError::Mux(format!(
            "RPC frame length {len} exceeds max {MAX_RPC_FRAME}"
        )));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    let decoded = serde_json::from_slice(&body)
        .map_err(|e| SdkError::Mux(format!("JSON decode failed: {e}")))?;
    Ok(Some(decoded))
}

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
    let descs: Vec<RelayDescriptor> = relays
        .iter()
        .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
        .collect();
    let a1 = IdentityKeypair::generate(&mut OsRng);
    let a2 = IdentityKeypair::generate(&mut OsRng);
    let pks: Vec<PeerId> = vec![a1.peer_id(), a2.peer_id()];
    let manifest = create_signed_manifest(epoch_id, epoch_seed, descs, 2, &pks, &[&a1, &a2])?;
    Ok((verify_manifest(&manifest, &pks, Some(2))?, mode, relays))
}

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let (topology, mode, relays) = load_or_spawn_topology(std::env::args().nth(1)).await?;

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

    // Server task handling both JSON-RPC streams (stream #1) and full-duplex split streams (stream #3):
    let server_task = tokio::spawn(async move {
        let (_remote, _snap, mux_sess, mut acceptor) =
            listener.accept_mux(MuxConfig::default()).await?;

        let mut handlers = tokio::task::JoinSet::new();
        while let Some(mut stream) = acceptor.accept().await {
            let sid = stream.stream_id();
            let srv_id_str = server_peer.to_string();
            handlers.spawn(async move {
                if sid == 1 {
                    // Typed length-prefixed JSON-RPC channel:
                    while let Some(req) = read_json_frame::<RpcRequest>(&mut stream).await? {
                        let resp = match req {
                            RpcRequest::Ping { nonce } => RpcResponse::Pong {
                                nonce,
                                server_peer: srv_id_str.clone(),
                            },
                            RpcRequest::Sha256Hex { payload } => RpcResponse::Digest {
                                sha256_hex: hex::encode(Sha256::digest(&payload)),
                                len: payload.len(),
                            },
                        };
                        write_json_frame(&mut stream, &resp).await?;
                    }
                    stream.shutdown().await?;
                } else {
                    // Full-duplex lock-free split channel (`MuxReadHalf` + `MuxWriteHalf`):
                    let (mut rx_half, mut tx_half) = stream.split();
                    while let Some(chunk) = rx_half.recv().await? {
                        let mut upper = chunk.to_vec();
                        upper.make_ascii_uppercase();
                        tx_half.write_all(&upper).await?;
                    }
                    tx_half.finish().await?;
                }
                Ok::<(), SdkError>(())
            });
        }
        while let Some(joined) = handlers.join_next().await {
            joined.map_err(|e| SdkError::Mux(format!("handler panicked: {e}")))??;
        }
        mux_sess.go_away().await;
        Ok::<_, SdkError>(listener)
    });

    // Client connects ONE MuxSession and drives JSON-RPC + full-duplex split stream concurrently:
    let mux = client.dial_mux(server_peer, MuxConfig::default()).await?;
    let mut rpc_stream = mux.open_stream().await?; // stream #1
    let event_stream = mux.open_stream().await?; // stream #3

    let rpc_client = async move {
        write_json_frame(&mut rpc_stream, &RpcRequest::Ping { nonce: 42 }).await?;
        let pong = read_json_frame::<RpcResponse>(&mut rpc_stream).await?;
        println!("[RPC #1] Response: {pong:?}");

        let blob = vec![0xCDu8; 8192];
        let expected_hex = hex::encode(Sha256::digest(&blob));
        write_json_frame(&mut rpc_stream, &RpcRequest::Sha256Hex { payload: blob }).await?;
        let digest_resp = read_json_frame::<RpcResponse>(&mut rpc_stream).await?;
        if digest_resp
            != Some(RpcResponse::Digest {
                sha256_hex: expected_hex,
                len: 8192,
            })
        {
            return Err(SdkError::Mux("unexpected RPC digest response".into()));
        }
        println!("[RPC #2] Verified remote SHA-256 over 8 KiB payload!");
        rpc_stream.shutdown().await?;
        Ok::<(), SdkError>(())
    };

    let split_client = async move {
        let (mut reader, mut writer) = event_stream.split();
        let writer_fut = async move {
            for i in 1..=3 {
                writer
                    .write_all(format!("live-event-{i};").as_bytes())
                    .await?;
            }
            // Half-close write half while reader continues draining server replies!
            writer.finish().await?;
            Ok::<(), SdkError>(())
        };
        let reader_fut = async move {
            let mut acc = Vec::new();
            while let Some(chunk) = reader.recv().await? {
                acc.extend_from_slice(&chunk);
            }
            Ok::<Vec<u8>, SdkError>(acc)
        };
        let ((), transformed) = tokio::try_join!(writer_fut, reader_fut)?;
        if transformed != b"LIVE-EVENT-1;LIVE-EVENT-2;LIVE-EVENT-3;" {
            return Err(SdkError::Mux("split stream transform mismatch".into()));
        }
        println!(
            "[Split Stream] Verified full-duplex uppercase stream: {:?}",
            String::from_utf8_lossy(&transformed)
        );
        Ok::<(), SdkError>(())
    };

    tokio::try_join!(rpc_client, split_client)?;
    mux.go_away().await;

    let listener = server_task
        .await
        .map_err(|e| SdkError::Transport(format!("server task panicked: {e}")))??;
    drop(listener);
    tokio::try_join!(client.shutdown(), server.shutdown())?;
    for r in relays {
        let _ = r.shutdown().await;
    }
    Ok(())
}
