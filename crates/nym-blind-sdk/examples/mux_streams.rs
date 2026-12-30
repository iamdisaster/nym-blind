//! Multiplexed concurrent `MuxStream` example over a single shared `BlindStream`.
//!
//! Opens two concurrent logical streams (an interactive chat channel and a 64 KiB bulk
//! transfer channel) over ONE underlying mutually anonymous `BlindStream`:
//!
//! ```bash
//! # Terminal 1 (server)
//! cargo run -p nym-blind-sdk --example mux_streams -- listen live_topology.json server.json
//!
//! # Terminal 2 (client)
//! cargo run -p nym-blind-sdk --example mux_streams -- dial live_topology.json <PEER_ID_HEX>
//! ```

#![deny(clippy::unwrap_used, clippy::expect_used)]

use nym_blind_sdk::mux::MuxConfig;
use nym_blind_sdk::{load_or_generate_keyfile, parse_peer_id_hex, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let mut args = std::env::args().skip(1);
    let role = args.next().unwrap_or_default();
    let topology_path = args.next().ok_or_else(|| {
        SdkError::Config(
            "usage: mux_streams <listen|dial> <topology.json> <key.json|peer_id_hex>".to_string(),
        )
    })?;

    match role.as_str() {
        "listen" => {
            let key_path = args.next().unwrap_or_else(|| "mux_server.json".to_string());
            let identity = load_or_generate_keyfile(&key_path, Some("mux-server"))?;
            let node = BlindNode::builder()
                .identity(identity)
                .topology_file(&topology_path)
                .build()
                .await?;
            let mut listener = node.listen().await?;
            println!("Mux server listening as PeerId {}", node.peer_id());

            let (remote, _snap, mux_session, mut acceptor) =
                listener.accept_mux(MuxConfig::default()).await?;
            println!("Accepted multiplexed BlindStream from {remote}");

            let mut tasks = tokio::task::JoinSet::new();
            while let Some(mut mux_stream) = acceptor.accept().await {
                let sid = mux_stream.stream_id();
                tasks.spawn(async move {
                    let mut buf = Vec::new();
                    mux_stream.read_to_end(&mut buf).await?;
                    println!("  [stream #{sid}] echoing {} bytes", buf.len());
                    mux_stream.write_all(&buf).await?;
                    mux_stream.shutdown().await
                });
            }
            while tasks.join_next().await.is_some() {}
            mux_session.go_away().await;
            drop(listener);
            node.shutdown().await
        }
        "dial" => {
            let peer_hex = args.next().ok_or_else(|| {
                SdkError::Config("missing <64-hex-peer-id> for `dial`".to_string())
            })?;
            let remote_peer = parse_peer_id_hex(&peer_hex)?;
            let node = BlindNode::builder()
                .ephemeral_identity()
                .topology_file(&topology_path)
                .build()
                .await?;

            // Establish ONE BlindStream and multiplex concurrent chat + bulk streams over it.
            let mux = node.dial_mux(remote_peer, MuxConfig::default()).await?;
            let mut chat_stream = mux.open_stream().await?;
            let mut bulk_stream = mux.open_stream().await?;

            let chat_task = async move {
                let msg = b"chat: concurrent logical channel #1";
                chat_stream.write_all(msg).await?;
                chat_stream.shutdown().await?;
                let mut reply = Vec::new();
                chat_stream.read_to_end(&mut reply).await?;
                Ok::<bool, std::io::Error>(reply == msg)
            };

            let bulk_task = async move {
                let payload = vec![0xA5u8; 64 * 1024];
                bulk_stream.write_all(&payload).await?;
                bulk_stream.shutdown().await?;
                let mut reply = Vec::with_capacity(payload.len());
                bulk_stream.read_to_end(&mut reply).await?;
                Ok::<bool, std::io::Error>(reply == payload)
            };

            let (chat_ok, bulk_ok) = tokio::try_join!(chat_task, bulk_task)?;
            if !chat_ok || !bulk_ok {
                return Err(SdkError::Mux("multiplexed echo verification failed".into()));
            }
            println!("Verified concurrent chat + 64 KiB bulk MuxStreams over 1 BlindStream!");

            mux.go_away().await;
            node.shutdown().await
        }
        _ => Err(SdkError::Config(
            "expected first argument to be `listen` or `dial`".to_string(),
        )),
    }
}
