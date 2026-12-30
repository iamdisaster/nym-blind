//! Application-agnostic multiplexed TCP tunnel (`tcp_tunnel.rs`).
//!
//! Shows how to embed Tor-Onion-Service-style TCP exposing and local TCP port forwarding
//! inside your own Rust application using [`BlindNode`], [`MuxSession`], and
//! [`nym_blind_sdk::mux::proxy_tcp_and_mux`] — including bounded concurrency and an
//! automatic background reconnect supervisor.
//!
//! Modes:
//! ```bash
//! # 1. Expose a local TCP service (e.g. OpenSSH on 127.0.0.1:22 or HTTP on 127.0.0.1:8080):
//! cargo run -p nym-blind-sdk --example tcp_tunnel -- expose live_topology.json 127.0.0.1:8080 service.key.json
//!
//! # 2. Forward a local TCP port to the exposed service's PeerId:
//! cargo run -p nym-blind-sdk --example tcp_tunnel -- forward live_topology.json <64-HEX-PEER-ID> 127.0.0.1:9090
//!
//! # 3. Self-contained end-to-end localhost HTTP tunnel test (auto-spawns relays if topology omitted):
//! cargo run -p nym-blind-sdk --example tcp_tunnel -- self-test [live_topology.json]
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use nym_blind_sdk::mux::{proxy_tcp_and_mux, MuxConfig, MuxSession};
use nym_blind_sdk::{
    create_signed_manifest, load_or_generate_keyfile, parse_peer_id_hex, relay_descriptor,
    verify_manifest, verify_manifest_file, BlindListener, BlindNode, BlindRelayNode, EpochSeed,
    EpochTopology, IdentityKeypair, NymMixnetMode, PeerId, RecoveryProfile, RelayDescriptor,
    RelayId, SdkError,
};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};

/// Spawn an anonymous TCP service loop forwarding incoming `MuxStream`s to `target_addr`.
async fn serve_exposed_tcp(
    mut listener: BlindListener,
    target_addr: String,
) -> Result<(), SdkError> {
    let session_limit = Arc::new(Semaphore::new(16));
    let target = Arc::new(target_addr);

    loop {
        let (remote_peer, _snap, _mux_sess, mut acceptor) =
            listener.accept_mux(MuxConfig::default()).await?;
        let Ok(permit) = Arc::clone(&session_limit).try_acquire_owned() else {
            continue;
        };
        println!("Accepted multiplexed TCP tunnel session from {remote_peer}");

        let target_clone = Arc::clone(&target);
        tokio::spawn(async move {
            let _permit = permit;
            while let Some(mut mux_stream) = acceptor.accept().await {
                let t = Arc::clone(&target_clone);
                tokio::spawn(async move {
                    match TcpStream::connect(t.as_str()).await {
                        Ok(tcp) => {
                            let _ = tcp.set_nodelay(true);
                            let _ = proxy_tcp_and_mux(tcp, mux_stream).await;
                        }
                        Err(_) => {
                            mux_stream.reset().await;
                        }
                    }
                });
            }
        });
    }
}

/// Bind `bind_addr`, maintain a persistent `MuxSession` to `remote_peer` with auto-reconnect,
/// and proxy every local TCP connection transparently over the shared `BlindStream`.
async fn run_local_tcp_forwarder(
    node: Arc<BlindNode>,
    remote_peer: PeerId,
    tcp_listener: TcpListener,
) -> Result<(), SdkError> {
    let initial_mux = node.dial_mux(remote_peer, MuxConfig::default()).await?;
    let active_mux: Arc<RwLock<Option<MuxSession>>> = Arc::new(RwLock::new(Some(initial_mux)));

    // Auto-reconnect supervisor task:
    {
        let sup_node = Arc::clone(&node);
        let sup_mux = Arc::clone(&active_mux);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                if let Some(sess) = sup_mux.read().await.clone() {
                    sess.closed().await;
                    *sup_mux.write().await = None;
                }
                match sup_node.dial_mux(remote_peer, MuxConfig::default()).await {
                    Ok(fresh) => {
                        *sup_mux.write().await = Some(fresh);
                        backoff = Duration::from_secs(2);
                    }
                    Err(_) => {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
            }
        });
    }

    loop {
        let (tcp, _) = tcp_listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        if let Some(mux) = active_mux.read().await.clone().filter(|m| !m.is_closed()) {
            tokio::spawn(async move {
                if let Ok(mux_stream) = mux.open_stream().await {
                    let _ = proxy_tcp_and_mux(tcp, mux_stream).await;
                }
            });
        }
    }
}

async fn run_self_test(topology_arg: Option<String>) -> Result<(), SdkError> {
    let (topology, mode, relays): (EpochTopology, NymMixnetMode, Vec<BlindRelayNode>) =
        if let Some(path) = topology_arg {
            (
                verify_manifest_file(path, &[], None)?,
                NymMixnetMode::NymDefault,
                Vec::new(),
            )
        } else {
            println!("[Self-Test] Spawning 4 embedded Blind Relays...");
            let mode = NymMixnetMode::NymDevelopment;
            let epoch_id = 1u64;
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            let epoch_seed = EpochSeed::from_bytes(seed);

            let mut rs = Vec::with_capacity(4);
            for i in 0u8..4 {
                let mut rid = [0u8; 32];
                OsRng.fill_bytes(&mut rid);
                rid[0] = i + 1;
                rs.push(
                    BlindRelayNode::builder()
                        .relay_id(RelayId::from_bytes(rid))
                        .epoch_id(epoch_id)
                        .epoch_seed(epoch_seed)
                        .nym_mode(mode)
                        .build_and_start()
                        .await?,
                );
            }
            let descs: Vec<RelayDescriptor> = rs
                .iter()
                .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
                .collect();
            let a1 = IdentityKeypair::generate(&mut OsRng);
            let a2 = IdentityKeypair::generate(&mut OsRng);
            let pks = vec![a1.peer_id(), a2.peer_id()];
            let m = create_signed_manifest(epoch_id, epoch_seed, descs, 2, &pks, &[&a1, &a2])?;
            (verify_manifest(&m, &pks, Some(2))?, mode, rs)
        };

    // 1. Start a tiny localhost HTTP server on an ephemeral TCP port:
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let http_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = origin_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req).await;
                let body = b"HTTP/1.1 200 OK\r\nContent-Length: 31\r\nConnection: close\r\n\r\nHello from hidden TCP HTTP app!";
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // 2. Expose `origin_addr` anonymously via BlindNode:
    let expose_node = BlindNode::builder()
        .ephemeral_identity()
        .verified_topology(topology.clone())
        .nym_mode(mode)
        .gateways(1)
        .recovery_profile(RecoveryProfile::Interactive)
        .build()
        .await?;
    let service_peer = expose_node.peer_id();
    let blind_listener = expose_node.listen().await?;
    let expose_task = tokio::spawn(serve_exposed_tcp(blind_listener, origin_addr.to_string()));

    // 3. Forward an ephemeral local TCP port over a single shared MuxSession:
    let forward_node = Arc::new(
        BlindNode::builder()
            .ephemeral_identity()
            .verified_topology(topology)
            .nym_mode(mode)
            .gateways(1)
            .recovery_profile(RecoveryProfile::Interactive)
            .build()
            .await?,
    );
    let local_proxy = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = local_proxy.local_addr()?;
    let fwd_task = tokio::spawn(run_local_tcp_forwarder(
        Arc::clone(&forward_node),
        service_peer,
        local_proxy,
    ));

    // Wait briefly for initial MuxSession establishment, then send 2 sequential TCP HTTP requests
    // over the SAME warm Nym BlindStream!
    tokio::time::sleep(Duration::from_secs(10)).await;
    for req_num in 1..=2 {
        let mut client_tcp = TcpStream::connect(proxy_addr).await?;
        client_tcp
            .write_all(b"GET / HTTP/1.1\r\nHost: hidden\r\nConnection: close\r\n\r\n")
            .await?;
        client_tcp.shutdown().await?;
        let mut resp = Vec::new();
        client_tcp.read_to_end(&mut resp).await?;
        let text = String::from_utf8_lossy(&resp);
        if !text.ends_with("Hello from hidden TCP HTTP app!") {
            return Err(SdkError::Transport(format!(
                "unexpected HTTP response #{req_num}: {text}"
            )));
        }
        println!(
            "[Self-Test] Verified tunneled HTTP request #{req_num}: {} B",
            resp.len()
        );
    }

    fwd_task.abort();
    expose_task.abort();
    http_task.abort();
    let _ = expose_node.shutdown().await;
    if let Ok(owned_fwd) = Arc::try_unwrap(forward_node) {
        let _ = owned_fwd.shutdown().await;
    }
    for r in relays {
        let _ = r.shutdown().await;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let mut args = std::env::args().skip(1);
    let sub = args.next().unwrap_or_default();

    match sub.as_str() {
        "expose" => {
            let topo = args.next().ok_or_else(|| {
                SdkError::Config(
                    "usage: tcp_tunnel expose <topology.json> <target_host:port> [key.json]".into(),
                )
            })?;
            let target = args.next().ok_or_else(|| {
                SdkError::Config("missing <target_host:port> (e.g. 127.0.0.1:8080)".into())
            })?;
            let key_path = args
                .next()
                .unwrap_or_else(|| "tunnel_service.key.json".into());
            let key = load_or_generate_keyfile(key_path, Some("exposed-tcp-service"))?;

            let node = BlindNode::builder()
                .identity(key)
                .topology_file(topo)
                .recovery_profile(RecoveryProfile::Interactive)
                .build()
                .await?;
            println!(
                "Exposing {target} anonymously as PeerId: {}",
                node.peer_id()
            );
            let listener = node.listen().await?;
            tokio::select! {
                res = serve_exposed_tcp(listener, target) => res?,
                _ = tokio::signal::ctrl_c() => {}
            }
            node.shutdown().await
        }
        "forward" => {
            let topo = args.next().ok_or_else(|| {
                SdkError::Config(
                    "usage: tcp_tunnel forward <topology.json> <64-hex-peer-id> <bind_host:port>"
                        .into(),
                )
            })?;
            let peer_hex = args
                .next()
                .ok_or_else(|| SdkError::Config("missing <64-hex-peer-id>".into()))?;
            let bind_addr = args.next().unwrap_or_else(|| "127.0.0.1:9090".into());

            let remote_peer = parse_peer_id_hex(&peer_hex)?;
            let node = Arc::new(
                BlindNode::builder()
                    .ephemeral_identity()
                    .topology_file(topo)
                    .recovery_profile(RecoveryProfile::Interactive)
                    .enable_wake_capsule(true)
                    .build()
                    .await?,
            );
            let tcp_listener = TcpListener::bind(&bind_addr).await?;
            println!("Forwarding {bind_addr} -> {remote_peer} over multiplexed BlindStream...");
            tokio::select! {
                res = run_local_tcp_forwarder(Arc::clone(&node), remote_peer, tcp_listener) => res?,
                _ = tokio::signal::ctrl_c() => {}
            }
            if let Ok(owned) = Arc::try_unwrap(node) {
                owned.shutdown().await?;
            }
            Ok(())
        }
        "self-test" => run_self_test(args.next()).await,
        _ => Err(SdkError::Config(
            "usage: tcp_tunnel <expose|forward|self-test> ...".into(),
        )),
    }
}
