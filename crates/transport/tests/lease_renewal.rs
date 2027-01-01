//! Sessions and listeners must outlive the lease of their relay channels.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{GatewayPoolConfig, LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig, TransportError};

const LEASE_SECS: u32 = 3;
const LEASE: Duration = Duration::from_secs(LEASE_SECS as u64);
/// Short buckets, so that a repeated registration gets a fresh proof of work.
const POW_BUCKET_SECS: u64 = 1;

fn config() -> TransportConfig {
    TransportConfig {
        // Two clients, so that the offline tests also cover a pool larger than the default.
        gateway_pool: GatewayPoolConfig {
            pool_size: 2,
            ..GatewayPoolConfig::default()
        },
        channel_ttl_secs: LEASE_SECS,
        surb_refresh_interval: Duration::from_millis(900),
        control_retry_interval: Duration::from_millis(80),
        dial_timeout: Duration::from_secs(4),
        initial_rto: Duration::from_millis(400),
        min_rto: Duration::from_millis(200),
        max_rto: Duration::from_secs(2),
        jitter_floor: Duration::from_millis(20),
        ack_delay: Duration::from_millis(20),
        enable_wake_capsule_fallback: false,
        hop_scotch_interval: None,
        ..TransportConfig::default()
    }
}

/// Four relays that cap every lease at [`LEASE`]; no relay is spare.
async fn cluster(mixnet: &LoopbackMixnet) -> (EpochTopology, Vec<BlindRelayHandle>) {
    let seed = EpochSeed::from_bytes([0x77; 32]);
    let mut descriptors = Vec::new();
    let mut handles = Vec::new();
    for i in 1..=4u8 {
        let relay_id = RelayId::from_bytes([i; 32]);
        let endpoint = mixnet
            .spawn_relay_endpoint(relay_id)
            .await
            .expect("loopback relay");
        let mut cfg = RelayConfig::new(relay_id, 1, seed);
        cfg.max_channel_ttl = LEASE;
        cfg.pow_bucket_secs = POW_BUCKET_SECS;
        cfg.sweep_interval = Duration::from_millis(500);
        let handle = BlindRelay::spawn(cfg, endpoint);
        descriptors.push(RelayDescriptor {
            relay_id: handle.relay_id(),
            address: handle.relay_address(),
        });
        handles.push(handle);
    }
    let topology = EpochTopology::from_unsigned(1, seed, descriptors, POW_BUCKET_SECS, 0, 8)
        .expect("topology");
    (topology, handles)
}

async fn endpoint(
    mixnet: &LoopbackMixnet,
    topology: &EpochTopology,
) -> (BlindEndpoint, core_crypto::PeerId) {
    let identity = IdentityKeypair::generate(&mut OsRng);
    let peer_id = identity.peer_id();
    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet.clone());
    let endpoint = BlindEndpoint::new(identity, topology.clone(), backend, config())
        .await
        .expect("endpoint");
    (endpoint, peer_id)
}

#[tokio::test(flavor = "multi_thread")]
async fn session_outlives_the_channel_lease() {
    let mixnet = LoopbackMixnet::new();
    let (topology, _relays) = cluster(&mixnet).await;
    let (server, server_id) = endpoint(&mixnet, &topology).await;
    let (client, _) = endpoint(&mixnet, &topology).await;

    let mut listener = server.listen().await.expect("listen");
    tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        let mut buf = [0u8; 4];
        while stream.read_exact(&mut buf).await.is_ok() {
            stream.write_all(&buf).await.expect("echo");
        }
    });

    let mut stream = client.dial(server_id).await.expect("dial");
    let start = Instant::now();
    while start.elapsed() < LEASE * 3 {
        stream.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("session silent after {:?}", start.elapsed()))
            .expect("read");
        assert_eq!(&buf, b"ping");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_listener_stays_reachable_after_the_lease() {
    let mixnet = LoopbackMixnet::new();
    let (topology, _relays) = cluster(&mixnet).await;
    let (server, server_id) = endpoint(&mixnet, &topology).await;
    let (client, _) = endpoint(&mixnet, &topology).await;

    let mut listener = server.listen().await.expect("listen");
    tokio::time::sleep(LEASE * 3).await;

    let accepted = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
    client.dial(server_id).await.expect("dial an idle listener");
    accepted.await.expect("join").expect("accept");
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_listener_is_not_renewed() {
    let mixnet = LoopbackMixnet::new();
    let (topology, _relays) = cluster(&mixnet).await;
    let (server, server_id) = endpoint(&mixnet, &topology).await;
    let (client, _) = endpoint(&mixnet, &topology).await;

    drop(server.listen().await.expect("listen"));
    tokio::time::sleep(LEASE * 3).await;

    let result = client.dial(server_id).await;
    assert!(
        matches!(result, Err(TransportError::PeerOffline)),
        "{:?}",
        result.map(|_| ())
    );
}
