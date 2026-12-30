#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, GraceEpoch, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig};

fn short_config(enable_wake: bool) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    cfg.gateway_pool.pool_size = 1;
    cfg.control_retry_interval = Duration::from_millis(80);
    cfg.control_max_attempts = 4;
    cfg.dial_timeout = Duration::from_secs(4);
    cfg.wake_wait_timeout = Duration::from_secs(6);
    cfg.wake_poll_interval = Duration::from_millis(150);
    cfg.initial_rto = Duration::from_millis(400);
    cfg.min_rto = Duration::from_millis(200);
    cfg.max_rto = Duration::from_secs(2);
    cfg.jitter_floor = Duration::from_millis(20);
    cfg.ack_delay = Duration::from_millis(20);
    cfg.surb_refresh_interval = Duration::from_secs(30);
    cfg.enable_wake_capsule_fallback = enable_wake;
    cfg.hop_scotch_interval = None;
    cfg
}

async fn spawn_dual_epoch_cluster(
    mixnet: &LoopbackMixnet,
    primary_id: u64,
    primary_seed: EpochSeed,
    grace_id: u64,
    grace_seed: EpochSeed,
) -> (EpochTopology, EpochTopology, Vec<BlindRelayHandle>) {
    let mut descriptors = Vec::new();
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let relay_id = RelayId::from_bytes([i + 1; 32]);
        let endpoint = mixnet
            .spawn_relay_endpoint(relay_id)
            .await
            .expect("loopback relay");
        let mut cfg = RelayConfig::new(relay_id, primary_id, primary_seed);
        cfg.grace_epoch = Some(GraceEpoch {
            epoch_id: grace_id,
            epoch_seed: grace_seed,
            expires_at_unix_secs: None,
        });
        let handle = BlindRelay::spawn(cfg, endpoint);
        descriptors.push(RelayDescriptor {
            relay_id: handle.relay_id(),
            address: handle.relay_address(),
        });
        handles.push(handle);
    }

    let primary =
        EpochTopology::from_unsigned(primary_id, primary_seed, descriptors.clone(), 60, 0, 8)
            .expect("primary");
    let grace =
        EpochTopology::from_unsigned(grace_id, grace_seed, descriptors, 60, 0, 8).expect("grace");
    (primary, grace, handles)
}

async fn exchange(a: &mut transport::BlindStream, b: &mut transport::BlindStream, payload: &[u8]) {
    a.write_all(payload).await.expect("write");
    a.shutdown().await.expect("shutdown");
    let mut got = Vec::new();
    b.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, payload);
}

#[tokio::test]
async fn cutover_listen_dial_across_primary_and_grace_epochs() {
    let mixnet = LoopbackMixnet::new();
    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet.clone());
    let primary_seed = EpochSeed::from_bytes([0x22; 32]);
    let grace_seed = EpochSeed::from_bytes([0x11; 32]);
    let (primary, grace, _relays) =
        spawn_dual_epoch_cluster(&mixnet, 2, primary_seed, 1, grace_seed).await;

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let anna_peer = anna_id.peer_id();
    let john_peer = john_id.peer_id();

    let anna = Arc::new(
        BlindEndpoint::new_with_grace(
            anna_id,
            primary.clone(),
            Some(grace.clone()),
            None,
            Arc::clone(&backend),
            short_config(false),
        )
        .await
        .expect("anna"),
    );
    let john = Arc::new(
        BlindEndpoint::new(
            john_id,
            grace.clone(),
            Arc::clone(&backend),
            short_config(false),
        )
        .await
        .expect("john"),
    );

    let mut anna_listener = anna.listen().await.expect("anna listen");
    let john_dial_anna = tokio::spawn({
        let john = Arc::clone(&john);
        async move { john.dial(anna_peer).await }
    });
    let mut anna_stream = tokio::time::timeout(Duration::from_secs(8), anna_listener.accept())
        .await
        .expect("anna accept timeout")
        .expect("anna accept");
    let mut john_stream = john_dial_anna
        .await
        .expect("john dial join")
        .expect("john dial anna");
    exchange(&mut john_stream, &mut anna_stream, b"john-to-anna-grace").await;

    let mut john_listener = john.listen().await.expect("john listen");
    let anna_dial_john = tokio::spawn({
        let anna = Arc::clone(&anna);
        async move { anna.dial(john_peer).await }
    });
    let mut john_stream = tokio::time::timeout(Duration::from_secs(8), john_listener.accept())
        .await
        .expect("john accept timeout")
        .expect("john accept");
    let mut anna_stream = anna_dial_john
        .await
        .expect("anna dial join")
        .expect("anna dial john");
    exchange(&mut anna_stream, &mut john_stream, b"anna-to-john-fallback").await;
}

#[tokio::test]
async fn cutover_wake_falls_back_to_grace_epoch() {
    let mixnet = LoopbackMixnet::new();
    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet.clone());
    let primary_seed = EpochSeed::from_bytes([0x32; 32]);
    let grace_seed = EpochSeed::from_bytes([0x21; 32]);
    let (primary, grace, _relays) =
        spawn_dual_epoch_cluster(&mixnet, 2, primary_seed, 1, grace_seed).await;

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let john_peer = john_id.peer_id();

    let anna = BlindEndpoint::new_with_grace(
        anna_id,
        primary,
        Some(grace.clone()),
        None,
        Arc::clone(&backend),
        short_config(true),
    )
    .await
    .expect("anna");
    let john = BlindEndpoint::new(john_id, grace, Arc::clone(&backend), short_config(true))
        .await
        .expect("john");

    let dial = tokio::spawn(async move { anna.dial(john_peer).await });
    tokio::time::sleep(Duration::from_millis(700)).await;
    let mut john_listener = john.listen().await.expect("john listen");
    let mut john_stream = tokio::time::timeout(Duration::from_secs(12), john_listener.accept())
        .await
        .expect("wake accept timeout")
        .expect("wake accept");
    let mut anna_stream = tokio::time::timeout(Duration::from_secs(12), dial)
        .await
        .expect("wake dial timeout")
        .expect("wake dial join")
        .expect("wake dial");
    exchange(&mut anna_stream, &mut john_stream, b"wake-over-grace").await;
}
