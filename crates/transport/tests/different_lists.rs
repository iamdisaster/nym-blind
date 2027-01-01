#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Two peers whose relay lists are almost, but not exactly, the same.

use std::sync::Arc;
use std::time::Duration;

use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig};

fn short_config() -> TransportConfig {
    let mut cfg = TransportConfig::default();
    cfg.gateway_pool.pool_size = 1;
    cfg.control_retry_interval = Duration::from_millis(80);
    cfg.control_max_attempts = 4;
    cfg.dial_timeout = Duration::from_secs(4);
    cfg.initial_rto = Duration::from_millis(400);
    cfg.min_rto = Duration::from_millis(200);
    cfg.max_rto = Duration::from_secs(2);
    cfg.jitter_floor = Duration::from_millis(20);
    cfg.ack_delay = Duration::from_millis(20);
    cfg.surb_refresh_interval = Duration::from_secs(30);
    cfg.enable_wake_capsule_fallback = false;
    cfg.hop_scotch_interval = None;
    cfg
}

/// Anna knows relays 1, 2, 3 and 4, John knows 1, 2, 3 and 5. Which relays a session uses is
/// random, so several pairs make sure that the ones only one side knows take part.
#[tokio::test]
async fn peers_connect_although_each_has_a_relay_the_other_does_not_know() {
    let mixnet = LoopbackMixnet::new();
    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet.clone());
    let seed = EpochSeed::from_bytes([0x44; 32]);
    let mut relays = Vec::new();
    let mut all = Vec::new();
    for i in 1..=5u8 {
        let relay_id = RelayId::from_bytes([i; 32]);
        let endpoint = mixnet.spawn_relay_endpoint(relay_id).await.expect("relay");
        let handle = BlindRelay::spawn(RelayConfig::new(relay_id, 7, seed), endpoint);
        all.push(RelayDescriptor {
            relay_id,
            address: handle.relay_address(),
        });
        relays.push(handle);
    }
    let without = |left_out: usize| {
        let mut list = all.clone();
        list.remove(left_out);
        EpochTopology::from_unsigned(7, seed, list, 60, 0, 8).expect("topology")
    };
    let (anna_list, john_list) = (without(4), without(3));

    for pair in 0..8u8 {
        let anna_id = IdentityKeypair::generate(&mut OsRng);
        let anna_peer = anna_id.peer_id();
        let anna = BlindEndpoint::new(
            anna_id,
            anna_list.clone(),
            Arc::clone(&backend),
            short_config(),
        )
        .await
        .expect("anna");
        let john = BlindEndpoint::new(
            IdentityKeypair::generate(&mut OsRng),
            john_list.clone(),
            Arc::clone(&backend),
            short_config(),
        )
        .await
        .expect("john");

        let mut listener = anna.listen().await.expect("listen");
        let (dialed, accepted) = tokio::join!(
            john.dial(anna_peer),
            tokio::time::timeout(Duration::from_secs(8), listener.accept())
        );
        let mut john_stream = dialed.unwrap_or_else(|e| panic!("pair {pair}: dial: {e}"));
        let mut anna_stream = accepted.expect("accept timeout").expect("accept");

        let question = vec![pair; 8 * 1024];
        john_stream.write_all(&question).await.expect("write");
        john_stream.flush().await.expect("flush");
        let mut got = vec![0; question.len()];
        anna_stream.read_exact(&mut got).await.expect("read");
        assert_eq!(got, question);

        anna_stream.write_all(b"answer").await.expect("write back");
        anna_stream.flush().await.expect("flush back");
        let mut got = [0; 6];
        john_stream.read_exact(&mut got).await.expect("read back");
        assert_eq!(&got, b"answer");
    }
}
