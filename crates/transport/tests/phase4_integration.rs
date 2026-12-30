#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{MixnetBackend, NymSdkBackend, NymSdkBackendConfig};
use rand::rngs::OsRng;
use rand::RngCore;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig};
use wire::TrafficProfile;

async fn spawn_live_relays(
    relay_count: usize,
) -> (Arc<dyn MixnetBackend>, EpochTopology, Vec<BlindRelayHandle>) {
    let backend: Arc<dyn MixnetBackend> = NymSdkBackend::new(NymSdkBackendConfig::default());
    let epoch_id = 1u64;
    let mut seed_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut seed_bytes);
    let epoch_seed = EpochSeed::from_bytes(seed_bytes);

    let mut set = tokio::task::JoinSet::new();
    for i in 0..relay_count {
        let b = Arc::clone(&backend);
        set.spawn(async move {
            let mut rid = [0u8; 32];
            OsRng.fill_bytes(&mut rid);
            rid[0] = (i as u8) + 1;
            let relay_id = RelayId::from_bytes(rid);
            let ep = b
                .spawn_relay_endpoint(relay_id)
                .await
                .expect("spawn live Nym relay");
            BlindRelay::spawn(RelayConfig::new(relay_id, epoch_id, epoch_seed), ep)
        });
    }

    let mut handles = Vec::with_capacity(relay_count);
    while let Some(res) = set.join_next().await {
        handles.push(res.expect("relay task"));
    }

    let descriptors = handles
        .iter()
        .map(|h| RelayDescriptor {
            relay_id: h.relay_id(),
            address: h.relay_address(),
        })
        .collect();
    let topology = EpochTopology::new(epoch_id, epoch_seed, descriptors).expect("topology");
    (backend, topology, handles)
}

#[tokio::test]
#[ignore = "requires live Nym mixnet network"]
async fn live_nym_hop_scotch_rotation_preserves_disjointness() {
    let (backend, topology, relays) = spawn_live_relays(6).await;

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let cfg = TransportConfig::default();

    let (anna_res, john_res) = tokio::join!(
        BlindEndpoint::new(
            anna_id.clone(),
            topology.clone(),
            Arc::clone(&backend),
            cfg.clone()
        ),
        BlindEndpoint::new(john_id, topology, backend, cfg)
    );
    let anna_ep = anna_res.expect("Anna ep");
    let john_ep = john_res.expect("John ep");

    let mut listener = anna_ep.listen().await.expect("listen");
    let (j_res, a_res) = tokio::join!(john_ep.dial(anna_id.peer_id()), listener.accept());
    let mut john = j_res.expect("dial");
    let mut anna = a_res.expect("accept");

    let before_rx: HashSet<RelayId> = john.rx_relays().into_iter().collect();
    john.trigger_rotation().await.expect("trigger rotation");

    // Stream data while Make-Before-Break rotation completes over live Nym.
    let mut payload = vec![0u8; 8 * 1024];
    OsRng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let ((), got) = tokio::join!(
        async {
            for chunk in payload.chunks(2048) {
                john.write_all(chunk).await.expect("write");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            john.shutdown().await.expect("shutdown");
        },
        async {
            let mut out = Vec::new();
            anna.read_to_end(&mut out).await.expect("read");
            out
        }
    );

    assert_eq!(blake3::hash(&got), expected);

    let snap = john.active_relay_snapshot();
    let tx_set: HashSet<RelayId> = snap.tx_active.iter().copied().collect();
    let rx_set: HashSet<RelayId> = snap.rx_active.iter().copied().collect();
    assert!(tx_set.is_disjoint(&rx_set));
    assert_ne!(rx_set, before_rx, "expected Rx relay set to rotate");

    drop(john);
    drop(anna);
    drop(listener);
    tokio::join!(anna_ep.shutdown(), john_ep.shutdown());
    for r in relays {
        let _ = r.shutdown().await;
    }
}

#[tokio::test]
#[ignore = "requires live Nym mixnet network"]
async fn live_nym_offline_to_online_wake_capsule_handoff() {
    let (backend, topology, relays) = spawn_live_relays(4).await;

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let cfg = TransportConfig {
        enable_wake_capsule_fallback: true,
        wake_poll_interval: Duration::from_secs(3),
        ..TransportConfig::default()
    };

    let (anna_res, john_res) = tokio::join!(
        BlindEndpoint::new(
            anna_id.clone(),
            topology.clone(),
            Arc::clone(&backend),
            cfg.clone()
        ),
        BlindEndpoint::new(john_id, topology, backend, cfg)
    );
    let anna_ep = anna_res.expect("Anna ep");
    let john_ep = john_res.expect("John ep");

    let anna_peer = anna_id.peer_id();
    let dial_task = tokio::spawn(async move { john_ep.dial(anna_peer).await });

    // Let John detect PeerOffline and deposit WakeCapsules across k=3 HRW relays.
    tokio::time::sleep(Duration::from_secs(12)).await;

    let mut listener = anna_ep.listen().await.expect("Anna wakes up and listens");
    let (a_res, j_res) = tokio::join!(listener.accept(), dial_task);
    let mut anna = a_res.expect("Anna accepts woken stream");
    let mut john = j_res.expect("dial join").expect("John woken dial");

    let tx_set: HashSet<RelayId> = john.tx_relays().into_iter().collect();
    let rx_set: HashSet<RelayId> = john.rx_relays().into_iter().collect();
    assert!(tx_set.is_disjoint(&rx_set));

    john.write_all(b"woken-over-live-nym").await.expect("write");
    john.shutdown().await.expect("shutdown");
    let mut buf = Vec::new();
    anna.read_to_end(&mut buf).await.expect("read");
    assert_eq!(buf, b"woken-over-live-nym");

    drop(john);
    drop(anna);
    drop(listener);
    anna_ep.shutdown().await;
    for r in relays {
        let _ = r.shutdown().await;
    }
}

#[tokio::test]
#[ignore = "requires live Nym mixnet network"]
async fn live_nym_constant_rate_dummy_pacing_vs_elastic_bulk() {
    let (backend, topology, relays) = spawn_live_relays(4).await;

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let cfg = TransportConfig {
        default_profile: TrafficProfile::ConstantRate { interval_ms: 400 },
        ..TransportConfig::default()
    };

    let (anna_res, john_res) = tokio::join!(
        BlindEndpoint::new(
            anna_id.clone(),
            topology.clone(),
            Arc::clone(&backend),
            cfg.clone()
        ),
        BlindEndpoint::new(john_id, topology, backend, cfg)
    );
    let anna_ep = anna_res.expect("Anna ep");
    let john_ep = john_res.expect("John ep");

    let mut listener = anna_ep.listen().await.expect("listen");
    let (j_res, a_res) = tokio::join!(john_ep.dial(anna_id.peer_id()), listener.accept());
    let john = j_res.expect("dial");
    let _anna = a_res.expect("accept");

    let before = john.stats();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after = john.stats();
    assert!(
        after.dummy_frames_sent > before.dummy_frames_sent,
        "ConstantRate must emit encrypted dummy frames over live Nym during idle periods"
    );

    drop(john);
    drop(_anna);
    drop(listener);
    tokio::join!(anna_ep.shutdown(), john_ep.shutdown());
    for r in relays {
        let _ = r.shutdown().await;
    }
}
