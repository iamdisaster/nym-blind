#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashSet;
use std::sync::Arc;

use core_crypto::{EpochSeed, IdentityKeypair, PeerId, RelayId};
use mixnet_adapter::{MixnetBackend, NymSdkBackend, NymSdkBackendConfig};
use rand::rngs::OsRng;
use rand::RngCore;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{
    BlindEndpoint, EpochTopology, RelayDescriptor, SignedTopologyManifest, TransportConfig,
    TransportError,
};

async fn spawn_live_cluster(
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
            let cfg = RelayConfig::new(relay_id, epoch_id, epoch_seed);
            BlindRelay::spawn(cfg, ep)
        });
    }

    let mut handles = Vec::with_capacity(relay_count);
    while let Some(res) = set.join_next().await {
        handles.push(res.expect("relay task"));
    }

    let descriptors: Vec<RelayDescriptor> = handles
        .iter()
        .map(|h| RelayDescriptor {
            relay_id: h.relay_id(),
            address: h.relay_address(),
        })
        .collect();
    let raw_topo = EpochTopology::new(epoch_id, epoch_seed, descriptors).expect("topology");

    let auths = [
        IdentityKeypair::generate(&mut OsRng),
        IdentityKeypair::generate(&mut OsRng),
        IdentityKeypair::generate(&mut OsRng),
    ];
    let auth_pks: Vec<PeerId> = auths.iter().map(IdentityKeypair::peer_id).collect();
    let manifest =
        SignedTopologyManifest::create_and_sign(&raw_topo, 2, &auth_pks, &[&auths[0], &auths[2]])
            .expect("sign manifest");
    let verified = manifest
        .verify_with_trust_root(&auth_pks, 2)
        .expect("verify manifest");

    (backend, verified, handles)
}

#[tokio::test]
#[ignore = "requires live Nym mixnet network"]
async fn live_nym_hrw_discovery_disjoint_stream_datagrams_and_32kib_transfer() {
    let (backend, topology, relays) = spawn_live_cluster(4).await;

    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let cfg = TransportConfig::default();

    let (anna_ep_res, john_ep_res) = tokio::join!(
        BlindEndpoint::new(
            anna_id.clone(),
            topology.clone(),
            Arc::clone(&backend),
            cfg.clone()
        ),
        BlindEndpoint::new(john_id, topology, backend, cfg)
    );
    let anna_ep = anna_ep_res.expect("Anna endpoint");
    let john_ep = john_ep_res.expect("John endpoint");

    let mut listener = anna_ep.listen().await.expect("Anna listen");
    let (john_res, anna_res) = tokio::join!(john_ep.dial(anna_id.peer_id()), listener.accept());
    let mut john = john_res.expect("John dial");
    let mut anna = anna_res.expect("Anna accept");

    // Verify strict Tx ∩ Rx == ∅ invariant.
    let j_tx: HashSet<RelayId> = john.tx_relays().into_iter().collect();
    let j_rx: HashSet<RelayId> = john.rx_relays().into_iter().collect();
    assert!(j_tx.len() >= 2 && j_rx.len() >= 2);
    assert!(
        j_tx.is_disjoint(&j_rx),
        "Tx and Rx relays must be strictly disjoint"
    );

    // Unordered datagram exchange.
    john.send_datagram(bytes::Bytes::from_static(b"live-nym-dgram"))
        .await
        .expect("send dgram");
    let got_dgram = anna.recv_datagram().await.expect("recv dgram");
    assert_eq!(got_dgram.as_ref(), b"live-nym-dgram");

    // 32 KiB bidirectional echo with BLAKE3 verification.
    let mut payload = vec![0u8; 32 * 1024];
    OsRng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let (j_echo, a_len) = tokio::join!(
        async {
            john.write_all(&payload).await.expect("john write");
            john.shutdown().await.expect("john shutdown");
            let mut out = Vec::new();
            john.read_to_end(&mut out).await.expect("john read");
            out
        },
        async {
            let mut buf = Vec::new();
            anna.read_to_end(&mut buf).await.expect("anna read");
            anna.write_all(&buf).await.expect("anna echo");
            anna.shutdown().await.expect("anna shutdown");
            buf.len()
        }
    );

    assert_eq!(a_len, payload.len());
    assert_eq!(j_echo.len(), payload.len());
    assert_eq!(blake3::hash(&j_echo), expected);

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
async fn live_nym_dial_offline_peer_returns_peer_offline() {
    let (backend, topology, relays) = spawn_live_cluster(4).await;

    let john_id = IdentityKeypair::generate(&mut OsRng);
    let offline_peer = IdentityKeypair::generate(&mut OsRng).peer_id();
    let cfg = TransportConfig {
        enable_wake_capsule_fallback: false,
        ..TransportConfig::default()
    };

    let john_ep = BlindEndpoint::new(john_id, topology, backend, cfg)
        .await
        .expect("John endpoint");

    let err = john_ep
        .dial(offline_peer)
        .await
        .expect_err("offline peer must return PeerOffline");
    assert!(
        matches!(err, TransportError::PeerOffline),
        "expected PeerOffline, got {err:?}"
    );

    john_ep.shutdown().await;
    for r in relays {
        let _ = r.shutdown().await;
    }
}
