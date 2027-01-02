//! A call prefers relays where the caller is not registered itself: a relay that gets both the
//! registration and the call of a peer can tell who calls whom.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use core_crypto::{EpochSeed, IdentityKeypair, PeerId, RelayId};
use mixnet_adapter::{
    BlindInboundPacket, BlindRelayEndpoint, LoopbackMixnet, MixnetAddress, MixnetBackend,
    MixnetError, ReplySurb,
};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::time::timeout;
use transport::{
    BlindEndpoint, BlindListener, EpochTopology, RelayDescriptor, TransportConfig, TransportError,
};
use wire::RelayMessage;

const PATIENCE: Duration = Duration::from_secs(20);

type Calls = Arc<Mutex<BTreeSet<RelayId>>>;

/// Notes which relays were asked to pass on a call or to keep a wake capsule.
struct Curious {
    inner: Arc<dyn BlindRelayEndpoint>,
    relay_id: RelayId,
    calls: Calls,
}

#[async_trait]
impl BlindRelayEndpoint for Curious {
    fn relay_address(&self) -> MixnetAddress {
        self.inner.relay_address()
    }

    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError> {
        let packet = self.inner.recv_blind().await?;
        if let Ok(RelayMessage::DeliverIntro { .. } | RelayMessage::DepositWakeCapsule { .. }) =
            RelayMessage::decode(&packet.payload)
        {
            self.calls.lock().unwrap().insert(self.relay_id);
        }
        Ok(packet)
    }

    async fn reply_with_surb(&self, surb: ReplySurb, payload: Vec<u8>) -> Result<(), MixnetError> {
        self.inner.reply_with_surb(surb, payload).await
    }
}

struct Cluster {
    mixnet: LoopbackMixnet,
    topology: EpochTopology,
    relays: Vec<BlindRelayHandle>,
    calls: Calls,
}

impl Cluster {
    async fn new() -> Self {
        let mixnet = LoopbackMixnet::new();
        let seed = EpochSeed::from_bytes([0x66; 32]);
        let calls = Calls::default();
        let mut relays = Vec::new();
        for i in 1..=5 {
            let relay_id = RelayId::from_bytes([i; 32]);
            let endpoint = Curious {
                inner: mixnet.spawn_relay_endpoint(relay_id).await.expect("relay"),
                relay_id,
                calls: Arc::clone(&calls),
            };
            let config = RelayConfig::new(relay_id, 1, seed);
            relays.push(BlindRelay::spawn(config, Arc::new(endpoint)));
        }
        let descriptors = relays
            .iter()
            .map(|relay| RelayDescriptor {
                relay_id: relay.relay_id(),
                address: relay.relay_address(),
            })
            .collect();
        let topology =
            EpochTopology::from_unsigned(1, seed, descriptors, 60, 0, 8).expect("topology");
        Self {
            mixnet,
            topology,
            relays,
            calls,
        }
    }

    fn meets_at(&self, peer: &PeerId) -> BTreeSet<RelayId> {
        let (_, relays) = self.topology.rendezvous_nodes(peer, 3).expect("relays");
        relays.iter().map(|relay| relay.relay_id).collect()
    }

    /// Two peers, and the relays where only the second one is registered.
    fn pair(&self, separate: usize) -> (IdentityKeypair, IdentityKeypair, BTreeSet<RelayId>) {
        loop {
            let caller = IdentityKeypair::generate(&mut OsRng);
            let callee = IdentityKeypair::generate(&mut OsRng);
            let own = self.meets_at(&caller.peer_id());
            let others = &self.meets_at(&callee.peer_id()) - &own;
            if others.len() == separate {
                return (caller, callee, others);
            }
        }
    }

    async fn endpoint(&self, identity: IdentityKeypair, wake: bool) -> BlindEndpoint {
        let config = TransportConfig {
            control_retry_interval: Duration::from_millis(200),
            dial_timeout: Duration::from_secs(5),
            enable_wake_capsule_fallback: wake,
            wake_wait_timeout: Duration::from_millis(500),
            ..TransportConfig::default()
        };
        let backend: Arc<dyn MixnetBackend> = Arc::new(self.mixnet.clone());
        BlindEndpoint::new(identity, self.topology.clone(), backend, config)
            .await
            .expect("endpoint")
    }

    fn stop(&mut self, ids: &BTreeSet<RelayId>) {
        for relay in &self.relays {
            if ids.contains(&relay.relay_id()) {
                relay.signal_shutdown();
            }
        }
    }

    fn called(&self) -> BTreeSet<RelayId> {
        self.calls.lock().unwrap().clone()
    }
}

async fn listen(endpoint: &BlindEndpoint) -> BlindListener {
    let listener = endpoint.listen().await.expect("listen");
    // The other two registrations go on in the background.
    tokio::time::sleep(Duration::from_millis(500)).await;
    listener
}

async fn connect(cluster: &Cluster, caller: &BlindEndpoint, callee: BlindEndpoint, id: PeerId) {
    let _caller_listens = listen(caller).await;
    let mut listener = listen(&callee).await;
    cluster.calls.lock().unwrap().clear();
    let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });
    let _stream = timeout(PATIENCE, caller.dial(id))
        .await
        .expect("dial takes too long")
        .expect("dial");
    accept.await.expect("join");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_avoids_the_relays_of_the_caller() {
    for separate in [1, 2] {
        let cluster = Cluster::new().await;
        let (caller, callee, others) = cluster.pair(separate);
        let callee_id = callee.peer_id();
        let caller = cluster.endpoint(caller, false).await;
        let callee = cluster.endpoint(callee, false).await;
        connect(&cluster, &caller, callee, callee_id).await;
        let called = cluster.called();
        assert!(!called.is_empty() && called.is_subset(&others));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn channels_avoid_the_relays_of_their_owner() {
    let cluster = Cluster::new().await;
    let (caller, callee, _) = cluster.pair(1);
    let own = cluster.meets_at(&caller.peer_id());
    let callee_id = callee.peer_id();
    let caller = cluster.endpoint(caller, false).await;
    let callee = cluster.endpoint(callee, false).await;
    let _caller_listens = listen(&caller).await;
    let _callee_listens = listen(&callee).await;
    // With 5 relays and 3 of its own, there are just enough others for the two paths.
    for _ in 0..4 {
        let stream = timeout(PATIENCE, caller.dial(callee_id))
            .await
            .expect("dial takes too long")
            .expect("dial");
        let receives_at: BTreeSet<RelayId> = stream.rx_relays().into_iter().collect();
        assert_eq!(receives_at.len(), 2);
        assert!(receives_at.is_disjoint(&own));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_to_an_offline_peer_avoids_them_too() {
    for wake in [false, true] {
        let cluster = Cluster::new().await;
        let (caller, callee, others) = cluster.pair(1);
        let caller = cluster.endpoint(caller, wake).await;
        let _caller_listens = listen(&caller).await;
        let result = timeout(PATIENCE, caller.dial(callee.peer_id()))
            .await
            .expect("dial takes too long");
        if wake {
            assert!(result.is_err());
        } else {
            assert!(matches!(result, Err(TransportError::PeerOffline)));
        }
        assert_eq!(cluster.called(), others);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn peers_with_the_same_relays_still_connect() {
    let cluster = Cluster::new().await;
    let (caller, callee, _) = cluster.pair(0);
    let callee_id = callee.peer_id();
    let caller = cluster.endpoint(caller, false).await;
    let callee = cluster.endpoint(callee, false).await;
    connect(&cluster, &caller, callee, callee_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_relay_helps_when_the_separate_one_is_down() {
    let mut cluster = Cluster::new().await;
    let (caller, callee, others) = cluster.pair(1);
    cluster.stop(&others);
    let callee_id = callee.peer_id();
    let caller = cluster.endpoint(caller, false).await;
    let callee = cluster.endpoint(callee, false).await;
    connect(&cluster, &caller, callee, callee_id).await;
    assert!(!cluster.called().is_subset(&others));
}
