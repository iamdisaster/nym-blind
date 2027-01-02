//! On a slow line the answer of a relay often comes when the next relay has already been asked.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{
    BlindInboundPacket, BlindRelayEndpoint, LoopbackMixnet, MixnetAddress, MixnetBackend,
    MixnetError, ReplySurb,
};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::time::{timeout, Instant};
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig, TransportError};
use wire::RelayMessage;

const RETRY: Duration = Duration::from_millis(400);
/// Longer than a caller waits before it asks the next relay.
const DELAY: Duration = Duration::from_millis(600);
const DIAL: Duration = Duration::from_secs(20);

/// Answers late, and never hears of registrations if it is one of the `deaf` relays.
struct Slow {
    inner: Arc<dyn BlindRelayEndpoint>,
    relay_id: RelayId,
    deaf: Arc<Mutex<BTreeSet<RelayId>>>,
}

#[async_trait]
impl BlindRelayEndpoint for Slow {
    fn relay_address(&self) -> MixnetAddress {
        self.inner.relay_address()
    }

    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError> {
        loop {
            let packet = self.inner.recv_blind().await?;
            let message = RelayMessage::decode(&packet.payload);
            let registers = matches!(message, Ok(RelayMessage::OpenIntro { .. }));
            if !(registers && self.deaf.lock().unwrap().contains(&self.relay_id)) {
                return Ok(packet);
            }
        }
    }

    async fn reply_with_surb(&self, surb: ReplySurb, payload: Vec<u8>) -> Result<(), MixnetError> {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            tokio::time::sleep(DELAY).await;
            let _ = inner.reply_with_surb(surb, payload).await;
        });
        Ok(())
    }
}

struct Cluster {
    mixnet: LoopbackMixnet,
    topology: EpochTopology,
    deaf: Arc<Mutex<BTreeSet<RelayId>>>,
    _relays: Vec<BlindRelayHandle>,
}

impl Cluster {
    async fn new() -> Self {
        let mixnet = LoopbackMixnet::new();
        let seed = EpochSeed::from_bytes([0x66; 32]);
        let deaf = Arc::new(Mutex::new(BTreeSet::new()));
        let mut descriptors = Vec::new();
        let mut relays = Vec::new();
        for i in 1..=5 {
            let relay_id = RelayId::from_bytes([i; 32]);
            let endpoint = Slow {
                inner: mixnet.spawn_relay_endpoint(relay_id).await.expect("relay"),
                relay_id,
                deaf: Arc::clone(&deaf),
            };
            let handle = BlindRelay::spawn(RelayConfig::new(relay_id, 1, seed), Arc::new(endpoint));
            descriptors.push(RelayDescriptor {
                relay_id,
                address: handle.relay_address(),
            });
            relays.push(handle);
        }
        let topology =
            EpochTopology::from_unsigned(1, seed, descriptors, 60, 0, 8).expect("topology");
        Self {
            mixnet,
            topology,
            deaf,
            _relays: relays,
        }
    }

    async fn endpoint(&self, identity: IdentityKeypair) -> BlindEndpoint {
        let config = TransportConfig {
            control_retry_interval: RETRY,
            dial_timeout: DIAL,
            enable_wake_capsule_fallback: false,
            ..TransportConfig::default()
        };
        let backend: Arc<dyn MixnetBackend> = Arc::new(self.mixnet.clone());
        BlindEndpoint::new(identity, self.topology.clone(), backend, config)
            .await
            .expect("endpoint")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_no_from_one_relay_does_not_hide_the_peer_at_another() {
    let cluster = Cluster::new().await;
    let callee = IdentityKeypair::generate(&mut OsRng);
    let callee_id = callee.peer_id();
    // Only the relay that is asked last knows the callee.
    let (_, rendezvous) = cluster
        .topology
        .rendezvous_nodes(&callee_id, 3)
        .expect("at");
    let unaware = rendezvous[..2].iter().map(|relay| relay.relay_id);
    cluster.deaf.lock().unwrap().extend(unaware);

    let callee = cluster.endpoint(callee).await;
    let mut listener = callee.listen().await.expect("listen");
    let caller = cluster
        .endpoint(IdentityKeypair::generate(&mut OsRng))
        .await;
    let (dialed, accepted) = tokio::join!(caller.dial(callee_id), timeout(DIAL, listener.accept()));
    dialed.expect("dial");
    accepted.expect("in time").expect("accept");
}

#[tokio::test(flavor = "multi_thread")]
async fn late_answers_still_show_that_a_peer_is_offline() {
    let cluster = Cluster::new().await;
    let caller = cluster
        .endpoint(IdentityKeypair::generate(&mut OsRng))
        .await;
    let nobody = IdentityKeypair::generate(&mut OsRng).peer_id();
    let started = Instant::now();
    let result = caller.dial(nobody).await;
    let result = result.map(drop);
    assert!(
        matches!(result, Err(TransportError::PeerOffline)),
        "{result:?}"
    );
    // All relays are asked once, and the last answer is awaited.
    assert!(started.elapsed() < DELAY * 2 + RETRY * 3 + Duration::from_secs(1));
}
