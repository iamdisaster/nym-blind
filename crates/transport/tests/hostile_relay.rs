//! What a listener does with calls and wake capsules that somebody else made up or repeated.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use core_crypto::{
    derive_pow_challenge, solve_pow, EpochSeed, IdentityKeypair, NoiseHandshake, PeerId, RelayId,
    RendezvousToken,
};
use mixnet_adapter::{
    BlindInboundPacket, BlindRelayEndpoint, LoopbackMixnet, MixnetAddress, MixnetBackend,
    MixnetError, ReplySurb,
};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig};
use wire::{
    deposit_wake_pow_binding, FixedWireFrame, IntroDescriptor, RelayMessage, RelayPathSpec,
    TrafficProfile, WakeCapsule, MAX_WAKE_SEALED_PAYLOAD_SIZE, WIRE_PROTOCOL_VERSION,
};

const EPOCH: u64 = 1;
const SEED: [u8; 32] = [0x77; 32];
const PEER_SILENCE: Duration = Duration::from_secs(1);

fn unix_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("clock").as_secs()
}

type Calls = Arc<Mutex<Vec<(MixnetAddress, Vec<u8>)>>>;

/// Keeps a copy of every call that passes.
struct Recorder {
    inner: Arc<dyn BlindRelayEndpoint>,
    calls: Calls,
}

#[async_trait]
impl BlindRelayEndpoint for Recorder {
    fn relay_address(&self) -> MixnetAddress {
        self.inner.relay_address()
    }

    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError> {
        let packet = self.inner.recv_blind().await?;
        if let Ok(RelayMessage::DeliverIntro { .. }) = RelayMessage::decode(&packet.payload) {
            let call = (self.relay_address(), packet.payload.clone());
            self.calls.lock().unwrap().push(call);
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
        let seed = EpochSeed::from_bytes(SEED);
        let calls = Calls::default();
        let mut relays = Vec::new();
        for i in 1..=5 {
            let relay_id = RelayId::from_bytes([i; 32]);
            let endpoint = Recorder {
                inner: mixnet.spawn_relay_endpoint(relay_id).await.expect("relay"),
                calls: Arc::clone(&calls),
            };
            let config = RelayConfig::new(relay_id, EPOCH, seed);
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
            EpochTopology::from_unsigned(EPOCH, seed, descriptors, 60, 0, 8).expect("topology");
        Self {
            mixnet,
            topology,
            relays,
            calls,
        }
    }

    async fn endpoint(&self, identity: IdentityKeypair, wake: bool) -> BlindEndpoint {
        let config = TransportConfig {
            control_retry_interval: Duration::from_millis(200),
            peer_silence_timeout: PEER_SILENCE,
            dial_timeout: Duration::from_secs(2),
            enable_wake_capsule_fallback: wake,
            wake_wait_timeout: Duration::from_secs(15),
            wake_poll_interval: Duration::from_secs(60),
            ..TransportConfig::default()
        };
        let backend: Arc<dyn MixnetBackend> = Arc::new(self.mixnet.clone());
        BlindEndpoint::new(identity, self.topology.clone(), backend, config)
            .await
            .expect("endpoint")
    }

    /// Call a peer as a caller that only knows how to begin, and says it did so at `issued_at_secs`.
    async fn call_from(&self, target: &PeerId, issued_at_secs: u64) {
        let (blinded_target, rendezvous) = self.topology.rendezvous_nodes(target, 3).expect("at");
        let caller = IdentityKeypair::generate(&mut OsRng);
        let intro = IntroDescriptor {
            version: WIRE_PROTOCOL_VERSION,
            initiator_peer_id: caller.peer_id(),
            session_id: RendezvousToken::random(&mut OsRng).as_bytes()[..16]
                .try_into()
                .unwrap(),
            epoch_id: EPOCH,
            issued_at_secs,
            return_paths: vec![RelayPathSpec {
                path_id: 1,
                relay_id: rendezvous[0].relay_id,
                token: RendezvousToken::random(&mut OsRng),
                initial_surb_credit: 8,
                generation: 1,
            }],
            traffic_profile: TrafficProfile::default_elastic_bulk(),
            alpn: Vec::new(),
        };
        let prologue = b"nym-blind-transport/v1/session-ik";
        let mut noise = NoiseHandshake::new_ik_initiator(&caller, target, prologue).expect("noise");
        let first = noise
            .write_message(&intro.encode().expect("encode"))
            .expect("first message");
        let message = RelayMessage::DeliverIntro {
            request_id: [1; 16],
            blinded_target,
            epoch_id: EPOCH,
            frame: FixedWireFrame::pack_handshake(&first, &mut OsRng).expect("frame"),
        };
        let client = self.mixnet.spawn_client(None).await.expect("client");
        client
            .send_anonymous(&rendezvous[0].address, message.encode().expect("encode"), 1)
            .await
            .expect("send");
        let answer = client.recv().await.expect("answer");
        assert!(matches!(
            RelayMessage::decode(&answer),
            Ok(RelayMessage::DeliverIntroAck {
                delivered: true,
                ..
            })
        ));
    }

    fn channels_opened(&self) -> u64 {
        self.relays
            .iter()
            .map(|relay| relay.stats().channels_opened)
            .sum()
    }

    /// Fill the wake slots of a peer with capsules that only waste space.
    async fn deposit_junk(&self, target: &PeerId, count: u8) {
        let (blinded_target, rendezvous) = self.topology.rendezvous_nodes(target, 3).expect("at");
        let client = self.mixnet.spawn_client(None).await.expect("client");
        let seed = EpochSeed::from_bytes(SEED);
        let now = unix_now();
        for relay in rendezvous {
            for id in 0..count {
                let capsule = WakeCapsule {
                    version: WIRE_PROTOCOL_VERSION,
                    epoch_id: EPOCH,
                    blinded_target,
                    capsule_id: [id; 16],
                    ttl_secs: 600,
                    sealed_payload: vec![id; MAX_WAKE_SEALED_PAYLOAD_SIZE],
                };
                let challenge = derive_pow_challenge(&relay.relay_id, &seed, now / 60);
                let binding = deposit_wake_pow_binding(&capsule);
                let pow = solve_pow(&challenge, &binding, 8, 1_000_000).expect("pow");
                let message = RelayMessage::DepositWakeCapsule {
                    request_id: [id; 16],
                    capsule,
                    pow,
                };
                let message = message.encode().expect("encode");
                client
                    .send_anonymous(&relay.address, message, 1)
                    .await
                    .expect("deposit");
                let answer = client.recv().await.expect("answer");
                assert!(matches!(
                    RelayMessage::decode(&answer),
                    Ok(RelayMessage::DepositWakeAck { accepted: true, .. })
                ));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_call_never_reaches_the_application() {
    let cluster = Cluster::new().await;
    let callee = IdentityKeypair::generate(&mut OsRng);
    let callee_id = callee.peer_id();
    let same_callee = IdentityKeypair::from_secret_bytes(*callee.secret_bytes());
    let caller = IdentityKeypair::generate(&mut OsRng);
    let caller = cluster.endpoint(caller, false).await;

    // The real call.
    let first = cluster.endpoint(callee, false).await;
    let mut listener = first.listen().await.expect("listen");
    let (dialed, accepted) = tokio::join!(caller.dial(callee_id), listener.accept());
    drop((dialed.expect("dial"), accepted.expect("accept")));
    drop(listener);
    first.shutdown().await;

    // After a restart the callee remembers no call, and a relay repeats the old one.
    let again = cluster.endpoint(same_callee, false).await;
    let mut listener = again.listen().await.expect("listen again");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let attacker = cluster.mixnet.spawn_client(None).await.expect("attacker");
    let recorded = cluster.calls.lock().unwrap().clone();
    assert!(!recorded.is_empty());
    for (relay, call) in recorded {
        attacker
            .send_anonymous(&relay, call, 1)
            .await
            .expect("send");
    }
    let answer = attacker.recv().await.expect("answer");
    assert!(matches!(
        RelayMessage::decode(&answer),
        Ok(RelayMessage::DeliverIntroAck {
            delivered: true,
            ..
        })
    ));
    let accepted = timeout(PEER_SILENCE * 3, listener.accept()).await;
    assert!(accepted.is_err(), "accepted a repeated call");

    // A real call still works, and the channels opened for the false one are closed again.
    let (dialed, accepted) = tokio::join!(caller.dial(callee_id), listener.accept());
    let mut stream = dialed.expect("dial");
    let mut server = accepted.expect("accept");
    stream.write_all(b"hello").await.expect("write");
    let mut hello = [0u8; 5];
    server.read_exact(&mut hello).await.expect("read");
    assert_eq!(&hello, b"hello");

    drop((stream, server));
    caller.shutdown().await;
    again.shutdown().await;
    let mut open = BTreeSet::new();
    for relay in cluster.relays {
        open.insert(relay.shutdown().await.active_channels);
    }
    assert_eq!(open, BTreeSet::from([0]));
}

#[tokio::test(flavor = "multi_thread")]
async fn large_junk_does_not_hold_up_a_real_wake_capsule() {
    let cluster = Cluster::new().await;
    let callee = IdentityKeypair::generate(&mut OsRng);
    let callee_id = callee.peer_id();
    cluster.deposit_junk(&callee_id, 5).await;

    let caller = IdentityKeypair::generate(&mut OsRng);
    let caller = cluster.endpoint(caller, true).await;
    let dialing = tokio::spawn(async move { (caller.dial(callee_id).await, caller) });
    tokio::time::sleep(Duration::from_secs(3)).await;

    // One response holds one such capsule, and the next regular poll is a minute away.
    let callee = cluster.endpoint(callee, false).await;
    let mut listener = callee.listen().await.expect("listen");
    timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("the capsule was not collected")
        .expect("accept");
    let (stream, _caller) = dialing.await.expect("join");
    stream.expect("dial");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_does_no_work_for_a_call_from_another_time() {
    let cluster = Cluster::new().await;
    let callee = IdentityKeypair::generate(&mut OsRng);
    let callee_id = callee.peer_id();
    let callee = cluster.endpoint(callee, false).await;
    let _listener = callee.listen().await.expect("listen");
    tokio::time::sleep(Duration::from_millis(500)).await;

    let now = unix_now();
    cluster.call_from(&callee_id, now - 700).await;
    cluster.call_from(&callee_id, now + 700).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(cluster.channels_opened(), 0);

    // Clocks that are some minutes apart are fine.
    cluster.call_from(&callee_id, now - 400).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(cluster.channels_opened(), 2);
}
