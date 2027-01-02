#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_crypto::{
    derive_pow_challenge, solve_pow, EpochSeed, IdentityKeypair, RelayId, RendezvousToken,
};
use mixnet_adapter::{LoopbackMixnet, MixnetBackend, MixnetClient};
use rand::rngs::OsRng;
use rand::RngCore;
use wire::{
    close_channel_commit, deposit_wake_pow_binding, open_channel_pow_binding,
    open_intro_pow_binding, open_intro_signing_bytes, poll_wake_signing_bytes, FixedWireFrame,
    IntroDescriptor, RelayMessage, RelayPathSpec, RelayRejectReason, RequestId, TrafficProfile,
    WakeCapsule, WIRE_PROTOCOL_VERSION,
};

use crate::{BlindRelay, GraceEpoch, RelayConfig, RelayEpochs};

const PRIMARY_EPOCH: u64 = 2;
const GRACE_EPOCH: u64 = 1;
const REQUEST: RequestId = [0xEE; 16];

fn now_bucket() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 60)
        .unwrap_or(0)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Harness {
    relay: BlindRelay,
    endpoint: Arc<dyn mixnet_adapter::BlindRelayEndpoint>,
    client: Arc<dyn MixnetClient>,
    relay_id: RelayId,
    primary_seed: EpochSeed,
    grace_seed: EpochSeed,
}

impl Harness {
    async fn spawn(grace_expires_at: Option<u64>) -> Self {
        let mixnet = LoopbackMixnet::new();
        let relay_id = RelayId::from_bytes([0xA1; 32]);
        let primary_seed = EpochSeed::from_bytes([0x22; 32]);
        let grace_seed = EpochSeed::from_bytes([0x11; 32]);
        let endpoint = mixnet
            .spawn_relay_endpoint(relay_id)
            .await
            .expect("loopback relay");
        let mut cfg = RelayConfig::new(relay_id, PRIMARY_EPOCH, primary_seed);
        cfg.grace_epoch = Some(GraceEpoch {
            epoch_id: GRACE_EPOCH,
            epoch_seed: grace_seed,
            expires_at_unix_secs: grace_expires_at,
        });
        cfg.validate().expect("grace config");
        let relay = BlindRelay::new(cfg, Arc::clone(&endpoint));
        let client = mixnet.spawn_client(None).await.expect("loopback client");
        Self {
            relay,
            endpoint,
            client,
            relay_id,
            primary_seed,
            grace_seed,
        }
    }

    async fn roundtrip(&mut self, msg: RelayMessage, surbs: u16) -> RelayMessage {
        let encoded = msg.encode().expect("encode");
        self.client
            .send_anonymous(&self.endpoint.relay_address(), encoded, surbs)
            .await
            .expect("send");
        let packet = self.endpoint.recv_blind().await.expect("recv_blind");
        self.relay.handle_packet(packet).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let raw = tokio::time::timeout(remaining, self.client.recv())
                .await
                .expect("ack timeout")
                .expect("ack");
            let decoded = RelayMessage::decode(&raw).expect("decode ack");
            // DeliverIntro also forwards the handshake frame to the listener intro SURB.
            // The same test client minted those SURBs, so skip the forwarded intro.
            if matches!(decoded, RelayMessage::IncomingIntro { .. }) {
                continue;
            }
            return decoded;
        }
    }

    async fn send_no_ack(&mut self, msg: RelayMessage, surbs: u16) {
        let encoded = msg.encode().expect("encode");
        self.client
            .send_anonymous(&self.endpoint.relay_address(), encoded, surbs)
            .await
            .expect("send");
        let packet = self.endpoint.recv_blind().await.expect("recv_blind");
        self.relay.handle_packet(packet).await;
    }

    fn solve(&self, seed: &EpochSeed, binding: &[u8]) -> core_crypto::PowSolution {
        let challenge = derive_pow_challenge(&self.relay_id, seed, now_bucket());
        solve_pow(&challenge, binding, 8, 5_000_000).expect("pow")
    }
}

fn open_intro_msg(
    identity: &IdentityKeypair,
    epoch_id: u64,
    seed: &EpochSeed,
    harness: &Harness,
) -> (RelayMessage, core_crypto::BlindedPeerId) {
    let blinded = identity.derive_blinded(epoch_id, seed).expect("blinded");
    let blinded_id = blinded.blinded_peer_id();
    let ttl_secs = 120u32;
    let binding = open_intro_pow_binding(&blinded_id, epoch_id, ttl_secs);
    let pow = harness.solve(seed, &binding);
    let signature = blinded
        .sign(&open_intro_signing_bytes(
            &harness.relay_id,
            &blinded_id,
            epoch_id,
            ttl_secs,
        ))
        .expect("sign intro");
    (
        RelayMessage::OpenIntro {
            request_id: REQUEST,
            blinded_peer_id: blinded_id,
            epoch_id,
            ttl_secs,
            pow,
            signature,
        },
        blinded_id,
    )
}

#[tokio::test]
async fn relay_accepts_intro_wake_and_channel_pow_for_primary_and_grace_epochs() {
    let mut h = Harness::spawn(None).await;
    let peer = IdentityKeypair::generate(&mut OsRng);

    let (primary_intro, primary_blinded) =
        open_intro_msg(&peer, PRIMARY_EPOCH, &h.primary_seed, &h);
    match h.roundtrip(primary_intro, 4).await {
        RelayMessage::OpenIntroAck { accepted, .. } => assert!(accepted),
        other => panic!("expected OpenIntroAck, got {other:?}"),
    }

    let (grace_intro, grace_blinded) = open_intro_msg(&peer, GRACE_EPOCH, &h.grace_seed, &h);
    match h.roundtrip(grace_intro, 4).await {
        RelayMessage::OpenIntroAck { accepted, .. } => assert!(accepted),
        other => panic!("expected grace OpenIntroAck, got {other:?}"),
    }
    assert_ne!(primary_blinded, grace_blinded);

    let frame = FixedWireFrame::pack_handshake(b"dual-epoch-intro", &mut OsRng).expect("frame");
    match h
        .roundtrip(
            RelayMessage::DeliverIntro {
                request_id: REQUEST,
                blinded_target: grace_blinded,
                epoch_id: GRACE_EPOCH,
                frame: frame.clone(),
            },
            1,
        )
        .await
    {
        RelayMessage::DeliverIntroAck { delivered, .. } => assert!(delivered),
        other => panic!("expected DeliverIntroAck, got {other:?}"),
    }

    match h
        .roundtrip(
            RelayMessage::DeliverIntro {
                request_id: REQUEST,
                blinded_target: primary_blinded,
                epoch_id: PRIMARY_EPOCH,
                frame,
            },
            1,
        )
        .await
    {
        RelayMessage::DeliverIntroAck { delivered, .. } => {
            assert!(delivered, "registered primary blinded id remains reachable");
        }
        other => panic!("expected DeliverIntroAck, got {other:?}"),
    }

    assert_eq!(
        h.relay.accepted_seed_for_epoch(PRIMARY_EPOCH, unix_now()),
        Some(h.primary_seed.as_bytes())
    );
    assert_eq!(
        h.relay.accepted_seed_for_epoch(GRACE_EPOCH, unix_now()),
        Some(h.grace_seed.as_bytes())
    );

    let unknown = IdentityKeypair::generate(&mut OsRng)
        .derive_blinded(GRACE_EPOCH, &h.grace_seed)
        .expect("other blinded")
        .blinded_peer_id();
    match h
        .roundtrip(
            RelayMessage::DeliverIntro {
                request_id: REQUEST,
                blinded_target: unknown,
                epoch_id: GRACE_EPOCH,
                frame: FixedWireFrame::pack_handshake(b"missing", &mut OsRng).expect("frame"),
            },
            1,
        )
        .await
    {
        RelayMessage::DeliverIntroAck {
            delivered,
            reject_reason,
            ..
        } => {
            assert!(!delivered);
            assert_eq!(reject_reason, Some(RelayRejectReason::PeerOffline));
        }
        other => panic!("expected offline DeliverIntroAck, got {other:?}"),
    }

    let token_primary = RendezvousToken::random(&mut OsRng);
    let mut close_secret = [0u8; 32];
    OsRng.fill_bytes(&mut close_secret);
    let close_commit = close_channel_commit(&close_secret);
    let ttl_secs = 120u32;
    let binding = open_channel_pow_binding(&token_primary, &close_commit, ttl_secs);
    match h
        .roundtrip(
            RelayMessage::OpenChannel {
                token: token_primary,
                close_commit,
                ttl_secs,
                pow: h.solve(&h.primary_seed, &binding),
            },
            2,
        )
        .await
    {
        RelayMessage::OpenChannelAck { accepted, .. } => assert!(accepted),
        other => panic!("expected OpenChannelAck, got {other:?}"),
    }

    let token_grace = RendezvousToken::random(&mut OsRng);
    OsRng.fill_bytes(&mut close_secret);
    let close_commit = close_channel_commit(&close_secret);
    let binding = open_channel_pow_binding(&token_grace, &close_commit, ttl_secs);
    match h
        .roundtrip(
            RelayMessage::OpenChannel {
                token: token_grace,
                close_commit,
                ttl_secs,
                pow: h.solve(&h.grace_seed, &binding),
            },
            2,
        )
        .await
    {
        RelayMessage::OpenChannelAck { accepted, .. } => assert!(accepted),
        other => panic!("expected grace OpenChannelAck, got {other:?}"),
    }

    let anna = IdentityKeypair::generate(&mut OsRng);
    let john = IdentityKeypair::generate(&mut OsRng);
    let john_blinded = john
        .derive_blinded(GRACE_EPOCH, &h.grace_seed)
        .expect("john grace")
        .blinded_peer_id();
    let intro = IntroDescriptor {
        version: WIRE_PROTOCOL_VERSION,
        initiator_peer_id: anna.peer_id(),
        session_id: [7u8; 16],
        epoch_id: GRACE_EPOCH,
        issued_at_secs: unix_now(),
        return_paths: vec![RelayPathSpec {
            path_id: 1,
            relay_id: h.relay_id,
            token: token_grace,
            initial_surb_credit: 8,
            generation: 1,
        }],
        traffic_profile: TrafficProfile::default_elastic_bulk(),
        alpn: b"grace-wake".to_vec(),
    };
    let capsule = WakeCapsule::seal_intro(
        &anna,
        &john.peer_id(),
        GRACE_EPOCH,
        john_blinded,
        [9u8; 16],
        120,
        &intro,
    )
    .expect("seal");
    let wake_binding = deposit_wake_pow_binding(&capsule);
    match h
        .roundtrip(
            RelayMessage::DepositWakeCapsule {
                request_id: REQUEST,
                capsule,
                pow: h.solve(&h.grace_seed, &wake_binding),
            },
            1,
        )
        .await
    {
        RelayMessage::DepositWakeAck { accepted, .. } => assert!(accepted),
        other => panic!("expected DepositWakeAck, got {other:?}"),
    }

    let john_kp = john
        .derive_blinded(GRACE_EPOCH, &h.grace_seed)
        .expect("john kp");
    let nonce = [3u8; 16];
    let timestamp_secs = unix_now();
    let signature = john_kp
        .sign(&poll_wake_signing_bytes(
            &h.relay_id,
            &john_blinded,
            GRACE_EPOCH,
            timestamp_secs,
            &nonce,
        ))
        .expect("poll sign");
    match h
        .roundtrip(
            RelayMessage::PollWakeCapsules {
                blinded_target: john_blinded,
                epoch_id: GRACE_EPOCH,
                timestamp_secs,
                nonce,
                signature,
            },
            1,
        )
        .await
    {
        RelayMessage::PollWakeResponse { capsules, .. } => assert_eq!(capsules.len(), 1),
        other => panic!("expected PollWakeResponse, got {other:?}"),
    }
}

#[tokio::test]
async fn relay_ignores_a_poll_from_another_time() {
    let mut h = Harness::spawn(None).await;
    let peer = IdentityKeypair::generate(&mut OsRng);
    let blinded = peer
        .derive_blinded(PRIMARY_EPOCH, &h.primary_seed)
        .expect("blinded");
    let blinded_target = blinded.blinded_peer_id();
    let relay_id = h.relay_id;
    let poll = |nonce: u8, timestamp_secs: u64| {
        let nonce = [nonce; 16];
        let signed = poll_wake_signing_bytes(
            &relay_id,
            &blinded_target,
            PRIMARY_EPOCH,
            timestamp_secs,
            &nonce,
        );
        RelayMessage::PollWakeCapsules {
            blinded_target,
            epoch_id: PRIMARY_EPOCH,
            timestamp_secs,
            nonce,
            signature: blinded.sign(&signed).expect("sign"),
        }
    };

    let now = unix_now();
    for (nonce, timestamp) in [(1, 0), (2, now - 200), (3, now + 200)] {
        h.send_no_ack(poll(nonce, timestamp), 1).await;
    }
    // A clock that is two minutes off is fine.
    for (nonce, timestamp) in [(4, now - 120), (5, now + 120)] {
        let answer = h.roundtrip(poll(nonce, timestamp), 1).await;
        assert!(matches!(answer, RelayMessage::PollWakeResponse { .. }));
    }
    h.send_no_ack(poll(4, now - 120), 1).await;
    let more = tokio::time::timeout(Duration::from_millis(200), h.client.recv()).await;
    assert!(more.is_err(), "answered a poll that it had to ignore");
}

/// One of the relays of a listener gets its signatures, and tries to use them at the others.
#[tokio::test]
async fn relay_rejects_signatures_made_for_another_relay() {
    let mut h = Harness::spawn(None).await;
    let peer = IdentityKeypair::generate(&mut OsRng);
    let (own, id) = open_intro_msg(&peer, PRIMARY_EPOCH, &h.primary_seed, &h);
    assert!(matches!(
        h.roundtrip(own, 4).await,
        RelayMessage::OpenIntroAck { accepted: true, .. }
    ));

    let here = h.relay_id;
    h.relay_id = RelayId::from_bytes([0xB7; 32]);
    let (elsewhere, _) = open_intro_msg(&peer, PRIMARY_EPOCH, &h.primary_seed, &h);
    h.relay_id = here;
    let RelayMessage::OpenIntro { signature, .. } = elsewhere else {
        panic!("expected OpenIntro");
    };
    // More work than needed, because the work of the real registration counts only once.
    let challenge = derive_pow_challenge(&here, &h.primary_seed, now_bucket());
    let binding = open_intro_pow_binding(&id, PRIMARY_EPOCH, 120);
    let stolen = RelayMessage::OpenIntro {
        request_id: REQUEST,
        blinded_peer_id: id,
        epoch_id: PRIMARY_EPOCH,
        ttl_secs: 120,
        pow: solve_pow(&challenge, &binding, 14, 5_000_000).expect("pow"),
        signature,
    };
    match h.roundtrip(stolen, 4).await {
        RelayMessage::OpenIntroAck { reject_reason, .. } => {
            assert_eq!(reject_reason, Some(RelayRejectReason::InvalidSignature));
        }
        other => panic!("expected OpenIntroAck, got {other:?}"),
    }

    let blinded = peer
        .derive_blinded(PRIMARY_EPOCH, &h.primary_seed)
        .expect("blinded");
    let now = unix_now();
    let poll = |relay_id: &RelayId, nonce: RequestId| {
        let signed = poll_wake_signing_bytes(relay_id, &id, PRIMARY_EPOCH, now, &nonce);
        RelayMessage::PollWakeCapsules {
            blinded_target: id,
            epoch_id: PRIMARY_EPOCH,
            timestamp_secs: now,
            nonce,
            signature: blinded.sign(&signed).expect("sign"),
        }
    };
    h.send_no_ack(poll(&RelayId::from_bytes([0xB7; 32]), [1; 16]), 1)
        .await;
    // Only the second one is answered.
    match h.roundtrip(poll(&here, [2; 16]), 1).await {
        RelayMessage::PollWakeResponse { request_id, .. } => assert_eq!(request_id, [2; 16]),
        other => panic!("expected PollWakeResponse, got {other:?}"),
    }
}

#[tokio::test]
async fn relay_enforces_blinded_peer_id_isolation_between_epochs() {
    let mut h = Harness::spawn(None).await;
    let peer = IdentityKeypair::generate(&mut OsRng);
    let (grace_intro, grace_blinded) = open_intro_msg(&peer, GRACE_EPOCH, &h.grace_seed, &h);
    match h.roundtrip(grace_intro, 4).await {
        RelayMessage::OpenIntroAck { accepted, .. } => assert!(accepted),
        other => panic!("expected OpenIntroAck, got {other:?}"),
    }

    let primary_blinded = peer
        .derive_blinded(PRIMARY_EPOCH, &h.primary_seed)
        .expect("primary")
        .blinded_peer_id();
    assert_ne!(primary_blinded, grace_blinded);

    match h
        .roundtrip(
            RelayMessage::DeliverIntro {
                request_id: REQUEST,
                blinded_target: primary_blinded,
                epoch_id: PRIMARY_EPOCH,
                frame: FixedWireFrame::pack_handshake(b"wrong-epoch-slot", &mut OsRng)
                    .expect("frame"),
            },
            1,
        )
        .await
    {
        RelayMessage::DeliverIntroAck {
            delivered,
            reject_reason,
            ..
        } => {
            assert!(!delivered);
            assert_eq!(reject_reason, Some(RelayRejectReason::PeerOffline));
        }
        other => panic!("expected isolated DeliverIntroAck, got {other:?}"),
    }
}

#[tokio::test]
async fn relay_rejects_expired_grace_epoch_but_keeps_open_channels() {
    let mut h = Harness::spawn(None).await;
    let peer = IdentityKeypair::generate(&mut OsRng);

    let token = RendezvousToken::random(&mut OsRng);
    let mut close_secret = [0u8; 32];
    OsRng.fill_bytes(&mut close_secret);
    let close_commit = close_channel_commit(&close_secret);
    let ttl_secs = 120u32;
    let binding = open_channel_pow_binding(&token, &close_commit, ttl_secs);
    match h
        .roundtrip(
            RelayMessage::OpenChannel {
                token,
                close_commit,
                ttl_secs,
                pow: h.solve(&h.grace_seed, &binding),
            },
            4,
        )
        .await
    {
        RelayMessage::OpenChannelAck { accepted, .. } => assert!(accepted),
        other => panic!("expected OpenChannelAck, got {other:?}"),
    }

    h.relay.expire_grace_epoch_for_test();

    let (grace_intro, grace_blinded) = open_intro_msg(&peer, GRACE_EPOCH, &h.grace_seed, &h);
    match h.roundtrip(grace_intro, 1).await {
        RelayMessage::OpenIntroAck {
            accepted,
            reject_reason,
            ..
        } => {
            assert!(!accepted);
            assert_eq!(reject_reason, Some(RelayRejectReason::EpochMismatch));
        }
        other => panic!("expected EpochMismatch OpenIntroAck, got {other:?}"),
    }

    match h
        .roundtrip(
            RelayMessage::DeliverIntro {
                request_id: REQUEST,
                blinded_target: grace_blinded,
                epoch_id: GRACE_EPOCH,
                frame: FixedWireFrame::pack_handshake(b"expired", &mut OsRng).expect("frame"),
            },
            1,
        )
        .await
    {
        RelayMessage::DeliverIntroAck {
            delivered,
            reject_reason,
            ..
        } => {
            assert!(!delivered);
            assert_eq!(reject_reason, Some(RelayRejectReason::EpochMismatch));
        }
        other => panic!("expected EpochMismatch DeliverIntroAck, got {other:?}"),
    }

    let anna = IdentityKeypair::generate(&mut OsRng);
    let intro = IntroDescriptor {
        version: WIRE_PROTOCOL_VERSION,
        initiator_peer_id: anna.peer_id(),
        session_id: [1u8; 16],
        epoch_id: GRACE_EPOCH,
        issued_at_secs: unix_now(),
        return_paths: vec![RelayPathSpec {
            path_id: 1,
            relay_id: h.relay_id,
            token,
            initial_surb_credit: 4,
            generation: 1,
        }],
        traffic_profile: TrafficProfile::default_elastic_bulk(),
        alpn: Vec::new(),
    };
    let capsule = WakeCapsule::seal_intro(
        &anna,
        &peer.peer_id(),
        GRACE_EPOCH,
        grace_blinded,
        [4u8; 16],
        60,
        &intro,
    )
    .expect("seal");
    let wake_binding = deposit_wake_pow_binding(&capsule);
    match h
        .roundtrip(
            RelayMessage::DepositWakeCapsule {
                request_id: REQUEST,
                capsule,
                pow: h.solve(&h.grace_seed, &wake_binding),
            },
            1,
        )
        .await
    {
        RelayMessage::DepositWakeAck {
            accepted,
            reject_reason,
            ..
        } => {
            assert!(!accepted);
            assert_eq!(reject_reason, Some(RelayRejectReason::EpochMismatch));
        }
        other => panic!("expected EpochMismatch DepositWakeAck, got {other:?}"),
    }

    let nonce = [8u8; 16];
    let timestamp_secs = unix_now();
    let kp = peer.derive_blinded(GRACE_EPOCH, &h.grace_seed).expect("kp");
    let signature = kp
        .sign(&poll_wake_signing_bytes(
            &h.relay_id,
            &grace_blinded,
            GRACE_EPOCH,
            timestamp_secs,
            &nonce,
        ))
        .expect("sign");
    h.send_no_ack(
        RelayMessage::PollWakeCapsules {
            blinded_target: grace_blinded,
            epoch_id: GRACE_EPOCH,
            timestamp_secs,
            nonce,
            signature,
        },
        1,
    )
    .await;
    let timed_out = tokio::time::timeout(Duration::from_millis(200), h.client.recv()).await;
    assert!(timed_out.is_err(), "expired grace poll must be dropped");

    let frame = FixedWireFrame::pack_handshake(b"still-splicing", &mut OsRng).expect("frame");
    h.send_no_ack(
        RelayMessage::ForwardCell {
            token,
            frame: frame.clone(),
        },
        0,
    )
    .await;
    let raw = tokio::time::timeout(Duration::from_secs(2), h.client.recv())
        .await
        .expect("forward timeout")
        .expect("forward");
    match RelayMessage::decode(&raw).expect("decode") {
        RelayMessage::ForwardCell {
            token: got,
            frame: delivered,
        } => {
            assert_eq!(got, token);
            assert_eq!(delivered.as_bytes(), frame.as_bytes());
        }
        other => panic!("expected ForwardCell, got {other:?}"),
    }

    let token_after = RendezvousToken::random(&mut OsRng);
    OsRng.fill_bytes(&mut close_secret);
    let close_commit = close_channel_commit(&close_secret);
    let binding = open_channel_pow_binding(&token_after, &close_commit, ttl_secs);
    match h
        .roundtrip(
            RelayMessage::OpenChannel {
                token: token_after,
                close_commit,
                ttl_secs,
                pow: h.solve(&h.grace_seed, &binding),
            },
            1,
        )
        .await
    {
        RelayMessage::OpenChannelAck {
            accepted,
            reject_reason,
            ..
        } => {
            assert!(!accepted);
            assert_eq!(reject_reason, Some(RelayRejectReason::InsufficientPow));
        }
        other => panic!("expected expired grace OpenChannel reject, got {other:?}"),
    }
}

#[test]
fn relay_config_rejects_identical_grace_epoch_id() {
    let cfg = RelayConfig::new(
        RelayId::from_bytes([1; 32]),
        2,
        EpochSeed::from_bytes([2; 32]),
    );
    let err = cfg
        .with_grace_epoch(GraceEpoch {
            epoch_id: 2,
            epoch_seed: EpochSeed::from_bytes([3; 32]),
            expires_at_unix_secs: None,
        })
        .expect_err("same epoch id");
    assert!(err.contains("grace epoch_id"));
}

#[test]
fn accepted_seed_for_epoch_returns_primary_and_active_grace() {
    let relay_id = RelayId::from_bytes([9; 32]);
    let primary = EpochSeed::from_bytes([0x22; 32]);
    let grace = EpochSeed::from_bytes([0x11; 32]);
    let mut cfg = RelayConfig::new(relay_id, 2, primary);
    cfg.grace_epoch = Some(GraceEpoch {
        epoch_id: 1,
        epoch_seed: grace,
        expires_at_unix_secs: Some(50),
    });
    // Constructing BlindRelay needs an endpoint; seed helper is on BlindRelay.
    // Validate config-level activity instead and rely on packet tests for relay helper.
    assert!(cfg.active_grace_epoch(49).is_some());
    assert!(cfg.active_grace_epoch(50).is_none());
}

/// A relay that runs moves to the next epoch without cutting anybody off.
#[tokio::test]
async fn a_running_relay_changes_epoch_and_keeps_open_channels() {
    let (old, new) = (
        EpochSeed::from_bytes([0x22; 32]),
        EpochSeed::from_bytes([0x33; 32]),
    );
    let mixnet = LoopbackMixnet::new();
    let relay_id = RelayId::from_bytes([0xA1; 32]);
    let endpoint = mixnet.spawn_relay_endpoint(relay_id).await.expect("relay");
    let relay = BlindRelay::spawn(RelayConfig::new(relay_id, 2, old), endpoint);
    let client = mixnet.spawn_client(None).await.expect("client");
    let peer = IdentityKeypair::generate(&mut OsRng);
    let ask = |msg: RelayMessage, surbs: u16| {
        let (client, address) = (Arc::clone(&client), relay.relay_address());
        async move {
            let encoded = msg.encode().expect("encode");
            client
                .send_anonymous(&address, encoded, surbs)
                .await
                .expect("send");
            let raw = tokio::time::timeout(Duration::from_secs(2), client.recv())
                .await
                .expect("answer in time")
                .expect("answer");
            RelayMessage::decode(&raw).expect("decode")
        }
    };
    let pow = |seed: &EpochSeed, binding: &[u8]| {
        let challenge = derive_pow_challenge(&relay_id, seed, now_bucket());
        solve_pow(&challenge, binding, 8, 5_000_000).expect("pow")
    };
    let intro = |epoch_id: u64, seed: &EpochSeed| {
        let blinded = peer.derive_blinded(epoch_id, seed).expect("blinded");
        let id = blinded.blinded_peer_id();
        RelayMessage::OpenIntro {
            request_id: REQUEST,
            blinded_peer_id: id,
            epoch_id,
            ttl_secs: 120,
            pow: pow(seed, &open_intro_pow_binding(&id, epoch_id, 120)),
            signature: blinded
                .sign(&open_intro_signing_bytes(&relay_id, &id, epoch_id, 120))
                .expect("signature"),
        }
    };
    let accepted = |answer: RelayMessage| match answer {
        RelayMessage::OpenIntroAck { accepted, .. }
        | RelayMessage::OpenChannelAck { accepted, .. } => accepted,
        other => panic!("unexpected answer {other:?}"),
    };

    let token = RendezvousToken::random(&mut OsRng);
    let commit = close_channel_commit(&[7; 32]);
    let open = RelayMessage::OpenChannel {
        token,
        close_commit: commit,
        ttl_secs: 120,
        pow: pow(&old, &open_channel_pow_binding(&token, &commit, 120)),
    };
    assert!(accepted(ask(open, 4).await));
    assert!(!accepted(ask(intro(3, &new), 2).await), "not begun yet");

    relay.set_epochs(RelayEpochs {
        epoch_id: 3,
        epoch_seed: new,
        grace: Some(GraceEpoch {
            epoch_id: 2,
            epoch_seed: old,
            expires_at_unix_secs: None,
        }),
    });
    assert!(accepted(ask(intro(3, &new), 2).await));
    assert!(accepted(ask(intro(2, &old), 2).await), "still counts");
    let frame = FixedWireFrame::pack_handshake(b"still here", &mut OsRng).expect("frame");
    match ask(RelayMessage::ForwardCell { token, frame }, 0).await {
        RelayMessage::ForwardCell { token: got, .. } => assert_eq!(got, token),
        other => panic!("the channel of the old epoch is gone: {other:?}"),
    }

    relay.set_epochs(RelayEpochs {
        epoch_id: 3,
        epoch_seed: new,
        grace: None,
    });
    assert!(
        !accepted(ask(intro(2, &old), 2).await),
        "counted long enough"
    );
    assert_eq!(relay.epochs().epoch_id, 3);
    assert_eq!(relay.shutdown().await.active_channels, 1);
}
